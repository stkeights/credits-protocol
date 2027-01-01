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

//! Every field codec, nested the way messages nest them, and the text decoders, fed hostile
//! input: random bytes, cut short, changed, and with every length or count field set to a
//! huge value. A decode returns `None` or a value; it never panics, and a huge count is
//! refused before anything is allocated for it.

use std::panic::{AssertUnwindSafe, catch_unwind};

use xcr_codec::base64url::{b64url_decode, b64url_encode};
use xcr_codec::hex::{hex_decode, hex_decode_array};
use xcr_codec::wire::{
    Bytes, Bytes16, Codec, ExactBytes, Flag, Flag01, I64, List8, List16, List32, NonEmptyBytes,
    Opt, Raw, SampleMode, Str, U8, U16, U32, U64, U128, Unique32,
};

mod table {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum Msg {
        Empty,
        Ints {
            a: u8,
            b: u16,
            c: u32,
            d: u64,
            e: i64,
            f: u128,
        },
        Flags {
            loose: bool,
            strict: bool,
        },
        Blobs {
            raw: [u8; 32],
            bytes: Vec<u8>,
            non_empty: Vec<u8>,
            exact: Vec<u8>,
            short: Vec<u8>,
            text: String,
        },
        Lists {
            small: Vec<u8>,
            words: Vec<u16>,
            nested: Vec<Vec<Vec<u8>>>,
            unique: Vec<[u8; 4]>,
            pairs: Vec<(u32, Option<String>)>,
        },
        Ruled {
            page: u32,
            total: u32,
        },
    }

    xcr_codec::wire_table! {
        Msg, delegates(unused_encode, unused_decode, unused_hint);
        1 => Empty,
        2 => Ints { a: U8, b: U16, c: U32, d: U64, e: I64, f: U128 },
        3 => Flags { loose: Flag, strict: Flag01 },
        4 => Blobs {
            raw: Raw,
            bytes: Bytes(4_096),
            non_empty: NonEmptyBytes(64),
            exact: ExactBytes(48),
            short: Bytes16(70_000),
            text: Str(512),
        },
        5 => Lists {
            small: List8(0..=200, U8),
            words: List16(1..=4_000, U16),
            nested: List32(0..=64, List32(0..=64, Bytes(64))),
            unique: Unique32(0..=1_000, Raw),
            pairs: List32(0..=300, (U32, Opt(Str(64)))),
        },
        6 => Ruled { page: U32, total: U32 } if page < total,
    }

    pub(crate) fn decode_message(bytes: &[u8]) -> Option<Msg> {
        decode(bytes)
    }

    pub(crate) fn encode_message(msg: &Msg) -> Vec<u8> {
        let mut out = Vec::new();
        encode_into(msg, &mut out);
        assert_eq!(out.len(), size_hint(msg));
        out
    }

    pub(crate) fn all_samples() -> Vec<Msg> {
        [
            SampleMode::Smallest,
            SampleMode::Typical,
            SampleMode::Largest,
        ]
        .into_iter()
        .flat_map(samples)
        .collect()
    }

    #[allow(dead_code)]
    fn unused_encode(_: &Msg, _: &mut Vec<u8>) {}
    #[allow(dead_code)]
    fn unused_decode(_: u8, _: &[u8]) -> Option<Msg> {
        None
    }
    #[allow(dead_code)]
    fn unused_hint(_: &Msg) -> usize {
        0
    }
}

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn never_panics<T>(what: &str, input: &[u8], decode: impl FnOnce(&[u8]) -> T) {
    let shown: String = input.iter().take(256).map(|b| format!("{b:02x}")).collect();
    assert!(
        catch_unwind(AssertUnwindSafe(|| drop(decode(input)))).is_ok(),
        "{what} panicked on {} bytes starting {shown}",
        input.len()
    );
}

#[test]
fn hostile_table_messages_never_panic() {
    let mut rng = XorShift(0x434f_4445_4301);
    let samples = table::all_samples();
    assert_eq!(samples.len(), 18);
    for sample in &samples {
        let valid = table::encode_message(sample);
        assert_eq!(table::decode_message(&valid).as_ref(), Some(sample));
        let len = valid.len();
        let rounds = if len > 65_536 { 40 } else { 3_000 };
        for _ in 0..rounds {
            let mut m = valid.clone();
            match rng.below(5) {
                0 => m.truncate(rng.below(len + 1)),
                1 => {
                    for _ in 0..=rng.below(4) {
                        let i = rng.below(len);
                        m[i] = rng.next() as u8;
                    }
                }
                2 => {
                    let n = rng.below(len.min(4_096));
                    m = rng.bytes(n);
                    if let Some(first) = m.first_mut() {
                        *first = valid[0];
                    }
                }
                3 => {
                    let i = rng.below(len + 1);
                    let n = 1 + rng.below(16);
                    let extra = rng.bytes(n);
                    m.splice(i..i, extra);
                }
                _ => {
                    let i = rng.below(len);
                    m.drain(i..(i + 1 + rng.below(16)).min(len));
                }
            }
            never_panics("table message", &m, table::decode_message);
        }
        // Every 2 and 4-byte window set to all ones: a huge length or count wherever one is.
        let step = (len / 512).max(1);
        for i in (0..len).step_by(step) {
            for width in [2, 4] {
                if i + width <= len {
                    let mut m = valid.clone();
                    m[i..i + width].fill(0xff);
                    never_panics("length bomb", &m, table::decode_message);
                }
            }
        }
    }
}

/// A count as large as the bytes that are left is still refused before allocating when it
/// is past the list's maximum, and a count that fits the maximum but not the bytes left is
/// refused too.
#[test]
fn huge_counts_are_refused_before_allocating() {
    let mut bytes = vec![5u8];
    bytes.extend_from_slice(&[0, 0]); // small
    bytes.extend_from_slice(&[0xff, 0xff]); // words: 65,535 > 4,000
    assert_eq!(table::decode_message(&bytes), None);

    // nested: one billion outer items claimed, eight bytes follow.
    let mut bytes = vec![5u8, 0, 1, 0, 0];
    bytes.extend_from_slice(&1_000_000_000u32.to_le_bytes());
    bytes.extend_from_slice(&[0; 8]);
    assert_eq!(table::decode_message(&bytes), None);

    // A list with no maximum of its own: four billion items claimed, eight bytes follow. The
    // count is refused because it cannot fit in what is left, before `with_capacity` runs.
    let mut bytes = u32::MAX.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[0; 8]);
    assert_eq!(List32(0..=usize::MAX, U64).take(&bytes, &mut 0), None);
    assert_eq!(Unique32(0..=usize::MAX, U64).take(&bytes, &mut 0), None);
    let mut bytes = u16::MAX.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[0; 8]);
    assert_eq!(List16(0..=usize::MAX, U64).take(&bytes, &mut 0), None);
    assert_eq!(
        Bytes(usize::MAX).take(&[0xff, 0xff, 0xff, 0xff, 1], &mut 0),
        None
    );
    assert_eq!(
        Str(usize::MAX).take(&[0xff, 0xff, 0xff, 0xff, 1], &mut 0),
        None
    );

    // A read that starts at or past the end, wherever that is, is refused.
    for pos in [32usize, 33, usize::MAX - 1, usize::MAX] {
        let mut p = pos;
        assert_eq!(Codec::<[u8; 32]>::take(&Raw, &[0u8; 32], &mut p), None);
        let mut p = pos;
        assert_eq!(List32(0..=10, U8).take(&[0u8; 32], &mut p), None);
        let mut p = pos;
        assert_eq!(Bytes(10).take(&[0u8; 32], &mut p), None);
    }
}

#[test]
fn hostile_text_never_panics() {
    let mut rng = XorShift(0x5445_5854_0002);
    const ALPHABET: &[u8] = b"ABCxyz019-_ =+/\n\tabcdefABCDEF0123456789";
    for _ in 0..60_000 {
        let n = rng.below(130);
        let text: String = (0..n)
            .map(|_| {
                let r = rng.next();
                if r.is_multiple_of(16) {
                    char::from_u32((r >> 8) as u32 % 0x11_0000).unwrap_or('\u{fffd}')
                } else {
                    char::from(ALPHABET[(r >> 8) as usize % ALPHABET.len()])
                }
            })
            .collect();
        never_panics("text decoders", text.as_bytes(), |_| {
            let _ = b64url_decode(&text);
            let _ = hex_decode(&text);
            let _ = hex_decode_array::<32>(&text);
            let _ = hex_decode_array::<0>(&text);
        });
    }
    for n in 0..200 {
        let bytes = rng.bytes(n);
        assert_eq!(b64url_decode(&b64url_encode(&bytes)), Some(bytes));
    }
}

#[test]
fn da_p1_tg5_hostile_bech32m_lz77_xpsbt_account_ref_varints_and_unique_sorted() {
    use xcr_codec::account_ref::{AccountRef, AccountRefCodec};
    use xcr_codec::bech32m::{
        Bech32Error, STANDARD_MAX_LEN, decode_bech32m_u5, decode_bech32m_with_max_len,
        decode_bech32m_with_options, encode_bech32m, encode_bech32m_with_max_len,
    };
    use xcr_codec::lz77::{
        CODEC_LZ77, CODEC_RAW, Lz77Error, MAX_EXPANSION_RATIO, compress_lz77,
        decode_framed_payload, decompress_lz77, encode_framed_payload,
    };
    use xcr_codec::wire::{UniqueSorted32, VarU64, VarU128, WireError};
    use xcr_codec::xpsbt::{
        TAG_PARTIAL_SIG, TAG_UNSIGNED_TX, XPSBT_MAGIC, XPSBT_VERSION_V1, Xpsbt, XpsbtEntry,
        XpsbtError,
    };

    // --- 1. Bech32m boundary & hostile inputs ---
    let valid_b32m = encode_bech32m("xcr", b"hello-credits").unwrap();
    assert_eq!(
        decode_bech32m_with_options(&valid_b32m, STANDARD_MAX_LEN, true).unwrap(),
        ("xcr".to_string(), b"hello-credits".to_vec())
    );
    // Uppercase accepted when require_lowercase == false, rejected when require_lowercase == true:
    let upper = valid_b32m.to_ascii_uppercase();
    assert!(decode_bech32m_with_options(&upper, STANDARD_MAX_LEN, false).is_ok());
    assert_eq!(
        decode_bech32m_with_options(&upper, STANDARD_MAX_LEN, true),
        Err(Bech32Error::NonCanonicalCase)
    );
    // Mixed case rejected:
    let mut mixed = valid_b32m.clone().into_bytes();
    mixed[0] = mixed[0].to_ascii_uppercase();
    assert_eq!(
        decode_bech32m_with_max_len(core::str::from_utf8(&mixed).unwrap(), STANDARD_MAX_LEN),
        Err(Bech32Error::MixedCase)
    );
    // Legacy BIP-173 Bech32 (constant 1, not Bech32m 0x2bc830a3) rejected:
    assert_eq!(
        decode_bech32m_with_max_len(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            STANDARD_MAX_LEN
        ),
        Err(Bech32Error::InvalidChecksum)
    );
    // Exceeding max_len rejected:
    assert!(matches!(
        encode_bech32m_with_max_len("xcr", &[0x55; 64], STANDARD_MAX_LEN),
        Err(Bech32Error::TooLong { .. })
    ));
    assert!(matches!(
        decode_bech32m_with_max_len(&valid_b32m, valid_b32m.len() - 1),
        Err(Bech32Error::TooLong { .. })
    ));
    // Non-zero trailing 5->8 padding bits rejected:
    let bad_pad_b32m =
        xcr_codec::bech32m::encode_bech32m_u5("xcr", &[0x00, 0x01], STANDARD_MAX_LEN).unwrap();
    assert!(decode_bech32m_u5(&bad_pad_b32m, STANDARD_MAX_LEN, true).is_ok());
    assert_eq!(
        decode_bech32m_with_options(&bad_pad_b32m, STANDARD_MAX_LEN, true),
        Err(Bech32Error::InvalidPadding)
    );

    // --- 2. LZ77 expansion bombs, invalid tokens, bad offsets, unknown framed codecs ---
    // Construct a 16:1+ expansion bomb: 1 literal byte (`0x00, 0x41`) + repeated max-match (len 66,
    // offset 1 -> `0xBE, 0x00, 0x00`). 2 bytes literal + 3 bytes match = 5 bytes -> 67 bytes = 13.4x;
    // adding a second match (8 bytes total) produces 133 bytes > 8 * 16 = 128 -> ExpansionRatioExceeded!
    let mut bomb = vec![0x00, b'A', 0xBE, 0x00, 0x00, 0xBE, 0x00, 0x00];
    assert!(bomb.len() * MAX_EXPANSION_RATIO < 1 + 66 + 66);
    assert!(matches!(
        decompress_lz77(&bomb, 10_000),
        Err(Lz77Error::ExpansionRatioExceeded { .. })
    ));
    // OutputTooLarge when max_uncompressed_len is tighter:
    assert!(matches!(
        decompress_lz77(&[0x00, b'A', 0x80, 0x00, 0x00], 4),
        Err(Lz77Error::OutputTooLarge { .. })
    ));
    // Every reserved tag 0xBF..=0xFF rejected:
    for tag in 0xBFu8..=0xFFu8 {
        assert_eq!(
            decompress_lz77(&[tag, 0x00, 0x00], 1024),
            Err(Lz77Error::InvalidToken(tag))
        );
    }
    // Offset > available output (offset 1 on empty output) and offset > 4096 (0x1000 -> encoded 4096):
    assert!(matches!(
        decompress_lz77(&[0x80, 0x00, 0x00], 1024),
        Err(Lz77Error::InvalidOffset { .. })
    ));
    let mut huge_off = vec![0x00, b'x', 0x80];
    huge_off.extend_from_slice(&4096u16.to_le_bytes()); // offset = 4097 > 4096
    assert!(matches!(
        decompress_lz77(&huge_off, 1024),
        Err(Lz77Error::InvalidOffset { .. })
    ));
    // Truncated literal & truncated match offset:
    assert_eq!(
        decompress_lz77(&[0x05, 1, 2], 1024),
        Err(Lz77Error::TruncatedInput)
    );
    assert_eq!(
        decompress_lz77(&[0x00, b'A', 0x80, 0x00], 1024),
        Err(Lz77Error::TruncatedInput)
    );
    // Framed payloads: empty, unknown codec, bomb wrapped in CODEC_LZ77, oversized CODEC_RAW:
    assert_eq!(decode_framed_payload(&[], 1024), Err(Lz77Error::EmptyFrame));
    assert_eq!(
        decode_framed_payload(&[2, 0x00], 1024),
        Err(Lz77Error::UnknownCodec(2))
    );
    bomb.insert(0, CODEC_LZ77);
    assert!(matches!(
        decode_framed_payload(&bomb, 10_000),
        Err(Lz77Error::ExpansionRatioExceeded { .. })
    ));
    assert!(matches!(
        decode_framed_payload(&[CODEC_RAW, 1, 2, 3, 4, 5], 4),
        Err(Lz77Error::OutputTooLarge { .. })
    ));
    let compressible = vec![b'Z'; 512];
    let framed = encode_framed_payload(&compressible, true);
    assert_eq!(decode_framed_payload(&framed, 512).unwrap(), compressible);

    // --- 3. XPSBT unsorted, duplicate, overlong VarU64, >max_entries, trailing bytes ---
    let mut bad_xpsbt = Xpsbt {
        version: XPSBT_VERSION_V1,
        entries: vec![
            XpsbtEntry {
                tag: TAG_PARTIAL_SIG,
                key: vec![1],
                value: vec![2],
            },
            XpsbtEntry {
                tag: TAG_UNSIGNED_TX,
                key: vec![],
                value: vec![3],
            },
        ],
    };
    assert_eq!(bad_xpsbt.encode(), Err(WireError::NotStrictlySorted));
    // Manually craft raw unsorted & duplicate XPSBT containers to test decoder:
    let build_raw_xpsbt = |entries: &[(u16, &[u8], &[u8])]| -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&XPSBT_MAGIC);
        out.push(XPSBT_VERSION_V1);
        VarU64.put(&(entries.len() as u64), &mut out);
        for &(tag, k, v) in entries {
            U16.put(&tag, &mut out);
            VarU64.put(&(k.len() as u64), &mut out);
            out.extend_from_slice(k);
            VarU64.put(&(v.len() as u64), &mut out);
            out.extend_from_slice(v);
        }
        out
    };
    let raw_unsorted =
        build_raw_xpsbt(&[(TAG_PARTIAL_SIG, b"a", b"1"), (TAG_UNSIGNED_TX, b"", b"2")]);
    assert_eq!(
        Xpsbt::decode(&raw_unsorted, 16),
        Err(XpsbtError::NotStrictlySorted {
            tag: TAG_UNSIGNED_TX
        })
    );
    let raw_dup = build_raw_xpsbt(&[(TAG_PARTIAL_SIG, b"a", b"1"), (TAG_PARTIAL_SIG, b"a", b"2")]);
    assert_eq!(
        Xpsbt::decode(&raw_dup, 16),
        Err(XpsbtError::DuplicateEntry {
            tag: TAG_PARTIAL_SIG
        })
    );
    // Overlong VarU64 count (`0x81, 0x00` for 1):
    let mut overlong_xpsbt = XPSBT_MAGIC.to_vec();
    overlong_xpsbt.push(XPSBT_VERSION_V1);
    overlong_xpsbt.extend_from_slice(&[0x81, 0x00]);
    assert_eq!(
        Xpsbt::decode(&overlong_xpsbt, 16),
        Err(XpsbtError::MalformedLength)
    );
    // Too many entries, bad magic, unsupported version, trailing byte:
    let raw_two = build_raw_xpsbt(&[(TAG_UNSIGNED_TX, b"", b"1"), (TAG_PARTIAL_SIG, b"k", b"2")]);
    assert_eq!(
        Xpsbt::decode(&raw_two, 1),
        Err(XpsbtError::TooManyEntries { count: 2, max: 1 })
    );
    let mut with_trailing = raw_two.clone();
    with_trailing.push(0x00);
    assert_eq!(
        Xpsbt::decode(&with_trailing, 16),
        Err(XpsbtError::TrailingBytes { count: 1 })
    );
    let mut bad_magic = raw_two.clone();
    bad_magic[0] ^= 1;
    assert_eq!(Xpsbt::decode(&bad_magic, 16), Err(XpsbtError::InvalidMagic));
    let mut bad_ver = raw_two;
    bad_ver[5] = 9;
    assert_eq!(
        Xpsbt::decode(&bad_ver, 16),
        Err(XpsbtError::UnsupportedVersion(9))
    );
    bad_xpsbt.entries.reverse();
    let ok_xpsbt = bad_xpsbt.encode().unwrap();
    assert_eq!(Xpsbt::decode(&ok_xpsbt, 16).unwrap(), bad_xpsbt);

    // --- 4. Non-canonical LEB128 (`VarU64`, `VarU128`) and `AccountRefCodec` ---
    // Overlong encodings (`[0x80, 0x00]`, `[0x81, 0x00]`, `[0xff, 0x80, 0x00]`):
    for bad in [&[0x80u8, 0x00][..], &[0x81, 0x00], &[0xff, 0x80, 0x00]] {
        let mut p = 0;
        assert_eq!(VarU64.take(bad, &mut p), None);
        assert_eq!(p, 0);
        assert_eq!(VarU128.take(bad, &mut p), None);
        assert_eq!(p, 0);
    }
    // 10th-byte overflow for VarU64 (`0x02` > max `0x01`, or continuation bit set):
    let mut over_u64 = [0x80u8; 10];
    over_u64[9] = 0x02;
    assert_eq!(VarU64.take(&over_u64, &mut 0), None);
    over_u64[9] = 0x81;
    assert_eq!(VarU64.take(&over_u64, &mut 0), None);
    // 19th-byte overflow for VarU128 (`0x04` > max `0x03`, or continuation bit set):
    let mut over_u128 = [0x80u8; 19];
    over_u128[18] = 0x04;
    assert_eq!(VarU128.take(&over_u128, &mut 0), None);
    over_u128[18] = 0x83;
    assert_eq!(VarU128.take(&over_u128, &mut 0), None);
    // AccountRef rejects unknown tags, overlong VarU64, and truncated Hash32:
    assert_eq!(AccountRefCodec.take(&[0x00, 0x80, 0x00], &mut 0), None);
    assert_eq!(AccountRefCodec.take(&[0x01; 32], &mut 0), None);
    assert_eq!(AccountRefCodec.take(&[0x02, 0x00], &mut 0), None);
    let ok_ref = AccountRefCodec
        .try_encode(&AccountRef::Index(u64::MAX))
        .unwrap();
    assert_eq!(
        AccountRefCodec.take(&ok_ref, &mut 0),
        Some(AccountRef::Index(u64::MAX))
    );

    // --- 5. `UniqueSorted32` & `Unique32` hostile decode/encode ---
    let unsorted_codec = UniqueSorted32(0..=16, U32);
    assert_eq!(
        unsorted_codec.try_encode(&vec![5u32, 3]),
        Err(WireError::NotStrictlySorted)
    );
    assert_eq!(
        unsorted_codec.try_encode(&vec![5u32, 5]),
        Err(WireError::NotStrictlySorted)
    );
    let mut raw_unsorted_u32 = Vec::new();
    List32(0..=16, U32).put(&vec![5u32, 3], &mut raw_unsorted_u32);
    assert_eq!(unsorted_codec.take(&raw_unsorted_u32, &mut 0), None);
    let mut raw_dup_u32 = Vec::new();
    List32(0..=16, U32).put(&vec![5u32, 5], &mut raw_dup_u32);
    assert_eq!(unsorted_codec.take(&raw_dup_u32, &mut 0), None);
    assert_eq!(Unique32(0..=16, U32).take(&raw_dup_u32, &mut 0), None);
    assert_eq!(
        Unique32(0..=16, U32).try_encode(&vec![5u32, 5]),
        Err(WireError::InvalidStructure)
    );
    // Huge count rejected before allocating:
    let mut huge_sorted = u32::MAX.to_le_bytes().to_vec();
    huge_sorted.extend_from_slice(&[0u8; 8]);
    assert_eq!(
        UniqueSorted32(0..=usize::MAX, U64).take(&huge_sorted, &mut 0),
        None
    );

    // --- 6. Deterministic hostile fuzz loops across all new codecs (zero panics) ---
    let mut rng = XorShift(0xda_51_76_05);
    for _ in 0..20_000 {
        let len = rng.below(160);
        let raw = rng.bytes(len);
        never_panics("lz77", &raw, |b| {
            let _ = decompress_lz77(b, 4_096);
            let _ = decode_framed_payload(b, 4_096);
            let _ = compress_lz77(b);
        });
        never_panics("xpsbt", &raw, |b| {
            let _ = Xpsbt::decode(b, 64);
        });
        never_panics("account_ref_varints_unique", &raw, |b| {
            let mut p = 0;
            let _ = AccountRefCodec.take(b, &mut p);
            let mut p = 0;
            let _ = VarU64.take(b, &mut p);
            let mut p = 0;
            let _ = VarU128.take(b, &mut p);
            let mut p = 0;
            let _ = UniqueSorted32(0..=64, U32).take(b, &mut p);
            let mut p = 0;
            let _ = Unique32(0..=64, U32).take(b, &mut p);
        });
        if let Ok(s) = core::str::from_utf8(&raw) {
            never_panics("bech32m", s.as_bytes(), |_| {
                let _ = decode_bech32m_with_max_len(s, 256);
                let _ = decode_bech32m_with_options(s, 256, true);
            });
        }
    }
}
