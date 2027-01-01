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

//! Pure-Rust BIP-350 Bech32m encoder and decoder (`U-04`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Off-chain BIP-350 Bech32m codec (no L1 consensus fork); altering the
//!   checksum constant, charset, or decode rules breaks unified addresses across wallets and exchanges.
//!
//! Uses the Bech32m constant `0x2bc830a3` and strictly rejects legacy Bech32 (`1`) checksums.
//! Standard BIP-350 limits encoded strings to [`STANDARD_MAX_LEN`] (90 characters); the default
//! helpers allow up to [`DEFAULT_MAX_LEN`] (8192 characters, equal to [`PQ_MAX_LEN`]) to
//! accommodate multi-receiver post-quantum unified addresses, while [`decode_bech32m_with_max_len`]
//! and [`encode_bech32m_with_max_len`] let callers enforce any stricter or custom cap (such as
//! `STANDARD_MAX_LEN`).

#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// BIP-350 Bech32m checksum constant (distinct from legacy BIP-173 Bech32 `1`).
pub const BECH32M_CONST: u32 = 0x2bc8_30a3;

/// Standard BIP-350 maximum encoded string length (in ASCII characters).
pub const STANDARD_MAX_LEN: usize = 90;

/// Maximum encoded string length for multi-receiver post-quantum unified addresses.
pub const PQ_MAX_LEN: usize = 8192;

/// Default maximum encoded string length, accommodating multi-receiver post-quantum payloads.
pub const DEFAULT_MAX_LEN: usize = PQ_MAX_LEN;

/// Maximum human-readable part length permitted by BIP-350.
pub const MAX_HRP_LEN: usize = 83;

const _: () = assert!(BECH32M_CONST == 0x2bc8_30a3);
const _: () = assert!(STANDARD_MAX_LEN == 90);
const _: () = assert!(PQ_MAX_LEN == 8192);
const _: () = assert!(MAX_HRP_LEN == 83);

const CHECKSUM_LEN: usize = 6;
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATORS: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];

const CHARSET_REV: [i8; 128] = {
    let mut table = [-1i8; 128];
    let mut i = 0usize;
    while i < 32 {
        table[CHARSET[i] as usize] = i as i8;
        i += 1;
    }
    table
};

/// Error returned when encoding or decoding a Bech32m string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bech32Error {
    /// Human-readable part length was outside `1..=83`.
    InvalidHrpLength { len: usize },
    /// Encoded string exceeded the configured maximum length.
    TooLong { len: usize, max: usize },
    /// Input was shorter than the minimum `hrp + '1' + 6 checksum chars`.
    TooShort { len: usize },
    /// Missing `'1'` separator between HRP and data part.
    MissingSeparator,
    /// Input contained a byte outside printable US-ASCII `33..=126` or outside the Bech32 alphabet.
    InvalidCharacter(u8),
    /// Input mixed ASCII uppercase and lowercase characters.
    MixedCase,
    /// Input contained uppercase characters when canonical lowercase was required.
    NonCanonicalCase,
    /// Checksum did not match the BIP-350 Bech32m constant (including legacy Bech32 strings).
    InvalidChecksum,
    /// A 5-bit group passed to [`encode_bech32m_u5`] was `>= 32`.
    InvalidDataValue(u8),
    /// Trailing 5-to-8-bit padding had `>= 5` leftover bits or non-zero padding bits.
    InvalidPadding,
    /// Bit-width argument to [`convert_bits`] was outside `1..=8`.
    InvalidBitWidth { from_bits: u32, to_bits: u32 },
}

impl fmt::Display for Bech32Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHrpLength { len } => {
                write!(
                    f,
                    "invalid bech32m HRP length {len} (expected 1..={MAX_HRP_LEN})"
                )
            }
            Self::TooLong { len, max } => {
                write!(f, "bech32m string length {len} exceeds maximum {max}")
            }
            Self::TooShort { len } => {
                write!(f, "bech32m string length {len} is too short for a checksum")
            }
            Self::MissingSeparator => write!(f, "bech32m string is missing '1' separator"),
            Self::InvalidCharacter(b) => write!(f, "invalid bech32m character 0x{b:02x}"),
            Self::MixedCase => write!(f, "bech32m string mixes uppercase and lowercase"),
            Self::NonCanonicalCase => write!(f, "bech32m string must be canonical lowercase"),
            Self::InvalidChecksum => write!(f, "invalid bech32m checksum"),
            Self::InvalidDataValue(v) => write!(f, "invalid 5-bit bech32m group value {v}"),
            Self::InvalidPadding => write!(f, "invalid bech32m bit-conversion padding"),
            Self::InvalidBitWidth { from_bits, to_bits } => write!(
                f,
                "invalid bech32m bit widths from_bits={from_bits} to_bits={to_bits} (expected 1..=8)"
            ),
        }
    }
}

impl core::error::Error for Bech32Error {}

fn polymod(hrp: &str, data: &[u8], trailing_zeros: bool) -> u32 {
    let mut chk: u32 = 1;
    let step = |chk: &mut u32, v: u8| {
        let top = *chk >> 25;
        *chk = ((*chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GENERATORS.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                *chk ^= g;
            }
        }
    };

    for b in hrp.bytes() {
        step(&mut chk, b >> 5);
    }
    step(&mut chk, 0);
    for b in hrp.bytes() {
        step(&mut chk, b & 31);
    }
    for &v in data {
        step(&mut chk, v);
    }
    if trailing_zeros {
        for _ in 0..CHECKSUM_LEN {
            step(&mut chk, 0);
        }
    }
    chk
}

fn create_checksum(hrp: &str, data: &[u8]) -> [u8; CHECKSUM_LEN] {
    let pm = polymod(hrp, data, true) ^ BECH32M_CONST;
    let mut out = [0u8; CHECKSUM_LEN];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = ((pm >> (5 * (5 - i))) & 31) as u8;
    }
    out
}

/// Converts a slice of `from_bits`-wide values into `to_bits`-wide values (MSB-first).
///
/// When `pad` is `true`, trailing bits are right-padded with zeros. When `pad` is `false`, any
/// leftover of `>= from_bits` bits or any non-zero trailing padding bit is rejected.
pub fn convert_bits(
    data: &[u8],
    from_bits: u32,
    to_bits: u32,
    pad: bool,
) -> Result<Vec<u8>, Bech32Error> {
    if !(1..=8).contains(&from_bits) || !(1..=8).contains(&to_bits) {
        return Err(Bech32Error::InvalidBitWidth { from_bits, to_bits });
    }
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1u32 << to_bits) - 1;
    let max_acc: u32 = (1u32 << (from_bits + to_bits - 1)) - 1;
    let cap = data
        .len()
        .saturating_mul(from_bits as usize)
        .div_ceil(to_bits as usize);
    let mut ret = Vec::with_capacity(cap);

    for &value in data {
        let v = u32::from(value);
        if (v >> from_bits) != 0 {
            return Err(Bech32Error::InvalidDataValue(value));
        }
        acc = ((acc << from_bits) | v) & max_acc;
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }

    if pad {
        if bits > 0 {
            ret.push(((acc << (to_bits - bits)) & maxv) as u8);
        }
    } else if bits >= from_bits || ((acc << (to_bits - bits)) & maxv) != 0 {
        return Err(Bech32Error::InvalidPadding);
    }

    Ok(ret)
}

fn normalize_hrp(hrp: &str) -> Result<String, Bech32Error> {
    if hrp.is_empty() || hrp.len() > MAX_HRP_LEN {
        return Err(Bech32Error::InvalidHrpLength { len: hrp.len() });
    }
    let mut has_lower = false;
    let mut has_upper = false;
    for b in hrp.bytes() {
        if !(33..=126).contains(&b) {
            return Err(Bech32Error::InvalidCharacter(b));
        }
        has_lower |= b.is_ascii_lowercase();
        has_upper |= b.is_ascii_uppercase();
    }
    if has_lower && has_upper {
        return Err(Bech32Error::MixedCase);
    }
    Ok(hrp.to_ascii_lowercase())
}

/// Encodes `hrp` and raw 5-bit `data_u5` groups (each `< 32`) as a canonical lowercase Bech32m
/// string, checking that the total length does not exceed `max_len`.
pub fn encode_bech32m_u5(hrp: &str, data_u5: &[u8], max_len: usize) -> Result<String, Bech32Error> {
    let hrp_lower = normalize_hrp(hrp)?;
    let total_len = hrp_lower
        .len()
        .saturating_add(1)
        .saturating_add(data_u5.len())
        .saturating_add(CHECKSUM_LEN);
    if total_len > max_len {
        return Err(Bech32Error::TooLong {
            len: total_len,
            max: max_len,
        });
    }
    for &v in data_u5 {
        if v >= 32 {
            return Err(Bech32Error::InvalidDataValue(v));
        }
    }

    let checksum = create_checksum(&hrp_lower, data_u5);
    let mut out = String::with_capacity(total_len);
    out.push_str(&hrp_lower);
    out.push('1');
    for &v in data_u5 {
        out.push(CHARSET[usize::from(v)] as char);
    }
    for v in checksum {
        out.push(CHARSET[usize::from(v)] as char);
    }
    Ok(out)
}

/// Encodes `hrp` and 8-bit `data` bytes into canonical lowercase Bech32m (8-bit to 5-bit with zero
/// padding), allowing up to `max_len` output characters.
pub fn encode_bech32m_with_max_len(
    hrp: &str,
    data: &[u8],
    max_len: usize,
) -> Result<String, Bech32Error> {
    let hrp_lower = normalize_hrp(hrp)?;
    let data_u5_len = data
        .len()
        .checked_mul(8)
        .map_or(usize::MAX, |bits| bits.div_ceil(5));
    let total_len = hrp_lower
        .len()
        .saturating_add(1)
        .saturating_add(data_u5_len)
        .saturating_add(CHECKSUM_LEN);
    if total_len > max_len {
        return Err(Bech32Error::TooLong {
            len: total_len,
            max: max_len,
        });
    }
    let data_u5 = convert_bits(data, 8, 5, true)?;
    encode_bech32m_u5(&hrp_lower, &data_u5, max_len)
}

/// Encodes `hrp` and 8-bit `data` bytes into canonical lowercase Bech32m, allowing up to
/// [`DEFAULT_MAX_LEN`] (8192) characters.
///
/// # Examples
///
/// ```
/// use xcr_codec::bech32m::{decode_bech32m, encode_bech32m};
///
/// let encoded = encode_bech32m("xcr", b"hello").unwrap();
/// let (hrp, data) = decode_bech32m(&encoded).unwrap();
/// assert_eq!(hrp, "xcr");
/// assert_eq!(data, b"hello");
/// ```
pub fn encode_bech32m(hrp: &str, data: &[u8]) -> Result<String, Bech32Error> {
    encode_bech32m_with_max_len(hrp, data, DEFAULT_MAX_LEN)
}

/// Decodes a Bech32m string into its lowercased HRP and raw 5-bit payload groups (without checksum).
///
/// Rejects mixed case, non-Bech32m checksums (including legacy Bech32 `1`), invalid characters,
/// HRP lengths outside `1..=83`, and lengths above `max_len`. When `require_lowercase` is `true`,
/// all-uppercase inputs are also rejected with [`Bech32Error::NonCanonicalCase`].
pub fn decode_bech32m_u5(
    s: &str,
    max_len: usize,
    require_lowercase: bool,
) -> Result<(String, Vec<u8>), Bech32Error> {
    if s.len() > max_len {
        return Err(Bech32Error::TooLong {
            len: s.len(),
            max: max_len,
        });
    }

    let mut has_lower = false;
    let mut has_upper = false;
    for b in s.bytes() {
        if !(33..=126).contains(&b) {
            return Err(Bech32Error::InvalidCharacter(b));
        }
        has_lower |= b.is_ascii_lowercase();
        has_upper |= b.is_ascii_uppercase();
    }
    if has_lower && has_upper {
        return Err(Bech32Error::MixedCase);
    }
    if require_lowercase && has_upper {
        return Err(Bech32Error::NonCanonicalCase);
    }

    let sep = s.rfind('1').ok_or(Bech32Error::MissingSeparator)?;
    if sep == 0 || sep > MAX_HRP_LEN {
        return Err(Bech32Error::InvalidHrpLength { len: sep });
    }
    let data_part = &s.as_bytes()[sep + 1..];
    if data_part.len() < CHECKSUM_LEN {
        return Err(Bech32Error::TooShort { len: s.len() });
    }

    let hrp = s[..sep].to_ascii_lowercase();
    let mut values = Vec::with_capacity(data_part.len());
    for &b in data_part {
        let lower = b.to_ascii_lowercase();
        let val = CHARSET_REV[usize::from(lower)];
        if val < 0 {
            return Err(Bech32Error::InvalidCharacter(b));
        }
        values.push(val as u8);
    }

    if polymod(&hrp, &values, false) != BECH32M_CONST {
        return Err(Bech32Error::InvalidChecksum);
    }

    values.truncate(values.len() - CHECKSUM_LEN);
    Ok((hrp, values))
}

/// Decodes a Bech32m string into `(hrp, bytes)` with explicit `max_len` and canonical-lowercase
/// enforcement.
///
/// The standard BIP-350 limit is [`STANDARD_MAX_LEN`] (90 characters).
pub fn decode_bech32m_with_options(
    s: &str,
    max_len: usize,
    require_lowercase: bool,
) -> Result<(String, Vec<u8>), Bech32Error> {
    let (hrp, data_u5) = decode_bech32m_u5(s, max_len, require_lowercase)?;
    let bytes = convert_bits(&data_u5, 5, 8, false)?;
    Ok((hrp, bytes))
}

/// Decodes a Bech32m string into `(hrp, bytes)` enforcing `max_len`.
///
/// Accepts all-lowercase or all-uppercase strings (returning the lowercased HRP) and rejects mixed
/// case. Use [`STANDARD_MAX_LEN`] (90) for strict BIP-350 length compliance, or
/// [`decode_bech32m_with_options`] with `require_lowercase = true` for canonical lowercase only.
pub fn decode_bech32m_with_max_len(
    s: &str,
    max_len: usize,
) -> Result<(String, Vec<u8>), Bech32Error> {
    decode_bech32m_with_options(s, max_len, false)
}

/// Decodes a Bech32m string into `(hrp, bytes)`, allowing up to [`DEFAULT_MAX_LEN`] (8192)
/// characters for multi-receiver post-quantum payloads.
pub fn decode_bech32m(s: &str) -> Result<(String, Vec<u8>), Bech32Error> {
    decode_bech32m_with_max_len(s, DEFAULT_MAX_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip350_valid_vectors_u5_and_bytes() {
        // Official BIP-350 valid Bech32m strings.
        let valid_u5 = [
            ("A1LQFN3A", "a"),
            ("a1lqfn3a", "a"),
            (
                "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
                "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber1",
            ),
            ("abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx", "abcdef"),
            (
                "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
                "1",
            ),
            (
                "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
                "split",
            ),
            ("?1v759aa", "?"),
        ];

        for (encoded, expected_hrp) in valid_u5 {
            let (hrp, u5s) = decode_bech32m_u5(encoded, STANDARD_MAX_LEN, false)
                .unwrap_or_else(|e| panic!("failed to decode valid vector {encoded}: {e}"));
            assert_eq!(hrp, expected_hrp);
            assert_eq!(
                encode_bech32m_u5(&hrp, &u5s, STANDARD_MAX_LEN).unwrap(),
                encoded.to_ascii_lowercase()
            );
        }

        // Vectors whose 5-bit lengths are exact multiples of 8 bits decode cleanly to bytes.
        let (hrp, bytes) = decode_bech32m_with_max_len("A1LQFN3A", STANDARD_MAX_LEN).unwrap();
        assert_eq!((hrp.as_str(), bytes.as_slice()), ("a", &[][..]));
        assert_eq!(encode_bech32m("a", &[]).unwrap(), "a1lqfn3a");

        let (hrp, bytes) = decode_bech32m_with_max_len(
            "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
            STANDARD_MAX_LEN,
        )
        .unwrap();
        assert_eq!(hrp, "abcdef");
        assert_eq!(bytes.len(), 20);
        assert_eq!(
            encode_bech32m(&hrp, &bytes).unwrap(),
            "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx"
        );

        let (hrp, bytes) = decode_bech32m_with_max_len(
            "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
            STANDARD_MAX_LEN,
        )
        .unwrap();
        assert_eq!(hrp, "split");
        assert_eq!(bytes.len(), 30);
        assert_eq!(
            encode_bech32m(&hrp, &bytes).unwrap(),
            "split1checkupstagehandshakeupstreamerranterredcaperredlc445v"
        );

        // 82 * 5 = 410 bits -> 2 leftover non-zero bits, rejected by strict 8-bit decoder.
        assert_eq!(
            decode_bech32m(
                "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8"
            ),
            Err(Bech32Error::InvalidPadding)
        );
    }

    #[test]
    fn rejects_legacy_bech32_and_bip350_invalid_vectors() {
        // Valid legacy BIP-173 Bech32 strings (constant 1) MUST be rejected.
        let legacy_bech32 = [
            "A12UEL5L",
            "a12uel5l",
            "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
            "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
            "?1ezyfcl",
        ];
        for s in legacy_bech32 {
            assert_eq!(
                decode_bech32m(s),
                Err(Bech32Error::InvalidChecksum),
                "legacy bech32 {s} must fail"
            );
        }

        // Official BIP-350 invalid vectors (with standard 90-char cap).
        let invalid = [
            " 1xj0phk",
            "\x7f1g6xzxy",
            "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
            "qyrz8wqd2c9m",
            "1qyrz8wqd2c9m",
            "y1b0jsk6g",
            "lt1igcx5c0",
            "in1muywd",
            "mm1crxm3i",
            "au1s5cgom",
            "M1VUXWEZ",
            "16plkw9",
            "1p2gdwpf",
        ];
        for s in invalid {
            assert!(
                decode_bech32m_with_max_len(s, STANDARD_MAX_LEN).is_err(),
                "invalid vector {s:?} must fail"
            );
        }
    }

    #[test]
    fn mixed_case_and_canonical_lowercase_option() {
        assert_eq!(decode_bech32m("A1lqfn3a"), Err(Bech32Error::MixedCase));
        assert_eq!(decode_bech32m("a1LQFN3A"), Err(Bech32Error::MixedCase));
        assert_eq!(encode_bech32m("Xcr", b"hi"), Err(Bech32Error::MixedCase));

        // All-uppercase accepted by default, rejected when require_lowercase = true.
        assert_eq!(decode_bech32m("A1LQFN3A"), Ok(("a".to_owned(), vec![])));
        assert_eq!(
            decode_bech32m_with_options("A1LQFN3A", STANDARD_MAX_LEN, true),
            Err(Bech32Error::NonCanonicalCase)
        );
        assert_eq!(
            decode_bech32m_with_options("a1lqfn3a", STANDARD_MAX_LEN, true),
            Ok(("a".to_owned(), vec![]))
        );
    }

    #[test]
    fn rejects_invalid_padding_and_non_zero_padding_bits() {
        // 1 group = 5 bits leftover (>= 5) -> invalid padding.
        let one_zero = encode_bech32m_u5("xcr", &[0], STANDARD_MAX_LEN).unwrap();
        assert_eq!(decode_bech32m(&one_zero), Err(Bech32Error::InvalidPadding));

        // 2 groups = 10 bits -> 1 byte + 2 padding bits. Low bit set -> non-zero padding.
        let bad_pad = encode_bech32m_u5("xcr", &[0, 1], STANDARD_MAX_LEN).unwrap();
        assert_eq!(decode_bech32m(&bad_pad), Err(Bech32Error::InvalidPadding));

        // 2 groups with zero padding bits decodes to [0x00].
        let ok_pad = encode_bech32m_u5("xcr", &[0, 0], STANDARD_MAX_LEN).unwrap();
        assert_eq!(decode_bech32m(&ok_pad), Ok(("xcr".to_owned(), vec![0x00])));
    }

    #[test]
    fn long_post_quantum_payload_and_max_len() {
        // Multi-receiver PQ unified address payload (~4140 bytes -> 6624 5-bit chars + 10 = 6634 <= 8192).
        let pq_payload: Vec<u8> = (0..4140).map(|i| (i * 31 + 7) as u8).collect();
        let encoded = encode_bech32m("xcr", &pq_payload).unwrap();
        assert_eq!(encoded.len(), 6634);
        assert!(encoded.len() <= PQ_MAX_LEN);
        assert_eq!(
            decode_bech32m(&encoded),
            Ok(("xcr".to_owned(), pq_payload.clone()))
        );
        assert_eq!(
            decode_bech32m_with_max_len(&encoded, STANDARD_MAX_LEN),
            Err(Bech32Error::TooLong {
                len: 6634,
                max: STANDARD_MAX_LEN
            })
        );

        // Exceeding DEFAULT_MAX_LEN (8192) fails on encode.
        let huge = vec![0u8; 6000];
        assert!(matches!(
            encode_bech32m("xcr", &huge),
            Err(Bech32Error::TooLong {
                max: DEFAULT_MAX_LEN,
                ..
            })
        ));
    }

    #[test]
    fn roundtrip_all_byte_lengths_0_to_64() {
        for len in 0..=64 {
            let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(17)).collect();
            let enc = encode_bech32m("xcr", &data).unwrap();
            let (hrp, dec) = decode_bech32m(&enc).unwrap();
            assert_eq!(hrp, "xcr");
            assert_eq!(dec, data);
        }
    }
}
