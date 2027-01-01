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

//! Fast lookup-table hexadecimal encoding and decoding with zero per-byte heap allocations.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
const HEX_LOWER: [u8; 16] = *b"0123456789abcdef";
const HEX_UPPER: [u8; 16] = *b"0123456789ABCDEF";

const HEX_DECODE_LUT: [u8; 256] = {
    let mut table = [0xFFu8; 256];
    let mut c = b'0';
    while c <= b'9' {
        table[c as usize] = c - b'0';
        c += 1;
    }
    let mut c = b'a';
    while c <= b'f' {
        table[c as usize] = c - b'a' + 10;
        c += 1;
    }
    let mut c = b'A';
    while c <= b'F' {
        table[c as usize] = c - b'A' + 10;
        c += 1;
    }
    table
};

const HEX_DECODE_LOWER_LUT: [u8; 256] = {
    let mut table = [0xFFu8; 256];
    let mut c = b'0';
    while c <= b'9' {
        table[c as usize] = c - b'0';
        c += 1;
    }
    let mut c = b'a';
    while c <= b'f' {
        table[c as usize] = c - b'a' + 10;
        c += 1;
    }
    table
};

/// Appends lowercase hex representation of `bytes` into `out` with zero intermediate allocations.
#[inline]
pub fn hex_encode_into(out: &mut String, bytes: &[u8]) {
    out.reserve(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
}

/// Appends `%XX` uppercase percent-encoded byte into `out` with zero intermediate allocations.
#[inline]
pub fn hex_encode_percent_upper(out: &mut String, byte: u8) {
    out.push('%');
    out.push(HEX_UPPER[(byte >> 4) as usize] as char);
    out.push(HEX_UPPER[(byte & 0x0f) as usize] as char);
}

/// Encodes `bytes` as a lowercase hex `String` in a single allocation.
///
/// # Examples
///
/// ```
/// use xcr_codec::hex::{hex_decode, hex_encode};
///
/// let encoded = hex_encode(&[0xde, 0xad, 0xbe, 0xef]);
/// assert_eq!(encoded, "deadbeef");
/// assert_eq!(hex_decode(&encoded), Some(vec![0xde, 0xad, 0xbe, 0xef]));
/// ```
#[inline]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    hex_encode_into(&mut out, bytes);
    out
}

/// Decodes a single ASCII hex digit (lowercase or uppercase) via a 256-byte lookup table.
#[inline]
pub fn hex_nibble(byte: u8) -> Option<u8> {
    let v = HEX_DECODE_LUT[byte as usize];
    (v != 0xFF).then_some(v)
}

#[inline]
fn decode_with_lut(s: &str, dst: &mut [u8], lut: &[u8; 256]) -> Option<()> {
    let bytes = s.as_bytes();
    if bytes.len() != dst.len().checked_mul(2)? {
        return None;
    }
    for (slot, pair) in dst.iter_mut().zip(bytes.as_chunks::<2>().0.iter()) {
        let hi = lut[pair[0] as usize];
        let lo = lut[pair[1] as usize];
        if (hi | lo) == 0xFF {
            return None;
        }
        *slot = (hi << 4) | lo;
    }
    Some(())
}

/// Decodes an even-length hex string (accepting both lowercase and uppercase ASCII digits)
/// directly into `dst` with zero heap allocations.
#[inline]
pub fn hex_decode_into(s: &str, dst: &mut [u8]) -> Option<()> {
    decode_with_lut(s, dst, &HEX_DECODE_LUT)
}

/// Decodes a fixed-length hex string (accepting both lowercase and uppercase ASCII digits)
/// into `[u8; N]` on the stack with zero heap allocations.
#[inline]
pub fn hex_decode_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    hex_decode_into(s, &mut out)?;
    Some(out)
}

/// Decodes an even-length hex string (accepting both lowercase and uppercase ASCII digits)
/// into a `Vec<u8>` in a single allocation.
#[inline]
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = vec![0u8; bytes.len() / 2];
    hex_decode_into(s, &mut out)?;
    Some(out)
}

/// Decodes a strictly lowercase even-length hex string (`0-9`, `a-f`) directly into `dst`
/// with zero heap allocations.
#[inline]
pub fn hex_decode_lower_into(s: &str, dst: &mut [u8]) -> Option<()> {
    decode_with_lut(s, dst, &HEX_DECODE_LOWER_LUT)
}

/// Decodes a strictly lowercase fixed-length hex string (`0-9`, `a-f`) into `[u8; N]` on the
/// stack with zero heap allocations.
#[inline]
pub fn hex_decode_lower_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    hex_decode_lower_into(s, &mut out)?;
    Some(out)
}

/// Decodes a strictly lowercase even-length hex string (`0-9`, `a-f`) into a `Vec<u8>` in a
/// single allocation.
#[inline]
pub fn hex_decode_lower(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = vec![0u8; bytes.len() / 2];
    hex_decode_lower_into(s, &mut out)?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_lookup_roundtrip_and_invalid_rejection() {
        let sample = [0x00u8, 0x0f, 0xa5, 0x5a, 0xff, 0x19, 0x80];
        let enc = hex_encode(&sample);
        assert_eq!(enc, "000fa55aff1980");
        assert_eq!(hex_decode(&enc).unwrap(), sample);
        assert_eq!(hex_decode("000FA55AFF1980").unwrap(), sample);
        assert_eq!(hex_decode_array::<7>(&enc).unwrap(), sample);
        assert!(hex_decode("000").is_none());
        assert!(hex_decode("00zz").is_none());
    }

    #[test]
    fn hex_decode_lower_rejects_uppercase_and_invalid() {
        let sample = [0x00u8, 0x0f, 0xa5, 0x5a, 0xff, 0x19, 0x80];
        let lower = hex_encode(&sample);
        assert_eq!(hex_decode_lower(&lower).unwrap(), sample);
        assert_eq!(hex_decode_lower_array::<7>(&lower).unwrap(), sample);
        assert_eq!(hex_decode_lower("").unwrap(), Vec::<u8>::new());
        assert_eq!(hex_decode_lower("0123456789abcdef").unwrap().len(), 8);
        assert!(hex_decode_lower("000FA55AFF1980").is_none());
        assert!(hex_decode_lower("000Fa55aff1980").is_none());
        assert!(hex_decode_lower("aA").is_none());
        assert!(hex_decode_lower("Aa").is_none());
        assert!(hex_decode_lower_array::<1>("FF").is_none());
        assert!(hex_decode_lower("000").is_none());
        assert!(hex_decode_lower("00zz").is_none());
        let mut buf = [0u8; 2];
        assert!(hex_decode_lower_into("ab", &mut buf).is_none());
        assert!(hex_decode_lower_into("abCD", &mut buf).is_none());
        assert_eq!(hex_decode_lower_into("abcd", &mut buf), Some(()));
        assert_eq!(buf, [0xab, 0xcd]);
    }
}
