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

//! Deterministic pure-Rust LZ77 compression with expansion-bomb protection (`T-03`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Decoder semantics, token format (`0x00..=0xBE`), and `16:1` expansion-bomb
//!   guard (`MAX_EXPANSION_RATIO`).
//! - `[SAFE-LOCAL]`: Compressor match-search heuristics, provided emitted streams decode identically.
//!
//! ## Token format
//!
//! An LZ77 stream is a sequence of self-delimiting tokens consumed completely:
//! - **Literal run** (`tag` in `0x00..=0x7F`): `len = tag + 1` (1..=128) raw bytes follow.
//! - **Back-reference** (`tag` in `0x80..=0xBE`): `len = (tag - 0x80) + 4` (4..=66), followed by a
//!   little-endian `u16` storing `offset - 1` where `offset` is in `1..=4096`. Overlapping matches
//!   copy byte-by-byte from left to right.
//! - Tags `0xBF..=0xFF` and offsets outside `1..=4096` (or exceeding already-decoded output) are
//!   rejected.

#![forbid(unsafe_code)]

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// Frame codec identifier for uncompressed payloads.
pub const CODEC_RAW: u8 = 0;

/// Frame codec identifier for LZ77-compressed payloads.
pub const CODEC_LZ77: u8 = 1;

/// Maximum permitted `uncompressed_len / compressed_len` expansion ratio.
pub const MAX_EXPANSION_RATIO: usize = 16;

const _: () = assert!(CODEC_RAW == 0);
const _: () = assert!(CODEC_LZ77 == 1);
const _: () = assert!(MAX_EXPANSION_RATIO == 16);

const WINDOW_BITS: usize = 12;
const WINDOW_SIZE: usize = 1 << WINDOW_BITS; // 4096
const WINDOW_MASK: usize = WINDOW_SIZE - 1;

const HASH_BITS: usize = 12;
const HASH_SIZE: usize = 1 << HASH_BITS; // 4096
const MAX_CHAIN: usize = 32;

const MIN_MATCH: usize = 4;
const MAX_MATCH: usize = 66;
const MAX_LITERAL_RUN: usize = 128;
const MAX_MATCH_TAG: u8 = 0x80 + (MAX_MATCH - MIN_MATCH) as u8; // 0xBE
const NONE: usize = usize::MAX;
const MAX_INITIAL_CAPACITY: usize = 64 * 1024;

/// Error returned while decompressing an LZ77 stream or framed payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lz77Error {
    /// Framed payload was empty (missing 1-byte codec identifier).
    EmptyFrame,
    /// Framed payload carried an unsupported codec identifier.
    UnknownCodec(u8),
    /// Token header byte was outside the valid literal/match tag ranges.
    InvalidToken(u8),
    /// Input ended before the active literal run or match token completed.
    TruncatedInput,
    /// Back-reference offset was outside the sliding window or exceeded output decoded so far.
    InvalidOffset { offset: usize, available: usize },
    /// Decoded output would exceed the caller's `max_uncompressed_len`.
    OutputTooLarge { len: usize, max: usize },
    /// Decoded output would exceed `compressed_len * MAX_EXPANSION_RATIO`.
    ExpansionRatioExceeded {
        compressed_len: usize,
        uncompressed_len: usize,
        max_ratio: usize,
    },
}

impl fmt::Display for Lz77Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyFrame => write!(f, "framed payload is empty"),
            Self::UnknownCodec(id) => write!(f, "unknown compression codec id {id}"),
            Self::InvalidToken(tag) => write!(f, "invalid lz77 token byte 0x{tag:02x}"),
            Self::TruncatedInput => write!(f, "truncated lz77 input"),
            Self::InvalidOffset { offset, available } => {
                write!(
                    f,
                    "invalid lz77 back-reference offset {offset} (available {available})"
                )
            }
            Self::OutputTooLarge { len, max } => {
                write!(f, "decompressed length {len} exceeds maximum {max}")
            }
            Self::ExpansionRatioExceeded {
                compressed_len,
                uncompressed_len,
                max_ratio,
            } => write!(
                f,
                "decompressed length {uncompressed_len} exceeds {max_ratio}x compressed length {compressed_len}"
            ),
        }
    }
}

impl core::error::Error for Lz77Error {}

#[inline]
fn hash4(input: &[u8], pos: usize) -> usize {
    let v = u32::from_le_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]]);
    (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
}

#[inline]
fn flush_literals(input: &[u8], lit_start: usize, lit_end: usize, out: &mut Vec<u8>) {
    let mut cur = lit_start;
    while cur < lit_end {
        let chunk = (lit_end - cur).min(MAX_LITERAL_RUN);
        out.push((chunk - 1) as u8);
        out.extend_from_slice(&input[cur..cur + chunk]);
        cur += chunk;
    }
}

/// Compresses `input` using a deterministic greedy LZ77 encoder.
///
/// The same input always produces the exact same output bytes on every platform.
pub fn compress_lz77(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(input.len() + input.len().div_ceil(MAX_LITERAL_RUN));
    if input.len() < MIN_MATCH {
        flush_literals(input, 0, input.len(), &mut out);
        return out;
    }

    let mut head = vec![NONE; HASH_SIZE];
    let mut prev = vec![NONE; WINDOW_SIZE];

    let mut pos = 0usize;
    let mut lit_start = 0usize;
    let end = input.len();

    while pos < end {
        let mut best_len = 0usize;
        let mut best_offset = 0usize;

        if pos + MIN_MATCH <= end {
            let h = hash4(input, pos);
            let mut cand = head[h];
            let max_len = (end - pos).min(MAX_MATCH);
            let mut steps = 0usize;

            while cand != NONE && cand < pos && pos - cand <= WINDOW_SIZE && steps < MAX_CHAIN {
                if input[cand] == input[pos]
                    && input[cand + 1] == input[pos + 1]
                    && input[cand + 2] == input[pos + 2]
                    && input[cand + 3] == input[pos + 3]
                {
                    let mut mlen = MIN_MATCH;
                    while mlen < max_len && input[cand + mlen] == input[pos + mlen] {
                        mlen += 1;
                    }
                    // Strict inequality preserves deterministic tie-breaking toward the smallest
                    // (most recent) offset.
                    if mlen > best_len {
                        best_len = mlen;
                        best_offset = pos - cand;
                        if best_len == max_len {
                            break;
                        }
                    }
                }
                let next = prev[cand & WINDOW_MASK];
                if next >= cand {
                    break;
                }
                cand = next;
                steps += 1;
            }
        }

        if best_len >= MIN_MATCH {
            if lit_start < pos {
                flush_literals(input, lit_start, pos, &mut out);
            }
            out.push(0x80 | (best_len - MIN_MATCH) as u8);
            let off_enc = (best_offset - 1) as u16;
            out.extend_from_slice(&off_enc.to_le_bytes());

            let next_pos = pos + best_len;
            let insert_end = next_pos.min(end.saturating_sub(MIN_MATCH - 1));
            for p in pos..insert_end {
                let h = hash4(input, p);
                prev[p & WINDOW_MASK] = head[h];
                head[h] = p;
            }
            pos = next_pos;
            lit_start = pos;
        } else {
            if pos + MIN_MATCH <= end {
                let h = hash4(input, pos);
                prev[pos & WINDOW_MASK] = head[h];
                head[h] = pos;
            }
            pos += 1;
        }
    }

    if lit_start < end {
        flush_literals(input, lit_start, end, &mut out);
    }
    out
}

/// Decompresses an LZ77 stream produced by [`compress_lz77`].
///
/// Enforces:
/// - `out.len() <= max_uncompressed_len`
/// - `out.len() <= input.len().saturating_mul(MAX_EXPANSION_RATIO)` (empty input yields empty output)
/// - valid token headers and back-reference offsets within `1..=4096` and current output length
/// - no truncated tokens and exact consumption of `input`
pub fn decompress_lz77(input: &[u8], max_uncompressed_len: usize) -> Result<Vec<u8>, Lz77Error> {
    if input.is_empty() {
        return Ok(Vec::new());
    }

    let ratio_limit = input.len().saturating_mul(MAX_EXPANSION_RATIO);
    let initial_cap = input
        .len()
        .min(max_uncompressed_len)
        .min(MAX_INITIAL_CAPACITY);
    let mut out = Vec::with_capacity(initial_cap);
    let mut pos = 0usize;

    while pos < input.len() {
        let tag = input[pos];
        pos += 1;

        if tag & 0x80 == 0 {
            let len = usize::from(tag) + 1;
            let end = pos.checked_add(len).ok_or(Lz77Error::TruncatedInput)?;
            let slice = input.get(pos..end).ok_or(Lz77Error::TruncatedInput)?;
            check_output_bounds(
                out.len(),
                len,
                input.len(),
                max_uncompressed_len,
                ratio_limit,
            )?;
            out.extend_from_slice(slice);
            pos = end;
        } else {
            if tag > MAX_MATCH_TAG {
                return Err(Lz77Error::InvalidToken(tag));
            }
            let len = usize::from(tag & 0x7F) + MIN_MATCH;
            let end = pos.checked_add(2).ok_or(Lz77Error::TruncatedInput)?;
            let off_bytes = input.get(pos..end).ok_or(Lz77Error::TruncatedInput)?;
            pos = end;

            let offset = usize::from(u16::from_le_bytes([off_bytes[0], off_bytes[1]])) + 1;
            if offset > WINDOW_SIZE || offset > out.len() {
                return Err(Lz77Error::InvalidOffset {
                    offset,
                    available: out.len(),
                });
            }
            check_output_bounds(
                out.len(),
                len,
                input.len(),
                max_uncompressed_len,
                ratio_limit,
            )?;

            let start = out.len() - offset;
            for i in 0..len {
                let byte = out[start + i];
                out.push(byte);
            }
        }
    }

    Ok(out)
}

#[inline]
fn check_output_bounds(
    current_len: usize,
    add_len: usize,
    compressed_len: usize,
    max_uncompressed_len: usize,
    ratio_limit: usize,
) -> Result<(), Lz77Error> {
    let new_len = current_len
        .checked_add(add_len)
        .ok_or(Lz77Error::OutputTooLarge {
            len: usize::MAX,
            max: max_uncompressed_len,
        })?;
    if new_len > max_uncompressed_len {
        return Err(Lz77Error::OutputTooLarge {
            len: new_len,
            max: max_uncompressed_len,
        });
    }
    if new_len > ratio_limit {
        return Err(Lz77Error::ExpansionRatioExceeded {
            compressed_len,
            uncompressed_len: new_len,
            max_ratio: MAX_EXPANSION_RATIO,
        });
    }
    Ok(())
}

/// Encodes `raw` prefixed with a 1-byte codec identifier ([`CODEC_RAW`] or [`CODEC_LZ77`]).
///
/// Chooses [`CODEC_LZ77`] only when `try_compress` is `true`, the compressed payload is strictly
/// smaller than `raw`, and `raw.len() <= compressed.len().saturating_mul(MAX_EXPANSION_RATIO)`.
///
/// # Examples
///
/// ```
/// use xcr_codec::lz77::{CODEC_LZ77, decode_framed_payload, encode_framed_payload};
///
/// let payload = b"credits-xcr-lz77-".repeat(12);
/// let framed = encode_framed_payload(&payload, true);
/// assert_eq!(framed[0], CODEC_LZ77);
/// assert_eq!(decode_framed_payload(&framed, 4096).unwrap(), payload);
/// ```
pub fn encode_framed_payload(raw: &[u8], try_compress: bool) -> Vec<u8> {
    if try_compress && !raw.is_empty() {
        let compressed = compress_lz77(raw);
        if compressed.len() < raw.len()
            && raw.len() <= compressed.len().saturating_mul(MAX_EXPANSION_RATIO)
        {
            let mut framed = Vec::with_capacity(1 + compressed.len());
            framed.push(CODEC_LZ77);
            framed.extend_from_slice(&compressed);
            return framed;
        }
    }

    let mut framed = Vec::with_capacity(1 + raw.len());
    framed.push(CODEC_RAW);
    framed.extend_from_slice(raw);
    framed
}

/// Decodes a payload produced by [`encode_framed_payload`], enforcing `max_uncompressed_len` and
/// (for [`CODEC_LZ77`]) [`MAX_EXPANSION_RATIO`].
pub fn decode_framed_payload(
    framed: &[u8],
    max_uncompressed_len: usize,
) -> Result<Vec<u8>, Lz77Error> {
    let (&codec_id, payload) = framed.split_first().ok_or(Lz77Error::EmptyFrame)?;
    match codec_id {
        CODEC_RAW => {
            if payload.len() > max_uncompressed_len {
                return Err(Lz77Error::OutputTooLarge {
                    len: payload.len(),
                    max: max_uncompressed_len,
                });
            }
            Ok(payload.to_vec())
        }
        CODEC_LZ77 => decompress_lz77(payload, max_uncompressed_len),
        other => Err(Lz77Error::UnknownCodec(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random(len: usize, mut seed: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            out.push((seed >> 56) as u8);
        }
        out
    }

    #[test]
    fn empty_and_short_roundtrip() {
        assert_eq!(compress_lz77(&[]), Vec::<u8>::new());
        assert_eq!(decompress_lz77(&[], 0), Ok(Vec::new()));
        assert_eq!(decompress_lz77(&[], 1024), Ok(Vec::new()));

        for len in 1..=8 {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let c = compress_lz77(&data);
            assert_eq!(decompress_lz77(&c, len), Ok(data));
        }
    }

    #[test]
    fn repetitive_and_mixed_roundtrip_is_deterministic() {
        // Structured repeating blocks with unique suffixes so expansion stays below 16x.
        let mut payload = Vec::new();
        for i in 0u16..100 {
            payload.extend_from_slice(b"CREDITS_XCR_TX_HEADER_");
            payload.extend_from_slice(&i.to_le_bytes());
        }

        let c1 = compress_lz77(&payload);
        let c2 = compress_lz77(&payload);
        assert_eq!(c1, c2);
        assert!(c1.len() < payload.len());
        assert_eq!(decompress_lz77(&c1, payload.len()), Ok(payload.clone()));

        let framed = encode_framed_payload(&payload, true);
        assert_eq!(framed[0], CODEC_LZ77);
        assert_eq!(decode_framed_payload(&framed, payload.len()), Ok(payload));
    }

    #[test]
    fn overlapping_rle_match_and_expansion_bomb_guard() {
        // 16 bytes of 0xAA compresses to: literal 0xAA (2 bytes) + match len=15, off=1 (3 bytes) = 5 bytes.
        let rle = vec![0xAA; 16];
        let c = compress_lz77(&rle);
        assert_eq!(c.len(), 5);
        assert_eq!(decompress_lz77(&c, 16), Ok(rle));

        // 10_000 zero bytes compress past the 16:1 ratio (~21:1).
        let bomb = vec![0u8; 10_000];
        let c_bomb = compress_lz77(&bomb);
        assert!(bomb.len() > c_bomb.len() * MAX_EXPANSION_RATIO);
        assert!(matches!(
            decompress_lz77(&c_bomb, 100_000),
            Err(Lz77Error::ExpansionRatioExceeded {
                max_ratio: MAX_EXPANSION_RATIO,
                ..
            })
        ));

        // encode_framed_payload must fall back to CODEC_RAW when ratio > 16:1.
        let framed = encode_framed_payload(&bomb, true);
        assert_eq!(framed[0], CODEC_RAW);
        assert_eq!(decode_framed_payload(&framed, bomb.len()), Ok(bomb));
    }

    #[test]
    fn max_uncompressed_len_enforced() {
        let data = b"abcdabcdabcdabcd".to_vec();
        let c = compress_lz77(&data);
        assert_eq!(
            decompress_lz77(&c, 15),
            Err(Lz77Error::OutputTooLarge { len: 16, max: 15 })
        );
        assert_eq!(decompress_lz77(&c, 16), Ok(data));

        let raw_frame = encode_framed_payload(b"hello", false);
        assert_eq!(raw_frame[0], CODEC_RAW);
        assert_eq!(
            decode_framed_payload(&raw_frame, 4),
            Err(Lz77Error::OutputTooLarge { len: 5, max: 4 })
        );
    }

    #[test]
    fn incompressible_falls_back_to_raw_and_large_window_works() {
        let rand = pseudo_random(10_000, 0xCAFE_BABE);
        let framed = encode_framed_payload(&rand, true);
        assert_eq!(framed[0], CODEC_RAW);
        assert_eq!(decode_framed_payload(&framed, rand.len()), Ok(rand.clone()));

        // Also round-trip raw LZ77 over > WINDOW_SIZE bytes to exercise ring-buffer wraparound.
        let c = compress_lz77(&rand);
        assert_eq!(decompress_lz77(&c, rand.len()), Ok(rand));

        // Exact window boundary match (offset == 4096) vs just past (4097).
        let mut boundary = pseudo_random(4096, 1234);
        let prefix = boundary[..16].to_vec();
        boundary.extend_from_slice(&prefix);
        let cb = compress_lz77(&boundary);
        assert_eq!(decompress_lz77(&cb, boundary.len()), Ok(boundary));
    }

    #[test]
    fn rejects_malformed_tokens_and_offsets() {
        // Empty frame and unknown codec.
        assert_eq!(decode_framed_payload(&[], 64), Err(Lz77Error::EmptyFrame));
        assert_eq!(
            decode_framed_payload(&[2, 0x00], 64),
            Err(Lz77Error::UnknownCodec(2))
        );

        // Truncated literal.
        assert_eq!(
            decompress_lz77(&[0x03, 1, 2], 64),
            Err(Lz77Error::TruncatedInput)
        );

        // Truncated match offset.
        assert_eq!(
            decompress_lz77(&[0x00, 0x41, 0x80], 64),
            Err(Lz77Error::TruncatedInput)
        );
        assert_eq!(
            decompress_lz77(&[0x00, 0x41, 0x80, 0x00], 64),
            Err(Lz77Error::TruncatedInput)
        );

        // Invalid match tags (0xBF..=0xFF).
        assert_eq!(
            decompress_lz77(&[0x00, 0x41, 0xBF, 0x00, 0x00], 64),
            Err(Lz77Error::InvalidToken(0xBF))
        );
        assert_eq!(
            decompress_lz77(&[0xFF, 0x00, 0x00], 64),
            Err(Lz77Error::InvalidToken(0xFF))
        );

        // Offset exceeds available output.
        assert_eq!(
            decompress_lz77(&[0x80, 0x00, 0x00], 64),
            Err(Lz77Error::InvalidOffset {
                offset: 1,
                available: 0
            })
        );
        assert_eq!(
            decompress_lz77(&[0x00, 0x41, 0x80, 0x01, 0x00], 64),
            Err(Lz77Error::InvalidOffset {
                offset: 2,
                available: 1
            })
        );

        // Offset exceeds WINDOW_SIZE (4096).
        let mut big = vec![0x7F];
        big.extend_from_slice(&[0u8; 128]);
        // offset_minus_1 = 4096 -> offset = 4097
        big.extend_from_slice(&[0x80, 0x00, 0x10]);
        assert_eq!(
            decompress_lz77(&big, 1024),
            Err(Lz77Error::InvalidOffset {
                offset: 4097,
                available: 128
            })
        );
    }
}
