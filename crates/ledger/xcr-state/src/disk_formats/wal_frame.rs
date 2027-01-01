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

//! `XCRWAL02` WAL record framing and `XCRPND02` atomic pending-group recovery codecs.

use alloc::vec::Vec;
use core::fmt;

use xcr_crypto::sha256;

use super::DiskFormatError;
use crate::wal_header::{
    MAX_WAL_PAYLOAD_LEN, is_known_wal_tag, is_retired_wal_tag, record_checksum_16,
};
use crate::wal_record::{WAL_MAGIC, WalRecord};

// ============================================================================================== //
// 1. WAL Frame Codec (`XCRWAL02`: `seq[8] || len[4] || tag[1] || payload || checksum[16]`)
// ============================================================================================== //

/// Fixed header length of one `XCRWAL02` record frame (`seq[8] || payload_len[4] || tag[1]`).
pub const WAL_FRAME_HEADER_LEN: usize = 13;
/// Trailing truncated domain-hash checksum length of one `XCRWAL02` record frame.
pub const WAL_FRAME_CHECKSUM_LEN: usize = 16;
/// Fixed per-frame framing overhead (`13B header + 16B checksum = 29B`).
pub const WAL_FRAME_OVERHEAD: usize = WAL_FRAME_HEADER_LEN + WAL_FRAME_CHECKSUM_LEN;

const _: () = assert!(WAL_FRAME_HEADER_LEN == 13);

/// Borrowed raw `XCRWAL02` frame verified by [`decode_raw_wal_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DecodedRawWalFrame<'a> {
    pub seq: u64,
    pub tag: u8,
    pub payload: &'a [u8],
    #[allow(dead_code)]
    pub checksum: [u8; WAL_FRAME_CHECKSUM_LEN],
}

/// Reason a single `XCRWAL02` frame failed decoding or verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalFrameError {
    /// Fewer bytes remain than required for the frame header, payload, and checksum (torn tail).
    Truncated,
    /// Declared payload length exceeds [`MAX_WAL_PAYLOAD_LEN`].
    PayloadTooLarge {
        seq: u64,
        tag: u8,
        payload_len: usize,
    },
    /// Frame header and body were present, but the 16-byte MAC did not verify.
    ChecksumMismatch { seq: u64, tag: u8 },
    /// Frame checksum verified, but the tag is a retired pre-genesis record kind.
    RetiredTag { seq: u64, tag: u8 },
    /// Frame checksum verified, but this build has no decoder for the tag (newer release).
    UnknownTag { seq: u64, tag: u8 },
    /// Frame checksum verified for a known tag, but the payload did not decode cleanly.
    UndecodablePayload { seq: u64, tag: u8 },
}

impl fmt::Display for WalFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated => f.write_str("truncated WAL frame"),
            Self::PayloadTooLarge {
                seq,
                tag,
                payload_len,
            } => write!(
                f,
                "WAL frame seq {seq} (tag {tag}) payload length {payload_len} exceeds maximum"
            ),
            Self::ChecksumMismatch { seq, tag } => {
                write!(f, "WAL frame seq {seq} (tag {tag}) checksum mismatch")
            }
            Self::RetiredTag { seq, tag } => {
                write!(f, "WAL frame seq {seq} carries retired tag {tag}")
            }
            Self::UnknownTag { seq, tag } => {
                write!(f, "WAL frame seq {seq} carries unknown tag {tag}")
            }
            Self::UndecodablePayload { seq, tag } => {
                write!(
                    f,
                    "WAL frame seq {seq} (tag {tag}) verified MAC but payload failed to decode"
                )
            }
        }
    }
}

impl core::error::Error for WalFrameError {}

/// Appends one raw `XCRWAL02` frame (`seq[8] || len[4] || tag[1] || payload || checksum[16]`) to
/// `buf`, rejecting payloads larger than [`MAX_WAL_PAYLOAD_LEN`].
#[cfg(test)]
pub(crate) fn encode_raw_wal_frame_into(
    seq: u64,
    tag: u8,
    payload: &[u8],
    buf: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    if payload.len() > MAX_WAL_PAYLOAD_LEN {
        return Err(DiskFormatError::InvalidInput(
            "WAL frame payload exceeds MAX_WAL_PAYLOAD_LEN",
        ));
    }
    let payload_len = u32::try_from(payload.len()).map_err(|_| {
        DiskFormatError::InvalidInput("WAL frame payload exceeds MAX_WAL_PAYLOAD_LEN")
    })?;
    buf.reserve(WAL_FRAME_OVERHEAD.saturating_add(payload.len()));
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(&payload_len.to_le_bytes());
    buf.push(tag);
    buf.extend_from_slice(payload);
    let checksum = record_checksum_16(seq, tag, payload);
    buf.extend_from_slice(&checksum);
    Ok(())
}

/// Appends one [`WalRecord`] as a self-checked `XCRWAL02` frame to `buf`.
///
/// Mirrors the fail-closed invariant of `xcr-wal-store`: nothing is appended (and `buf` is
/// restored to its prior length) unless the record validates, fits within
/// [`MAX_WAL_PAYLOAD_LEN`], and round-trips back to an equal [`WalRecord`]. Never panics on
/// malformed or oversized record fields (`FB1-wal-store`).
///
/// # Examples
///
/// ```
/// use xcr_primitives::EpochId;
/// use xcr_state::disk_formats::{decode_wal_record_frame, encode_wal_record_frame_into};
/// use xcr_state::WalRecord;
///
/// let rec = WalRecord::OpenSeal { epoch: EpochId(1), time_unix: 1_800_000_000 };
/// let mut buf = Vec::new();
/// encode_wal_record_frame_into(&rec, 1, &mut buf).unwrap();
/// let mut pos = 0;
/// let (seq, decoded) = decode_wal_record_frame(&buf, &mut pos).unwrap();
/// assert_eq!(seq, 1);
/// assert_eq!(decoded, rec);
/// assert_eq!(pos, buf.len());
/// ```
pub fn encode_wal_record_frame_into(
    rec: &WalRecord,
    seq: u64,
    buf: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    let frame_start = buf.len();
    buf.reserve(WAL_FRAME_OVERHEAD + 64);
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(&[0u8; 5]); // placeholder: 4B payload_len + 1B tag
    let payload_start = buf.len();
    let Ok(tag) = rec.try_encode_payload_into(buf) else {
        buf.truncate(frame_start);
        return Err(DiskFormatError::InvalidInput(
            "it holds a value its stored form has no room for, so it could not be read back",
        ));
    };
    let payload = &buf[payload_start..];
    let refusal = if payload.len() > MAX_WAL_PAYLOAD_LEN {
        Some("its payload is larger than a WAL record may be")
    } else if WalRecord::decode(tag, payload).as_ref() != Some(rec) {
        Some("it holds a value its stored form has no room for, so it could not be read back")
    } else {
        None
    };
    if let Some(why) = refusal {
        buf.truncate(frame_start);
        return Err(DiskFormatError::InvalidInput(why));
    }
    let payload_len = u32::try_from(buf.len().saturating_sub(payload_start)).map_err(|_| {
        buf.truncate(frame_start);
        DiskFormatError::InvalidInput("its payload is larger than a WAL record may be")
    })?;
    let len_start = frame_start
        .checked_add(8)
        .ok_or(DiskFormatError::InvalidInput("WAL frame offset overflow"))?;
    let tag_pos = frame_start
        .checked_add(12)
        .ok_or(DiskFormatError::InvalidInput("WAL frame offset overflow"))?;
    let Some(len_slot) = buf.get_mut(len_start..tag_pos) else {
        buf.truncate(frame_start);
        return Err(DiskFormatError::InvalidInput("WAL frame header missing"));
    };
    len_slot.copy_from_slice(&payload_len.to_le_bytes());
    if let Some(tag_slot) = buf.get_mut(tag_pos) {
        *tag_slot = tag;
    } else {
        buf.truncate(frame_start);
        return Err(DiskFormatError::InvalidInput("WAL frame header missing"));
    }
    let checksum = record_checksum_16(seq, tag, &buf[payload_start..]);
    buf.extend_from_slice(&checksum);
    Ok(())
}

/// Decodes and MAC-verifies one raw `XCRWAL02` frame starting at `*pos`, advancing `*pos` only on
/// success.
pub(crate) fn decode_raw_wal_frame<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
) -> Result<DecodedRawWalFrame<'a>, WalFrameError> {
    let start = *pos;
    if bytes.len().saturating_sub(start) < WAL_FRAME_OVERHEAD {
        return Err(WalFrameError::Truncated);
    }
    let Some(hdr_end) = start.checked_add(WAL_FRAME_HEADER_LEN) else {
        return Err(WalFrameError::Truncated);
    };
    let Some(hdr) = bytes.get(start..hdr_end) else {
        return Err(WalFrameError::Truncated);
    };
    let seq = u64::from_le_bytes([
        hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
    ]);
    let payload_len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    let tag = hdr[12];
    if payload_len > MAX_WAL_PAYLOAD_LEN {
        return Err(WalFrameError::PayloadTooLarge {
            seq,
            tag,
            payload_len,
        });
    }
    let Some(payload_end) = hdr_end.checked_add(payload_len) else {
        return Err(WalFrameError::Truncated);
    };
    let Some(end) = payload_end.checked_add(WAL_FRAME_CHECKSUM_LEN) else {
        return Err(WalFrameError::Truncated);
    };
    let (Some(payload), Some(check_slice)) =
        (bytes.get(hdr_end..payload_end), bytes.get(payload_end..end))
    else {
        return Err(WalFrameError::Truncated);
    };
    let mut checksum = [0u8; WAL_FRAME_CHECKSUM_LEN];
    checksum.copy_from_slice(check_slice);
    if checksum != record_checksum_16(seq, tag, payload) {
        return Err(WalFrameError::ChecksumMismatch { seq, tag });
    }
    *pos = end;
    Ok(DecodedRawWalFrame {
        seq,
        tag,
        payload,
        checksum,
    })
}

/// Decodes and verifies one `XCRWAL02` [`WalRecord`] frame at `*pos`, advancing `*pos` only on
/// success.
pub fn decode_wal_record_frame(
    bytes: &[u8],
    pos: &mut usize,
) -> Result<(u64, WalRecord), WalFrameError> {
    let saved = *pos;
    let raw = decode_raw_wal_frame(bytes, pos)?;
    match WalRecord::decode(raw.tag, raw.payload) {
        Some(record) => Ok((raw.seq, record)),
        None => {
            *pos = saved;
            if is_retired_wal_tag(raw.tag) {
                Err(WalFrameError::RetiredTag {
                    seq: raw.seq,
                    tag: raw.tag,
                })
            } else if is_known_wal_tag(raw.tag) {
                Err(WalFrameError::UndecodablePayload {
                    seq: raw.seq,
                    tag: raw.tag,
                })
            } else {
                Err(WalFrameError::UnknownTag {
                    seq: raw.seq,
                    tag: raw.tag,
                })
            }
        }
    }
}

/// Returns `true` if `raw` is a complete, undamaged `XCRWAL02` log whose sequential frames
/// (`seq = 1, 2, ...`) verify and decode cleanly from byte 0 to `raw.len()`.
///
/// Used by RAID-6 WAL healing (`NODE-05`) so a stale `.parity` sidecar from an earlier WAL of the
/// same byte length can never overwrite a valid WAL.
pub fn wal_is_intact_xcrwal(raw: &[u8]) -> bool {
    if raw.len() < WAL_MAGIC.len() || raw[..WAL_MAGIC.len()] != WAL_MAGIC {
        return false;
    }
    let mut off = WAL_MAGIC.len();
    let mut expected_seq = 1u64;
    while off < raw.len() {
        let Ok((seq, _)) = decode_wal_record_frame(raw, &mut off) else {
            return false;
        };
        if seq != expected_seq {
            return false;
        }
        expected_seq = expected_seq.saturating_add(1);
    }
    true
}

// ============================================================================================== //
// 1.1 Authenticated Pending Atomic WAL Group Sidecar (`XCRPND02`, `13 H-04`)
// ============================================================================================== //

/// Version-2 authenticated `<wal>.pending` header magic (`13 H-04`).
pub const WAL_PENDING_V2_MAGIC: [u8; 8] = *b"XCRPND02";
/// Fixed header length of `XCRPND02`:
/// `magic(8) + len_before(8) + pre_tail_len(1) + pre_tail(16) + group_len(8) = 41` bytes.
pub const WAL_PENDING_V2_HEADER_LEN: usize = 8 + 8 + 1 + 16 + 8;

const _: () = assert!(WAL_PENDING_V2_HEADER_LEN == 41);
/// Trailing SHA-256 authenticator length covering the `XCRPND02` header and group payload.
pub const WAL_PENDING_V2_MAC_LEN: usize = 32;

/// Decoded and SHA-256-authenticated `XCRPND02` pending atomic WAL group envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingWalGroupV2<'a> {
    pub len_before: u64,
    pub pre_tail_len: u8,
    pub pre_tail: [u8; WAL_FRAME_CHECKSUM_LEN],
    pub group: &'a [u8],
}

/// Encodes an authenticated `XCRPND02` `<wal>.pending` sidecar byte image:
/// `b"XCRPND02" || len_before[8] || pre_tail_len[1] || pre_tail_padded[16] || group_len[8] || group || sha256[32]`.
pub fn encode_pending_wal_group_v2(
    len_before: u64,
    pre_tail: &[u8],
    group: &[u8],
) -> Result<Vec<u8>, DiskFormatError> {
    if !(WAL_MAGIC.len()..=WAL_FRAME_CHECKSUM_LEN).contains(&pre_tail.len()) {
        return Err(DiskFormatError::InvalidInput(
            "XCRPND02 pre_tail length must be in 8..=16",
        ));
    }
    if len_before < pre_tail.len() as u64 {
        return Err(DiskFormatError::InvalidInput(
            "XCRPND02 len_before must be >= pre_tail length",
        ));
    }
    if group.is_empty() {
        return Err(DiskFormatError::InvalidInput(
            "XCRPND02 group payload must be non-empty",
        ));
    }
    let mut padded_tail = [0u8; WAL_FRAME_CHECKSUM_LEN];
    padded_tail[..pre_tail.len()].copy_from_slice(pre_tail);
    let group_len = group.len() as u64;

    let mut out =
        Vec::with_capacity(WAL_PENDING_V2_HEADER_LEN + group.len() + WAL_PENDING_V2_MAC_LEN);
    out.extend_from_slice(&WAL_PENDING_V2_MAGIC);
    out.extend_from_slice(&len_before.to_le_bytes());
    out.push(pre_tail.len() as u8);
    out.extend_from_slice(&padded_tail);
    out.extend_from_slice(&group_len.to_le_bytes());
    out.extend_from_slice(group);
    let mac = sha256(&out);
    out.extend_from_slice(&mac);
    Ok(out)
}

/// Decodes and SHA-256-verifies an `XCRPND02` `<wal>.pending` sidecar byte image, rejecting
/// invalid magic, MAC mismatch, out-of-range `pre_tail_len`, empty group, or length mismatch.
pub fn decode_pending_wal_group_v2(raw: &[u8]) -> Result<PendingWalGroupV2<'_>, DiskFormatError> {
    if !raw.starts_with(&WAL_PENDING_V2_MAGIC) {
        return Err(DiskFormatError::InvalidData("invalid XCRPND02 magic"));
    }
    if raw.len() < WAL_PENDING_V2_HEADER_LEN + WAL_PENDING_V2_MAC_LEN {
        return Err(DiskFormatError::InvalidData("XCRPND02 payload truncated"));
    }
    let body_len = raw.len() - WAL_PENDING_V2_MAC_LEN;
    if sha256(&raw[..body_len]) != raw[body_len..] {
        return Err(DiskFormatError::InvalidData(
            "XCRPND02 SHA-256 MAC mismatch",
        ));
    }
    let len_before = u64::from_le_bytes(
        raw[8..16]
            .try_into()
            .map_err(|_| DiskFormatError::InvalidData("invalid XCRPND02 len_before"))?,
    );
    let pre_tail_len = raw[16];
    let pre_tail_usize = usize::from(pre_tail_len);
    let mut pre_tail = [0u8; WAL_FRAME_CHECKSUM_LEN];
    pre_tail.copy_from_slice(&raw[17..33]);
    let group_len = u64::from_le_bytes(
        raw[33..41]
            .try_into()
            .map_err(|_| DiskFormatError::InvalidData("invalid XCRPND02 group_len"))?,
    );
    let group = &raw[WAL_PENDING_V2_HEADER_LEN..body_len];
    if !(WAL_MAGIC.len()..=WAL_FRAME_CHECKSUM_LEN).contains(&pre_tail_usize)
        || group_len == 0
        || group.len() as u64 != group_len
        || len_before < pre_tail_usize as u64
    {
        return Err(DiskFormatError::InvalidData(
            "invalid XCRPND02 header bounds",
        ));
    }
    Ok(PendingWalGroupV2 {
        len_before,
        pre_tail_len,
        pre_tail,
        group,
    })
}
