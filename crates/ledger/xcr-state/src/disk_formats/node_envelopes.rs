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

//! Persistent node envelope magics and pure codecs (`XCRSCH01`, `XCRSCR02`, `XCRSSN01..03`,
//! `XCREPST1..2`, `XCRLSS02..03`, `XCRPGRD1..2`, `XCRPSV01`, `XCRCMT01`, `XCRRCP01`,
//! `XBN1..2`, `XCRNKEY1`, `XCRSEED1`, `XCRPOL01`, `XCRSCI01`, `XCRRCA01`, `XCRPROP1`, `XCRSCB01`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use xcr_crypto::{
    MAX_SEALED_STEALTH_MEMO_V2_BYTES, MAX_STEALTH_OUT_CIPHERTEXT_BYTES, STEALTH_META_ADDRESS_BYTES,
    Sha3_256, StealthMetaAddress, domain_hash, sha3_256, stealth_address_id,
};
use xcr_primitives::{Address, Amount, EpochId, Hash32, StateCommitment};

use super::{DiskFormatError, to_u32};

// 4. Node Persistent Envelope Magics & Pure Codecs (`xcr-node/src/mesh_node/*`)
// ============================================================================================== //

// ---------------------------------------------------------------------------------------------- //
// 4.1 `seal_chain.bin` (`XCRSCH01`) & `seal_chain_root.bin` (40B / 57B / 73B)
// ---------------------------------------------------------------------------------------------- //

/// Filename holding the persisted chain of applied seals.
pub const SEAL_CHAIN_FILE: &str = "seal_chain.bin";
/// 8-byte header magic of `seal_chain.bin`.
pub const SEAL_CHAIN_MAGIC: [u8; 8] = *b"XCRSCH01";
/// Domain-separation tag authenticating each record in `seal_chain.bin`.
pub const SEAL_CHAIN_DOMAIN: &str = "XCR.NODE.SEAL_CHAIN.V1";
/// Longest accepted record body inside `seal_chain.bin`.
pub const SEAL_CHAIN_MAX_RECORD_BYTES: usize = 512 * 1024;
/// Entry kind byte for bundle-only records in `seal_chain.bin`.
pub const SEAL_CHAIN_ENTRY_NONE: u8 = 0;
/// Entry kind byte for seal-link records in `seal_chain.bin`.
pub const SEAL_CHAIN_ENTRY_LINK: u8 = 1;
/// Entry kind byte for checkpoint handover records in `seal_chain.bin`.
pub const SEAL_CHAIN_ENTRY_HANDOVER: u8 = 2;
/// Filename holding the last attested `(EpochId, StateCommitment)` root.
pub const SEAL_CHAIN_ROOT_FILE: &str = "seal_chain_root.bin";
/// 8-byte header magic of authenticated `seal_chain_root.bin` (`06 HIGH-04`).
pub const SEAL_CHAIN_ROOT_MAGIC_V2: [u8; 8] = *b"XCRSCR02";

/// Appends one length-prefixed, domain-MAC'd `XCRSCH01` record (`len[4] || body || check[32]`)
/// into `out`.
pub fn encode_seal_chain_record_into(
    body: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    if body.len() > SEAL_CHAIN_MAX_RECORD_BYTES {
        return Err(DiskFormatError::InvalidInput(
            "seal chain record exceeds SEAL_CHAIN_MAX_RECORD_BYTES",
        ));
    }
    let check = domain_hash(SEAL_CHAIN_DOMAIN, &[body]);
    out.reserve(4 + body.len() + 32);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(check.as_bytes());
    Ok(())
}

/// Encodes one length-prefixed, domain-MAC'd `XCRSCH01` record (`len[4] || body || check[32]`).
pub fn encode_seal_chain_record(body: &[u8]) -> Result<Vec<u8>, DiskFormatError> {
    let mut out = Vec::with_capacity(4 + body.len() + 32);
    encode_seal_chain_record_into(body, &mut out)?;
    Ok(out)
}

/// Reads and verifies one `XCRSCH01` record at `*pos`, returning its body slice and advancing
/// `*pos` on success. Returns `None` at EOF or on any torn/corrupt record.
pub fn decode_seal_chain_record<'a>(bytes: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let start = *pos;
    let len_bytes = bytes.get(start..start.checked_add(4)?)?;
    let len = u32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    if len > SEAL_CHAIN_MAX_RECORD_BYTES {
        return None;
    }
    let body_start = start.checked_add(4)?;
    let body_end = body_start.checked_add(len)?;
    let check_end = body_end.checked_add(32)?;
    let body = bytes.get(body_start..body_end)?;
    let check = bytes.get(body_end..check_end)?;
    if domain_hash(SEAL_CHAIN_DOMAIN, &[body]).as_bytes() != check {
        return None;
    }
    *pos = check_end;
    Some(body)
}

/// Decodes every intact record from a `seal_chain.bin` byte buffer, stopping at EOF or the first
/// torn/corrupt record. Returns `None` if the `XCRSCH01` header magic is missing, otherwise
/// `Some((bodies, clean_byte_len))`.
pub fn decode_seal_chain_file(bytes: &[u8]) -> Option<(Vec<&[u8]>, usize)> {
    if bytes.get(..SEAL_CHAIN_MAGIC.len()) != Some(&SEAL_CHAIN_MAGIC[..]) {
        return None;
    }
    let mut pos = SEAL_CHAIN_MAGIC.len();
    let mut records = Vec::new();
    while let Some(body) = decode_seal_chain_record(bytes, &mut pos) {
        records.push(body);
    }
    Some((records, pos))
}

/// Encodes `seal_chain_root.bin` in authenticated `XCRSCR02` format (`06 HIGH-04`):
/// `b"XCRSCR02" || epoch[8] || sc_len[1] || sc_bytes || mac[32]`, where `mac` is a 32-byte
/// domain-separated SHA-256 authenticator under [`SEAL_CHAIN_DOMAIN`].
pub fn encode_seal_chain_root(epoch: EpochId, commitment: StateCommitment) -> Vec<u8> {
    let sc = commitment.to_bytes();
    let mut buf = Vec::with_capacity(8 + 8 + 1 + sc.len() + 32);
    buf.extend_from_slice(&SEAL_CHAIN_ROOT_MAGIC_V2);
    buf.extend_from_slice(&epoch.0.to_le_bytes());
    buf.push(sc.len() as u8);
    buf.extend_from_slice(&sc);
    let mac = domain_hash(SEAL_CHAIN_DOMAIN, &[&buf]);
    buf.extend_from_slice(mac.as_bytes());
    buf
}

/// Strictly decodes and MAC-verifies an authenticated `XCRSCR02` `seal_chain_root.bin` payload,
/// failing closed on any missing/bad magic, unauthenticated legacy blob, MAC mismatch, trailing
/// bytes, invalid `sc_len`, or malformed `StateCommitment` (`06 HIGH-04`).
pub fn decode_seal_chain_root_strict(
    bytes: &[u8],
) -> Result<(EpochId, StateCommitment), DiskFormatError> {
    if !bytes.starts_with(&SEAL_CHAIN_ROOT_MAGIC_V2) {
        return Err(DiskFormatError::InvalidData(
            "invalid seal_chain_root.bin magic (expected XCRSCR02)",
        ));
    }
    let Some(body_len) = bytes.len().checked_sub(32) else {
        return Err(DiskFormatError::InvalidData(
            "seal_chain_root.bin XCRSCR02 truncated",
        ));
    };
    let (body, mac) = bytes.split_at(body_len);
    if domain_hash(SEAL_CHAIN_DOMAIN, &[body]).as_bytes() != mac {
        return Err(DiskFormatError::InvalidData(
            "seal_chain_root.bin MAC mismatch",
        ));
    }
    if body.len() < 17 {
        return Err(DiskFormatError::InvalidData(
            "seal_chain_root.bin header truncated",
        ));
    }
    let epoch = EpochId(u64::from_le_bytes(body[8..16].try_into().map_err(
        |_| DiskFormatError::InvalidData("invalid seal_chain_root epoch"),
    )?));
    let sc_len = usize::from(body[16]);
    if !matches!(sc_len, 33 | 49 | 65) || body.len() != 17 + sc_len {
        return Err(DiskFormatError::InvalidData(
            "seal_chain_root.bin length mismatch",
        ));
    }
    let sc = StateCommitment::from_bytes(&body[17..])
        .ok_or(DiskFormatError::InvalidData("invalid state commitment"))?;
    if sc.to_bytes().len() != sc_len {
        return Err(DiskFormatError::InvalidData(
            "seal_chain_root.bin commitment length mismatch",
        ));
    }
    Ok((epoch, sc))
}

/// Decodes a `seal_chain_root.bin` payload (`XCRSCR02` authenticated layout, with backward-read
/// support for genuine legacy unauthenticated `40B`/`57B`/`73B` files whose prefix is not an
/// `XCR` magic header).
pub fn decode_seal_chain_root(bytes: &[u8]) -> Option<(EpochId, StateCommitment)> {
    if bytes.starts_with(&SEAL_CHAIN_ROOT_MAGIC_V2) {
        return decode_seal_chain_root_strict(bytes).ok();
    }
    // Never downgrade a corrupted `XCR*` magic header into the legacy unauthenticated path.
    if bytes.starts_with(b"XCR") {
        return None;
    }
    let epoch = EpochId(u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?));
    match bytes.len() {
        40 => Some((
            epoch,
            StateCommitment::v1(Hash32::from_bytes(bytes[8..].try_into().ok()?)),
        )),
        57 | 73 => {
            let sc = StateCommitment::from_bytes(&bytes[8..])?;
            if matches!(sc, StateCommitment::V1_256(_)) {
                return None;
            }
            Some((epoch, sc))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------- //
// 4.2 `seal_snapshots/<epoch>.bin` (`XCRSSN01` / `XCRSSN02` / `XCRSSN03`)
// ---------------------------------------------------------------------------------------------- //

/// Directory name holding persisted seal snapshots.
pub const SEAL_SNAPSHOT_DIR: &str = "seal_snapshots";
/// V1 seal snapshot magic (`V1_256` commitment, `u32` item count).
pub const SEAL_SNAPSHOT_MAGIC: [u8; 8] = *b"XCRSSN01";
/// V2 seal snapshot magic (self-identifying wide commitment `V2_384`/`V3_512`, `u32` item count).
pub const SEAL_SNAPSHOT_MAGIC_V2: [u8; 8] = *b"XCRSSN02";
/// V3 seal snapshot magic (self-identifying `V1_256`/`V2_384`/`V3_512` commitment, `u64` item
/// count; eliminates `u32` truncation above `4,294,967,295` items, `WAL Audit H-6`).
pub const SEAL_SNAPSHOT_MAGIC_V3: [u8; 8] = *b"XCRSSN03";
/// Trailing domain-hash authenticator tag for `seal_snapshots/<epoch>.bin`.
pub const SEAL_SNAPSHOT_CHECK_DOMAIN: &str = "XCR.NODE.SEAL_SNAPSHOT_FILE.V1";

/// Verified header and borrowed framed-items body of a persisted seal snapshot file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealSnapshotEnvelope<'a> {
    pub epoch: EpochId,
    pub commitment: StateCommitment,
    pub item_count: u64,
    pub framed_items: &'a [u8],
}

/// Writes an `XCRSSN03` header (`u64` item count, self-identifying `StateCommitment` of any width)
/// into `out` before streaming framed sync items. Finish the file by calling
/// [`finalize_seal_snapshot_envelope`].
pub fn encode_seal_snapshot_header_v3_into(
    epoch: EpochId,
    commitment: StateCommitment,
    item_count: u64,
    out: &mut Vec<u8>,
) {
    let sc_bytes = commitment.to_bytes();
    out.extend_from_slice(&SEAL_SNAPSHOT_MAGIC_V3);
    out.extend_from_slice(&epoch.0.to_le_bytes());
    out.push(sc_bytes.len() as u8);
    out.extend_from_slice(&sc_bytes);
    out.extend_from_slice(&item_count.to_le_bytes());
}

/// Writes the `XCRSSN01`/`XCRSSN02` header (when `item_count <= u32::MAX`) or automatically
/// upgrades to `XCRSSN03` (when `item_count > u32::MAX`) into `out` before streaming framed sync
/// items. Finish the file by calling [`finalize_seal_snapshot_envelope`].
pub fn encode_seal_snapshot_header_into(
    epoch: EpochId,
    commitment: StateCommitment,
    item_count: u64,
    out: &mut Vec<u8>,
) {
    let Ok(count_u32) = u32::try_from(item_count) else {
        encode_seal_snapshot_header_v3_into(epoch, commitment, item_count, out);
        return;
    };
    match commitment {
        StateCommitment::V1_256(root) => {
            out.extend_from_slice(&SEAL_SNAPSHOT_MAGIC);
            out.extend_from_slice(&epoch.0.to_le_bytes());
            out.extend_from_slice(root.as_bytes());
        }
        wide => {
            let sc_bytes = wide.to_bytes();
            out.extend_from_slice(&SEAL_SNAPSHOT_MAGIC_V2);
            out.extend_from_slice(&epoch.0.to_le_bytes());
            out.push(sc_bytes.len() as u8);
            out.extend_from_slice(&sc_bytes);
        }
    }
    out.extend_from_slice(&count_u32.to_le_bytes());
}

/// Appends the trailing 32-byte `XCR.NODE.SEAL_SNAPSHOT_FILE.V1` authenticator over `out`.
pub fn finalize_seal_snapshot_envelope(out: &mut Vec<u8>) {
    let check = domain_hash(SEAL_SNAPSHOT_CHECK_DOMAIN, &[out.as_slice()]);
    out.extend_from_slice(check.as_bytes());
}

/// Encodes a complete `XCRSSN03` snapshot file with a `u64` item count and self-identifying
/// commitment (`V1_256`, `V2_384`, or `V3_512`).
pub fn encode_seal_snapshot_envelope_v3(
    epoch: EpochId,
    commitment: StateCommitment,
    item_count: u64,
    framed_items: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 8 + 66 + 8 + framed_items.len() + 32);
    encode_seal_snapshot_header_v3_into(epoch, commitment, item_count, &mut out);
    out.extend_from_slice(framed_items);
    finalize_seal_snapshot_envelope(&mut out);
    out
}

/// Encodes a complete `XCRSSN01` (`V1_256`), `XCRSSN02` (`V2_384`/`V3_512`), or `XCRSSN03`
/// (`item_count > u32::MAX`) snapshot file.
pub fn encode_seal_snapshot_envelope(
    epoch: EpochId,
    commitment: StateCommitment,
    item_count: u64,
    framed_items: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 8 + 66 + 8 + framed_items.len() + 32);
    encode_seal_snapshot_header_into(epoch, commitment, item_count, &mut out);
    out.extend_from_slice(framed_items);
    finalize_seal_snapshot_envelope(&mut out);
    out
}

/// Verifies the trailing MAC and decodes the envelope of an `XCRSSN01`, `XCRSSN02`, or `XCRSSN03`
/// snapshot.
pub fn decode_seal_snapshot_envelope(bytes: &[u8]) -> Option<SealSnapshotEnvelope<'_>> {
    let body_len = bytes.len().checked_sub(32)?;
    let (body, check) = bytes.split_at(body_len);
    let magic = body.get(..8)?;
    if (magic != SEAL_SNAPSHOT_MAGIC
        && magic != SEAL_SNAPSHOT_MAGIC_V2
        && magic != SEAL_SNAPSHOT_MAGIC_V3)
        || domain_hash(SEAL_SNAPSHOT_CHECK_DOMAIN, &[body]).as_bytes() != check
    {
        return None;
    }
    let epoch = EpochId(u64::from_le_bytes(body.get(8..16)?.try_into().ok()?));
    let (commitment, pos) = if magic == SEAL_SNAPSHOT_MAGIC {
        let root = Hash32::from_bytes(body.get(16..48)?.try_into().ok()?);
        (StateCommitment::v1(root), 48usize)
    } else {
        let sc_len = usize::from(*body.get(16)?);
        let sc_end = 17usize.checked_add(sc_len)?;
        let sc = StateCommitment::from_bytes(body.get(17..sc_end)?)?;
        (sc, sc_end)
    };
    let (item_count, count_end) = if magic == SEAL_SNAPSHOT_MAGIC_V3 {
        let end = pos.checked_add(8)?;
        let count = u64::from_le_bytes(body.get(pos..end)?.try_into().ok()?);
        (count, end)
    } else {
        let end = pos.checked_add(4)?;
        let count = u64::from(u32::from_le_bytes(body.get(pos..end)?.try_into().ok()?));
        (count, end)
    };
    Some(SealSnapshotEnvelope {
        epoch,
        commitment,
        item_count,
        framed_items: &body[count_end..],
    })
}

// ---------------------------------------------------------------------------------------------- //
// 4.3 `epoch_state.bin` (`XCREPST2` â€” widened `i128` unsettled fees; legacy `XCREPST1` readable)
// ---------------------------------------------------------------------------------------------- //

/// Filename holding the persisted active-epoch snapshot.
pub const EPOCH_STATE_FILE: &str = "epoch_state.bin";
/// Legacy v1 8-byte header magic of `epoch_state.bin` (`i64` unsettled_fee_bits, `72B`).
pub const EPOCH_STATE_MAGIC_V1: [u8; 8] = *b"XCREPST1";
/// Current v2 8-byte header magic of `epoch_state.bin` (`i128` unsettled_fee_bits, `80B`, `[C-04]`).
pub const EPOCH_STATE_MAGIC_V2: [u8; 8] = *b"XCREPST2";
/// Active 8-byte header magic written by [`encode_epoch_state_header_into`].
pub const EPOCH_STATE_MAGIC: [u8; 8] = EPOCH_STATE_MAGIC_V2;
/// Domain-separation tag authenticating `epoch_state.bin`.
pub const EPOCH_STATE_DOMAIN: &str = "XCR.NODE.EPOCH_STATE.V1";
/// Fixed byte length of the legacy `XCREPST1` header prefix (`72B`).
pub const EPOCH_STATE_HEADER_LEN_V1: usize = 8 + 8 + 32 + 16 + 8;
/// Fixed byte length of the `XCREPST2` header prefix before member/bundle payloads (`80B`).
pub const EPOCH_STATE_HEADER_LEN: usize = 8 + 8 + 32 + 16 + 16;

/// Fixed scalar header fields of `epoch_state.bin` (`XCREPST2`, `[C-04]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochStateHeader {
    pub active_epoch: EpochId,
    pub active_epoch_seed: Hash32,
    pub endurance_balance: Amount,
    /// Signed unsettled fee balance in 12-decimal bits (`i128`, eliminating the 9.22M XCR `i64`
    /// truncation cliff `[C-04]`).
    pub unsettled_fee_bits: i128,
}

/// Appends the `XCREPST2` magic and fixed scalar header fields into `out`.
pub fn encode_epoch_state_header_into(header: &EpochStateHeader, out: &mut Vec<u8>) {
    out.extend_from_slice(&EPOCH_STATE_MAGIC_V2);
    out.extend_from_slice(&header.active_epoch.0.to_le_bytes());
    out.extend_from_slice(header.active_epoch_seed.as_bytes());
    out.extend_from_slice(&header.endurance_balance.bits().to_le_bytes());
    out.extend_from_slice(&header.unsettled_fee_bits.to_le_bytes());
}

/// Appends the trailing 32-byte `XCR.NODE.EPOCH_STATE.V1` authenticator over `out`.
pub fn finalize_epoch_state_envelope(out: &mut Vec<u8>) {
    let check = domain_hash(EPOCH_STATE_DOMAIN, &[out.as_slice()]);
    out.extend_from_slice(check.as_bytes());
}

/// Encodes a complete authenticated `XCREPST2` envelope with `tail_payload` (encoded committee
/// members and validator key bundles).
pub fn encode_epoch_state_envelope(header: &EpochStateHeader, tail_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(EPOCH_STATE_HEADER_LEN + tail_payload.len() + 32);
    encode_epoch_state_header_into(header, &mut out);
    out.extend_from_slice(tail_payload);
    finalize_epoch_state_envelope(&mut out);
    out
}

/// Verifies the trailing MAC and decodes either a current `XCREPST2` (`i128`, `80B`) or legacy
/// `XCREPST1` (`i64` widened to `i128`, `72B`) header plus borrowed tail payload (`[C-04]`).
pub fn decode_epoch_state_envelope(bytes: &[u8]) -> Option<(EpochStateHeader, &[u8])> {
    let (body, check) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
    if domain_hash(EPOCH_STATE_DOMAIN, &[body]).as_bytes() != check {
        return None;
    }
    let magic = body.get(..8)?;
    if magic == EPOCH_STATE_MAGIC_V2 {
        if body.len() < EPOCH_STATE_HEADER_LEN {
            return None;
        }
        let active_epoch = EpochId(u64::from_le_bytes(body[8..16].try_into().ok()?));
        let active_epoch_seed = Hash32::from_bytes(body[16..48].try_into().ok()?);
        let endurance_balance =
            Amount::from_bits(u128::from_le_bytes(body[48..64].try_into().ok()?));
        let unsettled_fee_bits = i128::from_le_bytes(body[64..80].try_into().ok()?);
        return Some((
            EpochStateHeader {
                active_epoch,
                active_epoch_seed,
                endurance_balance,
                unsettled_fee_bits,
            },
            &body[EPOCH_STATE_HEADER_LEN..],
        ));
    }
    if magic == EPOCH_STATE_MAGIC_V1 {
        if body.len() < EPOCH_STATE_HEADER_LEN_V1 {
            return None;
        }
        let active_epoch = EpochId(u64::from_le_bytes(body[8..16].try_into().ok()?));
        let active_epoch_seed = Hash32::from_bytes(body[16..48].try_into().ok()?);
        let endurance_balance =
            Amount::from_bits(u128::from_le_bytes(body[48..64].try_into().ok()?));
        let unsettled_fee_bits = i128::from(i64::from_le_bytes(body[64..72].try_into().ok()?));
        return Some((
            EpochStateHeader {
                active_epoch,
                active_epoch_seed,
                endurance_balance,
                unsettled_fee_bits,
            },
            &body[EPOCH_STATE_HEADER_LEN_V1..],
        ));
    }
    None
}

// ---------------------------------------------------------------------------------------------- //
// 4.4 `last_seal_shares.bin` (`XCRLSS03` authenticated; legacy `XCRLSS02` backward-readable)
// ---------------------------------------------------------------------------------------------- //

/// Filename holding the last applied seal's timestamp and shares.
pub const LAST_SEAL_SHARES_FILE: &str = "last_seal_shares.bin";
/// Legacy unauthenticated 8-byte header magic of `last_seal_shares.bin`.
pub const LAST_SEAL_SHARES_MAGIC_V2: [u8; 8] = *b"XCRLSS02";
/// Authenticated 8-byte header magic of `last_seal_shares.bin` (`06 HIGH-04`).
pub const LAST_SEAL_SHARES_MAGIC_V3: [u8; 8] = *b"XCRLSS03";
/// Active 8-byte header magic written by [`encode_last_seal_shares_envelope`].
pub const LAST_SEAL_SHARES_MAGIC: [u8; 8] = LAST_SEAL_SHARES_MAGIC_V3;

/// Encodes an authenticated `last_seal_shares.bin` envelope
/// (`b"XCRLSS03" || epoch[8] || contents || mac[32]`, `06 HIGH-04`).
pub fn encode_last_seal_shares_envelope(epoch: EpochId, contents: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + contents.len() + 32);
    out.extend_from_slice(&LAST_SEAL_SHARES_MAGIC_V3);
    out.extend_from_slice(&epoch.0.to_le_bytes());
    out.extend_from_slice(contents);
    let mac = domain_hash(SEAL_CHAIN_DOMAIN, &[&out]);
    out.extend_from_slice(mac.as_bytes());
    out
}

/// Strictly decodes and MAC-verifies an authenticated `XCRLSS03` `last_seal_shares.bin` envelope
/// (`06 HIGH-04`). Legacy unauthenticated `XCRLSS02` files are rejected so a 1-bit flip in the
/// magic byte (`'3' -> '2'`) can never downgrade authentication.
pub fn decode_last_seal_shares_envelope_strict(
    bytes: &[u8],
) -> Result<(EpochId, &[u8]), DiskFormatError> {
    if !bytes.starts_with(&LAST_SEAL_SHARES_MAGIC_V3) {
        return Err(DiskFormatError::InvalidData(
            "invalid last_seal_shares.bin magic",
        ));
    }
    let Some(body_len) = bytes.len().checked_sub(32) else {
        return Err(DiskFormatError::InvalidData(
            "last_seal_shares.bin XCRLSS03 truncated",
        ));
    };
    let (body, mac) = bytes.split_at(body_len);
    if domain_hash(SEAL_CHAIN_DOMAIN, &[body]).as_bytes() != mac {
        return Err(DiskFormatError::InvalidData(
            "last_seal_shares.bin MAC mismatch",
        ));
    }
    let rest = &body[LAST_SEAL_SHARES_MAGIC_V3.len()..];
    let epoch = EpochId(u64::from_le_bytes(
        rest.get(..8)
            .and_then(|s| s.try_into().ok())
            .ok_or(DiskFormatError::InvalidData(
                "last_seal_shares.bin epoch truncated",
            ))?,
    ));
    Ok((epoch, &rest[8..]))
}

/// Decodes and verifies an authenticated `XCRLSS03` `last_seal_shares.bin` envelope, returning
/// `(epoch, contents)`.
pub fn decode_last_seal_shares_envelope(bytes: &[u8]) -> Option<(EpochId, &[u8])> {
    decode_last_seal_shares_envelope_strict(bytes).ok()
}

// ---------------------------------------------------------------------------------------------- //
// 4.5 Stealth Persistence (`stealth_v3_meta.bin`, `stealth_memos.bin`, `stealth_directory.bin`)
// ---------------------------------------------------------------------------------------------- //

/// Maximum distinct candidate announcements retained per funded `one_time_address` (`NODE-03`).
pub const MAX_STEALTH_CANDIDATES_PER_UTXO: usize = 4;
/// Maximum published stealth addresses retained in `stealth_directory.bin`.
pub const MAX_STEALTH_DIRECTORY: usize = 100_000;
/// Filename of the persisted stealth meta-address directory.
pub const STEALTH_DIRECTORY_FILE: &str = "stealth_directory.bin";
/// Filename of the persisted encrypted stealth memos log.
pub const STEALTH_MEMOS_FILE: &str = "stealth_memos.bin";
/// Filename of the persisted V3 stealth metadata log (`janus_tag`, `out_ciphertext`).
pub const STEALTH_V3_META_FILE: &str = "stealth_v3_meta.bin";
/// Domain-separation tag deriving deterministic V3 stealth metadata lookup keys.
pub const STEALTH_V3_META_DOMAIN: &str = "XCR.NODE.STEALTH_V3_META.V1";
/// Fixed record header length in `stealth_memos.bin` (`32B addr || 1B len`).
pub const STEALTH_MEMO_HEADER_BYTES: usize = 33;
/// Fixed record header length in `stealth_v3_meta.bin` (`32B addr || 32B key || 16B janus || 2B len`).
pub const STEALTH_V3_META_HEADER_BYTES: usize = 82;

/// V3 stealth metadata (`janus_tag`, `out_ciphertext`) keyed by `(one_time_address, announcement_key)`.
pub type StealthV3MetaMap = BTreeMap<(Address, Hash32), ([u8; 16], Vec<u8>)>;

/// Deterministic lookup key pairing a V3 `(janus_tag, out_ciphertext)` entry with a specific
/// `(ephemeral_pub, view_tag, kem_ciphertext)` announcement candidate.
pub fn stealth_v3_meta_key(eph: &[u8; 32], view_tag: u8, kem_ct: &[u8]) -> Hash32 {
    domain_hash(STEALTH_V3_META_DOMAIN, &[eph, &[view_tag], kem_ct])
}

/// Appends one `stealth_v3_meta.bin` record (`32B addr || 32B key || 16B janus_tag || 2B len || out_ct`).
pub fn encode_stealth_v3_meta_record_into(
    one_time_address: &Address,
    key: &Hash32,
    janus_tag: &[u8; 16],
    out_ciphertext: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    if out_ciphertext.len() > MAX_STEALTH_OUT_CIPHERTEXT_BYTES {
        return Err(DiskFormatError::InvalidInput(
            "stealth V3 out_ciphertext exceeds MAX_STEALTH_OUT_CIPHERTEXT_BYTES",
        ));
    }
    out.reserve(STEALTH_V3_META_HEADER_BYTES + out_ciphertext.len());
    out.extend_from_slice(one_time_address.as_bytes());
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(janus_tag);
    out.extend_from_slice(&(out_ciphertext.len() as u16).to_le_bytes());
    out.extend_from_slice(out_ciphertext);
    Ok(())
}

/// Compacts a [`StealthV3MetaMap`] into its canonical `stealth_v3_meta.bin` byte layout.
pub fn encode_stealth_v3_meta_map(meta: &StealthV3MetaMap) -> Vec<u8> {
    let total: usize = meta
        .values()
        .map(|(_, ct)| STEALTH_V3_META_HEADER_BYTES + ct.len())
        .sum();
    let mut out = Vec::with_capacity(total);
    for ((addr, key), (janus, ct)) in meta {
        if ct.len() <= MAX_STEALTH_OUT_CIPHERTEXT_BYTES {
            let _ = encode_stealth_v3_meta_record_into(addr, key, janus, ct, &mut out);
        }
    }
    out
}

/// Strictly decodes a `stealth_v3_meta.bin` buffer, failing closed on torn headers, oversized
/// ciphertexts, truncated payloads, or trailing garbage.
pub fn decode_stealth_v3_meta_bytes(raw: &[u8]) -> Result<StealthV3MetaMap, DiskFormatError> {
    let mut map = StealthV3MetaMap::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let hdr_end =
            pos.checked_add(STEALTH_V3_META_HEADER_BYTES)
                .ok_or(DiskFormatError::InvalidData(
                    "stealth_v3_meta offset overflow",
                ))?;
        let hdr = raw.get(pos..hdr_end).ok_or(DiskFormatError::InvalidData(
            "stealth_v3_meta truncated record header",
        ))?;
        let addr: [u8; 32] = hdr[0..32]
            .try_into()
            .map_err(|_| DiskFormatError::InvalidData("stealth_v3_meta invalid address"))?;
        let key: [u8; 32] = hdr[32..64]
            .try_into()
            .map_err(|_| DiskFormatError::InvalidData("stealth_v3_meta invalid key"))?;
        let janus: [u8; 16] = hdr[64..80]
            .try_into()
            .map_err(|_| DiskFormatError::InvalidData("stealth_v3_meta invalid janus tag"))?;
        let out_len = u16::from_le_bytes([hdr[80], hdr[81]]) as usize;
        if out_len > MAX_STEALTH_OUT_CIPHERTEXT_BYTES {
            return Err(DiskFormatError::InvalidData(
                "stealth_v3_meta out_ciphertext exceeds MAX_STEALTH_OUT_CIPHERTEXT_BYTES",
            ));
        }
        let ct_end = hdr_end
            .checked_add(out_len)
            .ok_or(DiskFormatError::InvalidData(
                "stealth_v3_meta payload offset overflow",
            ))?;
        let out_ct = raw
            .get(hdr_end..ct_end)
            .ok_or(DiskFormatError::InvalidData(
                "stealth_v3_meta truncated ciphertext payload",
            ))?
            .to_vec();
        pos = ct_end;
        map.insert((Address::from_bytes(addr), Hash32(key)), (janus, out_ct));
    }
    Ok(map)
}

/// Crash-recovery decoder for a `stealth_v3_meta.bin` append log, returning `(records, clean_len)`
/// stopped cleanly before any torn or out-of-bounds tail.
pub fn decode_stealth_v3_meta_bytes_recover(raw: &[u8]) -> (StealthV3MetaMap, usize) {
    let mut map = StealthV3MetaMap::new();
    let mut pos = 0usize;
    while let Some(hdr_end) = pos.checked_add(STEALTH_V3_META_HEADER_BYTES) {
        let Some(hdr) = raw.get(pos..hdr_end) else {
            break;
        };
        let Ok(addr) = <[u8; 32]>::try_from(&hdr[0..32]) else {
            break;
        };
        let Ok(key) = <[u8; 32]>::try_from(&hdr[32..64]) else {
            break;
        };
        let Ok(janus) = <[u8; 16]>::try_from(&hdr[64..80]) else {
            break;
        };
        let out_len = u16::from_le_bytes([hdr[80], hdr[81]]) as usize;
        if out_len > MAX_STEALTH_OUT_CIPHERTEXT_BYTES {
            break;
        }
        let Some(ct_end) = hdr_end.checked_add(out_len) else {
            break;
        };
        let Some(out_ct) = raw.get(hdr_end..ct_end) else {
            break;
        };
        pos = ct_end;
        map.insert(
            (Address::from_bytes(addr), Hash32(key)),
            (janus, out_ct.to_vec()),
        );
    }
    (map, pos)
}

/// Appends one `stealth_memos.bin` record (`32B addr || 1B len || memo`).
pub fn encode_stealth_memo_record_into(
    one_time_address: &Address,
    encrypted_memo: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    if encrypted_memo.is_empty() || encrypted_memo.len() > MAX_SEALED_STEALTH_MEMO_V2_BYTES {
        return Err(DiskFormatError::InvalidInput(
            "stealth memo must be 1..=MAX_SEALED_STEALTH_MEMO_V2_BYTES bytes",
        ));
    }
    out.reserve(STEALTH_MEMO_HEADER_BYTES + encrypted_memo.len());
    out.extend_from_slice(one_time_address.as_bytes());
    out.push(encrypted_memo.len() as u8);
    out.extend_from_slice(encrypted_memo);
    Ok(())
}

/// Compacts a stealth memo map into its canonical `stealth_memos.bin` byte layout.
pub fn encode_stealth_memos_map(memos: &BTreeMap<Address, Vec<u8>>) -> Vec<u8> {
    let total: usize = memos
        .values()
        .map(|v| STEALTH_MEMO_HEADER_BYTES + v.len())
        .sum();
    let mut out = Vec::with_capacity(total);
    for (addr, memo) in memos {
        if !memo.is_empty() && memo.len() <= MAX_SEALED_STEALTH_MEMO_V2_BYTES {
            let _ = encode_stealth_memo_record_into(addr, memo, &mut out);
        }
    }
    out
}

/// Strictly decodes a `stealth_memos.bin` buffer, failing closed on zero-length memos, oversized
/// lengths, truncated headers/payloads, or trailing garbage.
pub fn decode_stealth_memos_bytes(
    raw: &[u8],
) -> Result<BTreeMap<Address, Vec<u8>>, DiskFormatError> {
    let mut map = BTreeMap::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let hdr_end =
            pos.checked_add(STEALTH_MEMO_HEADER_BYTES)
                .ok_or(DiskFormatError::InvalidData(
                    "stealth_memos offset overflow",
                ))?;
        let hdr = raw.get(pos..hdr_end).ok_or(DiskFormatError::InvalidData(
            "stealth_memos truncated record header",
        ))?;
        let addr: [u8; 32] = hdr[0..32]
            .try_into()
            .map_err(|_| DiskFormatError::InvalidData("stealth_memos invalid address"))?;
        let len = usize::from(hdr[32]);
        if len == 0 || len > MAX_SEALED_STEALTH_MEMO_V2_BYTES {
            return Err(DiskFormatError::InvalidData(
                "stealth_memos length must be in 1..=MAX_SEALED_STEALTH_MEMO_V2_BYTES",
            ));
        }
        let memo_end = hdr_end
            .checked_add(len)
            .ok_or(DiskFormatError::InvalidData(
                "stealth_memos payload offset overflow",
            ))?;
        let memo = raw
            .get(hdr_end..memo_end)
            .ok_or(DiskFormatError::InvalidData(
                "stealth_memos truncated memo payload",
            ))?
            .to_vec();
        pos = memo_end;
        map.insert(Address::from_bytes(addr), memo);
    }
    Ok(map)
}

/// Crash-recovery decoder for a `stealth_memos.bin` append log, returning `(records, clean_len)`
/// stopped cleanly before any torn or corrupt tail.
pub fn decode_stealth_memos_bytes_recover(raw: &[u8]) -> (BTreeMap<Address, Vec<u8>>, usize) {
    let mut map = BTreeMap::new();
    let mut pos = 0usize;
    while let Some(hdr_end) = pos.checked_add(STEALTH_MEMO_HEADER_BYTES) {
        let Some(hdr) = raw.get(pos..hdr_end) else {
            break;
        };
        let Ok(addr) = <[u8; 32]>::try_from(&hdr[0..32]) else {
            break;
        };
        let len = usize::from(hdr[32]);
        if len == 0 || len > MAX_SEALED_STEALTH_MEMO_V2_BYTES {
            break;
        }
        let Some(memo_end) = hdr_end.checked_add(len) else {
            break;
        };
        let Some(memo) = raw.get(hdr_end..memo_end) else {
            break;
        };
        pos = memo_end;
        map.insert(Address::from_bytes(addr), memo.to_vec());
    }
    (map, pos)
}

/// Compacts a stealth address directory into its canonical `stealth_directory.bin` byte layout.
pub fn encode_stealth_directory(directory: &BTreeMap<Hash32, Vec<u8>>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(directory.len().saturating_mul(STEALTH_META_ADDRESS_BYTES));
    for meta in directory.values() {
        if meta.len() == STEALTH_META_ADDRESS_BYTES {
            buf.extend_from_slice(meta);
        }
    }
    buf
}

/// Strictly decodes a `stealth_directory.bin` buffer, rejecting trailing partial bytes and any
/// malformed [`StealthMetaAddress`] record.
pub fn decode_stealth_directory(raw: &[u8]) -> Result<BTreeMap<Hash32, Vec<u8>>, DiskFormatError> {
    if !raw.len().is_multiple_of(STEALTH_META_ADDRESS_BYTES) {
        return Err(DiskFormatError::InvalidData(
            "stealth_directory.bin has trailing partial record bytes",
        ));
    }
    let mut map = BTreeMap::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let end =
            pos.checked_add(STEALTH_META_ADDRESS_BYTES)
                .ok_or(DiskFormatError::InvalidData(
                    "stealth_directory offset overflow",
                ))?;
        let rec = raw.get(pos..end).ok_or(DiskFormatError::InvalidData(
            "stealth_directory truncated record",
        ))?;
        if StealthMetaAddress::from_bytes(rec).is_none() {
            return Err(DiskFormatError::InvalidData(
                "stealth_directory contains invalid StealthMetaAddress record",
            ));
        }
        let id = stealth_address_id(rec);
        if !map.contains_key(&id)
            && map.len() >= MAX_STEALTH_DIRECTORY
            && let Some(evict) = map.keys().next().copied()
        {
            map.remove(&evict);
        }
        map.insert(id, rec.to_vec());
        pos = end;
    }
    Ok(map)
}

/// Crash-recovery decoder for a `stealth_directory.bin` append log, validating each
/// [`StealthMetaAddress`] record and returning `(directory_map, clean_len_multiple_of_record_size)`.
pub fn decode_stealth_directory_recover(raw: &[u8]) -> (BTreeMap<Hash32, Vec<u8>>, usize) {
    let mut map = BTreeMap::new();
    let clean_len = (raw.len() / STEALTH_META_ADDRESS_BYTES) * STEALTH_META_ADDRESS_BYTES;
    if let Some(prefix) = raw.get(..clean_len) {
        for rec in prefix.as_chunks::<STEALTH_META_ADDRESS_BYTES>().0 {
            if StealthMetaAddress::from_bytes(rec).is_some() {
                let id = stealth_address_id(rec);
                if !map.contains_key(&id)
                    && map.len() >= MAX_STEALTH_DIRECTORY
                    && let Some(evict) = map.keys().next().copied()
                {
                    map.remove(&evict);
                }
                map.insert(id, rec.to_vec());
            }
        }
    }
    (map, clean_len)
}

// ---------------------------------------------------------------------------------------------- //
// 4.6 `payment_guards.bin` (`XCRPGRD2` per-entry MAC; strict legacy `XCRPGRD1` backward-read)
// ---------------------------------------------------------------------------------------------- //

/// Filename of the validator mutual-exclusion payment/seal guard journal.
pub const PAYMENT_GUARDS_FILE: &str = "payment_guards.bin";
/// Legacy unauthenticated 8-byte header magic of `payment_guards.bin`.
pub const PAYMENT_GUARDS_MAGIC_V1: [u8; 8] = *b"XCRPGRD1";
/// Authenticated 8-byte header magic of `payment_guards.bin` (`06 HIGH-04`).
pub const PAYMENT_GUARDS_MAGIC_V2: [u8; 8] = *b"XCRPGRD2";
/// Active 8-byte header magic written by [`encode_payment_guards_journal`].
pub const PAYMENT_GUARDS_MAGIC: [u8; 8] = PAYMENT_GUARDS_MAGIC_V2;
/// Domain-separation tag authenticating every entry in `payment_guards.bin` (`06 HIGH-04`).
pub const PAYMENT_GUARDS_MAC_DOMAIN: &str = "XCR.NODE.PAYMENT_GUARDS.MAC.V1";
/// Per-entry header length in `XCRPGRD2` (`tag[1] || body_len[4] || hdr_check[4]`).
pub const PAYMENT_GUARD_V2_HEADER_LEN: usize = 9;
/// Trailing per-entry MAC length in `XCRPGRD2`.
pub const PAYMENT_GUARD_V2_MAC_LEN: usize = 32;
/// Maximum locked-payment payload accepted in one `payment_guards.bin` entry (`4 MiB`).
pub const PAYMENT_GUARDS_MAX_LOCKED_MSG_BYTES: usize = 4 * 1024 * 1024;
/// Journal entry tag: active frozen epoch (`1 || epoch[8]`).
pub const PAYMENT_GUARD_ENTRY_FROZEN_EPOCH: u8 = 1;
/// Journal entry tag: frozen account (`2 || addr[32]`).
pub const PAYMENT_GUARD_ENTRY_FROZEN_ACCOUNT: u8 = 2;
/// Journal entry tag: locked payment (`3 || len[4] || encoded_vote_request[len]`).
pub const PAYMENT_GUARD_ENTRY_LOCKED_PAYMENT: u8 = 3;
/// Journal entry tag: frozen stealth output (`4 || addr[32]`).
pub const PAYMENT_GUARD_ENTRY_FROZEN_STEALTH: u8 = 4;

/// One borrowed entry inside an `XCRPGRD2` (or legacy `XCRPGRD1`) payment-guards journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentGuardEntry<'a> {
    FrozenEpoch(EpochId),
    FrozenAccount(Address),
    LockedPayment(&'a [u8]),
    FrozenStealth(Address),
}

#[inline]
fn payment_guard_v2_hdr_check(tag: u8, body_len: u32) -> [u8; 4] {
    let h = domain_hash(
        PAYMENT_GUARDS_MAC_DOMAIN,
        &[b"HDR", &[tag], &body_len.to_le_bytes()],
    );
    [h.0[0], h.0[1], h.0[2], h.0[3]]
}

#[inline]
fn payment_guard_v2_body_mac(tag: u8, body_len: u32, body: &[u8]) -> [u8; 32] {
    domain_hash(
        PAYMENT_GUARDS_MAC_DOMAIN,
        &[b"BODY", &[tag], &body_len.to_le_bytes(), body],
    )
    .0
}

#[inline]
fn payment_guard_v2_body_len_valid(tag: u8, body_len: usize) -> bool {
    match tag {
        PAYMENT_GUARD_ENTRY_FROZEN_EPOCH => body_len == 8,
        PAYMENT_GUARD_ENTRY_FROZEN_ACCOUNT | PAYMENT_GUARD_ENTRY_FROZEN_STEALTH => body_len == 32,
        PAYMENT_GUARD_ENTRY_LOCKED_PAYMENT => body_len <= PAYMENT_GUARDS_MAX_LOCKED_MSG_BYTES,
        _ => false,
    }
}

/// Appends one authenticated `XCRPGRD2` journal entry
/// (`tag[1] || body_len[4] || hdr_check[4] || body[body_len] || mac[32]`) into `out` (`06 HIGH-04`).
pub fn encode_payment_guard_entry_into(
    entry: &PaymentGuardEntry<'_>,
    out: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    let (tag, epoch_bytes, addr_bytes, slice): (u8, [u8; 8], [u8; 32], &[u8]) = match entry {
        PaymentGuardEntry::FrozenEpoch(epoch) => (
            PAYMENT_GUARD_ENTRY_FROZEN_EPOCH,
            epoch.0.to_le_bytes(),
            [0u8; 32],
            &[],
        ),
        PaymentGuardEntry::FrozenAccount(account) => (
            PAYMENT_GUARD_ENTRY_FROZEN_ACCOUNT,
            [0u8; 8],
            *account.as_bytes(),
            &[],
        ),
        PaymentGuardEntry::FrozenStealth(output) => (
            PAYMENT_GUARD_ENTRY_FROZEN_STEALTH,
            [0u8; 8],
            *output.as_bytes(),
            &[],
        ),
        PaymentGuardEntry::LockedPayment(encoded_msg) => {
            if encoded_msg.len() > PAYMENT_GUARDS_MAX_LOCKED_MSG_BYTES {
                return Err(DiskFormatError::InvalidInput(
                    "locked payment entry exceeds PAYMENT_GUARDS_MAX_LOCKED_MSG_BYTES",
                ));
            }
            (
                PAYMENT_GUARD_ENTRY_LOCKED_PAYMENT,
                [0u8; 8],
                [0u8; 32],
                encoded_msg,
            )
        }
    };
    let body: &[u8] = match tag {
        PAYMENT_GUARD_ENTRY_FROZEN_EPOCH => &epoch_bytes,
        PAYMENT_GUARD_ENTRY_FROZEN_ACCOUNT | PAYMENT_GUARD_ENTRY_FROZEN_STEALTH => &addr_bytes,
        _ => slice,
    };
    let body_len = to_u32(body.len(), "payment guard entry exceeds u32")?;
    let hdr_check = payment_guard_v2_hdr_check(tag, body_len);
    let mac = payment_guard_v2_body_mac(tag, body_len, body);
    out.reserve(PAYMENT_GUARD_V2_HEADER_LEN + body.len() + PAYMENT_GUARD_V2_MAC_LEN);
    out.push(tag);
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(&hdr_check);
    out.extend_from_slice(body);
    out.extend_from_slice(&mac);
    Ok(())
}

/// Encodes a complete authenticated `XCRPGRD2` payment-guards journal snapshot (`06 HIGH-04`).
pub fn encode_payment_guards_journal<'a>(
    frozen_epoch: EpochId,
    frozen_accounts: &BTreeSet<Address>,
    frozen_stealth: &BTreeSet<Address>,
    locked_payment_messages: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Vec<u8>, DiskFormatError> {
    let mut out = PAYMENT_GUARDS_MAGIC_V2.to_vec();
    encode_payment_guard_entry_into(&PaymentGuardEntry::FrozenEpoch(frozen_epoch), &mut out)?;
    for &account in frozen_accounts {
        encode_payment_guard_entry_into(&PaymentGuardEntry::FrozenAccount(account), &mut out)?;
    }
    for &output in frozen_stealth {
        encode_payment_guard_entry_into(&PaymentGuardEntry::FrozenStealth(output), &mut out)?;
    }
    for msg in locked_payment_messages {
        encode_payment_guard_entry_into(&PaymentGuardEntry::LockedPayment(msg), &mut out)?;
    }
    Ok(out)
}

/// Decodes one legacy `XCRPGRD1` journal entry from `*rest`, advancing `*rest` only on success.
fn decode_payment_guard_entry_v1<'a>(
    rest: &mut &'a [u8],
) -> Result<PaymentGuardEntry<'a>, DiskFormatError> {
    fn take<'a>(slice: &mut &'a [u8], n: usize) -> Result<&'a [u8], DiskFormatError> {
        let Some((head, tail)) = slice.split_at_checked(n) else {
            return Err(DiskFormatError::InvalidData(
                "truncated legacy XCRPGRD1 payment guard entry",
            ));
        };
        *slice = tail;
        Ok(head)
    }
    let mut cur = *rest;
    let tag = take(&mut cur, 1)?[0];
    let entry = match tag {
        PAYMENT_GUARD_ENTRY_FROZEN_EPOCH => {
            PaymentGuardEntry::FrozenEpoch(EpochId(u64::from_le_bytes(
                take(&mut cur, 8)?
                    .try_into()
                    .map_err(|_| DiskFormatError::InvalidData("invalid frozen epoch"))?,
            )))
        }
        PAYMENT_GUARD_ENTRY_FROZEN_ACCOUNT => {
            PaymentGuardEntry::FrozenAccount(Address::from_bytes(
                take(&mut cur, 32)?
                    .try_into()
                    .map_err(|_| DiskFormatError::InvalidData("invalid frozen account address"))?,
            ))
        }
        PAYMENT_GUARD_ENTRY_FROZEN_STEALTH => {
            PaymentGuardEntry::FrozenStealth(Address::from_bytes(
                take(&mut cur, 32)?
                    .try_into()
                    .map_err(|_| DiskFormatError::InvalidData("invalid frozen stealth address"))?,
            ))
        }
        PAYMENT_GUARD_ENTRY_LOCKED_PAYMENT => {
            let len = u32::from_le_bytes(
                take(&mut cur, 4)?
                    .try_into()
                    .map_err(|_| DiskFormatError::InvalidData("invalid locked payment len"))?,
            ) as usize;
            if len > PAYMENT_GUARDS_MAX_LOCKED_MSG_BYTES {
                return Err(DiskFormatError::InvalidData(
                    "legacy XCRPGRD1 locked payment exceeds maximum size",
                ));
            }
            PaymentGuardEntry::LockedPayment(take(&mut cur, len)?)
        }
        _ => {
            return Err(DiskFormatError::InvalidData(
                "unknown payment guard entry tag",
            ));
        }
    };
    *rest = cur;
    Ok(entry)
}

enum DecodeGuardV2Step<'a> {
    Entry(PaymentGuardEntry<'a>),
    TornTail,
}

/// Decodes and MAC-verifies one `XCRPGRD2` journal entry from `*rest`.
///
/// Returns `Ok(DecodeGuardV2Step::TornTail)` ONLY when the trailing bytes at EOF are shorter than
/// the entry frame AND every present header byte passes tag/length/`hdr_check` validation (i.e. a
/// crash mid-append of an unsent vote). Any MAC mismatch, unknown tag, invalid length, or header
/// check failure returns `Err(DiskFormatError::InvalidData(...))`.
fn decode_payment_guard_entry_v2<'a>(
    rest: &mut &'a [u8],
) -> Result<DecodeGuardV2Step<'a>, DiskFormatError> {
    let cur = *rest;
    if cur.is_empty() {
        return Err(DiskFormatError::InvalidData("empty payment guard slice"));
    }
    let tag = cur[0];
    if !matches!(
        tag,
        PAYMENT_GUARD_ENTRY_FROZEN_EPOCH
            | PAYMENT_GUARD_ENTRY_FROZEN_ACCOUNT
            | PAYMENT_GUARD_ENTRY_LOCKED_PAYMENT
            | PAYMENT_GUARD_ENTRY_FROZEN_STEALTH
    ) {
        return Err(DiskFormatError::InvalidData(
            "unknown XCRPGRD2 payment guard entry tag",
        ));
    }
    if cur.len() < PAYMENT_GUARD_V2_HEADER_LEN {
        // Genuine partial-header tear at EOF (<= 8 bytes left after a valid tag).
        if cur.len() >= 5 {
            let body_len = u32::from_le_bytes([cur[1], cur[2], cur[3], cur[4]]);
            if !payment_guard_v2_body_len_valid(tag, body_len as usize) {
                return Err(DiskFormatError::InvalidData(
                    "invalid XCRPGRD2 payment guard body length",
                ));
            }
            let expected_hdr = payment_guard_v2_hdr_check(tag, body_len);
            let partial_hdr_len = cur.len() - 5;
            if cur[5..] != expected_hdr[..partial_hdr_len] {
                return Err(DiskFormatError::InvalidData(
                    "corrupted XCRPGRD2 payment guard header checksum",
                ));
            }
        }
        return Ok(DecodeGuardV2Step::TornTail);
    }
    let body_len_u32 = u32::from_le_bytes([cur[1], cur[2], cur[3], cur[4]]);
    let body_len = body_len_u32 as usize;
    if !payment_guard_v2_body_len_valid(tag, body_len) {
        return Err(DiskFormatError::InvalidData(
            "invalid XCRPGRD2 payment guard body length",
        ));
    }
    let expected_hdr = payment_guard_v2_hdr_check(tag, body_len_u32);
    if cur[5..9] != expected_hdr {
        return Err(DiskFormatError::InvalidData(
            "corrupted XCRPGRD2 payment guard header checksum",
        ));
    }
    let Some(body_end) = PAYMENT_GUARD_V2_HEADER_LEN.checked_add(body_len) else {
        return Err(DiskFormatError::InvalidData(
            "payment guard length overflow",
        ));
    };
    let Some(entry_end) = body_end.checked_add(PAYMENT_GUARD_V2_MAC_LEN) else {
        return Err(DiskFormatError::InvalidData(
            "payment guard length overflow",
        ));
    };
    if entry_end > cur.len() {
        // Valid header checksum & tag, cut short before EOF -> unsent torn append.
        return Ok(DecodeGuardV2Step::TornTail);
    }
    let body = &cur[PAYMENT_GUARD_V2_HEADER_LEN..body_end];
    let mac = &cur[body_end..entry_end];
    let expected_mac = payment_guard_v2_body_mac(tag, body_len_u32, body);
    if mac != expected_mac {
        return Err(DiskFormatError::InvalidData(
            "XCRPGRD2 payment guard entry MAC mismatch",
        ));
    }
    let entry = match tag {
        PAYMENT_GUARD_ENTRY_FROZEN_EPOCH => {
            PaymentGuardEntry::FrozenEpoch(EpochId(u64::from_le_bytes(
                body.try_into()
                    .map_err(|_| DiskFormatError::InvalidData("invalid XCRPGRD2 frozen epoch"))?,
            )))
        }
        PAYMENT_GUARD_ENTRY_FROZEN_ACCOUNT => {
            PaymentGuardEntry::FrozenAccount(Address::from_bytes(
                body.try_into()
                    .map_err(|_| DiskFormatError::InvalidData("invalid XCRPGRD2 frozen account"))?,
            ))
        }
        PAYMENT_GUARD_ENTRY_FROZEN_STEALTH => {
            PaymentGuardEntry::FrozenStealth(Address::from_bytes(
                body.try_into()
                    .map_err(|_| DiskFormatError::InvalidData("invalid XCRPGRD2 frozen stealth"))?,
            ))
        }
        PAYMENT_GUARD_ENTRY_LOCKED_PAYMENT => PaymentGuardEntry::LockedPayment(body),
        _ => unreachable!("tag was already validated"),
    };
    *rest = &cur[entry_end..];
    Ok(DecodeGuardV2Step::Entry(entry))
}

/// Decodes one authenticated `XCRPGRD2` journal entry from `*rest`, advancing `*rest` only on
/// success. Returns `None` on EOF, unknown tag, bad header check, bad MAC, or torn entry.
pub fn decode_payment_guard_entry<'a>(rest: &mut &'a [u8]) -> Option<PaymentGuardEntry<'a>> {
    match decode_payment_guard_entry_v2(rest).ok()? {
        DecodeGuardV2Step::Entry(e) => Some(e),
        DecodeGuardV2Step::TornTail => None,
    }
}

/// Strictly decodes and authenticates an `XCRPGRD2` (or clean legacy `XCRPGRD1`) payment-guards
/// journal (`06 HIGH-04`).
///
/// Fails closed with `Err(DiskFormatError::InvalidData(_))` on ANY MAC mismatch, header check
/// mismatch, unknown tag, or truncated entry â€” NEVER silently dropping trailing locks.
pub fn decode_payment_guards_journal_strict(
    bytes: &[u8],
) -> Result<Vec<PaymentGuardEntry<'_>>, DiskFormatError> {
    if let Some(mut rest) = bytes.strip_prefix(&PAYMENT_GUARDS_MAGIC_V2) {
        let mut entries = Vec::new();
        while !rest.is_empty() {
            match decode_payment_guard_entry_v2(&mut rest)? {
                DecodeGuardV2Step::Entry(entry) => entries.push(entry),
                DecodeGuardV2Step::TornTail => {
                    return Err(DiskFormatError::InvalidData(
                        "truncated trailing XCRPGRD2 payment guard entry",
                    ));
                }
            }
        }
        return Ok(entries);
    }
    if let Some(mut rest) = bytes.strip_prefix(&PAYMENT_GUARDS_MAGIC_V1) {
        let mut entries = Vec::new();
        while !rest.is_empty() {
            let entry = decode_payment_guard_entry_v1(&mut rest)?;
            entries.push(entry);
        }
        return Ok(entries);
    }
    Err(DiskFormatError::InvalidData(
        "invalid payment_guards.bin header magic",
    ))
}

/// Decodes a payment-guards journal (`XCRPGRD2` or clean legacy `XCRPGRD1`), failing closed
/// (`None`) on any invalid magic, MAC mismatch, header corruption, unknown tag, or legacy
/// truncation (`06 HIGH-04`).
///
/// For `XCRPGRD2`, an incomplete trailing append at EOF whose header checksum verifies cleanly
/// (an unsent vote cut short by a crash before `fsync`) stops cleanly before that torn tail
/// entry, while any bit-flip anywhere in the journal returns `None`.
pub fn decode_payment_guards_journal(bytes: &[u8]) -> Option<Vec<PaymentGuardEntry<'_>>> {
    if let Some(mut rest) = bytes.strip_prefix(&PAYMENT_GUARDS_MAGIC_V2) {
        let mut entries = Vec::new();
        while !rest.is_empty() {
            match decode_payment_guard_entry_v2(&mut rest).ok()? {
                DecodeGuardV2Step::Entry(entry) => entries.push(entry),
                DecodeGuardV2Step::TornTail => break,
            }
        }
        return Some(entries);
    }
    // Legacy `XCRPGRD1` has no per-entry MAC, so fail closed on any truncated or corrupt tag.
    decode_payment_guards_journal_strict(bytes).ok()
}

// ---------------------------------------------------------------------------------------------- //
// 4.7 `pool_spend_votes.bin` (`XCRPSV01`)
// ---------------------------------------------------------------------------------------------- //

/// Filename of the validator shielded-pool anti-equivocation vote log.
pub const POOL_SPEND_VOTES_FILE: &str = "pool_spend_votes.bin";
/// 8-byte header magic of `pool_spend_votes.bin`.
pub const POOL_SPEND_VOTES_MAGIC: [u8; 8] = *b"XCRPSV01";
/// Domain-separation tag authenticating `pool_spend_votes.bin`.
pub const POOL_SPEND_VOTES_DOMAIN: &str = "XCR.NODE.POOL_SPEND_VOTES.V1";

/// Decoded contents of `pool_spend_votes.bin`: `(votes_epoch, seal_began, my_votes)`.
pub type RecordedPoolSpendVotes = (EpochId, bool, BTreeMap<Hash32, Vec<Hash32>>);

/// Encodes `pool_spend_votes.bin` (`XCRPSV01` + epoch + seal_began + votes + 32-byte domain MAC),
/// failing closed if any vote entry carries more than `u8::MAX` nullifiers (`06 LOW-01`).
pub fn encode_pool_spend_votes_checked(
    epoch: EpochId,
    began: bool,
    votes: &BTreeMap<Hash32, Vec<Hash32>>,
) -> Result<Vec<u8>, DiskFormatError> {
    let count = to_u32(votes.len(), "pool spend vote count exceeds u32")?;
    let mut out = POOL_SPEND_VOTES_MAGIC.to_vec();
    out.extend_from_slice(&epoch.0.to_le_bytes());
    out.push(u8::from(began));
    out.extend_from_slice(&count.to_le_bytes());
    for (id, nullifiers) in votes {
        let n = u8::try_from(nullifiers.len()).map_err(|_| {
            DiskFormatError::InvalidInput("pool spend vote nullifier count exceeds u8::MAX")
        })?;
        out.extend_from_slice(id.as_bytes());
        out.push(n);
        for nf in nullifiers {
            out.extend_from_slice(nf.as_bytes());
        }
    }
    let check = domain_hash(POOL_SPEND_VOTES_DOMAIN, &[&out]);
    out.extend_from_slice(check.as_bytes());
    Ok(out)
}

/// Encodes `pool_spend_votes.bin` (`XCRPSV01` + epoch + seal_began + votes + 32-byte domain MAC).
pub fn encode_pool_spend_votes(
    epoch: EpochId,
    began: bool,
    votes: &BTreeMap<Hash32, Vec<Hash32>>,
) -> Vec<u8> {
    if let Ok(encoded) = encode_pool_spend_votes_checked(epoch, began, votes) {
        return encoded;
    }
    let mut out = POOL_SPEND_VOTES_MAGIC.to_vec();
    out.extend_from_slice(&epoch.0.to_le_bytes());
    out.push(u8::from(began));
    out.extend_from_slice(&(u32::try_from(votes.len()).unwrap_or(u32::MAX)).to_le_bytes());
    for (id, nullifiers) in votes.iter().take(u32::MAX as usize) {
        let n = nullifiers.len().min(u8::MAX as usize);
        out.extend_from_slice(id.as_bytes());
        out.push(n as u8);
        for nf in nullifiers.iter().take(n) {
            out.extend_from_slice(nf.as_bytes());
        }
    }
    let check = domain_hash(POOL_SPEND_VOTES_DOMAIN, &[&out]);
    out.extend_from_slice(check.as_bytes());
    out
}

/// Verifies the trailing MAC and decodes `pool_spend_votes.bin` (`XCRPSV01`).
pub fn decode_pool_spend_votes(bytes: &[u8]) -> Option<RecordedPoolSpendVotes> {
    let (body, check) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
    if domain_hash(POOL_SPEND_VOTES_DOMAIN, &[body]).as_bytes() != check {
        return None;
    }
    let rest = body.strip_prefix(&POOL_SPEND_VOTES_MAGIC)?;
    let take32 = |b: &[u8], at: usize| -> Option<Hash32> {
        Some(Hash32::from_bytes(
            b.get(at..at.checked_add(32)?)?.try_into().ok()?,
        ))
    };
    let epoch = EpochId(u64::from_le_bytes(rest.get(0..8)?.try_into().ok()?));
    let began = *rest.get(8)? != 0;
    let count = u32::from_le_bytes(rest.get(9..13)?.try_into().ok()?) as usize;
    let mut at = 13usize;
    let mut votes = BTreeMap::new();
    for _ in 0..count {
        let id = take32(rest, at)?;
        let n = *rest.get(at.checked_add(32)?)? as usize;
        at = at.checked_add(33)?;
        let mut nullifiers = Vec::with_capacity(n);
        for _ in 0..n {
            nullifiers.push(take32(rest, at)?);
            at = at.checked_add(32)?;
        }
        votes.insert(id, nullifiers);
    }
    (at == rest.len()).then_some((epoch, began, votes))
}

// ---------------------------------------------------------------------------------------------- //
// 4.8 & 4.9 SideLog Framing (`XCRCMT01` `certified_commits.bin` & `XCRRCP01` `contract_receipts.bin`)
// ---------------------------------------------------------------------------------------------- //

/// Longest record body accepted by `SideLog`-backed persistence files.
pub const SIDE_LOG_MAX_RECORD_BYTES: usize = 1024 * 1024;

/// Filename holding persisted certified fast-path payment commits.
pub const COMMITS_FILE: &str = "certified_commits.bin";
/// 8-byte header magic of `certified_commits.bin`.
pub const COMMITS_MAGIC: [u8; 8] = *b"XCRCMT01";
/// Domain-separation tag authenticating records in `certified_commits.bin`.
pub const COMMITS_DOMAIN: &str = "XCR.NODE.CERTIFIED_COMMITS.V1";
/// SideLog body tag for keeping a certified commit (`1 || encoded_finality_commit`).
pub const COMMIT_KEEP: u8 = 1;
/// SideLog body tag for dropping a certified commit (`0 || tx_id[32]`).
pub const COMMIT_DROP: u8 = 0;

/// Filename holding persisted contract-operation receipts.
pub const RECEIPTS_FILE: &str = "contract_receipts.bin";
/// 8-byte header magic of `contract_receipts.bin`.
pub const RECEIPTS_MAGIC: [u8; 8] = *b"XCRRCP01";
/// Domain-separation tag authenticating records in `contract_receipts.bin`.
pub const RECEIPTS_DOMAIN: &str = "XCR.NODE.CONTRACT_RECEIPTS.V1";
/// SideLog body tag for keeping a receipt (`1 || op_id[32] || encoded_response`).
pub const RECEIPT_KEEP: u8 = 1;
/// SideLog body tag for dropping a receipt (`0 || op_id[32]`).
pub const RECEIPT_DROP: u8 = 0;

/// Computes the 16-byte truncated domain-hash authenticator for one `SideLog` record body.
pub fn side_log_checksum_16(domain: &str, body: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&domain_hash(domain, &[body]).as_bytes()[..16]);
    out
}

/// Appends one `SideLog` framed record (`len[4] || body || check[16]`) to `out`.
pub fn encode_side_log_frame_into(
    domain: &str,
    body: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    if body.len() > SIDE_LOG_MAX_RECORD_BYTES {
        return Err(DiskFormatError::InvalidInput(
            "SideLog record exceeds SIDE_LOG_MAX_RECORD_BYTES",
        ));
    }
    out.reserve(4 + body.len() + 16);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&side_log_checksum_16(domain, body));
    Ok(())
}

/// Encodes a complete `SideLog` file (`magic[8] || framed_records...`), skipping any record larger
/// than [`SIDE_LOG_MAX_RECORD_BYTES`].
pub fn encode_side_log_file<'a>(
    magic: [u8; 8],
    domain: &str,
    bodies: impl IntoIterator<Item = &'a [u8]>,
) -> Vec<u8> {
    let mut out = magic.to_vec();
    for body in bodies
        .into_iter()
        .filter(|b| b.len() <= SIDE_LOG_MAX_RECORD_BYTES)
    {
        let _ = encode_side_log_frame_into(domain, body, &mut out);
    }
    out
}

/// Decodes all intact framed records from a `SideLog` byte buffer (`XCRCMT01` or `XCRRCP01`),
/// stopping at EOF or the first torn/corrupt record.
///
/// Returns `(bodies, clean_byte_len)`. When the magic header does not match, returns `(empty, 0)`.
pub fn decode_side_log_bytes<'a>(
    bytes: &'a [u8],
    magic: [u8; 8],
    domain: &str,
) -> (Vec<&'a [u8]>, usize) {
    let mut bodies = Vec::new();
    let mut kept = 0usize;
    if bytes.get(..magic.len()) == Some(&magic[..]) {
        let mut pos = magic.len();
        kept = pos;
        while let Some(len) = pos
            .checked_add(4)
            .and_then(|end| bytes.get(pos..end))
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
            .filter(|len| *len <= SIDE_LOG_MAX_RECORD_BYTES)
        {
            let Some(body_start) = pos.checked_add(4) else {
                break;
            };
            let Some(body_end) = body_start.checked_add(len) else {
                break;
            };
            let Some(check_end) = body_end.checked_add(16) else {
                break;
            };
            let (Some(body), Some(check)) = (
                bytes.get(body_start..body_end),
                bytes.get(body_end..check_end),
            ) else {
                break;
            };
            if check != side_log_checksum_16(domain, body) {
                break;
            }
            bodies.push(body);
            pos = check_end;
            kept = pos;
        }
    }
    (bodies, kept)
}

/// Encodes a `certified_commits.bin` `COMMIT_KEEP` body (`1 || encoded_finality_commit`).
pub fn encode_commit_keep_body(finality_commit_bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + finality_commit_bytes.len());
    body.push(COMMIT_KEEP);
    body.extend_from_slice(finality_commit_bytes);
    body
}

/// Encodes a `certified_commits.bin` `COMMIT_DROP` body (`0 || tx_id[32]`).
pub fn encode_commit_drop_body(tx_id: &Hash32) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = COMMIT_DROP;
    out[1..].copy_from_slice(tx_id.as_bytes());
    out
}

/// Encodes a `contract_receipts.bin` `RECEIPT_KEEP` body (`1 || op_id[32] || encoded_response`).
pub fn encode_receipt_keep_body(op_id: &Hash32, response_bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(33 + response_bytes.len());
    body.push(RECEIPT_KEEP);
    body.extend_from_slice(op_id.as_bytes());
    body.extend_from_slice(response_bytes);
    body
}

/// Encodes a `contract_receipts.bin` `RECEIPT_DROP` body (`0 || op_id[32]`).
pub fn encode_receipt_drop_body(op_id: &Hash32) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = RECEIPT_DROP;
    out[1..].copy_from_slice(op_id.as_bytes());
    out
}

// ---------------------------------------------------------------------------------------------- //
// 4.10 `dtn_bridge_nullifiers.bin` (`XBN2` MAC-authenticated; strict legacy `XBN1` backward-read)
// ---------------------------------------------------------------------------------------------- //

/// Filename of the crash-safe DTN locality-bridge nullifier log.
pub const DTN_BRIDGE_NULLIFIERS_FILE: &str = "dtn_bridge_nullifiers.bin";
/// Legacy unauthenticated 4-byte header magic of `dtn_bridge_nullifiers.bin`.
pub const BRIDGE_NULLIFIER_STORE_MAGIC_V1: [u8; 4] = *b"XBN1";
/// Authenticated 4-byte header magic of `dtn_bridge_nullifiers.bin` (`06 HIGH-04`).
pub const BRIDGE_NULLIFIER_STORE_MAGIC_V2: [u8; 4] = *b"XBN2";
/// Active 4-byte header magic written by [`encode_bridge_nullifiers`].
pub const BRIDGE_NULLIFIER_STORE_MAGIC: [u8; 4] = BRIDGE_NULLIFIER_STORE_MAGIC_V2;
/// Domain-separation tag authenticating `dtn_bridge_nullifiers.bin` (`06 HIGH-04`).
pub const BRIDGE_NULLIFIER_MAC_DOMAIN: &str = "XCR.NODE.DTN_BRIDGE_NULLIFIERS.MAC.V1";
/// Fixed record byte length (`32B nullifier || 1B kind`).
pub const BRIDGE_NULLIFIER_RECORD_LEN: usize = 33;
/// Nullifier kind byte: submitted outbound.
pub const BRIDGE_NULLIFIER_KIND_SUBMITTED: u8 = 1;
/// Nullifier kind byte: delivered inbound.
pub const BRIDGE_NULLIFIER_KIND_DELIVERED: u8 = 2;
/// Maximum nullifiers retained in `dtn_bridge_nullifiers.bin`.
pub const MAX_BRIDGE_NULLIFIERS: usize = 16_384;

/// Encodes the DTN locality-bridge nullifier map in authenticated `XBN2` format
/// (`b"XBN2" || count[4] || [hash32 || kind]* || mac[32]`, `06 HIGH-04`).
pub fn encode_bridge_nullifiers(map: &BTreeMap<Hash32, u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + map.len() * BRIDGE_NULLIFIER_RECORD_LEN + 32);
    out.extend_from_slice(&BRIDGE_NULLIFIER_STORE_MAGIC_V2);
    out.extend_from_slice(&(map.len() as u32).to_le_bytes());
    for (hash, &kind) in map {
        out.extend_from_slice(hash.as_bytes());
        out.push(kind);
    }
    let mac = domain_hash(BRIDGE_NULLIFIER_MAC_DOMAIN, &[&out]);
    out.extend_from_slice(mac.as_bytes());
    out
}

/// Strictly decodes and MAC-verifies a `dtn_bridge_nullifiers.bin` (`XBN2` or clean legacy `XBN1`)
/// buffer (`06 HIGH-04`), failing closed on any MAC mismatch, bad magic, out-of-range count,
/// length mismatch, or unknown `kind` byte.
pub fn decode_bridge_nullifiers_strict(
    raw: &[u8],
) -> Result<BTreeMap<Hash32, u8>, DiskFormatError> {
    let body = if raw.starts_with(&BRIDGE_NULLIFIER_STORE_MAGIC_V2) {
        let Some(body_len) = raw.len().checked_sub(32) else {
            return Err(DiskFormatError::InvalidData(
                "dtn_bridge_nullifiers.bin XBN2 truncated",
            ));
        };
        let (body, mac) = raw.split_at(body_len);
        if domain_hash(BRIDGE_NULLIFIER_MAC_DOMAIN, &[body]).as_bytes() != mac {
            return Err(DiskFormatError::InvalidData(
                "dtn_bridge_nullifiers.bin MAC mismatch",
            ));
        }
        body
    } else if raw.starts_with(&BRIDGE_NULLIFIER_STORE_MAGIC_V1) {
        raw
    } else {
        return Err(DiskFormatError::InvalidData(
            "invalid dtn_bridge_nullifiers.bin header magic",
        ));
    };
    if body.len() < 8 {
        return Err(DiskFormatError::InvalidData(
            "dtn_bridge_nullifiers.bin header truncated",
        ));
    }
    let count = u32::from_le_bytes([body[4], body[5], body[6], body[7]]) as usize;
    let Some(expected_len) = count
        .checked_mul(BRIDGE_NULLIFIER_RECORD_LEN)
        .and_then(|n| n.checked_add(8))
    else {
        return Err(DiskFormatError::InvalidData(
            "dtn_bridge_nullifiers.bin length overflow",
        ));
    };
    if count > MAX_BRIDGE_NULLIFIERS || body.len() != expected_len {
        return Err(DiskFormatError::InvalidData(
            "dtn_bridge_nullifiers.bin count or length mismatch",
        ));
    }
    let mut map = BTreeMap::new();
    let mut pos = 8usize;
    for _ in 0..count {
        let next_pos =
            pos.checked_add(BRIDGE_NULLIFIER_RECORD_LEN)
                .ok_or(DiskFormatError::InvalidData(
                    "dtn_bridge_nullifiers.bin offset overflow",
                ))?;
        let rec = body.get(pos..next_pos).ok_or(DiskFormatError::InvalidData(
            "dtn_bridge_nullifiers.bin truncated record",
        ))?;
        let bytes: [u8; 32] = rec[0..32]
            .try_into()
            .map_err(|_| DiskFormatError::InvalidData("invalid bridge nullifier hash"))?;
        let kind = rec[32];
        if kind != BRIDGE_NULLIFIER_KIND_SUBMITTED && kind != BRIDGE_NULLIFIER_KIND_DELIVERED {
            return Err(DiskFormatError::InvalidData(
                "invalid bridge nullifier kind byte",
            ));
        }
        map.insert(Hash32::from_bytes(bytes), kind);
        pos = next_pos;
    }
    Ok(map)
}

/// Magic header for epoch-timestamped rolling/prunable DTN bridge nullifiers (`H-30`).
pub const BRIDGE_NULLIFIER_STORE_MAGIC_V3: [u8; 4] = *b"XBN3";
/// Fixed V3 record byte length (`32B nullifier || 1B kind || 8B recorded_epoch`).
pub const BRIDGE_NULLIFIER_RECORD_LEN_V3: usize = 41;
/// Default retention window (`30 days = 43,200` 1-minute epochs) before old DTN bridge nullifiers
/// become eligible for rolling eviction so a node never hard-bricks after 16,384 commits (`H-30`).
pub const BRIDGE_NULLIFIER_RETENTION_EPOCHS: u64 = 43_200;

/// Encodes the epoch-timestamped DTN locality-bridge nullifier map in authenticated `XBN3` format
/// (`b"XBN3" || count[4] || [hash32 || kind || recorded_epoch_u64]* || mac[32]`, `H-30`).
pub fn encode_bridge_nullifiers_v3(map: &BTreeMap<Hash32, (u8, u64)>) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + map.len() * BRIDGE_NULLIFIER_RECORD_LEN_V3 + 32);
    out.extend_from_slice(&BRIDGE_NULLIFIER_STORE_MAGIC_V3);
    out.extend_from_slice(&(map.len() as u32).to_le_bytes());
    for (hash, &(kind, recorded_epoch)) in map {
        out.extend_from_slice(hash.as_bytes());
        out.push(kind);
        out.extend_from_slice(&recorded_epoch.to_le_bytes());
    }
    let mac = domain_hash(BRIDGE_NULLIFIER_MAC_DOMAIN, &[&out]);
    out.extend_from_slice(mac.as_bytes());
    out
}

/// Strictly decodes and MAC-verifies a `dtn_bridge_nullifiers.bin` buffer in `XBN3` (or upgrades
/// clean legacy `XBN2`/`XBN1` records with `recorded_epoch = 0`, `H-30`), failing closed on any
/// MAC mismatch, bad magic, count overflow, length mismatch, or unknown `kind` byte.
pub fn decode_bridge_nullifiers_v3_strict(
    raw: &[u8],
) -> Result<BTreeMap<Hash32, (u8, u64)>, DiskFormatError> {
    if !raw.starts_with(&BRIDGE_NULLIFIER_STORE_MAGIC_V3) {
        let legacy = decode_bridge_nullifiers_strict(raw)?;
        return Ok(legacy.into_iter().map(|(h, k)| (h, (k, 0u64))).collect());
    }
    let Some(body_len) = raw.len().checked_sub(32) else {
        return Err(DiskFormatError::InvalidData(
            "dtn_bridge_nullifiers.bin XBN3 truncated",
        ));
    };
    let (body, mac) = raw.split_at(body_len);
    if domain_hash(BRIDGE_NULLIFIER_MAC_DOMAIN, &[body]).as_bytes() != mac {
        return Err(DiskFormatError::InvalidData(
            "dtn_bridge_nullifiers.bin XBN3 MAC mismatch",
        ));
    }
    if body.len() < 8 {
        return Err(DiskFormatError::InvalidData(
            "dtn_bridge_nullifiers.bin XBN3 header truncated",
        ));
    }
    let count = u32::from_le_bytes([body[4], body[5], body[6], body[7]]) as usize;
    let Some(expected_len) = count
        .checked_mul(BRIDGE_NULLIFIER_RECORD_LEN_V3)
        .and_then(|n| n.checked_add(8))
    else {
        return Err(DiskFormatError::InvalidData(
            "dtn_bridge_nullifiers.bin XBN3 length overflow",
        ));
    };
    if count > MAX_BRIDGE_NULLIFIERS || body.len() != expected_len {
        return Err(DiskFormatError::InvalidData(
            "dtn_bridge_nullifiers.bin XBN3 count or length mismatch",
        ));
    }
    let mut map = BTreeMap::new();
    let mut pos = 8usize;
    for _ in 0..count {
        let next_pos =
            pos.checked_add(BRIDGE_NULLIFIER_RECORD_LEN_V3)
                .ok_or(DiskFormatError::InvalidData(
                    "dtn_bridge_nullifiers.bin XBN3 offset overflow",
                ))?;
        let rec = body.get(pos..next_pos).ok_or(DiskFormatError::InvalidData(
            "dtn_bridge_nullifiers.bin XBN3 truncated record",
        ))?;
        let bytes: [u8; 32] = rec[0..32]
            .try_into()
            .map_err(|_| DiskFormatError::InvalidData("invalid bridge nullifier hash"))?;
        let kind = rec[32];
        if kind != BRIDGE_NULLIFIER_KIND_SUBMITTED && kind != BRIDGE_NULLIFIER_KIND_DELIVERED {
            return Err(DiskFormatError::InvalidData(
                "invalid bridge nullifier kind byte",
            ));
        }
        let recorded_epoch = u64::from_le_bytes(
            rec[33..41]
                .try_into()
                .map_err(|_| DiskFormatError::InvalidData("invalid bridge nullifier epoch"))?,
        );
        map.insert(Hash32::from_bytes(bytes), (kind, recorded_epoch));
        pos = next_pos;
    }
    Ok(map)
}

/// Inserts a DTN bridge nullifier at `current_epoch`, first pruning entries older than
/// `current_epoch.saturating_sub(retention_epochs)` and, if still at `MAX_BRIDGE_NULLIFIERS`,
/// deterministically evicting the oldest `(recorded_epoch, hash)` entry so long-lived nodes never
/// permanently brick DTN commits (`H-30`).
pub fn prune_and_insert_bridge_nullifier(
    map: &mut BTreeMap<Hash32, (u8, u64)>,
    hash: Hash32,
    kind: u8,
    current_epoch: u64,
    retention_epochs: u64,
) {
    let cutoff = current_epoch.saturating_sub(retention_epochs);
    if cutoff > 0 {
        map.retain(|_, &mut (_, ep)| ep >= cutoff);
    }
    while !map.contains_key(&hash) && map.len() >= MAX_BRIDGE_NULLIFIERS {
        let Some((&oldest_hash, _)) = map.iter().min_by_key(|(h, v)| (v.1, **h)) else {
            break;
        };
        map.remove(&oldest_hash);
    }
    map.insert(hash, (kind, current_epoch));
}

/// Decodes a `dtn_bridge_nullifiers.bin` (`XBN2` or clean legacy `XBN1`) buffer, returning `None`
/// on any MAC mismatch, bad magic, out-of-range count, length mismatch, or unknown `kind` byte.
pub fn decode_bridge_nullifiers(raw: &[u8]) -> Option<BTreeMap<Hash32, u8>> {
    decode_bridge_nullifiers_strict(raw).ok()
}

// ---------------------------------------------------------------------------------------------- //
// 4.11 Node Identity & Reward Policy (`XCRNKEY1`, `XCRSEED1`, `pay_to.pub`, `XCRPOL01`)
// ---------------------------------------------------------------------------------------------- //

/// Filename holding the node's peer/validator identity seed.
pub const NODE_IDENTITY_FILE: &str = "node_identity.bin";
/// 8-byte header magic of `node_identity.bin`.
pub const NODE_KEY_MAGIC: [u8; 8] = *b"XCRNKEY1";
/// Fixed 40-byte length of `node_identity.bin` (`magic[8] || seed[32]`).
pub const NODE_KEY_FILE_LEN: usize = 40;

/// Filename holding the node's own wallet master seed.
pub const NODE_WALLET_FILE: &str = "node.wallet";
/// 8-byte header magic of plain `node.wallet` (`XCRSEED1`).
pub const WALLET_FILE_MAGIC: [u8; 8] = *b"XCRSEED1";
/// Fixed 40-byte length of `XCRSEED1` wallet seed files (`magic[8] || seed[32]`).
pub const WALLET_FILE_LEN: usize = 40;

/// Canonical owner-authenticated reward routing policy (`XCRPOL01` / `XCR_REWARD_POLICY_V1`)
/// and `pay_to.pub` codecs re-exported from [`xcr_contracts::reward_policy`] (`P0-6`).
pub use xcr_contracts::reward_policy::{
    MAX_REWARD_POLICY_SIG_BYTES, MAX_REWARD_POLICY_TARGETS, MAX_REWARD_POLICY_TEXT_BYTES,
    MAX_SMOOTH_SCHEDULE_TOTAL_WEIGHT, PAY_TO_FILE, PAY_TO_POLICY_FILE, REWARD_POLICY_DOMAIN,
    REWARD_POLICY_MAGIC, REWARD_POLICY_TEXT_FORMAT, RewardPolicyError, RewardTarget,
    RewardTargetSpec, SignedRewardPolicy, pay_to_bytes, pay_to_handle_bytes, pay_to_pubkey,
    pay_to_target, reward_policy_digest,
};

/// Encodes a 40-byte `XCRNKEY1` node identity file (`b"XCRNKEY1" || seed[32]`).
pub fn encode_node_key_file(seed: &[u8; 32]) -> [u8; NODE_KEY_FILE_LEN] {
    let mut out = [0u8; NODE_KEY_FILE_LEN];
    out[..8].copy_from_slice(&NODE_KEY_MAGIC);
    out[8..].copy_from_slice(seed);
    out
}

/// Decodes a 40-byte `XCRNKEY1` node identity file into its 32-byte seed.
pub fn decode_node_key_file(raw: &[u8]) -> Option<[u8; 32]> {
    if raw.len() != NODE_KEY_FILE_LEN || raw.get(..8) != Some(&NODE_KEY_MAGIC[..]) {
        return None;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(raw.get(8..40)?);
    Some(seed)
}

/// Encodes a 40-byte `XCRSEED1` plain wallet seed file (`b"XCRSEED1" || seed[32]`).
pub fn encode_wallet_seed_file(seed: &[u8; 32]) -> [u8; WALLET_FILE_LEN] {
    let mut out = [0u8; WALLET_FILE_LEN];
    out[..8].copy_from_slice(&WALLET_FILE_MAGIC);
    out[8..].copy_from_slice(seed);
    out
}

/// Decodes a 40-byte `XCRSEED1` plain wallet seed file into its 32-byte master seed.
pub fn decode_wallet_seed_file(raw: &[u8]) -> Option<[u8; 32]> {
    if raw.len() != WALLET_FILE_LEN || raw.get(..8) != Some(&WALLET_FILE_MAGIC[..]) {
        return None;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(raw.get(8..40)?);
    Some(seed)
}

// ---------------------------------------------------------------------------------------------- //
// 4.11 Segmented Seal-Chain Index (`XCRSCI01`), Segment Frames (`XSCL`), & Recursive Anchors
//      (`XCRRCA01`, `[S2-EXIST-5]`)
// ---------------------------------------------------------------------------------------------- //

/// File header magic for `seal_chain.idx`.
pub const SEAL_INDEX_MAGIC: [u8; 8] = *b"XCRSCI01";
/// Per-record framing magic inside `seg-NNNNNN.bin`.
pub const SEAL_SEGMENT_RECORD_MAGIC: [u8; 4] = *b"XSCL";
/// Domain prefix hashed into `Sha3_256` for each segmented seal-chain record frame.
pub const SEAL_SEGMENT_RECORD_DOMAIN: &[u8] = b"XCR.SEAL_CHAIN_SEG.V1";
/// File header magic for `recursive_anchors.bin`.
pub const RECURSIVE_ANCHORS_MAGIC: [u8; 8] = *b"XCRRCA01";

/// Canonical index filename inside the segmented seal-chain directory.
pub const SEAL_INDEX_FILE_NAME: &str = "seal_chain.idx";
/// Canonical recursive checkpoint anchors filename.
pub const RECURSIVE_ANCHORS_FILE_NAME: &str = "recursive_anchors.bin";

/// Fixed byte length of one `seal_chain.idx` journal entry (`32 bytes`).
pub const SEAL_INDEX_ENTRY_BYTES: usize = 32;
/// Fixed header bytes of one record frame inside `seg-NNNNNN.bin` (`4 + 8 + 1 + 1 + 4 = 18`).
pub const SEAL_SEGMENT_RECORD_HEADER_BYTES: usize = 18;
/// Trailing SHA3-256 checksum bytes per segmented seal-chain record frame (`32`).
pub const SEAL_SEGMENT_RECORD_CHECKSUM_BYTES: usize = 32;
/// Maximum payload size of one segmented seal-chain record (`16 MiB`).
pub const MAX_SEAL_CHAIN_SEGMENT_RECORD_BYTES: usize = 16 * 1024 * 1024;
/// Maximum serialized byte size of one Suite-`0x04` recursive checkpoint anchor (`2 MiB`).
pub const MAX_RECURSIVE_ANCHOR_BYTES: usize = 2 * 1024 * 1024;

/// Index journal op: upsert live epoch pointer.
pub const SEAL_INDEX_OP_UPSERT: u8 = 1;
/// Index journal op: remove single epoch pointer.
pub const SEAL_INDEX_OP_REMOVE: u8 = 2;
/// Index journal op: truncate all epoch pointers `>= epoch`.
pub const SEAL_INDEX_OP_TRUNCATE_FROM: u8 = 3;

/// Classification of a seal-chain record stored in a segmented seal-chain log (`XCRSCI01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SealChainRecordKind {
    GenesisLink = 1,
    CertifiedLink = 2,
    HandoverLink = 3,
    ValidatorBundles = 4,
    RecursiveCheckpointAnchor = 5,
}

impl SealChainRecordKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::GenesisLink),
            2 => Some(Self::CertifiedLink),
            3 => Some(Self::HandoverLink),
            4 => Some(Self::ValidatorBundles),
            5 => Some(Self::RecursiveCheckpointAnchor),
            _ => None,
        }
    }
}

/// Compact 24-byte offset pointer for one live epoch entry in `seal_chain.idx` (`XCRSCI01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealChainIndexEntry {
    pub kind: SealChainRecordKind,
    pub flags: u8,
    pub segment_id: u32,
    pub offset: u64,
    pub payload_len: u32,
}

/// One decoded segmented seal-chain frame from `seg-NNNNNN.bin` (`XSCL`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedSealSegmentRecord<'a> {
    pub epoch: u64,
    pub kind: SealChainRecordKind,
    pub flags: u8,
    pub payload: &'a [u8],
}

/// Verified Suite-`0x04` recursive light-client checkpoint anchor stored in `recursive_anchors.bin`
/// (`XCRRCA01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecursiveCheckpointAnchorRecord {
    pub proof_suite_id: u8,
    pub from_epoch: u64,
    pub to_epoch: u64,
    pub state_root: Hash32,
    pub committee_root: Hash32,
    pub checkpoint_bytes: Vec<u8>,
}

#[inline]
fn seal_index_entry_tag(body: &[u8; 28]) -> [u8; 4] {
    let h = sha3_256(body);
    [h[0], h[1], h[2], h[3]]
}

/// Encodes one 32-byte `XCRSCI01` index journal entry (`28B body || 4B SHA3-256 tag`).
pub fn encode_seal_index_entry(
    op: u8,
    epoch: u64,
    kind: u8,
    flags: u8,
    seg_id: u32,
    offset: u64,
    payload_len: u32,
) -> [u8; SEAL_INDEX_ENTRY_BYTES] {
    let mut body = [0u8; 28];
    body[0..8].copy_from_slice(&epoch.to_le_bytes());
    body[8] = op;
    body[9] = kind;
    body[10] = flags;
    body[11] = 0;
    body[12..16].copy_from_slice(&seg_id.to_le_bytes());
    body[16..24].copy_from_slice(&offset.to_le_bytes());
    body[24..28].copy_from_slice(&payload_len.to_le_bytes());
    let tag = seal_index_entry_tag(&body);
    let mut out = [0u8; SEAL_INDEX_ENTRY_BYTES];
    out[..28].copy_from_slice(&body);
    out[28..32].copy_from_slice(&tag);
    out
}

/// Decodes and tag-verifies one 32-byte `XCRSCI01` index journal entry.
pub fn decode_seal_index_entry(
    raw: &[u8; SEAL_INDEX_ENTRY_BYTES],
) -> Option<(u8, u64, SealChainIndexEntry)> {
    let body: [u8; 28] = raw[..28].try_into().ok()?;
    if raw[28..32] != seal_index_entry_tag(&body) {
        return None;
    }
    let epoch = u64::from_le_bytes(body[0..8].try_into().ok()?);
    let op = body[8];
    let kind_raw = body[9];
    let flags = body[10];
    let seg_id = u32::from_le_bytes(body[12..16].try_into().ok()?);
    let offset = u64::from_le_bytes(body[16..24].try_into().ok()?);
    let payload_len = u32::from_le_bytes(body[24..28].try_into().ok()?);
    let kind = if op == SEAL_INDEX_OP_UPSERT {
        SealChainRecordKind::from_u8(kind_raw)?
    } else if matches!(op, SEAL_INDEX_OP_REMOVE | SEAL_INDEX_OP_TRUNCATE_FROM) {
        SealChainRecordKind::CertifiedLink
    } else {
        return None;
    };
    Some((
        op,
        epoch,
        SealChainIndexEntry {
            kind,
            flags,
            segment_id: seg_id,
            offset,
            payload_len,
        },
    ))
}

/// Encodes one `XSCL` segmented seal-chain record frame with trailing domain-separated SHA3-256
/// checksum (`b"XSCL" || epoch[8] || kind[1] || flags[1] || len[4] || payload || sha3_256[32]`).
pub fn encode_seal_segment_record_frame(
    epoch: u64,
    kind: SealChainRecordKind,
    flags: u8,
    payload: &[u8],
) -> Result<Vec<u8>, DiskFormatError> {
    if payload.len() > MAX_SEAL_CHAIN_SEGMENT_RECORD_BYTES {
        return Err(DiskFormatError::InvalidInput(
            "seal chain record exceeds MAX_SEAL_CHAIN_SEGMENT_RECORD_BYTES",
        ));
    }
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| DiskFormatError::InvalidInput("seal chain record len > u32"))?;
    let mut out = Vec::with_capacity(
        SEAL_SEGMENT_RECORD_HEADER_BYTES + payload.len() + SEAL_SEGMENT_RECORD_CHECKSUM_BYTES,
    );
    out.extend_from_slice(&SEAL_SEGMENT_RECORD_MAGIC);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.push(kind as u8);
    out.push(flags);
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(payload);
    let mut h = Sha3_256::new();
    h.update(SEAL_SEGMENT_RECORD_DOMAIN);
    h.update(&out);
    out.extend_from_slice(&h.finalize());
    Ok(out)
}

/// Decodes and SHA3-256-verifies one exact `XSCL` segmented seal-chain record frame.
pub fn decode_seal_segment_record_frame(
    frame: &[u8],
) -> Result<DecodedSealSegmentRecord<'_>, DiskFormatError> {
    let min_len = SEAL_SEGMENT_RECORD_HEADER_BYTES + SEAL_SEGMENT_RECORD_CHECKSUM_BYTES;
    if frame.len() < min_len {
        return Err(DiskFormatError::InvalidData(
            "XSCL seal chain frame truncated",
        ));
    }
    let body_len = frame.len() - SEAL_SEGMENT_RECORD_CHECKSUM_BYTES;
    let mut h = Sha3_256::new();
    h.update(SEAL_SEGMENT_RECORD_DOMAIN);
    h.update(&frame[..body_len]);
    if frame[body_len..] != h.finalize() {
        return Err(DiskFormatError::InvalidData(
            "XSCL seal chain record checksum mismatch",
        ));
    }
    if frame[0..4] != SEAL_SEGMENT_RECORD_MAGIC {
        return Err(DiskFormatError::InvalidData(
            "invalid XSCL seal chain segment record magic",
        ));
    }
    let epoch = u64::from_le_bytes(
        frame[4..12]
            .try_into()
            .map_err(|_| DiskFormatError::InvalidData("invalid XSCL epoch"))?,
    );
    let kind = SealChainRecordKind::from_u8(frame[12]).ok_or(DiskFormatError::InvalidData(
        "unknown XSCL seal chain record kind",
    ))?;
    let flags = frame[13];
    let payload_len = u32::from_le_bytes(
        frame[14..18]
            .try_into()
            .map_err(|_| DiskFormatError::InvalidData("invalid XSCL payload_len"))?,
    ) as usize;
    if payload_len > MAX_SEAL_CHAIN_SEGMENT_RECORD_BYTES
        || body_len != SEAL_SEGMENT_RECORD_HEADER_BYTES + payload_len
    {
        return Err(DiskFormatError::InvalidData(
            "XSCL seal chain payload length mismatch",
        ));
    }
    Ok(DecodedSealSegmentRecord {
        epoch,
        kind,
        flags,
        payload: &frame[SEAL_SEGMENT_RECORD_HEADER_BYTES..body_len],
    })
}

/// Encodes a complete `XCRRCA01` `recursive_anchors.bin` file with trailing SHA3-256 checksum.
pub fn encode_recursive_anchors(
    anchors: &[RecursiveCheckpointAnchorRecord],
) -> Result<Vec<u8>, DiskFormatError> {
    let count = u32::try_from(anchors.len())
        .map_err(|_| DiskFormatError::InvalidInput("XCRRCA01 anchor count exceeds u32"))?;
    let mut buf = Vec::with_capacity(64 + anchors.len() * 128);
    buf.extend_from_slice(&RECURSIVE_ANCHORS_MAGIC);
    buf.extend_from_slice(&count.to_le_bytes());
    for a in anchors {
        if a.checkpoint_bytes.len() > MAX_RECURSIVE_ANCHOR_BYTES {
            return Err(DiskFormatError::InvalidInput(
                "XCRRCA01 recursive checkpoint anchor exceeds maximum size",
            ));
        }
        let clen = u32::try_from(a.checkpoint_bytes.len())
            .map_err(|_| DiskFormatError::InvalidInput("XCRRCA01 checkpoint_bytes exceeds u32"))?;
        buf.push(a.proof_suite_id);
        buf.extend_from_slice(&a.from_epoch.to_le_bytes());
        buf.extend_from_slice(&a.to_epoch.to_le_bytes());
        buf.extend_from_slice(a.state_root.as_bytes());
        buf.extend_from_slice(a.committee_root.as_bytes());
        buf.extend_from_slice(&clen.to_le_bytes());
        buf.extend_from_slice(&a.checkpoint_bytes);
    }
    let checksum = sha3_256(&buf);
    buf.extend_from_slice(&checksum);
    Ok(buf)
}

/// Decodes and SHA3-256-verifies a complete `XCRRCA01` `recursive_anchors.bin` file, failing
/// closed on bad magic, checksum mismatch, oversized anchor, truncation, or trailing bytes.
pub fn decode_recursive_anchors(
    bytes: &[u8],
) -> Result<Vec<RecursiveCheckpointAnchorRecord>, DiskFormatError> {
    if bytes.len() < 8 + 4 + 32 {
        return Err(DiskFormatError::InvalidData(
            "XCRRCA01 recursive anchors file truncated",
        ));
    }
    let body_len = bytes.len() - 32;
    if bytes[body_len..] != sha3_256(&bytes[..body_len]) {
        return Err(DiskFormatError::InvalidData(
            "XCRRCA01 recursive anchors checksum mismatch",
        ));
    }
    let body = &bytes[..body_len];
    if body[0..8] != RECURSIVE_ANCHORS_MAGIC {
        return Err(DiskFormatError::InvalidData(
            "invalid XCRRCA01 recursive anchors magic",
        ));
    }
    let count = u32::from_le_bytes(
        body[8..12]
            .try_into()
            .map_err(|_| DiskFormatError::InvalidData("invalid XCRRCA01 anchor count"))?,
    ) as usize;
    let mut pos = 12usize;
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let take = |pos: &mut usize, n: usize| -> Result<&[u8], DiskFormatError> {
            let end = pos
                .checked_add(n)
                .ok_or(DiskFormatError::InvalidData("XCRRCA01 anchor overflow"))?;
            let s = body
                .get(*pos..end)
                .ok_or(DiskFormatError::InvalidData("XCRRCA01 truncated anchor"))?;
            *pos = end;
            Ok(s)
        };
        let proof_suite_id = take(&mut pos, 1)?[0];
        let from_epoch = u64::from_le_bytes(
            take(&mut pos, 8)?
                .try_into()
                .map_err(|_| DiskFormatError::InvalidData("invalid from_epoch"))?,
        );
        let to_epoch = u64::from_le_bytes(
            take(&mut pos, 8)?
                .try_into()
                .map_err(|_| DiskFormatError::InvalidData("invalid to_epoch"))?,
        );
        let state_root = Hash32::from_bytes(
            take(&mut pos, 32)?
                .try_into()
                .map_err(|_| DiskFormatError::InvalidData("invalid state_root"))?,
        );
        let committee_root = Hash32::from_bytes(
            take(&mut pos, 32)?
                .try_into()
                .map_err(|_| DiskFormatError::InvalidData("invalid committee_root"))?,
        );
        let clen = u32::from_le_bytes(
            take(&mut pos, 4)?
                .try_into()
                .map_err(|_| DiskFormatError::InvalidData("invalid checkpoint_bytes len"))?,
        ) as usize;
        if clen > MAX_RECURSIVE_ANCHOR_BYTES {
            return Err(DiskFormatError::InvalidData(
                "XCRRCA01 recursive anchor checkpoint_bytes exceeds bound",
            ));
        }
        let checkpoint_bytes = take(&mut pos, clen)?.to_vec();
        out.push(RecursiveCheckpointAnchorRecord {
            proof_suite_id,
            from_epoch,
            to_epoch,
            state_root,
            committee_root,
            checkpoint_bytes,
        });
    }
    if pos != body.len() {
        return Err(DiskFormatError::InvalidData(
            "trailing bytes in XCRRCA01 recursive anchors file",
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------- //
// 4.12 Durable Proposed Seal Record (`XCRPROP1`, `[MED-2]`) & Validator Bundles Sidecar
//      (`XCRSCB01`, `[S2-EXIST-5]`)
// ---------------------------------------------------------------------------------------------- //

/// Durable write-before-broadcast filename holding this validator's active round proposal.
pub const PROPOSED_SEAL_FILE: &str = "proposed_seal.bin";
/// 8-byte header magic of `proposed_seal.bin`.
pub const PROPOSED_SEAL_MAGIC: [u8; 8] = *b"XCRPROP1";
/// Exact encoded byte length of `proposed_seal.bin` (`8 + 8 + 4 + 32 = 52`).
pub const PROPOSED_SEAL_LEN: usize = 52;

const _: () = assert!(PROPOSED_SEAL_LEN == 52);

/// Encodes a canonical 52-byte `XCRPROP1` `proposed_seal.bin` payload
/// (`b"XCRPROP1" || epoch[8] || round[4] || seal_id[32]`).
pub fn encode_proposed_seal(
    epoch: EpochId,
    round: u32,
    seal_id: Hash32,
) -> [u8; PROPOSED_SEAL_LEN] {
    let mut out = [0u8; PROPOSED_SEAL_LEN];
    out[0..8].copy_from_slice(&PROPOSED_SEAL_MAGIC);
    out[8..16].copy_from_slice(&epoch.0.to_le_bytes());
    out[16..20].copy_from_slice(&round.to_le_bytes());
    out[20..52].copy_from_slice(seal_id.as_bytes());
    out
}

/// Decodes an exact 52-byte `XCRPROP1` `proposed_seal.bin` payload, failing closed on wrong
/// length or magic.
pub fn decode_proposed_seal(raw: &[u8]) -> Result<(EpochId, u32, Hash32), DiskFormatError> {
    if raw.len() != PROPOSED_SEAL_LEN || raw[..8] != PROPOSED_SEAL_MAGIC {
        return Err(DiskFormatError::InvalidData(
            "invalid XCRPROP1 proposed_seal.bin length or magic",
        ));
    }
    let epoch =
        EpochId(u64::from_le_bytes(raw[8..16].try_into().map_err(|_| {
            DiskFormatError::InvalidData("invalid XCRPROP1 epoch")
        })?));
    let round = u32::from_le_bytes(
        raw[16..20]
            .try_into()
            .map_err(|_| DiskFormatError::InvalidData("invalid XCRPROP1 round"))?,
    );
    let seal_id = Hash32::from_bytes(
        raw[20..52]
            .try_into()
            .map_err(|_| DiskFormatError::InvalidData("invalid XCRPROP1 seal_id"))?,
    );
    Ok((epoch, round, seal_id))
}

/// Filename of the validator key-bundles sidecar inside `seal_chain_seg/`.
pub const VALIDATOR_BUNDLES_FILE: &str = "validator_bundles.bin";
/// 8-byte header magic of `validator_bundles.bin`.
pub const VALIDATOR_BUNDLES_MAGIC: [u8; 8] = *b"XCRSCB01";
/// Minimum byte length of an `XCRSCB01` envelope (`8B magic + 4B count + 32B SHA3-256 = 44`).
pub const VALIDATOR_BUNDLES_MIN_LEN: usize = 8 + 4 + 32;

/// Encodes an authenticated `XCRSCB01` `validator_bundles.bin` envelope
/// (`b"XCRSCB01" || count[4] || encoded_bundles || sha3_256[32]`).
pub fn encode_validator_bundles_envelope(bundle_count: u32, encoded_bundles: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(VALIDATOR_BUNDLES_MIN_LEN + encoded_bundles.len());
    out.extend_from_slice(&VALIDATOR_BUNDLES_MAGIC);
    out.extend_from_slice(&bundle_count.to_le_bytes());
    out.extend_from_slice(encoded_bundles);
    let checksum = sha3_256(&out);
    out.extend_from_slice(&checksum);
    out
}

/// Decodes and SHA3-256-verifies an `XCRSCB01` `validator_bundles.bin` envelope, returning
/// `(bundle_count, borrowed_encoded_bundles_body)`.
///
/// Fails closed on truncation, checksum mismatch, bad magic, trailing payload bytes when
/// `bundle_count == 0`, or an impossible `bundle_count` exceeding the payload byte length.
pub fn decode_validator_bundles_envelope(bytes: &[u8]) -> Result<(u32, &[u8]), DiskFormatError> {
    if bytes.len() < VALIDATOR_BUNDLES_MIN_LEN {
        return Err(DiskFormatError::InvalidData(
            "XCRSCB01 validator bundles file truncated",
        ));
    }
    let body_len = bytes
        .len()
        .checked_sub(32)
        .ok_or(DiskFormatError::InvalidData(
            "XCRSCB01 validator bundles file truncated",
        ))?;
    let body = bytes.get(..body_len).ok_or(DiskFormatError::InvalidData(
        "XCRSCB01 validator bundles file truncated",
    ))?;
    let trailer = bytes.get(body_len..).ok_or(DiskFormatError::InvalidData(
        "XCRSCB01 validator bundles file truncated",
    ))?;
    if trailer != sha3_256(body) {
        return Err(DiskFormatError::InvalidData(
            "XCRSCB01 validator bundles checksum mismatch",
        ));
    }
    if body.get(..8) != Some(&VALIDATOR_BUNDLES_MAGIC[..]) {
        return Err(DiskFormatError::InvalidData(
            "invalid XCRSCB01 validator bundles magic",
        ));
    }
    let count = u32::from_le_bytes(
        body.get(8..12)
            .ok_or(DiskFormatError::InvalidData(
                "invalid XCRSCB01 bundle count",
            ))?
            .try_into()
            .map_err(|_| DiskFormatError::InvalidData("invalid XCRSCB01 bundle count"))?,
    );
    let payload = body.get(12..).ok_or(DiskFormatError::InvalidData(
        "XCRSCB01 validator bundles file truncated",
    ))?;
    if count == 0 && !payload.is_empty() {
        return Err(DiskFormatError::InvalidData(
            "XCRSCB01 validator bundles trailing bytes with zero count",
        ));
    }
    if (count as usize) > payload.len() {
        return Err(DiskFormatError::InvalidData(
            "XCRSCB01 validator bundle count exceeds payload length",
        ));
    }
    Ok((count, payload))
}
