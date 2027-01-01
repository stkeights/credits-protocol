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

//! `DiskStateStore` (`XCRKWL01`, `XCRSST01`, `XCRSST02`, `XCRMNF01`) and `XCRSNP01` paged snapshot codecs.

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use xcr_crypto::{Sha3_256, sha3_256};
use xcr_primitives::{Amount, EpochId, Hash32};

use super::{DiskFormatError, SliceCursor, to_u32};
use crate::store::BatchOp;

// ============================================================================================== //
// 2. `DiskStateStore` Pure Byte Codecs (`XCRKWL01`, `XCRSST01`, `XCRMNF01`)
// ============================================================================================== //

/// Active KV WAL file magic header (`wal-<seq>.log`).
pub const KV_WAL_MAGIC: [u8; 8] = *b"XCRKWL01";
/// Immutable SSTable trailer magic (`sst-<id>.dat`).
pub const KV_SST_MAGIC: [u8; 8] = *b"XCRSST01";
/// Atomic manifest file magic (`MANIFEST`).
pub const KV_MANIFEST_MAGIC: [u8; 8] = *b"XCRMNF01";

/// Domain prefix hashed directly into `Sha3_256` for `XCRKWL01` batch frame checksums.
pub const KV_WAL_CHECKSUM_DOMAIN: &str = "XCR.KV.WAL.V1";
/// Fixed KV WAL frame header length (`payload_len[4] || sha3_256[32]`).
pub const KV_WAL_FRAME_HEADER_BYTES: usize = 4 + 32;
/// Maximum trailing bytes scanned when distinguishing mid-file length corruption from torn tails.
pub const KV_MAX_TAIL_SCAN_BYTES: u64 = 1024 * 1024;

/// Encoded KV record tag for `Put(key, val)`.
pub const KV_KIND_PUT: u8 = 1;
/// Encoded KV record tag for `Delete(key)` tombstone.
pub const KV_KIND_DELETE: u8 = 2;

/// Number of sorted records per sparse binary-search index entry in an `XCRSST01` file.
pub const KV_SPARSE_INDEX_STRIDE: usize = 16;
/// Target Bloom filter bits allocated per SSTable key.
pub const KV_BLOOM_BITS_PER_KEY: usize = 10;
/// Number of double-hashed SHA3-256 Bloom probes per SSTable key.
pub const KV_BLOOM_PROBES: u8 = 7;

/// Fixed 72-byte SSTable trailer:
/// `index_offset (8) + bloom_offset (8) + footer_offset (8) + entry_count (8) + checksum (32) + magic (8)`.
pub const KV_SST_TRAILER_BYTES: usize = 8 * 4 + 32 + 8;
/// Trailing 40-byte SSTable checksum + magic suffix excluded from the full-file SHA3-256 digest.
pub const KV_SST_CHECKSUM_AND_MAGIC_BYTES: usize = 32 + 8;

/// Fixed 60-byte minimum MANIFEST size:
/// `magic (8) + wal_seq (8) + next_sst_id (8) + count (4) + checksum (32)`.
pub const KV_MANIFEST_MIN_BYTES: usize = 8 + 8 + 8 + 4 + 32;
/// Canonical manifest filename inside a `DiskStateStore` directory.
pub const KV_MANIFEST_FILE_NAME: &str = "MANIFEST";

/// Default memtable flush threshold (4 MiB).
pub const KV_DEFAULT_MEMTABLE_FLUSH_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum number of live SSTables before automatic full compaction.
pub const KV_DEFAULT_MAX_SSTABLES: usize = 8;
/// Per-entry overhead added to memtable byte accounting (covers keys, option tag, and tombstones).
pub const KV_MEMTABLE_ENTRY_OVERHEAD: usize = 16;

/// Decoded KV record (`None` represents a delete tombstone).
pub type KvEntry = (Vec<u8>, Option<Vec<u8>>);

/// Atomic `XCRMNF01` manifest recording the active WAL sequence, next SSTable ID, and live
/// SSTable IDs (newest-first).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvManifest {
    pub wal_seq: u64,
    pub next_sst_id: u64,
    /// Live SSTable IDs ordered newest-first.
    pub sst_ids: Vec<u64>,
}

impl KvManifest {
    /// Encodes the manifest into its canonical SHA3-256-checksummed `XCRMNF01` binary layout.
    pub fn encode(&self) -> Result<Vec<u8>, DiskFormatError> {
        let count = to_u32(self.sst_ids.len(), "manifest sstable count exceeds u32")?;
        let mut buf = Vec::with_capacity(KV_MANIFEST_MIN_BYTES + self.sst_ids.len() * 8);
        buf.extend_from_slice(&KV_MANIFEST_MAGIC);
        buf.extend_from_slice(&self.wal_seq.to_le_bytes());
        buf.extend_from_slice(&self.next_sst_id.to_le_bytes());
        buf.extend_from_slice(&count.to_le_bytes());
        for &id in &self.sst_ids {
            buf.extend_from_slice(&id.to_le_bytes());
        }
        let checksum = sha3_256(&buf);
        buf.extend_from_slice(&checksum);
        Ok(buf)
    }

    /// Decodes and SHA3-256-verifies a canonical `XCRMNF01` manifest buffer.
    pub fn decode(bytes: &[u8]) -> Result<Self, DiskFormatError> {
        if bytes.len() < KV_MANIFEST_MIN_BYTES {
            return Err(DiskFormatError::InvalidData("MANIFEST file is truncated"));
        }
        let body_len = bytes.len() - 32;
        let expected = sha3_256(&bytes[..body_len]);
        if bytes[body_len..] != expected {
            return Err(DiskFormatError::InvalidData("MANIFEST checksum mismatch"));
        }
        let mut cursor = SliceCursor::new(&bytes[..body_len]);
        let magic = cursor.read_bytes(8)?;
        if magic != KV_MANIFEST_MAGIC {
            return Err(DiskFormatError::InvalidData(
                "invalid MANIFEST header magic",
            ));
        }
        let wal_seq = cursor.read_u64()?;
        let next_sst_id = cursor.read_u64()?;
        let count = cursor.read_u32()? as usize;
        if cursor.remaining() != count.saturating_mul(8) {
            return Err(DiskFormatError::InvalidData(
                "MANIFEST length does not match SSTable count",
            ));
        }
        let mut sst_ids = Vec::with_capacity(count);
        for _ in 0..count {
            let id = cursor.read_u64()?;
            if id >= next_sst_id {
                return Err(DiskFormatError::InvalidData(
                    "MANIFEST SSTable ID is >= next_sst_id",
                ));
            }
            sst_ids.push(id);
        }
        Ok(Self {
            wal_seq,
            next_sst_id,
            sst_ids,
        })
    }
}

/// One sparse binary-search index anchor pointing to the byte offset of every 16th key in an
/// `XCRSST01` data section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvSparseIndexEntry {
    pub key: Vec<u8>,
    pub offset: u64,
}

/// Compact double-hashed SHA3-256 Bloom filter embedded in every `XCRSST01` SSTable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvBloomFilter {
    pub num_bits: u32,
    pub num_probes: u8,
    pub bits: Vec<u8>,
}

impl KvBloomFilter {
    /// Allocates an empty Bloom filter sized for `entry_count` keys (`10` bits/key, minimum `64`
    /// bits, `7` probes).
    pub fn new(entry_count: usize) -> Self {
        let raw_bits = entry_count.saturating_mul(KV_BLOOM_BITS_PER_KEY).max(64);
        let num_bytes = raw_bits.div_ceil(8).min((u32::MAX / 8) as usize);
        let num_bits = (num_bytes * 8) as u32;
        Self {
            num_bits,
            num_probes: KV_BLOOM_PROBES,
            bits: vec![0u8; num_bytes],
        }
    }

    #[inline]
    fn hashes(key: &[u8]) -> (u64, u64) {
        let digest = sha3_256(key);
        let h1 = u64::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]);
        let h2 = u64::from_le_bytes([
            digest[8], digest[9], digest[10], digest[11], digest[12], digest[13], digest[14],
            digest[15],
        ]) | 1;
        (h1, h2)
    }

    /// Inserts `key` into the filter.
    pub fn insert(&mut self, key: &[u8]) {
        if self.num_bits == 0 {
            return;
        }
        let (h1, h2) = Self::hashes(key);
        let m = u64::from(self.num_bits);
        for i in 0..u64::from(self.num_probes) {
            let bit = (h1.wrapping_add(i.wrapping_mul(h2)) % m) as usize;
            self.bits[bit / 8] |= 1u8 << (bit % 8);
        }
    }

    /// Returns `false` if `key` is definitely absent, or `true` if it may be present.
    pub fn may_contain(&self, key: &[u8]) -> bool {
        if self.num_bits == 0 {
            return true;
        }
        let (h1, h2) = Self::hashes(key);
        let m = u64::from(self.num_bits);
        for i in 0..u64::from(self.num_probes) {
            let bit = (h1.wrapping_add(i.wrapping_mul(h2)) % m) as usize;
            if (self.bits[bit / 8] & (1u8 << (bit % 8))) == 0 {
                return false;
            }
        }
        true
    }

    /// Appends the canonical `XCRSST01` Bloom filter encoding to `buf`.
    pub fn encode_into(&self, buf: &mut Vec<u8>) -> Result<(), DiskFormatError> {
        buf.extend_from_slice(&self.num_bits.to_le_bytes());
        buf.push(self.num_probes);
        let bits_len = to_u32(self.bits.len(), "bloom filter size exceeds u32")?;
        buf.extend_from_slice(&bits_len.to_le_bytes());
        buf.extend_from_slice(&self.bits);
        Ok(())
    }

    /// Decodes a canonical `XCRSST01` Bloom filter section.
    pub fn decode(bytes: &[u8]) -> Result<Self, DiskFormatError> {
        let mut cursor = SliceCursor::new(bytes);
        let num_bits = cursor.read_u32()?;
        let num_probes = cursor.read_u8()?;
        let bits_len = cursor.read_u32()? as usize;
        let expected_bytes = (num_bits as usize).div_ceil(8);
        if bits_len != expected_bytes {
            return Err(DiskFormatError::InvalidData(
                "SSTable bloom filter byte length mismatch",
            ));
        }
        let bits = cursor.read_bytes(bits_len)?.to_vec();
        if cursor.remaining() != 0 {
            return Err(DiskFormatError::InvalidData(
                "trailing bytes in SSTable bloom filter",
            ));
        }
        Ok(Self {
            num_bits,
            num_probes,
            bits,
        })
    }
}

/// Decoded fixed 72-byte trailer at the end of an `XCRSST01` file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvSstTrailer {
    pub index_offset: u64,
    pub bloom_offset: u64,
    pub footer_offset: u64,
    pub entry_count: u64,
    pub checksum: [u8; 32],
}

impl KvSstTrailer {
    /// Decodes and validates a 72-byte `XCRSST01` trailer against the total `file_bytes` length.
    pub fn decode(trailer_bytes: &[u8], file_bytes: u64) -> Result<Self, DiskFormatError> {
        if trailer_bytes.len() != KV_SST_TRAILER_BYTES || file_bytes < KV_SST_TRAILER_BYTES as u64 {
            return Err(DiskFormatError::InvalidData(
                "SSTable is shorter than trailer",
            ));
        }
        let trailer_start = file_bytes - KV_SST_TRAILER_BYTES as u64;
        let mut tc = SliceCursor::new(trailer_bytes);
        let index_offset = tc.read_u64()?;
        let bloom_offset = tc.read_u64()?;
        let footer_offset = tc.read_u64()?;
        let entry_count = tc.read_u64()?;
        let mut checksum = [0u8; 32];
        checksum.copy_from_slice(tc.read_bytes(32)?);
        let magic = tc.read_bytes(8)?;
        if magic != KV_SST_MAGIC {
            return Err(DiskFormatError::InvalidData("SSTable has invalid magic"));
        }
        if entry_count == 0
            || index_offset > bloom_offset
            || bloom_offset > footer_offset
            || footer_offset > trailer_start
        {
            return Err(DiskFormatError::InvalidData(
                "SSTable has invalid section offsets",
            ));
        }
        Ok(Self {
            index_offset,
            bloom_offset,
            footer_offset,
            entry_count,
            checksum,
        })
    }
}

/// Parsed in-memory metadata of a verified `XCRSST01` SSTable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvSstMeta {
    pub file_bytes: u64,
    pub trailer: KvSstTrailer,
    pub index: Vec<KvSparseIndexEntry>,
    pub bloom: KvBloomFilter,
    pub min_key: Vec<u8>,
    pub max_key: Vec<u8>,
}

/// Outcome of a point lookup inside an `XCRSST01` SSTable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvSstLookup {
    /// Key was present in the table (`None` means a Delete tombstone).
    Found(Option<Vec<u8>>),
    /// Key was not present in the table.
    NotFound,
}

/// Computes the SHA3-256 batch-frame checksum (`"XCR.KV.WAL.V1" || payload_len_le || payload`).
pub fn kv_wal_frame_checksum(payload_len: u32, payload: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(KV_WAL_CHECKSUM_DOMAIN.as_bytes());
    h.update(&payload_len.to_le_bytes());
    h.update(payload);
    h.finalize()
}

/// Encodes one KV `Put` or `Delete` record into `buf` (shared by `XCRKWL01` and `XCRSST01`).
pub fn encode_kv_record(
    key: &[u8],
    val: Option<&[u8]>,
    buf: &mut Vec<u8>,
) -> Result<(), DiskFormatError> {
    let key_len = to_u32(key.len(), "key length exceeds u32")?;
    match val {
        Some(v) => {
            let val_len = to_u32(v.len(), "value length exceeds u32")?;
            buf.push(KV_KIND_PUT);
            buf.extend_from_slice(&key_len.to_le_bytes());
            buf.extend_from_slice(key);
            buf.extend_from_slice(&val_len.to_le_bytes());
            buf.extend_from_slice(v);
        }
        None => {
            buf.push(KV_KIND_DELETE);
            buf.extend_from_slice(&key_len.to_le_bytes());
            buf.extend_from_slice(key);
        }
    }
    Ok(())
}

fn decode_kv_record_cursor(cursor: &mut SliceCursor<'_>) -> Result<KvEntry, DiskFormatError> {
    let kind = cursor.read_u8()?;
    let key_len = cursor.read_u32()? as usize;
    let key = cursor.read_bytes(key_len)?.to_vec();
    match kind {
        KV_KIND_PUT => {
            let val_len = cursor.read_u32()? as usize;
            let val = cursor.read_bytes(val_len)?.to_vec();
            Ok((key, Some(val)))
        }
        KV_KIND_DELETE => Ok((key, None)),
        _ => Err(DiskFormatError::InvalidData("unknown KV record kind")),
    }
}

/// Decodes one KV `Put`/`Delete` record starting at `*pos`, advancing `*pos` on success.
pub fn decode_kv_record(bytes: &[u8], pos: &mut usize) -> Result<KvEntry, DiskFormatError> {
    let slice = bytes.get(*pos..).ok_or(DiskFormatError::InvalidData(
        "unexpected end of encoded buffer",
    ))?;
    let mut cursor = SliceCursor::new(slice);
    let entry = decode_kv_record_cursor(&mut cursor)?;
    *pos = pos
        .checked_add(cursor.pos)
        .ok_or(DiskFormatError::InvalidData("KV record offset overflow"))?;
    Ok(entry)
}

/// Encodes a batch of [`BatchOp`]s into one `XCRKWL01` checksummed WAL frame.
pub fn encode_kv_wal_frame(ops: &[BatchOp]) -> Result<Vec<u8>, DiskFormatError> {
    let op_count = to_u32(ops.len(), "batch operation count exceeds u32")?;
    let mut payload = Vec::with_capacity(4 + ops.len() * 16);
    payload.extend_from_slice(&op_count.to_le_bytes());
    for op in ops {
        match op {
            BatchOp::Put(k, v) => encode_kv_record(k, Some(v), &mut payload)?,
            BatchOp::Delete(k) => encode_kv_record(k, None, &mut payload)?,
        }
    }
    let payload_len = to_u32(payload.len(), "WAL batch payload exceeds u32")?;
    let checksum = kv_wal_frame_checksum(payload_len, &payload);
    let mut frame = Vec::with_capacity(KV_WAL_FRAME_HEADER_BYTES + payload.len());
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(&checksum);
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decodes the inner payload of one verified `XCRKWL01` batch frame.
pub fn decode_kv_wal_payload(payload: &[u8]) -> Result<Vec<KvEntry>, DiskFormatError> {
    let mut cursor = SliceCursor::new(payload);
    let op_count = cursor.read_u32()? as usize;
    let mut ops = Vec::with_capacity(op_count.min(1024));
    for _ in 0..op_count {
        ops.push(decode_kv_record_cursor(&mut cursor)?);
    }
    if cursor.remaining() != 0 {
        return Err(DiskFormatError::InvalidData(
            "trailing bytes in WAL batch payload",
        ));
    }
    Ok(ops)
}

/// Scans `tail_after_first_byte` to detect whether any complete SHA3-256-valid `XCRKWL01` batch
/// frame begins inside the slice, distinguishing mid-file `payload_len` corruption from a genuine
/// truncated tail.
pub fn kv_wal_has_valid_frame_in_tail(tail_after_first_byte: &[u8]) -> bool {
    let Some(last_start) = tail_after_first_byte
        .len()
        .checked_sub(KV_WAL_FRAME_HEADER_BYTES)
    else {
        return false;
    };
    for i in 0..=last_start {
        let Some(hdr_end) = i.checked_add(KV_WAL_FRAME_HEADER_BYTES) else {
            break;
        };
        let Some(hdr) = tail_after_first_byte.get(i..hdr_end) else {
            break;
        };
        let payload_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let Some(end) = hdr_end.checked_add(payload_len as usize) else {
            continue;
        };
        let Some(payload) = tail_after_first_byte.get(hdr_end..end) else {
            continue;
        };
        let stored_checksum = &hdr[4..KV_WAL_FRAME_HEADER_BYTES];
        if stored_checksum == kv_wal_frame_checksum(payload_len, payload) {
            return true;
        }
    }
    false
}

/// Pure in-memory replay of a complete `XCRKWL01` WAL byte slice.
///
/// Returns `(decoded_batches, clean_offset, had_torn_tail)`:
/// - Rejects missing/invalid header magic, mid-file length corruption, mid-file checksum
///   corruption, or malformed payloads inside checksum-verified frames.
/// - Tolerates a torn final frame (truncated header/payload or corrupt final-frame checksum),
///   reporting `had_torn_tail = true` and `clean_offset` at the end of the last intact frame.
pub fn replay_kv_wal_bytes(
    raw: &[u8],
) -> Result<(Vec<Vec<KvEntry>>, usize, bool), DiskFormatError> {
    if raw.len() < KV_WAL_MAGIC.len() {
        return Err(DiskFormatError::InvalidData(
            "WAL file shorter than header magic",
        ));
    }
    if raw[..KV_WAL_MAGIC.len()] != KV_WAL_MAGIC {
        return Err(DiskFormatError::InvalidData("invalid KV WAL header magic"));
    }
    let mut batches = Vec::new();
    let mut offset = KV_WAL_MAGIC.len();
    let mut truncated = false;
    while offset < raw.len() {
        let Some(hdr_end) = offset.checked_add(KV_WAL_FRAME_HEADER_BYTES) else {
            truncated = true;
            break;
        };
        let Some(hdr) = raw.get(offset..hdr_end) else {
            truncated = true;
            break;
        };
        let payload_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let frame_end = hdr_end.checked_add(payload_len as usize);
        let Some(frame_end) = frame_end.filter(|&end| end <= raw.len()) else {
            let remaining = raw.len().saturating_sub(offset) as u64;
            if remaining > 1
                && remaining <= KV_MAX_TAIL_SCAN_BYTES
                && let Some(tail) = offset.checked_add(1).and_then(|s| raw.get(s..))
                && kv_wal_has_valid_frame_in_tail(tail)
            {
                return Err(DiskFormatError::InvalidData(
                    "corrupt mid-file WAL frame length",
                ));
            }
            truncated = true;
            break;
        };
        let Some(payload) = raw.get(hdr_end..frame_end) else {
            truncated = true;
            break;
        };
        let expected = kv_wal_frame_checksum(payload_len, payload);
        if hdr[4..KV_WAL_FRAME_HEADER_BYTES] != expected {
            if frame_end < raw.len() {
                return Err(DiskFormatError::InvalidData(
                    "corrupt mid-file WAL frame checksum",
                ));
            }
            truncated = true;
            break;
        }
        batches.push(decode_kv_wal_payload(payload)?);
        offset = frame_end;
    }
    Ok((batches, offset, truncated))
}

/// Encodes sorted `(key, Option<val>)` entries into a complete immutable `XCRSST01` SSTable image
/// (data section, stride-16 sparse index, Bloom filter, min/max footer, and 72-byte SHA3-256
/// trailer).
pub fn encode_kv_sst_bytes<'a>(
    entries: impl IntoIterator<Item = (&'a [u8], Option<&'a [u8]>)>,
    entry_count: usize,
) -> Result<Vec<u8>, DiskFormatError> {
    if entry_count == 0 {
        return Err(DiskFormatError::InvalidInput("SSTable cannot be empty"));
    }
    let mut buf = Vec::new();
    let mut index = Vec::with_capacity(entry_count.div_ceil(KV_SPARSE_INDEX_STRIDE));
    let mut bloom = KvBloomFilter::new(entry_count);
    let mut min_key: Option<Vec<u8>> = None;
    let mut max_key: Option<Vec<u8>> = None;
    let mut actual_count = 0usize;

    for (i, (key, val)) in entries.into_iter().enumerate() {
        if i.is_multiple_of(KV_SPARSE_INDEX_STRIDE) {
            index.push(KvSparseIndexEntry {
                key: key.to_vec(),
                offset: buf.len() as u64,
            });
        }
        if min_key.is_none() {
            min_key = Some(key.to_vec());
        }
        max_key = Some(key.to_vec());
        bloom.insert(key);
        encode_kv_record(key, val, &mut buf)?;
        actual_count += 1;
    }

    if actual_count != entry_count {
        return Err(DiskFormatError::InvalidInput(
            "SSTable entry_count does not match iterator length",
        ));
    }

    let min_key = min_key.unwrap_or_default();
    let max_key = max_key.unwrap_or_default();
    let index_offset = buf.len() as u64;

    let index_count = to_u32(index.len(), "SSTable sparse index count exceeds u32")?;
    buf.extend_from_slice(&index_count.to_le_bytes());
    for entry in &index {
        buf.extend_from_slice(&entry.offset.to_le_bytes());
        let klen = to_u32(entry.key.len(), "SSTable index key exceeds u32")?;
        buf.extend_from_slice(&klen.to_le_bytes());
        buf.extend_from_slice(&entry.key);
    }

    let bloom_offset = buf.len() as u64;
    bloom.encode_into(&mut buf)?;

    let footer_offset = buf.len() as u64;
    let min_len = to_u32(min_key.len(), "SSTable min_key exceeds u32")?;
    buf.extend_from_slice(&min_len.to_le_bytes());
    buf.extend_from_slice(&min_key);
    let max_len = to_u32(max_key.len(), "SSTable max_key exceeds u32")?;
    buf.extend_from_slice(&max_len.to_le_bytes());
    buf.extend_from_slice(&max_key);

    buf.extend_from_slice(&index_offset.to_le_bytes());
    buf.extend_from_slice(&bloom_offset.to_le_bytes());
    buf.extend_from_slice(&footer_offset.to_le_bytes());
    buf.extend_from_slice(&(entry_count as u64).to_le_bytes());

    let checksum = sha3_256(&buf);
    buf.extend_from_slice(&checksum);
    buf.extend_from_slice(&KV_SST_MAGIC);
    Ok(buf)
}

/// Decodes the `min_key` / `max_key` footer section of an `XCRSST01` file.
pub fn decode_kv_sst_footer(footer_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), DiskFormatError> {
    let mut fc = SliceCursor::new(footer_bytes);
    let min_len = fc.read_u32()? as usize;
    let min_key = fc.read_bytes(min_len)?.to_vec();
    let max_len = fc.read_u32()? as usize;
    let max_key = fc.read_bytes(max_len)?.to_vec();
    if fc.remaining() != 0 {
        return Err(DiskFormatError::InvalidData(
            "SSTable has trailing footer bytes",
        ));
    }
    Ok((min_key, max_key))
}

/// Decodes the sparse binary-search index section of an `XCRSST01` file, validating every anchor
/// offset against `index_offset`.
pub fn decode_kv_sst_sparse_index(
    index_bytes: &[u8],
    index_offset: u64,
) -> Result<Vec<KvSparseIndexEntry>, DiskFormatError> {
    let mut ic = SliceCursor::new(index_bytes);
    let index_count = ic.read_u32()? as usize;
    let mut index = Vec::with_capacity(index_count.min(4096));
    for _ in 0..index_count {
        let offset = ic.read_u64()?;
        if offset >= index_offset {
            return Err(DiskFormatError::InvalidData(
                "SSTable sparse index offset out of range",
            ));
        }
        let klen = ic.read_u32()? as usize;
        let key = ic.read_bytes(klen)?.to_vec();
        index.push(KvSparseIndexEntry { key, offset });
    }
    if ic.remaining() != 0 || index.is_empty() {
        return Err(DiskFormatError::InvalidData(
            "SSTable has malformed sparse index",
        ));
    }
    Ok(index)
}

/// Verifies the full-file SHA3-256 checksum and decodes trailer, footer, Bloom filter, and sparse
/// index from an in-memory `XCRSST01` SSTable image.
pub fn decode_kv_sst_meta(sst_bytes: &[u8]) -> Result<KvSstMeta, DiskFormatError> {
    let file_bytes = sst_bytes.len() as u64;
    if sst_bytes.len() < KV_SST_TRAILER_BYTES {
        return Err(DiskFormatError::InvalidData(
            "SSTable is shorter than trailer",
        ));
    }
    let trailer_start = sst_bytes.len() - KV_SST_TRAILER_BYTES;
    let trailer = KvSstTrailer::decode(&sst_bytes[trailer_start..], file_bytes)?;
    let hashed_len = sst_bytes.len() - KV_SST_CHECKSUM_AND_MAGIC_BYTES;
    if sha3_256(&sst_bytes[..hashed_len]) != trailer.checksum {
        return Err(DiskFormatError::InvalidData("SSTable checksum mismatch"));
    }
    let footer_start = trailer.footer_offset as usize;
    let bloom_start = trailer.bloom_offset as usize;
    let index_start = trailer.index_offset as usize;
    let (min_key, max_key) = decode_kv_sst_footer(&sst_bytes[footer_start..trailer_start])?;
    let bloom = KvBloomFilter::decode(&sst_bytes[bloom_start..footer_start])?;
    let index =
        decode_kv_sst_sparse_index(&sst_bytes[index_start..bloom_start], trailer.index_offset)?;
    Ok(KvSstMeta {
        file_bytes,
        trailer,
        index,
        bloom,
        min_key,
        max_key,
    })
}

/// Computes the `(start_offset, end_offset)` byte slice of the sparse-index block that may
/// contain `key` inside an `XCRSST01` data section.
pub fn kv_sst_block_range(
    index: &[KvSparseIndexEntry],
    index_offset: u64,
    key: &[u8],
) -> (u64, u64) {
    if index.is_empty() {
        return (0, index_offset);
    }
    let pos = index.partition_point(|e| e.key.as_slice() <= key);
    let slot = pos.saturating_sub(1);
    let start = index[slot].offset;
    let end = index.get(slot + 1).map_or(index_offset, |e| e.offset);
    (start, end)
}

/// Scans one sorted data block extracted from an `XCRSST01` file for exact key `key`.
pub fn kv_sst_lookup_in_block(block: &[u8], key: &[u8]) -> Result<KvSstLookup, DiskFormatError> {
    let mut cursor = SliceCursor::new(block);
    while cursor.remaining() > 0 {
        let (rec_key, rec_val) = decode_kv_record_cursor(&mut cursor)?;
        match rec_key.as_slice().cmp(key) {
            Ordering::Equal => return Ok(KvSstLookup::Found(rec_val)),
            Ordering::Greater => break,
            Ordering::Less => {}
        }
    }
    Ok(KvSstLookup::NotFound)
}

/// Performs a complete point lookup against an in-memory `XCRSST01` image using `meta`'s min/max
/// bounds, Bloom filter, and sparse index.
///
/// Returns `(lookup_result, bloom_skipped)`.
pub fn kv_sst_lookup_bytes(
    sst_bytes: &[u8],
    meta: &KvSstMeta,
    key: &[u8],
) -> Result<(KvSstLookup, bool), DiskFormatError> {
    if key < meta.min_key.as_slice() || key > meta.max_key.as_slice() {
        return Ok((KvSstLookup::NotFound, false));
    }
    if !meta.bloom.may_contain(key) {
        return Ok((KvSstLookup::NotFound, true));
    }
    let (start, end) = kv_sst_block_range(&meta.index, meta.trailer.index_offset, key);
    let block = sst_bytes
        .get(start as usize..end as usize)
        .ok_or(DiskFormatError::InvalidData(
            "SSTable block range out of bounds",
        ))?;
    Ok((kv_sst_lookup_in_block(block, key)?, false))
}

/// Decodes every sorted record from an `XCRSST01` data section (`&sst_bytes[..index_offset]`).
pub fn kv_sst_decode_all_records(data_section: &[u8]) -> Result<Vec<KvEntry>, DiskFormatError> {
    let mut cursor = SliceCursor::new(data_section);
    let mut out = Vec::new();
    while cursor.remaining() > 0 {
        out.push(decode_kv_record_cursor(&mut cursor)?);
    }
    Ok(out)
}

/// Computes the smallest byte string strictly greater than every key starting with `prefix`, or
/// `None` if `prefix` is empty or all `0xFF`.
pub fn kv_prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut upper = prefix.to_vec();
    while let Some(last) = upper.pop() {
        if last < u8::MAX {
            upper.push(last + 1);
            return Some(upper);
        }
    }
    None
}

/// Parses a numbered `DiskStateStore` filename such as `"sst-42.dat"` or `"wal-7.log"`.
pub fn kv_parse_numbered_file(name: &str, prefix: &str, suffix: &str) -> Option<u64> {
    name.strip_prefix(prefix)?
        .strip_suffix(suffix)?
        .parse::<u64>()
        .ok()
}

/// Memtable byte accounting helper matching `DiskStateStore` (`key + val + 16B`).
#[inline]
pub fn kv_entry_mem_bytes(key: &[u8], val: &Option<Vec<u8>>) -> usize {
    key.len()
        .saturating_add(val.as_ref().map_or(0, Vec::len))
        .saturating_add(KV_MEMTABLE_ENTRY_OVERHEAD)
}

// ============================================================================================== //
// 2.1 `XCRSST02` Two-Level Partitioned SSTable Trailer Codec (`[S2-EXIST-2]`)
// ============================================================================================== //

/// Immutable V2 two-level partitioned SSTable trailer magic (`XCRSST02`, `[S2-EXIST-2]`).
pub const KV_SST_V2_MAGIC: [u8; 8] = *b"XCRSST02";
/// Fixed 80-byte `XCRSST02` trailer:
/// `top_index_offset(8) + footer_offset(8) + entry_count(8) + block_count(8) + partition_count(8) + checksum(32) + magic(8)`.
pub const KV_SST_V2_TRAILER_BYTES: usize = 8 * 5 + 32 + 8;
/// Default target uncompressed data-block size for `XCRSST02` (`8 KiB`).
pub const KV_SST_V2_DEFAULT_BLOCK_BYTES: usize = 8 * 1024;
/// Default target leaf-index partition size for `XCRSST02` (`16 KiB`).
pub const KV_SST_V2_DEFAULT_INDEX_PARTITION_BYTES: usize = 16 * 1024;

/// Fixed 80-byte trailer at EOF of an immutable `XCRSST02` two-level partitioned SSTable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvSstV2Trailer {
    pub top_index_offset: u64,
    pub footer_offset: u64,
    pub entry_count: u64,
    pub block_count: u64,
    pub partition_count: u64,
    pub checksum: [u8; 32],
}

impl KvSstV2Trailer {
    /// Encodes the canonical 80-byte `XCRSST02` trailer into a fixed array.
    pub fn encode(&self) -> [u8; KV_SST_V2_TRAILER_BYTES] {
        let mut out = [0u8; KV_SST_V2_TRAILER_BYTES];
        out[0..8].copy_from_slice(&self.top_index_offset.to_le_bytes());
        out[8..16].copy_from_slice(&self.footer_offset.to_le_bytes());
        out[16..24].copy_from_slice(&self.entry_count.to_le_bytes());
        out[24..32].copy_from_slice(&self.block_count.to_le_bytes());
        out[32..40].copy_from_slice(&self.partition_count.to_le_bytes());
        out[40..72].copy_from_slice(&self.checksum);
        out[72..80].copy_from_slice(&KV_SST_V2_MAGIC);
        out
    }

    /// Appends the canonical 80-byte `XCRSST02` trailer into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.encode());
    }

    /// Decodes and validates an 80-byte `XCRSST02` trailer against `file_bytes`.
    pub fn decode(trailer: &[u8], file_bytes: u64) -> Result<Self, DiskFormatError> {
        if trailer.len() != KV_SST_V2_TRAILER_BYTES || file_bytes < KV_SST_V2_TRAILER_BYTES as u64 {
            return Err(DiskFormatError::InvalidData(
                "SSTable V2 shorter than XCRSST02 trailer",
            ));
        }
        let trailer_start = file_bytes - KV_SST_V2_TRAILER_BYTES as u64;
        let mut c = SliceCursor::new(trailer);
        let top_index_offset = c.read_u64()?;
        let footer_offset = c.read_u64()?;
        let entry_count = c.read_u64()?;
        let block_count = c.read_u64()?;
        let partition_count = c.read_u64()?;
        let mut checksum = [0u8; 32];
        checksum.copy_from_slice(c.read_bytes(32)?);
        let magic = c.read_bytes(8)?;
        if magic != KV_SST_V2_MAGIC {
            return Err(DiskFormatError::InvalidData(
                "SSTable V2 invalid XCRSST02 trailer magic",
            ));
        }
        if entry_count == 0
            || block_count == 0
            || partition_count == 0
            || top_index_offset > footer_offset
            || footer_offset > trailer_start
        {
            return Err(DiskFormatError::InvalidData(
                "SSTable V2 has invalid section offsets or zero counts",
            ));
        }
        Ok(Self {
            top_index_offset,
            footer_offset,
            entry_count,
            block_count,
            partition_count,
            checksum,
        })
    }
}

// ============================================================================================== //
// 2.2 `XCRSNP01` Immutable Paged Disk Snapshot Header, Page Index & Trailer (`[S2-EXIST-4]`)
// ============================================================================================== //

/// Magic footer identifying an immutable disk-backed paged snapshot (`XCRSNP01`).
pub const DISK_SNAPSHOT_MAGIC: [u8; 8] = *b"XCRSNP01";
/// Domain prefix hashed into `Sha3_256` for `XCRSNP01` index/header digest verification.
pub const DISK_SNAPSHOT_DIGEST_DOMAIN: &[u8] = b"XCR.DISK_SNAPSHOT.V1";
/// Fixed byte size of one `XCRSNP01` page index entry: `offset(8) + len(4) + sha3_256(32) = 44`.
pub const DISK_SNAPSHOT_PAGE_INDEX_ENTRY_BYTES: usize = 8 + 4 + 32;
/// Fixed byte size of the `XCRSNP01` EOF trailer:
/// `header_offset(8) + page_index_offset(8) + page_count(8) + snapshot_digest(32) + magic(8) = 64`.
pub const DISK_SNAPSHOT_TRAILER_BYTES: usize = 8 * 3 + 32 + 8;
/// Maximum `state_commitment_bytes` length accepted in [`DiskSnapshotHeader`] (`4 KiB`).
pub const MAX_DISK_SNAPSHOT_COMMITMENT_BYTES: usize = 4_096;
/// Upper bound on encoded [`DiskSnapshotHeader`] metadata (`1 MiB`).
pub const MAX_DISK_SNAPSHOT_HEADER_BYTES: u64 = 1024 * 1024;
/// Upper bound on a single `XCRSNP01` snapshot page payload (`16 MiB`).
pub const MAX_DISK_SNAPSHOT_PAGE_BYTES: u32 = 16 * 1024 * 1024;

/// Immutable metadata header committed inside an `XCRSNP01` checkpoint file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskSnapshotHeader {
    pub epoch: EpochId,
    pub state_root: Hash32,
    pub state_commitment_bytes: Vec<u8>,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub item_count: u64,
    pub page_count: u64,
    pub total_payload_bytes: u64,
    pub page_size_bytes: u32,
    pub snapshot_digest: Hash32,
}

impl DiskSnapshotHeader {
    /// Encodes the canonical `XCRSNP01` header body (excluding `snapshot_digest`, which sits in
    /// the trailer and authenticates the page index + this header body).
    pub fn encode_body(&self) -> Result<Vec<u8>, DiskFormatError> {
        if self.state_commitment_bytes.len() > MAX_DISK_SNAPSHOT_COMMITMENT_BYTES {
            return Err(DiskFormatError::InvalidInput(
                "XCRSNP01 state_commitment_bytes exceeds 4 KiB bound",
            ));
        }
        let comm_len = to_u32(
            self.state_commitment_bytes.len(),
            "XCRSNP01 state_commitment_bytes exceeds u32",
        )?;
        let mut out = Vec::with_capacity(128 + self.state_commitment_bytes.len());
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(self.state_root.as_bytes());
        out.extend_from_slice(&comm_len.to_le_bytes());
        out.extend_from_slice(&self.state_commitment_bytes);
        out.extend_from_slice(&self.circulating_supply.bits().to_le_bytes());
        out.extend_from_slice(&self.total_burned.bits().to_le_bytes());
        out.extend_from_slice(&self.item_count.to_le_bytes());
        out.extend_from_slice(&self.page_count.to_le_bytes());
        out.extend_from_slice(&self.total_payload_bytes.to_le_bytes());
        out.extend_from_slice(&self.page_size_bytes.to_le_bytes());
        Ok(out)
    }

    /// Decodes a canonical `XCRSNP01` header body, failing closed on truncation, oversized
    /// commitment bytes, or trailing bytes.
    pub fn decode_body(bytes: &[u8], snapshot_digest: Hash32) -> Result<Self, DiskFormatError> {
        let mut c = SliceCursor::new(bytes);
        let epoch = EpochId(c.read_u64()?);
        let mut sr = [0u8; 32];
        sr.copy_from_slice(c.read_bytes(32)?);
        let state_root = Hash32::from_bytes(sr);
        let comm_len = c.read_u32()? as usize;
        if comm_len > MAX_DISK_SNAPSHOT_COMMITMENT_BYTES {
            return Err(DiskFormatError::InvalidData(
                "XCRSNP01 state_commitment_bytes exceeds 4 KiB bound",
            ));
        }
        let state_commitment_bytes = c.read_bytes(comm_len)?.to_vec();
        let mut circ_b = [0u8; 16];
        circ_b.copy_from_slice(c.read_bytes(16)?);
        let circulating_supply = Amount::from_bits(u128::from_le_bytes(circ_b));
        let mut burn_b = [0u8; 16];
        burn_b.copy_from_slice(c.read_bytes(16)?);
        let total_burned = Amount::from_bits(u128::from_le_bytes(burn_b));
        let item_count = c.read_u64()?;
        let page_count = c.read_u64()?;
        let total_payload_bytes = c.read_u64()?;
        let page_size_bytes = c.read_u32()?;
        if c.remaining() != 0 {
            return Err(DiskFormatError::InvalidData(
                "trailing bytes in XCRSNP01 snapshot header",
            ));
        }
        Ok(Self {
            epoch,
            state_root,
            state_commitment_bytes,
            circulating_supply,
            total_burned,
            item_count,
            page_count,
            total_payload_bytes,
            page_size_bytes,
            snapshot_digest,
        })
    }
}

/// Fixed 44-byte page-index entry inside an `XCRSNP01` checkpoint file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskSnapshotPageIndexEntry {
    pub offset: u64,
    pub len: u32,
    pub sha3_256: [u8; 32],
}

impl DiskSnapshotPageIndexEntry {
    pub fn encode(&self) -> [u8; DISK_SNAPSHOT_PAGE_INDEX_ENTRY_BYTES] {
        let mut out = [0u8; DISK_SNAPSHOT_PAGE_INDEX_ENTRY_BYTES];
        out[0..8].copy_from_slice(&self.offset.to_le_bytes());
        out[8..12].copy_from_slice(&self.len.to_le_bytes());
        out[12..44].copy_from_slice(&self.sha3_256);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DiskFormatError> {
        if bytes.len() != DISK_SNAPSHOT_PAGE_INDEX_ENTRY_BYTES {
            return Err(DiskFormatError::InvalidData(
                "invalid XCRSNP01 page index entry length",
            ));
        }
        let mut c = SliceCursor::new(bytes);
        let offset = c.read_u64()?;
        let len = c.read_u32()?;
        if len > MAX_DISK_SNAPSHOT_PAGE_BYTES {
            return Err(DiskFormatError::InvalidData(
                "XCRSNP01 page length exceeds maximum bound",
            ));
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(c.read_bytes(32)?);
        Ok(Self {
            offset,
            len,
            sha3_256: hash,
        })
    }
}

/// Fixed 64-byte trailer at EOF of an immutable `XCRSNP01` paged snapshot file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskSnapshotTrailer {
    pub header_offset: u64,
    pub page_index_offset: u64,
    pub page_count: u64,
    pub snapshot_digest: Hash32,
}

impl DiskSnapshotTrailer {
    pub fn encode(&self) -> [u8; DISK_SNAPSHOT_TRAILER_BYTES] {
        let mut out = [0u8; DISK_SNAPSHOT_TRAILER_BYTES];
        out[0..8].copy_from_slice(&self.header_offset.to_le_bytes());
        out[8..16].copy_from_slice(&self.page_index_offset.to_le_bytes());
        out[16..24].copy_from_slice(&self.page_count.to_le_bytes());
        out[24..56].copy_from_slice(self.snapshot_digest.as_bytes());
        out[56..64].copy_from_slice(&DISK_SNAPSHOT_MAGIC);
        out
    }

    /// Decodes and validates a 64-byte `XCRSNP01` trailer against `file_bytes`.
    pub fn decode(trailer: &[u8], file_bytes: u64) -> Result<Self, DiskFormatError> {
        if trailer.len() != DISK_SNAPSHOT_TRAILER_BYTES
            || file_bytes < DISK_SNAPSHOT_TRAILER_BYTES as u64
        {
            return Err(DiskFormatError::InvalidData(
                "snapshot file shorter than XCRSNP01 trailer",
            ));
        }
        let trailer_start = file_bytes - DISK_SNAPSHOT_TRAILER_BYTES as u64;
        let mut c = SliceCursor::new(trailer);
        let header_offset = c.read_u64()?;
        let page_index_offset = c.read_u64()?;
        let page_count = c.read_u64()?;
        let mut dig = [0u8; 32];
        dig.copy_from_slice(c.read_bytes(32)?);
        let snapshot_digest = Hash32::from_bytes(dig);
        if c.read_bytes(8)? != DISK_SNAPSHOT_MAGIC {
            return Err(DiskFormatError::InvalidData(
                "invalid XCRSNP01 snapshot magic",
            ));
        }
        let expected_index_bytes = page_count
            .checked_mul(DISK_SNAPSHOT_PAGE_INDEX_ENTRY_BYTES as u64)
            .ok_or(DiskFormatError::InvalidData(
                "XCRSNP01 page index size overflow",
            ))?;
        let expected_header_offset = page_index_offset.checked_add(expected_index_bytes).ok_or(
            DiskFormatError::InvalidData("XCRSNP01 page index offset overflow"),
        )?;
        if expected_header_offset != header_offset || header_offset > trailer_start {
            return Err(DiskFormatError::InvalidData(
                "XCRSNP01 section offsets are inconsistent",
            ));
        }
        if trailer_start - header_offset > MAX_DISK_SNAPSHOT_HEADER_BYTES {
            return Err(DiskFormatError::InvalidData(
                "XCRSNP01 header exceeds maximum bound",
            ));
        }
        Ok(Self {
            header_offset,
            page_index_offset,
            page_count,
            snapshot_digest,
        })
    }
}
