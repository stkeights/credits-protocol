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

//! Shared pieces of the record format: list counts, the record checksum, and which tags a record may
//! carry. The layout of each record is in `wal_table`; the log file around them is
//! `xcr-storage`.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Local WAL persistence format only (never hashed into
//!   `state_merkle_root()` and never forks L1 consensus); safe to evolve with backward-compatible
//!   replay or `TAG_EXTENDED` while keeping existing on-disk logs readable.

use alloc::vec;
use alloc::vec::Vec;
use xcr_crypto::domain_hash;

use crate::archival::TAG_ARCHIVE;
use crate::inheritance::TAG_UPSERT_LEGACY_STATE;
use crate::offline_allowances;
use crate::wal_record::{
    TAG_KEEP_STEALTH_REMAINDER, TAG_RECORD_SPENT_NULLIFIERS, TAG_RETIRED_SHIELDED_POOL,
    TAG_UPSERT_ACCOUNT, TAG_UPSERT_CANCELLABLE_SEND, TAG_UPSERT_TRADE_KEY, TAG_UPSERT_VAULT_STATE,
};

#[inline]
pub const fn encoded_var_count_len(len: usize) -> usize {
    if len < 0xFF { 1 } else { 5 }
}

#[inline]
pub fn encode_var_count(out: &mut Vec<u8>, len: usize) {
    if len < 0xFF {
        out.push(len as u8);
    } else {
        out.push(0xFF);
        let n = u32::try_from(len).unwrap_or(u32::MAX);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

#[inline]
pub fn decode_var_count(
    bytes: &[u8],
    pos: &mut usize,
    item_bytes: usize,
    max_items: usize,
) -> Option<usize> {
    let first = *bytes.get(*pos)?;
    *pos += 1;
    let count = if first < 0xFF {
        first as usize
    } else {
        let end = pos.checked_add(4)?;
        let raw = u32::from_le_bytes(bytes.get(*pos..end)?.try_into().ok()?) as usize;
        if raw < 0xFF {
            return None;
        }
        *pos = end;
        raw
    };
    let needed = count.checked_mul(item_bytes)?;
    let rem = bytes.len().checked_sub(*pos)?;
    if count > max_items || needed > rem {
        return None;
    }
    Some(count)
}

pub fn record_checksum_16(seq: u64, tag: u8, payload: &[u8]) -> [u8; 16] {
    let h = domain_hash(
        "XCR.STORAGE.WAL_MAC.V1",
        &[&seq.to_le_bytes(), &[tag], payload],
    );
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.0[..16]);
    out
}

pub const MAX_WAL_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

/// Current version byte carried by versioned `XCRWAL02` record frames.
pub const WAL_RECORD_VERSION: u8 = 1;

/// Escape tag reserved for extended 16-bit WAL record tags (`0xFF` followed by `u16` LE).
pub const TAG_EXTENDED: u8 = 0xFF;

/// Maximum chunk count accepted for a single chunked logical WAL frame (`WalChunk`).
pub const MAX_WAL_CHUNKS: u32 = 4_096;

/// Versioned 16-byte record checksum for `XCRWAL02` frames.
pub fn record_checksum_16_v2(version: u8, seq: u64, tag: u8, payload: &[u8]) -> [u8; 16] {
    let h = domain_hash(
        "XCR.STORAGE.WAL_MAC.V2",
        &[&[version], &seq.to_le_bytes(), &[tag], payload],
    );
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.0[..16]);
    out
}

/// One fragment of a logical WAL record larger than [`MAX_WAL_PAYLOAD_LEN`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalChunk {
    pub stream_id: u64,
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub data: Vec<u8>,
}

impl WalChunk {
    /// Fixed header length (`stream_id: 8`, `chunk_index: 4`, `total_chunks: 4`, `data_len: 4`).
    pub const HEADER_LEN: usize = 20;

    /// Splits a logical payload into contiguous [`WalChunk`]s of at most `max_chunk_bytes` each.
    pub fn split(stream_id: u64, payload: &[u8], max_chunk_bytes: usize) -> Option<Vec<Self>> {
        let cap = max_chunk_bytes.clamp(1, MAX_WAL_PAYLOAD_LEN);
        let slices: Vec<&[u8]> = if payload.is_empty() {
            vec![&[]]
        } else {
            payload.chunks(cap).collect()
        };
        let total = u32::try_from(slices.len()).ok()?;
        if total == 0 || total > MAX_WAL_CHUNKS {
            return None;
        }
        Some(
            slices
                .into_iter()
                .enumerate()
                .map(|(idx, data)| Self {
                    stream_id,
                    chunk_index: idx as u32,
                    total_chunks: total,
                    data: data.to_vec(),
                })
                .collect(),
        )
    }

    /// Encodes the chunk into canonical little-endian wire bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.data.len());
        out.extend_from_slice(&self.stream_id.to_le_bytes());
        out.extend_from_slice(&self.chunk_index.to_le_bytes());
        out.extend_from_slice(&self.total_chunks.to_le_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Decodes a canonical [`WalChunk`], enforcing bounds and exact length.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::HEADER_LEN {
            return None;
        }
        let stream_id = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
        let chunk_index = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
        let total_chunks = u32::from_le_bytes(bytes[12..16].try_into().ok()?);
        let data_len = u32::from_le_bytes(bytes[16..20].try_into().ok()?) as usize;
        if total_chunks == 0
            || total_chunks > MAX_WAL_CHUNKS
            || chunk_index >= total_chunks
            || data_len > MAX_WAL_PAYLOAD_LEN
            || bytes.len() != Self::HEADER_LEN + data_len
        {
            return None;
        }
        Some(Self {
            stream_id,
            chunk_index,
            total_chunks,
            data: bytes[Self::HEADER_LEN..].to_vec(),
        })
    }
}

/// Maximum concurrent in-flight chunk streams buffered by [`WalChunkReassembler`].
pub const MAX_ACTIVE_WAL_STREAMS: usize = 64;
/// Maximum total buffered payload bytes across all streams in [`WalChunkReassembler`].
pub const MAX_TOTAL_WAL_CHUNK_BYTES: usize = 64 * 1024 * 1024;
/// Maximum reassembled payload size for a single stream in [`WalChunkReassembler`].
pub const MAX_REASSEMBLED_WAL_BYTES: usize = 32 * 1024 * 1024;

/// Deterministic reassembler for [`WalChunk`] sequences keyed by `stream_id`.
#[derive(Clone, Debug, Default)]
pub struct WalChunkReassembler {
    streams: alloc::collections::BTreeMap<u64, (u32, alloc::collections::BTreeMap<u32, Vec<u8>>)>,
    buffered_bytes: usize,
}

impl WalChunkReassembler {
    /// Creates an empty reassembler.
    #[inline]
    pub const fn new() -> Self {
        Self {
            streams: alloc::collections::BTreeMap::new(),
            buffered_bytes: 0,
        }
    }

    /// Removes and discards any buffered chunks for `stream_id`, returning `true` if present.
    pub fn remove_stream(&mut self, stream_id: u64) -> bool {
        let Some((_, parts)) = self.streams.remove(&stream_id) else {
            return false;
        };
        let removed_bytes: usize = parts
            .values()
            .fold(0usize, |acc, p| acc.saturating_add(p.len()));
        self.buffered_bytes = self.buffered_bytes.saturating_sub(removed_bytes);
        true
    }

    /// Inserts `chunk` and returns `Ok(Some(payload))` once every chunk `0..total_chunks` for
    /// `chunk.stream_id` has arrived. Rejects conflicting `total_chunks`, duplicate indices, or
    /// chunks that exceed the reassembler's active-stream or byte limits.
    pub fn push(&mut self, chunk: WalChunk) -> Result<Option<Vec<u8>>, &'static str> {
        if chunk.total_chunks == 0
            || chunk.total_chunks > MAX_WAL_CHUNKS
            || chunk.chunk_index >= chunk.total_chunks
            || chunk.data.len() > MAX_WAL_PAYLOAD_LEN
        {
            return Err("invalid WAL chunk bounds");
        }
        let existing_stream_bytes =
            if let Some((expected_total, parts)) = self.streams.get(&chunk.stream_id) {
                if *expected_total != chunk.total_chunks {
                    return Err("conflicting WAL chunk total_chunks");
                }
                if parts.contains_key(&chunk.chunk_index) {
                    return Err("duplicate WAL chunk index");
                }
                parts
                    .values()
                    .try_fold(0usize, |acc, p| acc.checked_add(p.len()))
                    .ok_or("WAL stream length overflow")?
            } else {
                if self.streams.len() >= MAX_ACTIVE_WAL_STREAMS {
                    return Err("too many active WAL chunk streams");
                }
                0
            };
        let next_stream_bytes = existing_stream_bytes
            .checked_add(chunk.data.len())
            .ok_or("WAL stream length overflow")?;
        if next_stream_bytes > MAX_REASSEMBLED_WAL_BYTES {
            return Err("WAL stream exceeds maximum reassembled size");
        }
        let next_buffered = self
            .buffered_bytes
            .checked_add(chunk.data.len())
            .ok_or("WAL reassembler byte overflow")?;
        if next_buffered > MAX_TOTAL_WAL_CHUNK_BYTES {
            return Err("WAL reassembler total byte limit exceeded");
        }
        let entry = self
            .streams
            .entry(chunk.stream_id)
            .or_insert_with(|| (chunk.total_chunks, alloc::collections::BTreeMap::new()));
        entry.1.insert(chunk.chunk_index, chunk.data);
        self.buffered_bytes = next_buffered;
        if entry.1.len() as u32 == entry.0
            && let Some((_, parts)) = self.streams.remove(&chunk.stream_id)
        {
            let total_len = parts
                .values()
                .try_fold(0usize, |acc, p| acc.checked_add(p.len()))
                .ok_or("WAL stream length overflow")?;
            self.buffered_bytes = self.buffered_bytes.saturating_sub(total_len);
            let mut full = Vec::with_capacity(total_len);
            for part in parts.into_values() {
                full.extend_from_slice(&part);
            }
            return Ok(Some(full));
        }
        Ok(None)
    }
}

/// Whether WAL record `tag` belonged to a kind of record that has been removed. Its number stays
/// reserved and is never given to a new record (`docs/UPGRADES.md` §8).
#[must_use]
pub const fn is_retired_wal_tag(tag: u8) -> bool {
    tag == TAG_RETIRED_SHIELDED_POOL
}

/// Whether this build has a decoder for WAL record `tag`. Tags are assigned in sequence, so this
/// is the range from the first tag to the newest one, less the retired ones; extend it when a tag
/// is added.
pub const fn is_known_wal_tag(tag: u8) -> bool {
    (matches!(tag, TAG_UPSERT_ACCOUNT..=TAG_RECORD_SPENT_NULLIFIERS) && !is_retired_wal_tag(tag))
        || matches!(tag, 32..=34)
        || tag == offline_allowances::TAG_UPSERT_OFFLINE_ALLOWANCE
        || tag == TAG_UPSERT_CANCELLABLE_SEND
        || tag == TAG_UPSERT_LEGACY_STATE
        || tag == TAG_UPSERT_VAULT_STATE
        || tag == TAG_KEEP_STEALTH_REMAINDER
        || tag == TAG_UPSERT_TRADE_KEY
        || tag == TAG_ARCHIVE
        || tag == crate::cosigner_cancel::TAG_UPSERT_COPILOT
        || tag == crate::milestone_pledges::TAG_UPSERT_MILESTONE_PLEDGE
        || tag == crate::wal_record::TAG_OPEN_SEAL
        || tag == crate::wal_record::TAG_RELEASE_HANDLE
        || tag == crate::inheritance::TAG_UPSERT_ESTATE_ESCROW
        || tag == crate::key_records::TAG_SET_KEY_RECORD
        || tag == crate::wal_record::TAG_SET_TRAILING_FEE_EMS
        || tag == crate::release_handover::TAG_RECORD_SEAL_COMPUTE
        || tag == crate::release_handover::TAG_RESTORE_RELEASE_HANDOVER
        || tag == crate::wal_record::TAG_SET_PQ_POOL_FAST_STATE
        || tag == crate::wal_record::TAG_SET_SIGNAL_TALLY
        || tag == crate::wal_record::TAG_SET_HOLDER_TALLY
        || tag == crate::wal_record::TAG_UPSERT_RECURRING_MANDATE
        || tag == crate::wal_record::TAG_SET_WORK_RATE
        || tag == crate::wal_record::TAG_SET_FORWARDING_PHI
        || tag == crate::wal_record::TAG_SNAPSHOT_PQ_POOL
        || tag == crate::wal_record::TAG_RECORD_PAYOUT_ROOT
        || tag == crate::wal_record::TAG_RECORD_ARCHIVED_BATCH_ROOT
        || tag == crate::wal_record::TAG_RECORD_EXTENSION_ENTRY
        || tag == crate::wal_record::TAG_RECORD_HOLDER_TALLY_ROOT
        || tag == crate::wal_record::TAG_UPSERT_SWAP_OFFER
        || tag == crate::wal_record::TAG_REMOVE_SWAP_OFFER
        || tag == crate::wal_record::TAG_SET_EXTENSION_LOCKED
        || tag == crate::wal_record::TAG_SET_PQ_POOL_META
        || tag == crate::wal_record::TAG_UPSERT_LIQUIDITY_POOL_V2
        || tag == crate::wal_record::TAG_SET_STATE_BOND_LOCK
        || tag == crate::wal_record::TAG_SET_COMPACTED_LEGACIES
        || tag == crate::wal_record::TAG_SET_EPOCH_DIFFICULTY
        || tag == crate::wal_record::TAG_SET_LANE_FEE_MARKET
        || tag == crate::wal_record::TAG_RESTORE_FINALIZED_TX_ORDER
        || tag == crate::wal_record::TAG_RECORD_PQ_POOL_ERA_NULLIFIERS
        || tag == crate::wal_record::TAG_SET_DUST_SWEPT_DRIPPED
        || tag == crate::wal_record::TAG_SET_PQ_POOL_SUNSET
        || tag == crate::wal_record::TAG_SET_PQ_POOL_BACKUP_FRONTIER_384
        || tag == crate::wal_record::TAG_SET_REVIVED_ACCOUNT_NONCES
        || tag == crate::wal_record::TAG_ARCHIVE_ROOT_ONLY
        || tag == crate::wal_record::TAG_REVIVE_ROOT_ONLY
        || tag == crate::wal_record::TAG_SET_STATE_BOND_LOCK_WITH_OWNER
        || tag == crate::wal_record::TAG_UPSERT_AGENT_QUOTA_POLICY
        || tag == crate::wal_record::TAG_RECORD_AGENT_QUOTA_SPEND
        || tag == crate::wal_record::TAG_SET_HOLDER_PROPOSAL_SNAPSHOT
        || tag == crate::wal_record::TAG_SET_CROSS_SHARD_LOCKED
        || tag == crate::wal_record::TAG_RECORD_HOLDER_SIGNAL
        || tag == crate::wal_record::TAG_SET_PQ_POOL_LIVE_ROOT
        || tag == crate::wal_record::TAG_COMPACT_SETTLED_LEGACY
        || tag == crate::wal_record::TAG_PRUNE_FREE_TRANSFERS_BEFORE_DAY
        || tag == crate::wal_record::TAG_COMPACT_RETIRED_ERA
        || tag == crate::wal_record::TAG_SET_PQ_POOL_CLEAN_FRONTIER
        || tag == crate::wal_record::TAG_APPEND_PQ_POOL_FAST_FROZEN
}

#[cfg(test)]
mod chunk_tests {
    use super::*;

    #[test]
    fn wal_chunk_split_roundtrip_and_out_of_order_reassembly() {
        let payload: Vec<u8> = (0..10_000u32)
            .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
            .collect();
        let chunks = WalChunk::split(42, &payload, 3_000).unwrap();
        assert_eq!(chunks.len(), 4);
        let mut reassembler = WalChunkReassembler::new();
        for c in chunks.into_iter().rev() {
            let wire = c.to_bytes();
            let decoded = WalChunk::from_bytes(&wire).unwrap();
            assert_eq!(decoded, c);
            if let Some(done) = reassembler.push(decoded).unwrap() {
                assert_eq!(done, payload);
            }
        }
    }
}
