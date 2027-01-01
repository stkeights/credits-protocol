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

//! Pure, zero-I/O, `#![no_std]`-compatible on-disk binary framing, checksum, Bloom/SSTable/WAL/
//! MANIFEST wire math, RAID-6 `GF(2^8)` parity math, and node persistence envelope codecs.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Every binary magic, frame layout, trailer offset, `GF(2^8)`
//!   (`0x11D`) parity polynomial, and domain-separated MAC tag in this module is frozen for
//!   backwards-readable crash recovery across node upgrades. Changing an existing layout in place
//!   strands persisted node state, validator anti-equivocation journals, or key custody files.

use core::fmt;

// ============================================================================================== //
// Shared errors & pure slice cursor
// ============================================================================================== //

/// Error returned by pure on-disk binary format encoders and decoders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskFormatError {
    /// Caller supplied an out-of-range or unrepresentable input.
    InvalidInput(&'static str),
    /// Encoded bytes failed magic, bounds, structural, or cryptographic verification.
    InvalidData(&'static str),
}

impl DiskFormatError {
    /// Short human-readable diagnostic message.
    #[inline]
    pub const fn message(self) -> &'static str {
        match self {
            Self::InvalidInput(msg) | Self::InvalidData(msg) => msg,
        }
    }
}

impl fmt::Display for DiskFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for DiskFormatError {}

struct SliceCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceCursor<'a> {
    #[inline]
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[inline]
    const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    #[inline]
    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], DiskFormatError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(DiskFormatError::InvalidData(
                "length overflow while decoding",
            ))?;
        if end > self.data.len() {
            return Err(DiskFormatError::InvalidData(
                "unexpected end of encoded buffer",
            ));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    #[inline]
    fn read_u8(&mut self) -> Result<u8, DiskFormatError> {
        Ok(self.read_bytes(1)?[0])
    }

    #[inline]
    fn read_u32(&mut self) -> Result<u32, DiskFormatError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    fn read_u64(&mut self) -> Result<u64, DiskFormatError> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
}

#[inline]
fn to_u32(len: usize, msg: &'static str) -> Result<u32, DiskFormatError> {
    u32::try_from(len).map_err(|_| DiskFormatError::InvalidInput(msg))
}

mod kv_store;
mod node_envelopes;
mod raid6;
mod wal_frame;

pub use kv_store::*;
pub use node_envelopes::*;
pub use raid6::*;
pub(crate) use wal_frame::decode_raw_wal_frame;
#[cfg(test)]
pub(crate) use wal_frame::encode_raw_wal_frame_into;
pub use wal_frame::{
    PendingWalGroupV2, WAL_FRAME_CHECKSUM_LEN, WAL_FRAME_HEADER_LEN, WAL_FRAME_OVERHEAD,
    WAL_PENDING_V2_HEADER_LEN, WAL_PENDING_V2_MAC_LEN, WAL_PENDING_V2_MAGIC, WalFrameError,
    decode_pending_wal_group_v2, decode_wal_record_frame, encode_pending_wal_group_v2,
    encode_wal_record_frame_into, wal_is_intact_xcrwal,
};

// ============================================================================================== //
// Unit tests
// ============================================================================================== //

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::borrow::ToOwned;
    use alloc::collections::{BTreeMap, BTreeSet};
    use alloc::vec;
    use alloc::vec::Vec;
    use xcr_crypto::{domain_hash, sha256};
    use xcr_primitives::{Address, Amount, EpochId, Hash32, StateCommitment};

    use crate::store::BatchOp;
    use crate::wal_record::{TAG_RETIRED_SHIELDED_POOL, WAL_MAGIC, WalRecord};

    #[test]
    fn wal_frame_roundtrip_and_corruption_classification() {
        let rec = WalRecord::OpenSeal {
            epoch: EpochId(7),
            time_unix: 1_700_000_000,
        };
        let mut wal = WAL_MAGIC.to_vec();
        encode_wal_record_frame_into(&rec, 1, &mut wal).unwrap();
        assert!(wal_is_intact_xcrwal(&wal));

        let mut pos = WAL_MAGIC.len();
        let (seq, decoded) = decode_wal_record_frame(&wal, &mut pos).unwrap();
        assert_eq!(seq, 1);
        assert_eq!(decoded, rec);
        assert_eq!(pos, wal.len());

        // Flip one payload byte -> ChecksumMismatch and wal_is_intact_xcrwal == false.
        let mut bad_mac = wal.clone();
        bad_mac[WAL_MAGIC.len() + WAL_FRAME_HEADER_LEN] ^= 0x01;
        let mut pos2 = WAL_MAGIC.len();
        assert!(matches!(
            decode_wal_record_frame(&bad_mac, &mut pos2),
            Err(WalFrameError::ChecksumMismatch { seq: 1, .. })
        ));
        assert_eq!(pos2, WAL_MAGIC.len());
        assert!(!wal_is_intact_xcrwal(&bad_mac));

        // Truncated frame -> Truncated.
        let mut pos3 = WAL_MAGIC.len();
        assert_eq!(
            decode_wal_record_frame(&wal[..wal.len() - 1], &mut pos3),
            Err(WalFrameError::Truncated)
        );

        // Retired tag with valid checksum -> RetiredTag (never treated as torn).
        let mut retired = Vec::new();
        encode_raw_wal_frame_into(1, TAG_RETIRED_SHIELDED_POOL, &[1, 2, 3], &mut retired).unwrap();
        let mut pos4 = 0;
        assert_eq!(
            decode_wal_record_frame(&retired, &mut pos4),
            Err(WalFrameError::RetiredTag {
                seq: 1,
                tag: TAG_RETIRED_SHIELDED_POOL
            })
        );

        // Unknown tag with valid checksum -> UnknownTag.
        let mut unknown = Vec::new();
        encode_raw_wal_frame_into(2, 250, &[9, 8], &mut unknown).unwrap();
        let mut pos5 = 0;
        assert_eq!(
            decode_wal_record_frame(&unknown, &mut pos5),
            Err(WalFrameError::UnknownTag { seq: 2, tag: 250 })
        );
    }

    #[test]
    fn kv_manifest_wal_bloom_and_sstable_roundtrip_and_corruption_rejection() {
        // Manifest round-trip + corruption checks.
        let manifest = KvManifest {
            wal_seq: 9,
            next_sst_id: 5,
            sst_ids: vec![4, 2, 0],
        };
        let encoded_manifest = manifest.encode().unwrap();
        assert_eq!(encoded_manifest.len(), KV_MANIFEST_MIN_BYTES + 3 * 8);
        assert_eq!(&encoded_manifest[..8], &KV_MANIFEST_MAGIC);
        assert_eq!(KvManifest::decode(&encoded_manifest).unwrap(), manifest);

        let mut bad_manifest = encoded_manifest.clone();
        bad_manifest[10] ^= 0x80;
        assert!(KvManifest::decode(&bad_manifest).is_err());

        // Reject manifest with sst_id >= next_sst_id.
        let bad_id_manifest = KvManifest {
            wal_seq: 1,
            next_sst_id: 2,
            sst_ids: vec![2],
        };
        let raw_bad_id = bad_id_manifest.encode().unwrap();
        assert!(KvManifest::decode(&raw_bad_id).is_err());

        // KV WAL batch frames + replay + torn-tail tolerance + mid-file corruption rejection.
        let b1 = vec![
            BatchOp::Put(b"alpha".to_vec(), b"one".to_vec()),
            BatchOp::Put(b"beta".to_vec(), b"two".to_vec()),
        ];
        let b2 = vec![BatchOp::Delete(b"alpha".to_vec())];
        let f1 = encode_kv_wal_frame(&b1).unwrap();
        let f2 = encode_kv_wal_frame(&b2).unwrap();
        let mut kv_wal = KV_WAL_MAGIC.to_vec();
        kv_wal.extend_from_slice(&f1);
        kv_wal.extend_from_slice(&f2);

        let (replayed, clean_off, torn) = replay_kv_wal_bytes(&kv_wal).unwrap();
        assert!(!torn);
        assert_eq!(clean_off, kv_wal.len());
        assert_eq!(replayed.len(), 2);
        assert_eq!(
            replayed[0],
            vec![
                (b"alpha".to_vec(), Some(b"one".to_vec())),
                (b"beta".to_vec(), Some(b"two".to_vec())),
            ]
        );
        assert_eq!(replayed[1], vec![(b"alpha".to_vec(), None)]);

        // Torn tail at the end of frame 2 -> recovers frame 1 cleanly.
        let (replayed_torn, clean_torn, was_torn) =
            replay_kv_wal_bytes(&kv_wal[..kv_wal.len() - 3]).unwrap();
        assert!(was_torn);
        assert_eq!(clean_torn, KV_WAL_MAGIC.len() + f1.len());
        assert_eq!(replayed_torn.len(), 1);

        // Mid-file checksum corruption in frame 1 (followed by frame 2) -> rejected.
        let mut bad_mid = kv_wal.clone();
        bad_mid[KV_WAL_MAGIC.len() + KV_WAL_FRAME_HEADER_BYTES] ^= 0xFF;
        assert!(replay_kv_wal_bytes(&bad_mid).is_err());

        // Mid-file payload_len corruption in frame 1 (followed by valid frame 2) -> rejected via tail scan.
        let mut bad_len = kv_wal.clone();
        bad_len[KV_WAL_MAGIC.len()..KV_WAL_MAGIC.len() + 4]
            .copy_from_slice(&(999_999u32).to_le_bytes());
        assert!(replay_kv_wal_bytes(&bad_len).is_err());

        // SSTable + sparse index + Bloom filter + 72-byte trailer.
        let mut owned_entries: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
        for i in 0u32..40 {
            let k = format!("key-{i:04}").into_bytes();
            let v = if i % 7 == 0 {
                None
            } else {
                Some(format!("val-{i:04}").into_bytes())
            };
            owned_entries.push((k, v));
        }
        let refs: Vec<(&[u8], Option<&[u8]>)> = owned_entries
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_deref()))
            .collect();
        let sst = encode_kv_sst_bytes(refs, owned_entries.len()).unwrap();
        assert_eq!(&sst[sst.len() - 8..], &KV_SST_MAGIC);

        let meta = decode_kv_sst_meta(&sst).unwrap();
        assert_eq!(meta.trailer.entry_count, 40);
        assert_eq!(meta.index.len(), 40usize.div_ceil(KV_SPARSE_INDEX_STRIDE));
        assert_eq!(meta.min_key, b"key-0000");
        assert_eq!(meta.max_key, b"key-0039");

        // Verify every key (puts and tombstones) and Bloom/bounds rejection.
        for (k, v) in &owned_entries {
            let (lookup, skipped) = kv_sst_lookup_bytes(&sst, &meta, k).unwrap();
            assert!(!skipped);
            assert_eq!(lookup, KvSstLookup::Found(v.clone()));
        }
        let (absent_oob, _) = kv_sst_lookup_bytes(&sst, &meta, b"zzz").unwrap();
        assert_eq!(absent_oob, KvSstLookup::NotFound);

        let all = kv_sst_decode_all_records(&sst[..meta.trailer.index_offset as usize]).unwrap();
        assert_eq!(all, owned_entries);

        // Corrupting any byte inside the SSTable fails full-file SHA3-256 verification.
        let mut bad_sst = sst.clone();
        bad_sst[5] ^= 0x01;
        assert!(decode_kv_sst_meta(&bad_sst).is_err());

        // Bloom filter standalone encode/decode & prefix/filename helpers.
        let mut bloom_wire = Vec::new();
        meta.bloom.encode_into(&mut bloom_wire).unwrap();
        assert_eq!(KvBloomFilter::decode(&bloom_wire).unwrap(), meta.bloom);
        assert_eq!(kv_prefix_upper_bound(b"abc"), Some(b"abd".to_vec()));
        assert_eq!(kv_prefix_upper_bound(&[0xFF, 0xFF]), None);
        assert_eq!(
            kv_parse_numbered_file("sst-42.dat", "sst-", ".dat"),
            Some(42)
        );
        assert_eq!(kv_parse_numbered_file("wal-7.log", "wal-", ".log"), Some(7));
    }

    #[test]
    fn raid6_gf256_inverses_and_single_plus_dual_sector_erasure_recovery() {
        // Exhaustively verify GF(2^8) (0x11D) multiplicative inverses for all 255 nonzero elements.
        for x in 1u8..=255 {
            assert_eq!(gf256_mul(x, gf256_inv(x)), 1);
        }

        // Build a 22,000-byte payload (6 sectors, 1 stripe group) and parity sidecar.
        let original: Vec<u8> = (0..22_000usize)
            .map(|i| (i.wrapping_mul(73) ^ (i >> 5)) as u8)
            .collect();
        let parity = encode_wal_parity_sidecar(&original);
        let hdr = parse_wal_parity_header(&parity).unwrap();
        assert!(hdr.is_v2);
        assert_eq!(hdr.wal_len, 22_000);
        assert_eq!(hdr.stripe_groups, 1);

        // S3-01: XCRSCRB3 encodes u64 stripe_groups (> u32::MAX -> > 256 TiB WALs) losslessly!
        let v3_sidecar = encode_wal_parity_sidecar_v3(&original);
        assert_eq!(&v3_sidecar[..8], &SCRUB_MAGIC_V3);
        let hdr_v3 = parse_wal_parity_header(&v3_sidecar).unwrap();
        assert!(hdr_v3.is_v3);
        assert_eq!(hdr_v3.wal_len, 22_000);
        assert_eq!(hdr_v3.stripe_groups, 1);
        assert_eq!(hdr_v3.wal_digest, Some(sha256(&original)));
        let mut damaged_v3 = original.clone();
        damaged_v3[100..200].fill(0xAA);
        assert_eq!(
            verify_and_heal_wal_bytes(&mut damaged_v3, &v3_sidecar).unwrap(),
            1
        );
        assert_eq!(damaged_v3, original);

        // Synthetic >256 TiB XCRSCRB3 header (`stripe_groups = u32::MAX + 77`) parses without u32 truncation.
        let huge_groups = u64::from(u32::MAX) + 77;
        let huge_wal_len =
            huge_groups * (SCRUB_STRIPE_SECTORS as u64) * (SCRUB_SECTOR_BYTES as u64);
        let digest = sha256(b"huge-wal");
        let mut huge_v3 = encode_wal_parity_header_v3(huge_wal_len, huge_groups, digest).to_vec();
        let mac = domain_hash(WAL_SCRUB_MAC_DOMAIN, &[&huge_v3]);
        huge_v3.extend_from_slice(mac.as_bytes());
        let parsed_huge = parse_wal_parity_header(&huge_v3).unwrap();
        assert!(parsed_huge.is_v3);
        assert_eq!(parsed_huge.wal_len, huge_wal_len);
        assert_eq!(parsed_huge.stripe_groups, huge_groups);
        assert_eq!(parsed_huge.wal_digest, Some(digest));
        assert_eq!(hdr.wal_digest, Some(sha256(&original)));

        // Dual-sector corruption (sector 1 and sector 4).
        let mut damaged_dual = original.clone();
        damaged_dual[5_000..5_128].fill(0xFF);
        damaged_dual[17_500..17_900].fill(0x00);
        assert_eq!(
            verify_and_heal_wal_bytes(&mut damaged_dual, &parity).unwrap(),
            2
        );
        assert_eq!(damaged_dual, original);

        // Single-sector corruption healed via P.
        let mut damaged_one = original.clone();
        damaged_one[100..200].fill(0xAA);
        assert_eq!(
            verify_and_heal_wal_bytes(&mut damaged_one, &parity).unwrap(),
            1
        );
        assert_eq!(damaged_one, original);

        // Single-sector corruption healed via Q when P block itself is damaged in sidecar!
        // Re-sign sidecar MAC after flipping a byte inside P block (so P's SHA-256 fails while Q's passes).
        let mut parity_bad_p = parity.clone();
        let body_end = parity_bad_p.len() - 32;
        // Stripe 0 layout: 52B header + 1B count + 6*32B sec_hashes + 32B p_hash + 32B q_hash + 4096B P + 4096B Q
        let p_offset = 52 + 1 + 6 * 32 + 64;
        parity_bad_p[p_offset] ^= 0x55;
        let resigned = domain_hash(WAL_SCRUB_MAC_DOMAIN, &[&parity_bad_p[..body_end]]);
        parity_bad_p[body_end..].copy_from_slice(resigned.as_bytes());

        let mut damaged_q = original.clone();
        damaged_q[9_000..9_100].fill(0x33);
        assert_eq!(
            verify_and_heal_wal_bytes(&mut damaged_q, &parity_bad_p).unwrap(),
            1
        );
        assert_eq!(damaged_q, original);

        // Triple-sector corruption in one stripe -> unrecoverable Err, buffer left untouched.
        let mut damaged_three = original.clone();
        damaged_three[10] ^= 0xFF;
        damaged_three[5_000] ^= 0xFF;
        damaged_three[10_000] ^= 0xFF;
        let snapshot = damaged_three.clone();
        assert!(verify_and_heal_wal_bytes(&mut damaged_three, &parity).is_err());
        assert_eq!(damaged_three, snapshot);

        // Tampered sidecar MAC -> rejected.
        let mut bad_parity = parity.clone();
        let last = bad_parity.len() - 1;
        bad_parity[last] ^= 0x01;
        let mut buf = original.clone();
        assert!(verify_and_heal_wal_bytes(&mut buf, &bad_parity).is_err());

        // NODE-05 guard: an intact XCRWAL02 of the exact same byte length is never overwritten by
        // a stale parity sidecar belonging to a different WAL.
        let mut wal_a = WAL_MAGIC.to_vec();
        encode_wal_record_frame_into(
            &WalRecord::OpenSeal {
                epoch: EpochId(1),
                time_unix: 100,
            },
            1,
            &mut wal_a,
        )
        .unwrap();
        let mut wal_b = WAL_MAGIC.to_vec();
        encode_wal_record_frame_into(
            &WalRecord::OpenSeal {
                epoch: EpochId(2),
                time_unix: 200,
            },
            1,
            &mut wal_b,
        )
        .unwrap();
        assert_eq!(wal_a.len(), wal_b.len());
        let parity_a = encode_wal_parity_sidecar(&wal_a);
        let wal_b_orig = wal_b.clone();
        assert_eq!(verify_and_heal_wal_bytes(&mut wal_b, &parity_a).unwrap(), 0);
        assert_eq!(wal_b, wal_b_orig);
    }

    #[test]
    fn node_envelopes_roundtrip_and_reject_tampering() {
        // 4.1 seal_chain.bin + seal_chain_root.bin (40B / 57B / 73B)
        let mut chain_bytes = SEAL_CHAIN_MAGIC.to_vec();
        encode_seal_chain_record_into(b"link-body", &mut chain_bytes).unwrap();
        encode_seal_chain_record_into(b"handover-body", &mut chain_bytes).unwrap();
        let (recs, clean_len) = decode_seal_chain_file(&chain_bytes).unwrap();
        assert_eq!(recs, vec![&b"link-body"[..], &b"handover-body"[..]]);
        assert_eq!(clean_len, chain_bytes.len());
        // Torn trailing byte is dropped cleanly.
        let mut torn_chain = chain_bytes.clone();
        torn_chain.extend_from_slice(&[0x05, 0x00]);
        let (recs2, clean2) = decode_seal_chain_file(&torn_chain).unwrap();
        assert_eq!(recs2.len(), 2);
        assert_eq!(clean2, chain_bytes.len());

        let sc_v1 = StateCommitment::v1(Hash32([0x11; 32]));
        let sc_v2 = StateCommitment::V2_384([0x22; 48]);
        let sc_v3 = StateCommitment::V3_512([0x33; 64]);
        let mut r1 = encode_seal_chain_root(EpochId(10), sc_v1);
        let r2 = encode_seal_chain_root(EpochId(11), sc_v2);
        let r3 = encode_seal_chain_root(EpochId(12), sc_v3);
        assert_eq!(&r1[..8], &SEAL_CHAIN_ROOT_MAGIC_V2);
        assert_eq!(&r2[..8], &SEAL_CHAIN_ROOT_MAGIC_V2);
        assert_eq!(&r3[..8], &SEAL_CHAIN_ROOT_MAGIC_V2);
        assert_eq!(decode_seal_chain_root(&r1), Some((EpochId(10), sc_v1)));
        assert_eq!(decode_seal_chain_root(&r2), Some((EpochId(11), sc_v2)));
        assert_eq!(decode_seal_chain_root(&r3), Some((EpochId(12), sc_v3)));
        assert_eq!(decode_seal_chain_root(&r1[..r1.len() - 1]), None);
        r1[10] ^= 0x01;
        assert_eq!(decode_seal_chain_root(&r1), None);
        // Legacy 40B/57B/73B `seal_chain_root.bin` files remain backward-readable.
        let mut legacy_r1 = EpochId(10).0.to_le_bytes().to_vec();
        legacy_r1.extend_from_slice(&[0x11; 32]);
        assert_eq!(
            decode_seal_chain_root(&legacy_r1),
            Some((EpochId(10), sc_v1))
        );

        // 4.2 seal_snapshots (XCRSSN01, XCRSSN02 & XCRSSN03)
        let s1 = encode_seal_snapshot_envelope(EpochId(5), sc_v1, 2, b"framed-items-v1");
        assert_eq!(&s1[..8], &SEAL_SNAPSHOT_MAGIC);
        let d1 = decode_seal_snapshot_envelope(&s1).unwrap();
        assert_eq!(d1.epoch, EpochId(5));
        assert_eq!(d1.commitment, sc_v1);
        assert_eq!(d1.item_count, 2);
        assert_eq!(d1.framed_items, b"framed-items-v1");

        let mut s2 = encode_seal_snapshot_envelope(EpochId(6), sc_v2, 3, b"framed-items-v2");
        assert_eq!(&s2[..8], &SEAL_SNAPSHOT_MAGIC_V2);
        let d2 = decode_seal_snapshot_envelope(&s2).unwrap();
        assert_eq!(d2.commitment, sc_v2);
        assert_eq!(d2.item_count, 3);
        s2[12] ^= 0x01;
        assert!(decode_seal_snapshot_envelope(&s2).is_none());

        // Auto-upgrade to XCRSSN03 above u32::MAX (WAL Audit H-6) and explicit V3 for all widths.
        let large_count = u64::from(u32::MAX) + 705_032_705; // 5_000_000_000
        let mut s3_auto =
            encode_seal_snapshot_envelope(EpochId(7), sc_v1, large_count, b"framed-items-v3-auto");
        assert_eq!(&s3_auto[..8], &SEAL_SNAPSHOT_MAGIC_V3);
        let d3_auto = decode_seal_snapshot_envelope(&s3_auto).unwrap();
        assert_eq!(d3_auto.epoch, EpochId(7));
        assert_eq!(d3_auto.commitment, sc_v1);
        assert_eq!(d3_auto.item_count, large_count);
        assert_eq!(d3_auto.framed_items, b"framed-items-v3-auto");
        s3_auto[20] ^= 0x80;
        assert!(decode_seal_snapshot_envelope(&s3_auto).is_none());

        for (ep, sc, cnt) in [
            (EpochId(8), sc_v1, 42u64),
            (EpochId(9), sc_v2, u64::from(u32::MAX) + 1),
            (EpochId(10), sc_v3, u64::MAX),
        ] {
            let s3 = encode_seal_snapshot_envelope_v3(ep, sc, cnt, b"v3-payload");
            assert_eq!(&s3[..8], &SEAL_SNAPSHOT_MAGIC_V3);
            let d3 = decode_seal_snapshot_envelope(&s3).unwrap();
            assert_eq!(d3.epoch, ep);
            assert_eq!(d3.commitment, sc);
            assert_eq!(d3.item_count, cnt);
            assert_eq!(d3.framed_items, b"v3-payload");
        }

        // 4.3 epoch_state.bin (XCREPST2 `i128` > i64::MAX + legacy XCREPST1 backward read)
        for fee in [
            -42i128,
            i128::from(i64::MAX) + 500_000_000_000_000i128,
            i128::from(i64::MIN) - 999_999_999_999i128,
        ] {
            let ep_hdr = EpochStateHeader {
                active_epoch: EpochId(99),
                active_epoch_seed: Hash32([0xAB; 32]),
                endurance_balance: Amount::from_bits(123_456),
                unsettled_fee_bits: fee,
            };
            let mut ep_bytes = encode_epoch_state_envelope(&ep_hdr, b"members-and-bundles");
            assert_eq!(&ep_bytes[..8], &EPOCH_STATE_MAGIC_V2);
            let (dec_hdr, dec_tail) = decode_epoch_state_envelope(&ep_bytes).unwrap();
            assert_eq!(dec_hdr, ep_hdr);
            assert_eq!(dec_tail, b"members-and-bundles");
            ep_bytes[16] ^= 0x01;
            assert!(decode_epoch_state_envelope(&ep_bytes).is_none());
        }
        // Legacy XCREPST1 (`i64`) still decodes cleanly into `i128`:
        let mut legacy_v1 = Vec::new();
        legacy_v1.extend_from_slice(&EPOCH_STATE_MAGIC_V1);
        legacy_v1.extend_from_slice(&99u64.to_le_bytes());
        legacy_v1.extend_from_slice(&[0xAB; 32]);
        legacy_v1.extend_from_slice(&123_456u128.to_le_bytes());
        legacy_v1.extend_from_slice(&(-42i64).to_le_bytes());
        legacy_v1.extend_from_slice(b"legacy-tail");
        finalize_epoch_state_envelope(&mut legacy_v1);
        let (v1_hdr, v1_tail) = decode_epoch_state_envelope(&legacy_v1).unwrap();
        assert_eq!(v1_hdr.unsettled_fee_bits, -42i128);
        assert_eq!(v1_tail, b"legacy-tail");

        // 4.4 last_seal_shares.bin (XCRLSS02)
        let lss = encode_last_seal_shares_envelope(EpochId(44), b"genesis-wire");
        assert_eq!(
            decode_last_seal_shares_envelope(&lss),
            Some((EpochId(44), &b"genesis-wire"[..]))
        );
        assert!(decode_last_seal_shares_envelope(b"XCRLSS0100000000").is_none());

        // 4.5 stealth_v3_meta + stealth_memos
        let addr = Address::from_bytes([0x44; 32]);
        let key = stealth_v3_meta_key(&[0x55; 32], 0x07, &[0x66; 12]);
        let mut v3_map = StealthV3MetaMap::new();
        v3_map.insert((addr, key), ([0x77; 16], vec![1, 2, 3, 4]));
        let v3_wire = encode_stealth_v3_meta_map(&v3_map);
        assert_eq!(decode_stealth_v3_meta_bytes(&v3_wire).unwrap(), v3_map);
        // Trailing partial bytes rejected by strict decoder; recover stops cleanly before tail.
        let mut v3_torn = v3_wire.clone();
        v3_torn.extend_from_slice(&[0xAA, 0xBB]);
        assert!(decode_stealth_v3_meta_bytes(&v3_torn).is_err());
        assert_eq!(
            decode_stealth_v3_meta_bytes_recover(&v3_torn),
            (v3_map.clone(), v3_wire.len())
        );

        let mut memos = BTreeMap::new();
        memos.insert(addr, vec![0xAA; 20]);
        let memo_wire = encode_stealth_memos_map(&memos);
        assert_eq!(decode_stealth_memos_bytes(&memo_wire).unwrap(), memos);
        let mut memo_torn = memo_wire.clone();
        memo_torn.push(0xCC);
        assert!(decode_stealth_memos_bytes(&memo_torn).is_err());
        assert_eq!(
            decode_stealth_memos_bytes_recover(&memo_torn),
            (memos.clone(), memo_wire.len())
        );

        // stealth_directory strict vs crash-recovery trailing-byte checks
        let mut dir_corrupt = vec![0xFFu8; xcr_crypto::STEALTH_META_ADDRESS_BYTES];
        assert!(decode_stealth_directory(&dir_corrupt).is_err());
        dir_corrupt.push(0x01);
        assert!(decode_stealth_directory(&dir_corrupt).is_err());
        let (rec_dir, clean_len) = decode_stealth_directory_recover(&dir_corrupt);
        assert!(rec_dir.is_empty());
        assert_eq!(clean_len, xcr_crypto::STEALTH_META_ADDRESS_BYTES);

        // 4.6 payment_guards.bin (XCRPGRD1)
        let mut frozen = BTreeSet::new();
        frozen.insert(addr);
        let mut frozen_stealth = BTreeSet::new();
        let s_addr = Address::from_bytes([0x88; 32]);
        frozen_stealth.insert(s_addr);
        let pg_wire = encode_payment_guards_journal(
            EpochId(12),
            &frozen,
            &frozen_stealth,
            [&b"vote-req-msg"[..]],
        )
        .unwrap();
        let pg_entries = decode_payment_guards_journal(&pg_wire).unwrap();
        assert_eq!(
            pg_entries,
            vec![
                PaymentGuardEntry::FrozenEpoch(EpochId(12)),
                PaymentGuardEntry::FrozenAccount(addr),
                PaymentGuardEntry::FrozenStealth(s_addr),
                PaymentGuardEntry::LockedPayment(b"vote-req-msg"),
            ]
        );

        // 4.7 pool_spend_votes.bin (XCRPSV01)
        let mut psv = BTreeMap::new();
        psv.insert(
            Hash32([0x01; 32]),
            vec![Hash32([0x02; 32]), Hash32([0x03; 32])],
        );
        let mut psv_wire = encode_pool_spend_votes(EpochId(21), true, &psv);
        assert_eq!(
            decode_pool_spend_votes(&psv_wire),
            Some((EpochId(21), true, psv.clone()))
        );
        psv_wire[10] ^= 0x01;
        assert!(decode_pool_spend_votes(&psv_wire).is_none());

        // 4.8 & 4.9 SideLog (XCRCMT01 / XCRRCP01)
        let c_keep = encode_commit_keep_body(b"commit-msg");
        let c_drop = encode_commit_drop_body(&Hash32([0x99; 32]));
        let c_file = encode_side_log_file(
            COMMITS_MAGIC,
            COMMITS_DOMAIN,
            [c_keep.as_slice(), &c_drop[..]],
        );
        let (c_bodies, c_clean) = decode_side_log_bytes(&c_file, COMMITS_MAGIC, COMMITS_DOMAIN);
        assert_eq!(c_bodies, vec![c_keep.as_slice(), &c_drop[..]]);
        assert_eq!(c_clean, c_file.len());
        // Wrong domain fails authentication at record 0.
        let (bad_dom, bad_clean) = decode_side_log_bytes(&c_file, COMMITS_MAGIC, RECEIPTS_DOMAIN);
        assert!(bad_dom.is_empty());
        assert_eq!(bad_clean, 8);

        let r_keep = encode_receipt_keep_body(&Hash32([0x12; 32]), b"rpc-resp");
        let r_drop = encode_receipt_drop_body(&Hash32([0x34; 32]));
        let r_file = encode_side_log_file(
            RECEIPTS_MAGIC,
            RECEIPTS_DOMAIN,
            [r_keep.as_slice(), &r_drop[..]],
        );
        let (r_bodies, r_clean) = decode_side_log_bytes(&r_file, RECEIPTS_MAGIC, RECEIPTS_DOMAIN);
        assert_eq!(r_bodies, vec![r_keep.as_slice(), &r_drop[..]]);
        assert_eq!(r_clean, r_file.len());

        // 4.10 dtn_bridge_nullifiers.bin (XBN1)
        let mut bn = BTreeMap::new();
        bn.insert(Hash32([0xA1; 32]), BRIDGE_NULLIFIER_KIND_SUBMITTED);
        bn.insert(Hash32([0xB2; 32]), BRIDGE_NULLIFIER_KIND_DELIVERED);
        let bn_wire = encode_bridge_nullifiers(&bn);
        assert_eq!(&bn_wire[..4], &BRIDGE_NULLIFIER_STORE_MAGIC);
        assert_eq!(decode_bridge_nullifiers(&bn_wire), Some(bn));
        assert!(decode_bridge_nullifiers(&bn_wire[..bn_wire.len() - 1]).is_none());

        // 4.11 XCRNKEY1, XCRSEED1, pay_to.pub, XCRPOL01
        let seed = [0x5A; 32];
        let nkey = encode_node_key_file(&seed);
        assert_eq!(decode_node_key_file(&nkey), Some(seed));
        assert_eq!(decode_wallet_seed_file(&nkey), None);
        let wseed = encode_wallet_seed_file(&seed);
        assert_eq!(decode_wallet_seed_file(&wseed), Some(seed));
        assert_eq!(decode_node_key_file(&wseed), None);

        let owner_seed = [0x11; 32];
        let pk = xcr_contracts::keys::account_keypair(&owner_seed).public_key();
        let pk_bytes = pay_to_bytes(&pk);
        assert_eq!(pay_to_pubkey(&pk_bytes), Some(pk));
        assert_eq!(pay_to_target(&pk_bytes), Some(RewardTarget::Pubkey(pk)));
        let handle_bytes = pay_to_handle_bytes("@Alice.XCR").unwrap();
        assert_eq!(handle_bytes, b"@alice.xcr");
        assert_eq!(
            pay_to_target(&handle_bytes),
            Some(RewardTarget::Handle("alice".to_owned()))
        );

        let policy = SignedRewardPolicy::sign(
            &owner_seed,
            3,
            vec![
                RewardTargetSpec::pubkey(pk, 50).unwrap(),
                RewardTargetSpec::handle("@Alice.XCR", 50).unwrap(),
            ],
        )
        .unwrap();
        assert!(policy.verify());
        assert_eq!(
            policy.select_target(EpochId(0)).unwrap().target,
            RewardTarget::Pubkey(pk)
        );
        assert_eq!(
            policy.select_target(EpochId(1)).unwrap().target,
            RewardTarget::Handle("alice".to_owned())
        );

        let mut pol_wire = policy.to_bytes();
        assert_eq!(&pol_wire[..8], &REWARD_POLICY_MAGIC);
        let decoded_pol = SignedRewardPolicy::from_bytes(&pol_wire).unwrap();
        assert_eq!(decoded_pol, policy);

        // Tampering with revision invalidates signature verification.
        pol_wire[8 + 33] ^= 0x01;
        assert!(SignedRewardPolicy::from_bytes(&pol_wire).is_err());
    }

    #[test]
    fn payment_guards_and_bridge_nullifiers_authenticate_mac_and_fail_closed_high_04() {
        // 1. payment_guards.bin (XCRPGRD2): every single 1-byte flip anywhere in the file MUST
        //    fail closed in BOTH strict and Option decoders (never silently dropping locks!).
        let addr1 = Address::from_bytes([0x11; 32]);
        let addr2 = Address::from_bytes([0x22; 32]);
        let stealth1 = Address::from_bytes([0x33; 32]);
        let mut frozen = BTreeSet::new();
        frozen.insert(addr1);
        frozen.insert(addr2);
        let mut frozen_stealth = BTreeSet::new();
        frozen_stealth.insert(stealth1);
        let pg_wire = encode_payment_guards_journal(
            EpochId(77),
            &frozen,
            &frozen_stealth,
            [&b"vote-lock-1"[..], &b"vote-lock-2"[..]],
        )
        .unwrap();
        assert_eq!(&pg_wire[..8], &PAYMENT_GUARDS_MAGIC_V2);
        let strict_ok = decode_payment_guards_journal_strict(&pg_wire).unwrap();
        assert_eq!(strict_ok.len(), 6);
        assert_eq!(
            decode_payment_guards_journal(&pg_wire).as_deref(),
            Some(strict_ok.as_slice())
        );

        // Flip every single byte offset across magic, tag, len, hdr_check, body, and MAC.
        for idx in 0..pg_wire.len() {
            let mut tampered = pg_wire.clone();
            tampered[idx] ^= 0x01;
            assert!(
                decode_payment_guards_journal_strict(&tampered).is_err(),
                "strict decoder accepted 1-byte flip at offset {idx}"
            );
            assert!(
                decode_payment_guards_journal(&tampered).is_none(),
                "Option decoder silently accepted 1-byte flip at offset {idx}"
            );
        }

        // Genuine crash-truncated final XCRPGRD2 append: strict rejects with Err, while restart
        // recovery (`decode_payment_guards_journal`) stops cleanly before the torn tail.
        let truncated_pg = &pg_wire[..pg_wire.len() - 7];
        assert!(decode_payment_guards_journal_strict(truncated_pg).is_err());
        let recovered = decode_payment_guards_journal(truncated_pg).unwrap();
        assert_eq!(recovered.len(), 5);

        // Legacy XCRPGRD1 must fail closed on unknown tag or truncation (no silent `break`).
        let mut legacy_pg = PAYMENT_GUARDS_MAGIC_V1.to_vec();
        legacy_pg.push(PAYMENT_GUARD_ENTRY_FROZEN_EPOCH);
        legacy_pg.extend_from_slice(&77u64.to_le_bytes());
        legacy_pg.push(PAYMENT_GUARD_ENTRY_FROZEN_ACCOUNT);
        legacy_pg.extend_from_slice(addr1.as_bytes());
        assert_eq!(
            decode_payment_guards_journal_strict(&legacy_pg)
                .unwrap()
                .len(),
            2
        );
        let mut bad_legacy_tag = legacy_pg.clone();
        bad_legacy_tag[8 + 9] = 0xFE;
        assert!(decode_payment_guards_journal_strict(&bad_legacy_tag).is_err());
        assert!(decode_payment_guards_journal(&bad_legacy_tag).is_none());
        let trunc_legacy = &legacy_pg[..legacy_pg.len() - 3];
        assert!(decode_payment_guards_journal_strict(trunc_legacy).is_err());
        assert!(decode_payment_guards_journal(trunc_legacy).is_none());

        // 2. dtn_bridge_nullifiers.bin (XBN2): every 1-byte flip anywhere fails closed!
        let mut bn = BTreeMap::new();
        bn.insert(Hash32([0xA1; 32]), BRIDGE_NULLIFIER_KIND_SUBMITTED);
        bn.insert(Hash32([0xB2; 32]), BRIDGE_NULLIFIER_KIND_DELIVERED);
        bn.insert(Hash32([0xC3; 32]), BRIDGE_NULLIFIER_KIND_SUBMITTED);
        let bn_wire = encode_bridge_nullifiers(&bn);
        assert_eq!(&bn_wire[..4], &BRIDGE_NULLIFIER_STORE_MAGIC_V2);
        assert_eq!(decode_bridge_nullifiers_strict(&bn_wire).unwrap(), bn);
        for idx in 0..bn_wire.len() {
            let mut tampered = bn_wire.clone();
            tampered[idx] ^= 0x80;
            assert!(
                decode_bridge_nullifiers_strict(&tampered).is_err(),
                "XBN2 strict decoder accepted 1-byte flip at offset {idx}"
            );
            assert!(
                decode_bridge_nullifiers(&tampered).is_none(),
                "XBN2 Option decoder accepted 1-byte flip at offset {idx}"
            );
        }
        // Legacy XBN1 with invalid kind byte must fail closed instead of silently skipping.
        let mut bad_xbn1 = BRIDGE_NULLIFIER_STORE_MAGIC_V1.to_vec();
        bad_xbn1.extend_from_slice(&1u32.to_le_bytes());
        bad_xbn1.extend_from_slice(&[0xD4; 32]);
        bad_xbn1.push(99);
        assert!(decode_bridge_nullifiers_strict(&bad_xbn1).is_err());
        assert!(decode_bridge_nullifiers(&bad_xbn1).is_none());

        // 3. seal_chain_root.bin (XCRSCR02) & last_seal_shares.bin (XCRLSS03): MAC verified.
        let sc = StateCommitment::V1_256(Hash32([0x55; 32]));
        let scr_wire = encode_seal_chain_root(EpochId(12), sc);
        assert_eq!(&scr_wire[..8], &SEAL_CHAIN_ROOT_MAGIC_V2);
        assert_eq!(
            decode_seal_chain_root_strict(&scr_wire).unwrap(),
            (EpochId(12), sc)
        );
        for idx in 0..scr_wire.len() {
            let mut t = scr_wire.clone();
            t[idx] ^= 0x01;
            assert!(decode_seal_chain_root_strict(&t).is_err());
            assert!(decode_seal_chain_root(&t).is_none());
        }

        let lss_wire = encode_last_seal_shares_envelope(EpochId(88), b"shares-body");
        assert_eq!(&lss_wire[..8], &LAST_SEAL_SHARES_MAGIC_V3);
        assert_eq!(
            decode_last_seal_shares_envelope_strict(&lss_wire).unwrap(),
            (EpochId(88), &b"shares-body"[..])
        );
        for idx in 0..lss_wire.len() {
            let mut t = lss_wire.clone();
            t[idx] ^= 0x01;
            assert!(decode_last_seal_shares_envelope_strict(&t).is_err());
            assert!(decode_last_seal_shares_envelope(&t).is_none());
        }

        // 4. 06 LOW-01 & LOW-02 edge guards: empty SST index never panics; zero-len memo rejected.
        assert_eq!(kv_sst_block_range(&[], 256, b"key"), (0, 256));
        let mut zero_memo = Vec::new();
        zero_memo.extend_from_slice(addr1.as_bytes());
        zero_memo.extend_from_slice(&0u16.to_le_bytes());
        assert!(decode_stealth_memos_bytes(&zero_memo).is_err());
        assert_eq!(decode_stealth_memos_bytes_recover(&zero_memo).0.len(), 0);
    }

    #[test]
    fn decode_seal_chain_root_strict_fails_closed_on_legacy_trailing_and_bad_len() {
        for sc in [
            StateCommitment::V1_256(Hash32([0x11; 32])),
            StateCommitment::V2_384([0x22; 48]),
            StateCommitment::V3_512([0x33; 64]),
        ] {
            let valid = encode_seal_chain_root(EpochId(42), sc);
            assert_eq!(
                decode_seal_chain_root_strict(&valid).unwrap(),
                (EpochId(42), sc)
            );
            // Trailing byte MUST be rejected in both strict and Option decoders.
            let mut trailing = valid.clone();
            trailing.push(0x00);
            assert!(decode_seal_chain_root_strict(&trailing).is_err());
            assert!(decode_seal_chain_root(&trailing).is_none());
        }

        // Legacy unauthenticated 40B / 57B / 73B files MUST be rejected by strict decoder.
        let mut legacy40 = EpochId(7).0.to_le_bytes().to_vec();
        legacy40.extend_from_slice(&[0xAA; 32]);
        assert!(decode_seal_chain_root_strict(&legacy40).is_err());
        assert_eq!(
            decode_seal_chain_root(&legacy40),
            Some((EpochId(7), StateCommitment::V1_256(Hash32([0xAA; 32]))))
        );

        let mut legacy57 = EpochId(8).0.to_le_bytes().to_vec();
        legacy57.extend_from_slice(&StateCommitment::V2_384([0xBB; 48]).to_bytes());
        assert!(decode_seal_chain_root_strict(&legacy57).is_err());
        assert_eq!(
            decode_seal_chain_root(&legacy57),
            Some((EpochId(8), StateCommitment::V2_384([0xBB; 48])))
        );

        // Corrupted `XCR*`-prefixed 40-byte file MUST fail closed in BOTH strict and Option decoders.
        let mut bad_xcr_40 = b"XCRSCR02".to_vec();
        bad_xcr_40.resize(40, 0x55);
        assert!(decode_seal_chain_root_strict(&bad_xcr_40).is_err());
        assert!(decode_seal_chain_root(&bad_xcr_40).is_none());

        // Forged MAC with bogus `sc_len` (e.g. `10` != 33/49/65) MUST fail closed.
        let mut bad_len = Vec::new();
        bad_len.extend_from_slice(&SEAL_CHAIN_ROOT_MAGIC_V2);
        bad_len.extend_from_slice(&9u64.to_le_bytes());
        bad_len.push(10u8);
        bad_len.extend_from_slice(&[0x01; 10]);
        let forged_mac = domain_hash(SEAL_CHAIN_DOMAIN, &[&bad_len]);
        bad_len.extend_from_slice(forged_mac.as_bytes());
        assert!(decode_seal_chain_root_strict(&bad_len).is_err());
        assert!(decode_seal_chain_root(&bad_len).is_none());
    }

    #[test]
    fn absorbed_store_and_node_magics_roundtrip_and_reject_corruption() {
        // 1. `XCRPND02` pending atomic WAL group sidecar
        let pre_tail = [0x9Au8; 16];
        let group = b"atomic-group-frames";
        let mut pnd = encode_pending_wal_group_v2(4_096, &pre_tail, group).unwrap();
        assert_eq!(&pnd[..8], &WAL_PENDING_V2_MAGIC);
        let dec_pnd = decode_pending_wal_group_v2(&pnd).unwrap();
        assert_eq!(dec_pnd.len_before, 4_096);
        assert_eq!(dec_pnd.pre_tail_len, 16);
        assert_eq!(dec_pnd.pre_tail, pre_tail);
        assert_eq!(dec_pnd.group, group);
        pnd[12] ^= 0x01;
        assert!(decode_pending_wal_group_v2(&pnd).is_err());
        assert!(encode_pending_wal_group_v2(4, &[0u8; 8], group).is_err());
        assert!(encode_pending_wal_group_v2(100, &[0u8; 7], group).is_err());
        assert!(encode_pending_wal_group_v2(100, &[0u8; 8], b"").is_err());

        // 2. `XCRSST02` two-level partitioned SSTable 80-byte trailer
        let sst2 = KvSstV2Trailer {
            top_index_offset: 1_024,
            footer_offset: 1_536,
            entry_count: 500,
            block_count: 12,
            partition_count: 2,
            checksum: [0xC2; 32],
        };
        let mut sst2_bytes = sst2.encode();
        assert_eq!(sst2_bytes.len(), KV_SST_V2_TRAILER_BYTES);
        assert_eq!(&sst2_bytes[72..80], &KV_SST_V2_MAGIC);
        assert_eq!(KvSstV2Trailer::decode(&sst2_bytes, 2_048).unwrap(), sst2);
        // Reject file_bytes too small for footer_offset + trailer.
        assert!(KvSstV2Trailer::decode(&sst2_bytes, 1_500).is_err());
        sst2_bytes[79] ^= 0x01;
        assert!(KvSstV2Trailer::decode(&sst2_bytes, 2_048).is_err());

        // 3. `XCRSNP01` immutable paged disk snapshot header, page index, & 64-byte trailer
        let digest = Hash32([0xD3; 32]);
        let snp_hdr = DiskSnapshotHeader {
            epoch: EpochId(99),
            state_root: Hash32([0x44; 32]),
            state_commitment_bytes: StateCommitment::V2_384([0x55; 48]).to_bytes(),
            circulating_supply: Amount::from_bits(1_000_000),
            total_burned: Amount::from_bits(5_000),
            item_count: 12_345,
            page_count: 3,
            total_payload_bytes: 98_304,
            page_size_bytes: 32_768,
            snapshot_digest: digest,
        };
        let mut hdr_body = snp_hdr.encode_body().unwrap();
        assert_eq!(
            DiskSnapshotHeader::decode_body(&hdr_body, digest).unwrap(),
            snp_hdr
        );
        hdr_body.push(0xFF);
        assert!(DiskSnapshotHeader::decode_body(&hdr_body, digest).is_err());

        let page_ent = DiskSnapshotPageIndexEntry {
            offset: 65_536,
            len: 32_768,
            sha3_256: [0xE4; 32],
        };
        let ent_bytes = page_ent.encode();
        assert_eq!(
            DiskSnapshotPageIndexEntry::decode(&ent_bytes).unwrap(),
            page_ent
        );
        assert!(DiskSnapshotPageIndexEntry::decode(&ent_bytes[..43]).is_err());

        let page_index_off = 98_304u64;
        let header_off = page_index_off + 3 * DISK_SNAPSHOT_PAGE_INDEX_ENTRY_BYTES as u64;
        let file_bytes = header_off + 200 + DISK_SNAPSHOT_TRAILER_BYTES as u64;
        let snp_tr = DiskSnapshotTrailer {
            header_offset: header_off,
            page_index_offset: page_index_off,
            page_count: 3,
            snapshot_digest: digest,
        };
        let mut tr_bytes = snp_tr.encode();
        assert_eq!(&tr_bytes[56..64], &DISK_SNAPSHOT_MAGIC);
        assert_eq!(
            DiskSnapshotTrailer::decode(&tr_bytes, file_bytes).unwrap(),
            snp_tr
        );
        tr_bytes[63] ^= 0x01;
        assert!(DiskSnapshotTrailer::decode(&tr_bytes, file_bytes).is_err());

        // 4. `XCRSCI01` index entry + `XSCL` segment record frame
        let mut idx_entry = encode_seal_index_entry(
            SEAL_INDEX_OP_UPSERT,
            42,
            SealChainRecordKind::CertifiedLink as u8,
            0x03,
            7,
            8_192,
            1_024,
        );
        let (op, ep, decoded_idx) = decode_seal_index_entry(&idx_entry).unwrap();
        assert_eq!(op, SEAL_INDEX_OP_UPSERT);
        assert_eq!(ep, 42);
        assert_eq!(
            decoded_idx,
            SealChainIndexEntry {
                kind: SealChainRecordKind::CertifiedLink,
                flags: 0x03,
                segment_id: 7,
                offset: 8_192,
                payload_len: 1_024,
            }
        );
        idx_entry[0] ^= 0x01;
        assert!(decode_seal_index_entry(&idx_entry).is_none());

        let mut seg_frame = encode_seal_segment_record_frame(
            42,
            SealChainRecordKind::HandoverLink,
            0x01,
            b"handover-link-payload",
        )
        .unwrap();
        assert_eq!(&seg_frame[..4], &SEAL_SEGMENT_RECORD_MAGIC);
        let dec_seg = decode_seal_segment_record_frame(&seg_frame).unwrap();
        assert_eq!(dec_seg.epoch, 42);
        assert_eq!(dec_seg.kind, SealChainRecordKind::HandoverLink);
        assert_eq!(dec_seg.flags, 0x01);
        assert_eq!(dec_seg.payload, b"handover-link-payload");
        seg_frame[18] ^= 0x80;
        assert!(decode_seal_segment_record_frame(&seg_frame).is_err());

        // 5. `XCRRCA01` recursive checkpoint anchors
        let anchors = vec![RecursiveCheckpointAnchorRecord {
            proof_suite_id: 0x04,
            from_epoch: 0,
            to_epoch: 1_000,
            state_root: Hash32([0x61; 32]),
            committee_root: Hash32([0x62; 32]),
            checkpoint_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
        }];
        let mut rca = encode_recursive_anchors(&anchors).unwrap();
        assert_eq!(&rca[..8], &RECURSIVE_ANCHORS_MAGIC);
        assert_eq!(decode_recursive_anchors(&rca).unwrap(), anchors);
        rca[15] ^= 0x01;
        assert!(decode_recursive_anchors(&rca).is_err());

        // 6. `XCRPROP1` durable proposed seal record
        let seal_id = Hash32([0x7A; 32]);
        let mut prop = encode_proposed_seal(EpochId(321), 4, seal_id);
        assert_eq!(&prop[..8], &PROPOSED_SEAL_MAGIC);
        assert_eq!(
            decode_proposed_seal(&prop).unwrap(),
            (EpochId(321), 4, seal_id)
        );
        assert!(decode_proposed_seal(&prop[..51]).is_err());
        prop[0] ^= 0x01;
        assert!(decode_proposed_seal(&prop).is_err());

        // 7. `XCRSCB01` validator key-bundles sidecar
        let mut scb = encode_validator_bundles_envelope(5, b"bundle-payload-bytes");
        assert_eq!(&scb[..8], &VALIDATOR_BUNDLES_MAGIC);
        assert_eq!(
            decode_validator_bundles_envelope(&scb).unwrap(),
            (5, &b"bundle-payload-bytes"[..])
        );
        // Empty valid envelope (count = 0, empty body) passes; trailing bytes or impossible count fail.
        let empty_scb = encode_validator_bundles_envelope(0, b"");
        assert_eq!(
            decode_validator_bundles_envelope(&empty_scb).unwrap(),
            (0, &b""[..])
        );
        let trailing_zero = encode_validator_bundles_envelope(0, b"trailing");
        assert!(decode_validator_bundles_envelope(&trailing_zero).is_err());
        let impossible_count = encode_validator_bundles_envelope(10, b"short");
        assert!(decode_validator_bundles_envelope(&impossible_count).is_err());
        scb[12] ^= 0x01;
        assert!(decode_validator_bundles_envelope(&scb).is_err());
    }

    #[test]
    fn signed_reward_policy_xcrpol01_roundtrips_slh_dsa_256s_signature() {
        use xcr_crypto::{Keypair, SignatureScheme};

        let mut slh_owner = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x88; 32]);
        let target_a = Keypair::from_seed(SignatureScheme::HybridMlDsa87, [0x89; 32]);
        let targets = vec![
            RewardTargetSpec::pubkey(target_a.public_key(), 70).unwrap(),
            RewardTargetSpec::handle("@treasury.xcr", 30).unwrap(),
        ];
        let policy = SignedRewardPolicy::sign_with_keypair(&mut slh_owner, 4, targets)
            .expect("SLH-DSA-256s reward policy signs");
        assert_eq!(policy.signature_bytes.len(), 29_857);
        assert!(policy.verify());

        let wire = policy.to_bytes();
        assert_eq!(&wire[..8], &REWARD_POLICY_MAGIC);
        let decoded = SignedRewardPolicy::from_bytes(&wire)
            .expect("SLH-DSA-256s XCRPOL01 reward policy decodes and verifies");
        assert_eq!(decoded, policy);

        let mut tampered = wire.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(SignedRewardPolicy::from_bytes(&tampered).is_err());
    }
}
