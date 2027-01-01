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

//! How an archive record is stored: a kind byte, then the fields of that kind, one line each.

use alloc::vec::Vec;
use xcr_codec::wire::WireError;
use xcr_codec::{struct_codec, wire_table};
use xcr_contracts::wire::{Addr, Codec, Epoch, Flag01, Hash, List32, Raw, Sampler, U32, U64, U128};

use super::{
    ArchiveInclusionProof, ArchiveRecord, ArchivedAccountLeaf, ArchivedAccountStub,
    EXTENDED_SNAPSHOT_CHUNK, MAX_ARCHIVE_BATCH, MAX_ARCHIVE_PROOF_DEPTH, RetiredEraRecord,
    SNAPSHOT_CHUNK,
};

/// An archived account, in the bytes of [`ArchivedAccountLeaf::to_bytes`].
pub(crate) struct Leaf;
impl Codec<ArchivedAccountLeaf> for Leaf {
    fn put(&self, value: &ArchivedAccountLeaf, out: &mut Vec<u8>) {
        out.extend_from_slice(&value.to_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<ArchivedAccountLeaf> {
        let end = pos.checked_add(LEAF_BYTES)?;
        let leaf = ArchivedAccountLeaf::from_bytes(bytes.get(*pos..end)?)?;
        *pos = end;
        Some(leaf)
    }
    fn len(&self, _: &ArchivedAccountLeaf) -> usize {
        LEAF_BYTES
    }
    fn sample(&self, s: &mut Sampler) -> ArchivedAccountLeaf {
        use xcr_contracts::wire::{Amt, Epoch, Pubkey};
        ArchivedAccountLeaf {
            address: Addr.sample(s),
            public_key: Pubkey.sample(s),
            balance: Amt.sample(s),
            nonce: U64.sample(s),
            daily_limit: Amt.sample(s),
            archived_at_epoch: Epoch.sample(s),
            archive_seq: U64.sample(s),
            aux_commitment: match s.mode {
                xcr_contracts::wire::SampleMode::Smallest => xcr_primitives::Hash32::ZERO,
                _ => Hash.sample(s),
            },
        }
    }
}

const LEAF_BYTES: usize = super::ARCHIVED_ACCOUNT_LEAF_BYTES;

/// Merkle inclusion proof for [`crate::WalRecord::ReviveRootOnly`] (`B-12`).
pub(crate) struct InclusionProof;
impl Codec<ArchiveInclusionProof> for InclusionProof {
    fn put(&self, value: &ArchiveInclusionProof, out: &mut Vec<u8>) {
        U64.put(&value.leaf_index, out);
        List32(0..=MAX_ARCHIVE_PROOF_DEPTH, Hash).put(&value.siblings, out);
    }
    fn try_put(&self, value: &ArchiveInclusionProof, out: &mut Vec<u8>) -> Result<(), WireError> {
        let start = out.len();
        U64.put(&value.leaf_index, out);
        if let Err(err) = List32(0..=MAX_ARCHIVE_PROOF_DEPTH, Hash).try_put(&value.siblings, out) {
            out.truncate(start);
            return Err(err);
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<ArchiveInclusionProof> {
        let leaf_index = U64.take(bytes, pos)?;
        let siblings = List32(0..=MAX_ARCHIVE_PROOF_DEPTH, Hash).take(bytes, pos)?;
        Some(ArchiveInclusionProof {
            leaf_index,
            siblings,
        })
    }
    fn len(&self, value: &ArchiveInclusionProof) -> usize {
        8 + List32(0..=MAX_ARCHIVE_PROOF_DEPTH, Hash).len(&value.siblings)
    }
    fn sample(&self, s: &mut Sampler) -> ArchiveInclusionProof {
        let siblings = List32(0..=MAX_ARCHIVE_PROOF_DEPTH, Hash).sample(s);
        let leaf_index = if siblings.is_empty() {
            0
        } else {
            let max_mask = 1u64
                .checked_shl(siblings.len() as u32)
                .map_or(u64::MAX, |n| n - 1);
            U64.sample(s) & max_mask
        };
        ArchiveInclusionProof {
            leaf_index,
            siblings,
        }
    }
}

struct_codec! {
    Stub for ArchivedAccountStub { nonce_floor: U64, outstanding: U32, archived_bits: U128 }
}

struct_codec! {
    RetiredEra for RetiredEraRecord {
        era: U32,
        frozen_note_root: Hash,
        retired_at_epoch: U64,
        unspent_archive_root: Hash,
        evicted_nullifier_count: U64,
        retired_backup_root_384: Raw,
    }
}

wire_table! {
    ArchiveRecord, delegates(none, none, none);
    0 => Archive {
        archive_root: Hash, evict_key_bundles: Flag01,
        addresses: List32(1..=MAX_ARCHIVE_BATCH, Addr),
    },
    1 => Revive { archive_root: Hash, leaf: Leaf },
    2 => Snapshot {
        roots: List32(0..=SNAPSHOT_CHUNK, (Hash, U32)),
        stubs: List32(0..=SNAPSHOT_CHUNK, (Addr, Stub)),
    },
    3 => StateSnapshot {
        root_only_min_post_archive_nonce: U64,
        root_only_archive_epoch_waterline: Epoch,
        dust_swept_bits: U128,
        next_archive_seq: U64,
        retired_era_archives: List32(0..=EXTENDED_SNAPSHOT_CHUNK, RetiredEra),
        pq_pool_frozen_era_roots: List32(0..=EXTENDED_SNAPSHOT_CHUNK, Hash),
        pq_pool_era_retired_at: List32(0..=EXTENDED_SNAPSHOT_CHUNK, (U32, U64)),
        retired_era_backup_roots_384: List32(0..=EXTENDED_SNAPSHOT_CHUNK, (U32, Raw)),
    },
}

/// An archive record as the whole of a log record's payload.
pub struct ArchivePayload;
impl Codec<ArchiveRecord> for ArchivePayload {
    fn put(&self, value: &ArchiveRecord, out: &mut Vec<u8>) {
        encode_into(value, out);
    }
    fn try_put(&self, value: &ArchiveRecord, out: &mut Vec<u8>) -> Result<(), WireError> {
        let start = out.len();
        if let Err(err) = try_encode_into(value, out) {
            out.truncate(start);
            return Err(err);
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<ArchiveRecord> {
        let record = decode(bytes.get(*pos..)?)?;
        *pos = bytes.len();
        Some(record)
    }
    fn len(&self, value: &ArchiveRecord) -> usize {
        size_hint(value)
    }
    fn sample(&self, s: &mut Sampler) -> ArchiveRecord {
        let mut all = samples(s.mode);
        all.swap_remove(s.next() as usize % all.len())
    }
}
