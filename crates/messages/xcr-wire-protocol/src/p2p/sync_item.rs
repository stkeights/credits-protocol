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

//! Catch-up sync items: one piece of ledger state each, their framed bytes, and how items are split into pages.

use super::*;
use alloc::vec;
use alloc::vec::Vec;
use xcr_codec::wire::WireError;

/// Most bytes of sync items in one catch-up page. The transport fragments large messages, so
/// a page can be far bigger than one datagram: 48 KiB keeps it well under the transport's
/// 128 KiB limit, and an item bigger than this (a large contract record) gets a page of its own.
/// Pages used to be 900 bytes, one datagram each, so a million accounts took over a hundred
/// thousand round trips (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §4.2).
pub const MAX_SYNC_PAGE_BYTES: usize = 48 * 1024;
/// Most items in one page. The smallest item is 33 bytes, so a full page holds about 1,500.
pub const MAX_SYNC_PAGE_ITEMS: usize = 2_048;
/// Bytes a `SyncChunkResponse` adds around its items: tag (1), snapshot id (8), page (8),
/// page count (8) and item count (4) (`[H-01]`).
pub(super) const SYNC_PAGE_HEADER_BYTES: usize = 1 + 8 + 8 + 8 + 4;

/// Maximum Merkle proof depth supported by [`SyncItem::SnapshotPageProof`] (`32` siblings,
/// covering up to `2^32` snapshot pages, matching `xcr_epoch_kernel::snapshot_commitment`).
pub const MAX_SNAPSHOT_PAGE_PROOF_DEPTH: usize = 32;

/// Canonical convergence-window epoch work witness (`SyncItem::EpochWorkWitness`, tag `22`,
/// `RB3-CRIT-05`) carrying the typed seal body and previous-seal share context needed to verify
/// genuine cumulative physical PoNC work across disjoint zero-seed islands inside the Genesis
/// Convergence Window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncEpochWorkWitness {
    pub ops: Vec<Hash32>,
    pub reserves: SealReserves,
    pub settled_fees: Amount,
    pub shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
    pub trailing_fee_ems_after_bits: Option<u128>,
    pub prev_difficulty_q8: Option<u32>,
    pub prev_seal_shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
    pub silent_intervals: u64,
}

impl SyncEpochWorkWitness {
    /// Exact encoded wire byte length of this witness.
    #[inline]
    pub fn encoded_len(&self) -> usize {
        use xcr_codec::wire::Codec;
        super::fields::EpochWorkWitnessCodec.len(self)
    }

    /// Fallible, non-panicking wire encoder appending this witness into `out`. Leaves `out`
    /// unchanged on error.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        use xcr_codec::wire::Codec;
        super::fields::EpochWorkWitnessCodec.try_put(self, out)
    }

    /// Decodes one witness starting at `*pos`, advancing `*pos` past it on success.
    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        use xcr_codec::wire::Codec;
        super::fields::EpochWorkWitnessCodec.take(bytes, pos)
    }
}

/// Individual bounded state item streamed across paginated catch-up sync pages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncItem {
    Header {
        active_epoch: EpochId,
        settled_epoch: EpochId,
        active_epoch_seed: Hash32,
        circulating_supply: Amount,
        total_burned: Amount,
        endurance_balance: Amount,
        unsettled_fee_bits: i128,
        /// The time of the seal that opened `active_epoch` (zero before the first seal).
        /// Payments certified in the epoch are dated by it.
        seal_time_unix: u64,
    },
    CommitteeMember {
        address: Address,
        public_key: PublicKey,
        weight: u64,
    },
    ActiveShare {
        share: ComputeShare,
        author_pubkey: PublicKey,
        reward_pubkey: PublicKey,
    },
    Account {
        address: Address,
        public_key: PublicKey,
        state: AccountState,
    },
    StealthUtxo {
        address: Address,
        amount: Amount,
    },
    SpentNullifier(Hash32),
    FinalizedTx(Hash32),
    /// A hybrid account's published key bundle (`docs/QUANTUM_READINESS.md` D4). About 2 KB, so it
    /// travels in a chunk of its own, fragmented by the transport.
    KeyBundle {
        address: Address,
        bundle: HybridKeyBundle,
    },
    /// A committee member's hybrid validator key bundle, so a catching-up peer can check votes.
    ValidatorKeyBundle(HybridKeyBundle),
    /// One contract-state WAL record (`xcr_state::WalRecord::to_tagged_bytes`): vaults,
    /// HTLCs, payment channels, the shielded pool, liquidity pools, the order book and every other contract, exactly
    /// as WAL compaction writes them.
    ContractRecord(Vec<u8>),
    /// A validator's lifetime epoch-reward tally (`PersistentLedger::miner_balances`).
    MinerBalance {
        address: Address,
        amount: Amount,
    },
    /// Epoch 0's seal, which no committee certifies: it is valid by the work of its shares
    /// alone. With the committee it elects for Epoch 1 (address, key, weight).
    GenesisSealLink {
        header: SealHeader,
        shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
        next_committee: Vec<(Address, PublicKey, u64)>,
    },
    /// A later seal: its header, the certificate of the committee that decided it, and the
    /// committee it elects for the next epoch (address, key, weight). A chain of these from a
    /// point the joiner already trusts is how it learns the epoch, its seed and its committee.
    SealLink {
        header: SealHeader,
        certificate: SealCertificate,
        next_committee: Vec<(Address, PublicKey, u64)>,
    },
    /// A checkpoint seal reached from the previous checkpoint seal in one step: its header, the
    /// handover the committee elected by the previous checkpoint seal signed to it, and the
    /// committee it elects for the next epoch. The seals in between are skipped.
    HandoverSealLink {
        header: SealHeader,
        handover: HandoverCertificate,
        next_committee: Vec<(Address, PublicKey, u64)>,
    },
    /// The contents of the seal the snapshot was taken right after, which the joiner checks
    /// against that seal's header. The shares set the next epoch's difficulty.
    SealBody {
        epoch: EpochId,
        ops: Vec<Hash32>,
        reserves: SealReserves,
        settled_fees: Amount,
        shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
    },
    /// A full V3 unlinkable stealth announcement (`tag 20`), preserving agile ML-KEM-768/1024
    /// ciphertext, `janus_tag`, sealed memo, optional OVK `out_ciphertext`, and `epoch` across
    /// catch-up sync without stripping V3 fields.
    StealthOutputV3 {
        one_time_address: Address,
        kem_ciphertext: Vec<u8>,
        ephemeral_x25519: [u8; 32],
        view_tag: u8,
        memo_encrypted: Vec<u8>,
        janus_tag: [u8; 16],
        out_ciphertext: Vec<u8>,
        epoch: EpochId,
    },
    /// Per-page Merkle inclusion proof (`tag 21`, `[C-25]`) binding a streamed snapshot page to
    /// its committed `snapshot_pages_root` (`SnapshotPageManifest::root`) with at most
    /// [`MAX_SNAPSHOT_PAGE_PROOF_DEPTH`] (`32`) sibling hashes.
    SnapshotPageProof {
        snapshot_pages_root: Hash32,
        total_pages: u64,
        page_index: u64,
        siblings: Vec<Hash32>,
    },
    /// Convergence-window certified epoch work witness (`tag 22`, `RB3-CRIT-05`) carrying the
    /// typed [`SyncEpochWorkWitness`] for `epoch` so disjoint zero-seed islands compare genuine
    /// cumulative witnessed physical PoNC work during Genesis Convergence.
    EpochWorkWitness {
        epoch: EpochId,
        witness: SyncEpochWorkWitness,
    },
    /// An item from a newer release that this one doesn't recognise, kept as its raw bytes
    /// (tag first). A `critical` item holds state the importing node needs, so the node stops
    /// syncing and asks its operator to upgrade; any other is skipped.
    Unrecognized {
        critical: bool,
        body: Vec<u8>,
    },
}

/// Maximum distinct miner shares carried in one epoch seal (`512`, up from `64` so >64 active
/// miners in an epoch never stall epoch progression).
pub const MAX_EPOCH_SEAL_SHARES: usize = 512;

/// Bytes each item's frame adds in a sync page: flags (`u8`) and body length (`u32`).
pub(super) const SYNC_ITEM_FRAME_BYTES: usize = 1 + 4;
/// Minimum wire size of `(ComputeShare, PublicKey, PublicKey)` (`159` min share + `33` + `33`).
pub(super) const MIN_SHARE_TUPLE_WIRE_BYTES: usize = 225;
/// Frame flag: the item holds state an importing node can't do without.
pub(super) const SYNC_ITEM_CRITICAL: u8 = 0x01;
impl SyncItem {
    /// Whether an importing node must understand this item to have correct state. Every item
    /// this release defines is; a later release may add optional ones.
    #[must_use]
    pub fn is_critical(&self) -> bool {
        match self {
            Self::Unrecognized { critical, .. } => *critical,
            Self::Header { .. }
            | Self::CommitteeMember { .. }
            | Self::ActiveShare { .. }
            | Self::Account { .. }
            | Self::StealthUtxo { .. }
            | Self::SpentNullifier(_)
            | Self::FinalizedTx(_)
            | Self::KeyBundle { .. }
            | Self::ValidatorKeyBundle(_)
            | Self::ContractRecord(_)
            | Self::MinerBalance { .. }
            | Self::GenesisSealLink { .. }
            | Self::SealLink { .. }
            | Self::SealBody { .. }
            | Self::HandoverSealLink { .. }
            | Self::StealthOutputV3 { .. }
            | Self::SnapshotPageProof { .. }
            | Self::EpochWorkWitness { .. } => true,
        }
    }

    /// Size of the item inside a sync page, frame included.
    pub fn framed_len(&self) -> usize {
        SYNC_ITEM_FRAME_BYTES + self.encoded_len()
    }

    /// Checked version of [`Self::encode_framed`] returning [`WireError`] if any field violates
    /// its wire bounds. Leaves `out` unchanged on error.
    pub fn try_encode_framed(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        let start = out.len();
        out.push(if self.is_critical() {
            SYNC_ITEM_CRITICAL
        } else {
            0
        });
        let len_pos = out.len();
        out.extend_from_slice(&0u32.to_le_bytes());
        let body_start = out.len();
        if let Err(err) = self.try_encode_into(out) {
            out.truncate(start);
            return Err(err);
        }
        let body_len = out.len() - body_start;
        let Ok(len_u32) = u32::try_from(body_len) else {
            out.truncate(start);
            return Err(WireError::LengthOverflow {
                len: body_len,
                max: u32::MAX as usize,
            });
        };
        out[len_pos..len_pos + 4].copy_from_slice(&len_u32.to_le_bytes());
        Ok(())
    }

    /// Writes the item as a sync-page frame: `flags | len u32 | item`. The frame lets a
    /// release that doesn't know the item's tag step over it (`docs/UPGRADES.md`).
    pub fn encode_framed(&self, out: &mut Vec<u8>) {
        if self.try_encode_framed(out).is_ok() {
            return;
        }
        out.push(if self.is_critical() {
            SYNC_ITEM_CRITICAL
        } else {
            0
        });
        let len = u32::try_from(self.encoded_len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        self.encode_into(out);
    }

    /// Reads one sync-page frame. Rejects non-zero reserved flag bits, mismatched criticality
    /// flags on known items, and oversized unrecognized items (`> MAX_SYNC_CONTRACT_RECORD_BYTES`).
    /// An unknown tag becomes [`SyncItem::Unrecognized`]; a known tag that doesn't decode to
    /// exactly the frame's length or disagrees with its canonical criticality flag is corrupt
    /// (`None`).
    pub fn decode_framed(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let flags = *bytes.get(*pos)?;
        if flags & !SYNC_ITEM_CRITICAL != 0 {
            return None;
        }
        *pos += 1;
        let len = take_u32(bytes, pos)? as usize;
        let body = bytes.get(*pos..pos.checked_add(len)?)?;
        *pos += len;
        let &tag = body.first()?;
        if !sync_item_table::is_known_tag(tag) {
            if len > MAX_SYNC_CONTRACT_RECORD_BYTES {
                return None;
            }
            return Some(Self::Unrecognized {
                critical: flags & SYNC_ITEM_CRITICAL != 0,
                body: body.to_vec(),
            });
        }
        let mut inner = 0usize;
        let item = Self::decode_from(body, &mut inner)?;
        let expected_flags = if item.is_critical() {
            SYNC_ITEM_CRITICAL
        } else {
            0
        };
        (inner == body.len() && flags == expected_flags).then_some(item)
    }
}

/// Splits `items` into catch-up pages bounded by [`MAX_SYNC_PAGE_BYTES`] (48 KiB, with single
/// oversized items placed on a page of their own) and [`MAX_SYNC_PAGE_ITEMS`].
///
/// Returns where each page starts, followed by `items.len()`, so page `p` is
/// `items[starts[p] as usize..starts[p + 1] as usize]`. Uses `u64` indices so snapshots past
/// `2^32` items never wrap.
pub fn paginate_sync_items(items: &[SyncItem]) -> Vec<u64> {
    let mut starts = vec![0u64];
    let mut used = SYNC_PAGE_HEADER_BYTES;
    let mut in_page = 0usize;
    for (i, item) in items.iter().enumerate() {
        let len = item.framed_len();
        if in_page > 0 && (used + len > MAX_SYNC_PAGE_BYTES || in_page >= MAX_SYNC_PAGE_ITEMS) {
            starts.push(i as u64);
            used = SYNC_PAGE_HEADER_BYTES;
            in_page = 0;
        }
        used += len;
        in_page += 1;
    }
    if !items.is_empty() {
        starts.push(items.len() as u64);
    }
    starts
}
