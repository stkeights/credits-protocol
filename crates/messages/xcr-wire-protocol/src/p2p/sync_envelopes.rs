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

//! Pure, zero-I/O, `#![no_std]` canonical on-disk sidecar envelopes for:
//! - `release_authority_anchors.bin` (`XCRRAA01`, `RB3-HIGH-05`), preserving BFT-certified
//!   `(prev_link, anchor_link)` pairs carrying `XCRP` (`PreSunsetAnchor`) or `XCRC`
//!   (`ReleaseAuthorityCheckpoint`) extensions across Year-10+ interior seal pruning.
//! - `convergence_witnesses.bin` (`XCRCWW01`, `RB5-HIGH-01`), persisting verified Genesis
//!   Convergence Window [`SyncEpochWorkWitness`] entries across restarts using canonical
//!   first-class [`SyncItem::EpochWorkWitness`] (`tag 22`) framing.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Both `XCRRAA01` and `XCRCWW01` magics and framing layouts are
//!   persisted on disk by full nodes across upgrades; breaking changes strand release-authority
//!   anchor recovery or convergence-window restart recovery.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use xcr_codec::wire::WireError;
use xcr_primitives::{EpochId, Hash32};

use super::{SealHeader, SyncEpochWorkWitness, SyncItem};
use crate::release_wire::{CHECKPOINT_SEAL_EXT_MAGIC, PRE_SUNSET_ROTATION_EXT_MAGIC};

/// Canonical filename for preserved release-authority seal-anchor pairs inside `seal_chain_seg/`.
pub const RELEASE_AUTHORITY_ANCHORS_FILE: &str = "release_authority_anchors.bin";
/// Canonical 8-byte file magic for `release_authority_anchors.bin` (`RB3-HIGH-05`).
pub const RELEASE_AUTHORITY_ANCHORS_MAGIC: [u8; 8] = *b"XCRRAA01";
/// Maximum preserved `(prev_link, anchor_link)` pairs stored in one `XCRRAA01` sidecar.
pub const MAX_PRESERVED_RELEASE_ANCHORS: usize = 16;
/// Hard byte cap on a serialized `XCRRAA01` sidecar (`32 MiB`).
pub const MAX_RELEASE_AUTHORITY_ANCHORS_FILE_BYTES: usize = 32 * 1024 * 1024;

/// Canonical filename for Genesis Convergence Window work witnesses inside `seal_chain_seg/`.
pub const CONVERGENCE_WITNESSES_FILE: &str = "convergence_witnesses.bin";
/// Canonical 8-byte file magic for `convergence_witnesses.bin` (`RB5-HIGH-01`).
pub const CONVERGENCE_WITNESSES_MAGIC: [u8; 8] = *b"XCRCWW01";
/// Hard byte cap on a serialized `XCRCWW01` sidecar (`32 MiB`).
pub const MAX_CONVERGENCE_WITNESSES_FILE_BYTES: usize = 32 * 1024 * 1024;
/// Default Genesis Convergence Window epoch span (`60` epochs on Mainnet).
pub const DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS: u64 =
    xcr_consensus::MAINNET_GENESIS_CONVERGENCE_EPOCHS;

/// Consensus-committed 4-byte structured TLV tag in [`SealHeader::extensions`] carrying a
/// non-zero 48-byte native SHA3-384 state root commitment (`[b"XCR3"][48u32 LE][root: 48 B]`,
/// `H-02` / `H-03`) alongside the 256-bit `SealHeader::state_root`.
pub const STATE_ROOT_384_EXT_MAGIC: [u8; 4] = *b"XCR3";

/// Consensus-committed 4-byte structured TLV tag in [`SealHeader::extensions`] carrying the
/// epoch's consensus-committed certified fast-pay count (`[b"XCRF"][4u32 LE][count: 4 B LE]`,
/// `B-06`) so `LaneFeeMarket::fast_pay` tracks real utilization deterministically across nodes.
pub const FAST_PAY_COUNT_EXT_MAGIC: [u8; 4] = *b"XCRF";

/// Encodes a canonical 56-byte structured TLV `SealHeader::extensions` entry carrying the native
/// 48-byte SHA3-384 state commitment (`[b"XCR3"][48u32 LE][root: 48 B]`, `H-02`/`H-03`).
#[must_use]
pub fn encode_state_root_384_ext_tlv(root_384: [u8; 48]) -> [u8; 56] {
    let mut out = [0u8; 56];
    out[..4].copy_from_slice(&STATE_ROOT_384_EXT_MAGIC);
    out[4..8].copy_from_slice(&48u32.to_le_bytes());
    out[8..56].copy_from_slice(&root_384);
    out
}

/// Encodes a canonical 12-byte structured TLV `SealHeader::extensions` entry carrying the
/// consensus-committed certified fast-pay count (`[b"XCRF"][4u32 LE][count: 4 B LE]`, `B-06`).
#[must_use]
pub fn encode_fast_pay_count_ext_tlv(fast_pay_count: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..4].copy_from_slice(&FAST_PAY_COUNT_EXT_MAGIC);
    out[4..8].copy_from_slice(&4u32.to_le_bytes());
    out[8..12].copy_from_slice(&fast_pay_count.to_le_bytes());
    out
}

/// Extracts a consensus-committed non-zero 48-byte SHA3-384 state commitment (`XCR3`) from
/// [`SealHeader::extensions`] using the canonical structured TLV walker (`H-02`/`H-03`).
#[must_use]
pub fn extract_state_root_384_ext(header: &SealHeader) -> Option<[u8; 48]> {
    let ext = &header.extensions;
    let mut pos = 0usize;
    let mut found: Option<[u8; 48]> = None;
    while pos < ext.len() {
        let tag_end = pos.checked_add(4)?;
        let tag = ext.get(pos..tag_end)?;
        if tag == PRE_SUNSET_ROTATION_EXT_MAGIC || tag == CHECKPOINT_SEAL_EXT_MAGIC {
            let next = pos.checked_add(36)?;
            if next > ext.len() {
                return None;
            }
            pos = next;
        } else {
            let len_end = tag_end.checked_add(4)?;
            let len_arr: [u8; 4] = ext.get(tag_end..len_end)?.try_into().ok()?;
            let val_len = u32::from_le_bytes(len_arr) as usize;
            let next = len_end.checked_add(val_len)?;
            if next > ext.len() {
                return None;
            }
            if tag == STATE_ROOT_384_EXT_MAGIC {
                if val_len != 48 {
                    return None;
                }
                let root: [u8; 48] = ext.get(len_end..next)?.try_into().ok()?;
                if root == [0u8; 48] {
                    return None;
                }
                if let Some(prev) = found {
                    if prev != root {
                        return None;
                    }
                } else {
                    found = Some(root);
                }
            }
            pos = next;
        }
    }
    found
}

/// Extracts a consensus-committed certified fast-pay count (`XCRF`) from
/// [`SealHeader::extensions`] using the canonical structured TLV walker (`B-06`).
#[must_use]
pub fn extract_fast_pay_count_ext(header: &SealHeader) -> Option<u32> {
    let ext = &header.extensions;
    let mut pos = 0usize;
    let mut found: Option<u32> = None;
    while pos < ext.len() {
        let tag_end = pos.checked_add(4)?;
        let tag = ext.get(pos..tag_end)?;
        if tag == PRE_SUNSET_ROTATION_EXT_MAGIC || tag == CHECKPOINT_SEAL_EXT_MAGIC {
            let next = pos.checked_add(36)?;
            if next > ext.len() {
                return None;
            }
            pos = next;
        } else {
            let len_end = tag_end.checked_add(4)?;
            let len_arr: [u8; 4] = ext.get(tag_end..len_end)?.try_into().ok()?;
            let val_len = u32::from_le_bytes(len_arr) as usize;
            let next = len_end.checked_add(val_len)?;
            if next > ext.len() {
                return None;
            }
            if tag == FAST_PAY_COUNT_EXT_MAGIC {
                if val_len != 4 {
                    return None;
                }
                let raw: [u8; 4] = ext.get(len_end..next)?.try_into().ok()?;
                let count = u32::from_le_bytes(raw);
                if let Some(prev) = found {
                    if prev != count {
                        return None;
                    }
                } else {
                    found = Some(count);
                }
            }
            pos = next;
        }
    }
    found
}

/// Consensus-committed 4-byte structured TLV tag in [`SealHeader::extensions`] carrying a
/// non-zero 32-byte RPO-256 committee root (`[b"XCRR"][32u32 LE][root: 32 B]`, `DA-C3 F-05`)
/// for Suite-`0x04` recursive light-client checkpoint verification.
pub const RPO_COMMITTEE_ROOT_EXT_MAGIC: [u8; 4] = *b"XCRR";

/// Encodes a canonical 40-byte structured TLV `SealHeader::extensions` entry carrying an RPO-256
/// committee root (`[b"XCRR"][32u32 LE][root: 32 B]`).
#[must_use]
pub fn encode_rpo_committee_root_ext_tlv(root: Hash32) -> [u8; 40] {
    let mut out = [0u8; 40];
    out[..4].copy_from_slice(&RPO_COMMITTEE_ROOT_EXT_MAGIC);
    out[4..8].copy_from_slice(&32u32.to_le_bytes());
    out[8..40].copy_from_slice(root.as_bytes());
    out
}

/// Extracts a consensus-committed non-zero 32-byte RPO-256 committee root from
/// [`SealHeader::extensions`] using the canonical structured record walker (rejecting truncated
/// streams, trailing garbage, smuggled bytes inside another TLV's payload, zero roots, or
/// conflicting duplicate `XCRR` entries).
#[must_use]
pub fn extract_rpo_committee_root_ext(header: &SealHeader) -> Option<Hash32> {
    let ext = &header.extensions;
    let mut pos = 0usize;
    let mut found: Option<Hash32> = None;
    while pos < ext.len() {
        let tag_end = pos.checked_add(4)?;
        let tag = ext.get(pos..tag_end)?;
        if tag == PRE_SUNSET_ROTATION_EXT_MAGIC || tag == CHECKPOINT_SEAL_EXT_MAGIC {
            let next = pos.checked_add(36)?;
            if next > ext.len() {
                return None;
            }
            pos = next;
        } else {
            let len_end = tag_end.checked_add(4)?;
            let len_arr: [u8; 4] = ext.get(tag_end..len_end)?.try_into().ok()?;
            let val_len = u32::from_le_bytes(len_arr) as usize;
            let next = len_end.checked_add(val_len)?;
            if next > ext.len() {
                return None;
            }
            if tag == RPO_COMMITTEE_ROOT_EXT_MAGIC {
                if val_len != 32 {
                    return None;
                }
                let root_bytes: [u8; 32] = ext.get(len_end..next)?.try_into().ok()?;
                let root = Hash32::from_bytes(root_bytes);
                if root == Hash32::ZERO {
                    return None;
                }
                if let Some(prev) = found {
                    if prev != root {
                        return None;
                    }
                } else {
                    found = Some(root);
                }
            }
            pos = next;
        }
    }
    found
}

/// Returns the [`SealHeader`] of a seal-link [`SyncItem`] (`GenesisSealLink`, `SealLink`, or
/// `HandoverSealLink`), or `None` for any other variant.
#[must_use]
pub fn sync_item_seal_header(item: &SyncItem) -> Option<&SealHeader> {
    match item {
        SyncItem::GenesisSealLink { header, .. }
        | SyncItem::SealLink { header, .. }
        | SyncItem::HandoverSealLink { header, .. } => Some(header),
        SyncItem::Header { .. }
        | SyncItem::CommitteeMember { .. }
        | SyncItem::ActiveShare { .. }
        | SyncItem::Account { .. }
        | SyncItem::StealthUtxo { .. }
        | SyncItem::SpentNullifier(_)
        | SyncItem::FinalizedTx(_)
        | SyncItem::KeyBundle { .. }
        | SyncItem::ValidatorKeyBundle(_)
        | SyncItem::ContractRecord(_)
        | SyncItem::MinerBalance { .. }
        | SyncItem::SealBody { .. }
        | SyncItem::StealthOutputV3 { .. }
        | SyncItem::SnapshotPageProof { .. }
        | SyncItem::EpochWorkWitness { .. }
        | SyncItem::Unrecognized { .. } => None,
    }
}

/// Walks structured `SealHeader::extensions` records:
/// - Known fixed-size 36-byte release-authority records: `[b"XCRP" | b"XCRC"][digest: 32 B]`
/// - Forward-compatible unknown TLV records: `[tag: 4 B][len: u32 LE][value: len B]`
///
/// Rejects misaligned/unframed garbage, truncated records, and `XCRP`/`XCRC` byte sequences
/// buried inside another record's value payload.
fn extensions_contain_release_authority_record(ext: &[u8]) -> bool {
    let mut pos = 0usize;
    let mut found = false;
    while pos < ext.len() {
        let Some(tag_end) = pos.checked_add(4) else {
            return false;
        };
        let Some(tag) = ext.get(pos..tag_end) else {
            return false;
        };
        if tag == PRE_SUNSET_ROTATION_EXT_MAGIC || tag == CHECKPOINT_SEAL_EXT_MAGIC {
            let Some(next) = pos.checked_add(36) else {
                return false;
            };
            if next > ext.len() {
                return false;
            }
            found = true;
            pos = next;
        } else {
            let Some(len_end) = tag_end.checked_add(4) else {
                return false;
            };
            let Some(len_slice) = ext.get(tag_end..len_end) else {
                return false;
            };
            let Ok(len_arr) = <[u8; 4]>::try_from(len_slice) else {
                return false;
            };
            let val_len = u32::from_le_bytes(len_arr) as usize;
            let Some(next) = len_end.checked_add(val_len) else {
                return false;
            };
            if next > ext.len() {
                return false;
            }
            pos = next;
        }
    }
    found
}

/// Returns `true` iff `item` is a certified [`SyncItem::SealLink`] whose `header.extensions`
/// carries a structured 36-byte `XCRP` (`PreSunsetAnchor`) or `XCRC`
/// (`ReleaseAuthorityCheckpoint`) record.
#[must_use]
pub fn sync_item_has_release_authority_ext(item: &SyncItem) -> bool {
    matches!(
        item,
        SyncItem::SealLink { header, .. }
            if extensions_contain_release_authority_record(&header.extensions)
    )
}

fn validate_release_anchor_pair(prev: &SyncItem, anchor: &SyncItem) -> Result<(), WireError> {
    let Some(prev_hdr) = sync_item_seal_header(prev) else {
        return Err(WireError::InvalidDiscriminant(0));
    };
    if !sync_item_has_release_authority_ext(anchor) {
        return Err(WireError::InvalidDiscriminant(1));
    }
    let Some(anchor_hdr) = sync_item_seal_header(anchor) else {
        return Err(WireError::InvalidDiscriminant(1));
    };
    if prev_hdr.epoch.0.checked_add(1) != Some(anchor_hdr.epoch.0) {
        return Err(WireError::InvalidDiscriminant(2));
    }
    Ok(())
}

/// Fallibly encodes preserved release-authority `(prev_link, anchor_link)` seal-link [`SyncItem`]
/// pairs into a canonical `XCRRAA01` envelope (`b"XCRRAA01" || count[u32 LE] || (prev || anchor)*`).
///
/// Rejects pair counts above [`MAX_PRESERVED_RELEASE_ANCHORS`], non-seal-link items, anchors
/// lacking an `XCRP`/`XCRC` extension or BFT certificate (`SyncItem::SealLink`), non-consecutive
/// epochs, invalid inner `SyncItem` fields, and envelopes exceeding
/// [`MAX_RELEASE_AUTHORITY_ANCHORS_FILE_BYTES`]. Zero panics.
pub fn encode_release_authority_anchors(
    pairs: &[(SyncItem, SyncItem)],
) -> Result<Vec<u8>, WireError> {
    if pairs.len() > MAX_PRESERVED_RELEASE_ANCHORS {
        return Err(WireError::LengthOverflow {
            len: pairs.len(),
            max: MAX_PRESERVED_RELEASE_ANCHORS,
        });
    }
    let count = u32::try_from(pairs.len()).map_err(|_| WireError::LengthOverflow {
        len: pairs.len(),
        max: MAX_PRESERVED_RELEASE_ANCHORS,
    })?;
    let mut out = Vec::with_capacity(12usize.saturating_add(pairs.len().saturating_mul(512)));
    out.extend_from_slice(&RELEASE_AUTHORITY_ANCHORS_MAGIC);
    out.extend_from_slice(&count.to_le_bytes());
    for (prev, anchor) in pairs {
        validate_release_anchor_pair(prev, anchor)?;
        prev.try_encode_into(&mut out)?;
        anchor.try_encode_into(&mut out)?;
        if out.len() > MAX_RELEASE_AUTHORITY_ANCHORS_FILE_BYTES {
            return Err(WireError::LengthOverflow {
                len: out.len(),
                max: MAX_RELEASE_AUTHORITY_ANCHORS_FILE_BYTES,
            });
        }
    }
    Ok(out)
}

/// Fallibly decodes a canonical `XCRRAA01` envelope into validated `(prev_link, anchor_link)`
/// seal-link [`SyncItem`] pairs, failing closed on bad magic, size/count overflow, malformed
/// items, invalid/non-consecutive pairs, truncation, or trailing bytes. Zero panics.
pub fn decode_release_authority_anchors(
    bytes: &[u8],
) -> Result<Vec<(SyncItem, SyncItem)>, WireError> {
    if bytes.len() < 12 {
        return Err(WireError::LengthUnderflow {
            len: bytes.len(),
            min: 12,
        });
    }
    if bytes.len() > MAX_RELEASE_AUTHORITY_ANCHORS_FILE_BYTES {
        return Err(WireError::LengthOverflow {
            len: bytes.len(),
            max: MAX_RELEASE_AUTHORITY_ANCHORS_FILE_BYTES,
        });
    }
    if bytes[..8] != RELEASE_AUTHORITY_ANCHORS_MAGIC {
        return Err(WireError::InvalidDiscriminant(bytes[0]));
    }
    let count = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if count > MAX_PRESERVED_RELEASE_ANCHORS {
        return Err(WireError::LengthOverflow {
            len: count,
            max: MAX_PRESERVED_RELEASE_ANCHORS,
        });
    }
    let mut at = 12usize;
    let mut pairs = Vec::with_capacity(count);
    for _ in 0..count {
        let prev =
            SyncItem::decode_from(bytes, &mut at).ok_or(WireError::InvalidDiscriminant(3))?;
        let anchor =
            SyncItem::decode_from(bytes, &mut at).ok_or(WireError::InvalidDiscriminant(4))?;
        validate_release_anchor_pair(&prev, &anchor)?;
        pairs.push((prev, anchor));
    }
    if at != bytes.len() {
        return Err(WireError::LengthOverflow {
            len: bytes.len(),
            max: at,
        });
    }
    Ok(pairs)
}

/// Fallibly encodes Genesis Convergence Window `(EpochId -> SyncEpochWorkWitness)` entries into a
/// canonical `XCRCWW01` envelope
/// (`b"XCRCWW01" || count[u32 LE] || (entry_len[u32 LE] || SyncItem::EpochWorkWitness)*`).
///
/// Enforces `1 <= epoch <= max_window_epochs`, entry count `<= max_window_epochs`, valid inner
/// `SyncItem::EpochWorkWitness` wire bounds, and total size
/// `<= MAX_CONVERGENCE_WITNESSES_FILE_BYTES`. Zero panics.
pub fn encode_convergence_witnesses(
    witnesses: &BTreeMap<EpochId, SyncEpochWorkWitness>,
    max_window_epochs: u64,
) -> Result<Vec<u8>, WireError> {
    let max_entries_u64 = max_window_epochs.min(u64::from(u32::MAX));
    if (witnesses.len() as u64) > max_entries_u64 {
        return Err(WireError::LengthOverflow {
            len: witnesses.len(),
            max: usize::try_from(max_entries_u64).unwrap_or(usize::MAX),
        });
    }
    let count = u32::try_from(witnesses.len()).map_err(|_| WireError::LengthOverflow {
        len: witnesses.len(),
        max: u32::MAX as usize,
    })?;
    let mut out = Vec::with_capacity(12usize.saturating_add(witnesses.len().saturating_mul(256)));
    out.extend_from_slice(&CONVERGENCE_WITNESSES_MAGIC);
    out.extend_from_slice(&count.to_le_bytes());
    let mut entry_buf = Vec::new();
    for (&epoch, witness) in witnesses {
        if epoch == EpochId(0) || epoch.0 > max_window_epochs {
            return Err(WireError::InvalidDiscriminant(0));
        }
        entry_buf.clear();
        let item = SyncItem::EpochWorkWitness {
            epoch,
            witness: witness.clone(),
        };
        item.try_encode_into(&mut entry_buf)?;
        let entry_len = u32::try_from(entry_buf.len()).map_err(|_| WireError::LengthOverflow {
            len: entry_buf.len(),
            max: MAX_CONVERGENCE_WITNESSES_FILE_BYTES,
        })?;
        let next_total = out
            .len()
            .checked_add(4)
            .and_then(|n| n.checked_add(entry_buf.len()))
            .ok_or(WireError::LengthOverflow {
                len: usize::MAX,
                max: MAX_CONVERGENCE_WITNESSES_FILE_BYTES,
            })?;
        if next_total > MAX_CONVERGENCE_WITNESSES_FILE_BYTES {
            return Err(WireError::LengthOverflow {
                len: next_total,
                max: MAX_CONVERGENCE_WITNESSES_FILE_BYTES,
            });
        }
        out.extend_from_slice(&entry_len.to_le_bytes());
        out.extend_from_slice(&entry_buf);
    }
    Ok(out)
}

/// Fallibly decodes a canonical `XCRCWW01` envelope into a `BTreeMap<EpochId, SyncEpochWorkWitness>`,
/// failing closed on bad magic, size/count overflow, out-of-window or duplicate epochs, non-`tag 22`
/// items, malformed bodies, truncation, or trailing bytes. Zero panics.
pub fn decode_convergence_witnesses(
    bytes: &[u8],
    max_window_epochs: u64,
) -> Result<BTreeMap<EpochId, SyncEpochWorkWitness>, WireError> {
    if bytes.len() < 12 {
        return Err(WireError::LengthUnderflow {
            len: bytes.len(),
            min: 12,
        });
    }
    if bytes.len() > MAX_CONVERGENCE_WITNESSES_FILE_BYTES {
        return Err(WireError::LengthOverflow {
            len: bytes.len(),
            max: MAX_CONVERGENCE_WITNESSES_FILE_BYTES,
        });
    }
    if bytes[..8] != CONVERGENCE_WITNESSES_MAGIC {
        return Err(WireError::InvalidDiscriminant(bytes[0]));
    }
    let count = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    let max_entries = usize::try_from(max_window_epochs)
        .unwrap_or(usize::MAX)
        .min((bytes.len() - 12) / 5);
    if count > max_entries {
        return Err(WireError::LengthOverflow {
            len: count,
            max: max_entries,
        });
    }
    let mut at = 12usize;
    let mut out = BTreeMap::new();
    for _ in 0..count {
        let len_end = at.checked_add(4).ok_or(WireError::LengthOverflow {
            len: usize::MAX,
            max: bytes.len(),
        })?;
        let len_bytes: [u8; 4] = bytes
            .get(at..len_end)
            .ok_or(WireError::LengthUnderflow {
                len: bytes.len(),
                min: len_end,
            })?
            .try_into()
            .map_err(|_| WireError::LengthUnderflow {
                len: bytes.len(),
                min: len_end,
            })?;
        let entry_len = u32::from_le_bytes(len_bytes) as usize;
        at = len_end;
        let entry_end = at.checked_add(entry_len).ok_or(WireError::LengthOverflow {
            len: usize::MAX,
            max: bytes.len(),
        })?;
        let entry = bytes.get(at..entry_end).ok_or(WireError::LengthUnderflow {
            len: bytes.len(),
            min: entry_end,
        })?;
        at = entry_end;
        let mut item_pos = 0usize;
        let Some(SyncItem::EpochWorkWitness { epoch, witness }) =
            SyncItem::decode_from(entry, &mut item_pos)
        else {
            return Err(WireError::InvalidDiscriminant(
                entry.first().copied().unwrap_or(0),
            ));
        };
        if item_pos != entry.len() {
            return Err(WireError::LengthOverflow {
                len: entry.len(),
                max: item_pos,
            });
        }
        if epoch == EpochId(0) || epoch.0 > max_window_epochs {
            return Err(WireError::InvalidDiscriminant(1));
        }
        if out.insert(epoch, witness).is_some() {
            return Err(WireError::InvalidDiscriminant(2));
        }
    }
    if at != bytes.len() {
        return Err(WireError::LengthOverflow {
            len: bytes.len(),
            max: at,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use xcr_consensus::{SealCertificate, SealPrecommit};
    use xcr_primitives::{Address, Amount, Hash32};

    use crate::p2p::SealReserves;

    fn sample_certified_link(epoch: u64, ext_magic: Option<[u8; 4]>) -> SyncItem {
        let mut extensions = Vec::new();
        if let Some(magic) = ext_magic {
            extensions.extend_from_slice(&magic);
            extensions.extend_from_slice(&[0xaa; 32]);
        }
        SyncItem::SealLink {
            header: SealHeader {
                epoch: EpochId(epoch),
                extensions,
                ..SealHeader::default()
            },
            certificate: SealCertificate {
                epoch: EpochId(epoch),
                round: 0,
                seal_id: Hash32([epoch as u8; 32]),
                precommits: vec![SealPrecommit {
                    validator: Address([0x11; 32]),
                    state_root: Hash32([0x22; 32]),
                    signature: vec![0x33; 65],
                    reported_unix: None,
                    wide_state_commitment: None,
                }],
            },
            next_committee: Vec::new(),
        }
    }

    fn sample_witness(silent_intervals: u64) -> SyncEpochWorkWitness {
        SyncEpochWorkWitness {
            ops: vec![Hash32([0x11; 32]), Hash32([0x22; 32])],
            reserves: SealReserves::default(),
            settled_fees: Amount::from_bits(500),
            shares: Vec::new(),
            trailing_fee_ems_after_bits: Some(12_345),
            prev_difficulty_q8: Some(1_024),
            prev_seal_shares: Vec::new(),
            silent_intervals,
        }
    }

    #[test]
    fn xcrraa01_release_authority_anchors_roundtrip_and_reject_malformed() {
        let prev1 = sample_certified_link(99, None);
        let anchor1 = sample_certified_link(100, Some(PRE_SUNSET_ROTATION_EXT_MAGIC));
        let prev2 = sample_certified_link(199, None);
        let anchor2 = sample_certified_link(200, Some(CHECKPOINT_SEAL_EXT_MAGIC));

        let pairs = vec![(prev1.clone(), anchor1.clone()), (prev2, anchor2)];
        let encoded = encode_release_authority_anchors(&pairs).expect("encode XCRRAA01");
        assert_eq!(&encoded[..8], &RELEASE_AUTHORITY_ANCHORS_MAGIC);
        let decoded = decode_release_authority_anchors(&encoded).expect("decode XCRRAA01");
        assert_eq!(decoded, pairs);

        // Empty list round-trips cleanly.
        let empty = encode_release_authority_anchors(&[]).expect("encode empty XCRRAA01");
        assert_eq!(decode_release_authority_anchors(&empty), Ok(Vec::new()));

        // Bad magic, truncation, trailing bytes, non-consecutive epoch, missing ext, oversized count fail closed.
        let mut bad_magic = encoded.clone();
        bad_magic[7] = b'2';
        assert!(decode_release_authority_anchors(&bad_magic).is_err());

        assert!(decode_release_authority_anchors(&encoded[..encoded.len() - 1]).is_err());

        let mut trailing = encoded.clone();
        trailing.push(0x00);
        assert!(decode_release_authority_anchors(&trailing).is_err());

        let non_consecutive = vec![(
            sample_certified_link(98, None),
            sample_certified_link(100, Some(PRE_SUNSET_ROTATION_EXT_MAGIC)),
        )];
        assert!(encode_release_authority_anchors(&non_consecutive).is_err());

        let missing_ext = vec![(
            sample_certified_link(99, None),
            sample_certified_link(100, None),
        )];
        assert!(encode_release_authority_anchors(&missing_ext).is_err());

        let too_many = vec![(prev1, anchor1); MAX_PRESERVED_RELEASE_ANCHORS + 1];
        assert!(encode_release_authority_anchors(&too_many).is_err());

        let mut huge_count = RELEASE_AUTHORITY_ANCHORS_MAGIC.to_vec();
        huge_count.extend_from_slice(&((MAX_PRESERVED_RELEASE_ANCHORS as u32) + 1).to_le_bytes());
        assert!(decode_release_authority_anchors(&huge_count).is_err());
    }

    #[test]
    fn xcrcww01_convergence_witnesses_roundtrip_and_reject_malformed() {
        let mut map = BTreeMap::new();
        map.insert(EpochId(1), sample_witness(0));
        map.insert(EpochId(15), sample_witness(2));
        map.insert(EpochId(60), sample_witness(5));

        let encoded = encode_convergence_witnesses(&map, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS)
            .expect("encode XCRCWW01");
        assert_eq!(&encoded[..8], &CONVERGENCE_WITNESSES_MAGIC);
        let decoded =
            decode_convergence_witnesses(&encoded, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS)
                .expect("decode XCRCWW01");
        assert_eq!(decoded, map);

        // Bad magic, truncation, trailing bytes, out-of-window epoch, epoch 0, duplicate epoch fail closed.
        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 0xff;
        assert!(
            decode_convergence_witnesses(&bad_magic, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS)
                .is_err()
        );
        assert!(
            decode_convergence_witnesses(
                &encoded[..encoded.len() - 1],
                DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS
            )
            .is_err()
        );
        let mut trailing = encoded.clone();
        trailing.push(0x99);
        assert!(
            decode_convergence_witnesses(&trailing, DEFAULT_CONVERGENCE_WITNESS_WINDOW_EPOCHS)
                .is_err()
        );
        // Tighter window rejects epoch 60.
        assert!(decode_convergence_witnesses(&encoded, 59).is_err());

        let mut ep0 = BTreeMap::new();
        ep0.insert(EpochId(0), sample_witness(0));
        assert!(encode_convergence_witnesses(&ep0, 60).is_err());

        let mut ep_over = BTreeMap::new();
        ep_over.insert(EpochId(61), sample_witness(0));
        assert!(encode_convergence_witnesses(&ep_over, 60).is_err());

        // Hand-craft duplicate epoch in XCRCWW01 -> rejected cleanly.
        let one_item = SyncItem::EpochWorkWitness {
            epoch: EpochId(1),
            witness: sample_witness(0),
        }
        .try_encode()
        .unwrap();
        let mut dup_buf = CONVERGENCE_WITNESSES_MAGIC.to_vec();
        dup_buf.extend_from_slice(&2u32.to_le_bytes());
        for _ in 0..2 {
            dup_buf.extend_from_slice(&(one_item.len() as u32).to_le_bytes());
            dup_buf.extend_from_slice(&one_item);
        }
        assert!(decode_convergence_witnesses(&dup_buf, 60).is_err());

        // Hostile length bomb in count field rejected without OOM.
        let mut bomb = CONVERGENCE_WITNESSES_MAGIC.to_vec();
        bomb.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_convergence_witnesses(&bomb, 60).is_err());
    }

    #[test]
    fn sync_item_has_release_authority_ext_uses_structured_tlv_not_substring_scan() {
        let with_ext = |extensions: Vec<u8>| SyncItem::SealLink {
            header: SealHeader {
                epoch: EpochId(100),
                extensions,
                ..SealHeader::default()
            },
            certificate: SealCertificate {
                epoch: EpochId(100),
                round: 0,
                seal_id: Hash32([1; 32]),
                precommits: Vec::new(),
            },
            next_committee: Vec::new(),
        };

        // 1. Valid single XCRP, single XCRC, and consecutive XCRP + XCRC records.
        let mut xcrp = Vec::new();
        xcrp.extend_from_slice(&PRE_SUNSET_ROTATION_EXT_MAGIC);
        xcrp.extend_from_slice(&[0x11; 32]);
        assert!(sync_item_has_release_authority_ext(&with_ext(xcrp.clone())));

        let mut xcrc = Vec::new();
        xcrc.extend_from_slice(&CHECKPOINT_SEAL_EXT_MAGIC);
        xcrc.extend_from_slice(&[0x22; 32]);
        assert!(sync_item_has_release_authority_ext(&with_ext(xcrc.clone())));

        let mut both = xcrp.clone();
        both.extend_from_slice(&xcrc);
        assert!(sync_item_has_release_authority_ext(&with_ext(both)));

        // 2. Valid unknown TLV (`[tag:4][len:u32 LE][val]`) followed by real XCRP succeeds.
        let mut tlv_then_xcrp = Vec::new();
        tlv_then_xcrp.extend_from_slice(b"XFUT");
        tlv_then_xcrp.extend_from_slice(&4u32.to_le_bytes());
        tlv_then_xcrp.extend_from_slice(&[1, 2, 3, 4]);
        tlv_then_xcrp.extend_from_slice(&xcrp);
        assert!(sync_item_has_release_authority_ext(&with_ext(
            tlv_then_xcrp
        )));

        // 3. Smuggled `XCRP`/`XCRC` bytes buried INSIDE an unknown TLV's value payload MUST be rejected!
        let mut smuggled_in_tlv = Vec::new();
        smuggled_in_tlv.extend_from_slice(b"XFUT");
        smuggled_in_tlv.extend_from_slice(&36u32.to_le_bytes());
        smuggled_in_tlv.extend_from_slice(&xcrp);
        assert!(!sync_item_has_release_authority_ext(&with_ext(
            smuggled_in_tlv
        )));

        // 4. Misaligned 1-byte garbage prefix, truncated 35-byte record, and trailing garbage byte MUST fail.
        let mut misaligned = vec![0x00];
        misaligned.extend_from_slice(&xcrp);
        assert!(!sync_item_has_release_authority_ext(&with_ext(misaligned)));

        assert!(!sync_item_has_release_authority_ext(&with_ext(
            xcrp[..35].to_vec()
        )));

        let mut trailing = xcrp.clone();
        trailing.push(0x99);
        assert!(!sync_item_has_release_authority_ext(&with_ext(trailing)));

        // 5. Structured `XCRR` TLV (`encode_rpo_committee_root_ext_tlv` / `extract_rpo_committee_root_ext`):
        //    coexists cleanly with `XCRP`/`XCRC`, rejects zero root, smuggling, truncation, and conflicts.
        let rpo_root = Hash32([0x5a; 32]);
        let xcrr = encode_rpo_committee_root_ext_tlv(rpo_root);
        let mk_hdr = |extensions: Vec<u8>| SealHeader {
            version: 2,
            shard_id: 0,
            epoch: EpochId(100),
            time_unix: 1_800_000_000,
            epoch_seed: Hash32::ZERO,
            prev_seal_id: Hash32::ZERO,
            body_digest: Hash32::ZERO,
            state_root: Hash32::ZERO,
            next_committee_root: Hash32::ZERO,
            next_epoch_seed: Hash32::ZERO,
            endurance_after: xcr_primitives::Amount::ZERO,
            payout_root: Hash32::ZERO,
            relay_context_digest: Hash32::ZERO,
            cumulative_ponc_work: 0,
            chain_domain_hash: Hash32::ZERO,
            extensions,
        };
        assert_eq!(
            extract_rpo_committee_root_ext(&mk_hdr(xcrr.to_vec())),
            Some(rpo_root)
        );
        // Coexistence with XCRP in either order: BOTH extractors succeed!
        let mut xcrr_then_xcrp = xcrr.to_vec();
        xcrr_then_xcrp.extend_from_slice(&xcrp);
        assert_eq!(
            extract_rpo_committee_root_ext(&mk_hdr(xcrr_then_xcrp.clone())),
            Some(rpo_root)
        );
        assert!(sync_item_has_release_authority_ext(&with_ext(
            xcrr_then_xcrp
        )));
        let mut xcrp_then_xcrr = xcrp;
        xcrp_then_xcrr.extend_from_slice(&xcrr);
        assert_eq!(
            extract_rpo_committee_root_ext(&mk_hdr(xcrp_then_xcrr.clone())),
            Some(rpo_root)
        );
        assert!(sync_item_has_release_authority_ext(&with_ext(
            xcrp_then_xcrr
        )));
        // Zero root rejected.
        assert_eq!(
            extract_rpo_committee_root_ext(&mk_hdr(
                encode_rpo_committee_root_ext_tlv(Hash32::ZERO).to_vec()
            )),
            None
        );
        // Smuggled inside another TLV's payload rejected.
        let mut smuggled_xcrr = Vec::new();
        smuggled_xcrr.extend_from_slice(b"XFUT");
        smuggled_xcrr.extend_from_slice(&40u32.to_le_bytes());
        smuggled_xcrr.extend_from_slice(&xcrr);
        assert_eq!(extract_rpo_committee_root_ext(&mk_hdr(smuggled_xcrr)), None);
        // Conflicting duplicate XCRR entries rejected.
        let mut conflicting = xcrr.to_vec();
        conflicting.extend_from_slice(&encode_rpo_committee_root_ext_tlv(Hash32([0x6b; 32])));
        assert_eq!(extract_rpo_committee_root_ext(&mk_hdr(conflicting)), None);
        // Unframed legacy 36-byte `XCRR || root` rejected (must be structured 40-byte TLV).
        let mut unframed = Vec::new();
        unframed.extend_from_slice(&RPO_COMMITTEE_ROOT_EXT_MAGIC);
        unframed.extend_from_slice(rpo_root.as_bytes());
        assert_eq!(extract_rpo_committee_root_ext(&mk_hdr(unframed)), None);
    }
}
