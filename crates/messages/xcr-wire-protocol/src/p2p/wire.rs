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

//! Shared field encoders and decoders for P2P messages: shares, fast payments, seal contents, Bitcoin header chains and byte strings.

use super::*;
use alloc::vec::Vec;
use xcr_codec::wire::{Codec, UniqueSorted32, WireError};
use xcr_contracts::wire::{Hash, MAX_ACCOUNT_SIG_BYTES};
pub use xcr_ponc::{decode_parent_bitfield, encode_parent_bitfield};
use xcr_primitives::{MAX_BATCH_FAST_OUTPUTS, MAX_DIRECT_STEALTH_OUTPUTS, StealthTransferOutput};

/// Wire size of a Bitcoin header chain: a `u16` count and 80 bytes per header.
pub(crate) fn btc_header_chain_encoded_len(headers: &[[u8; 80]]) -> usize {
    2 + headers.len() * BITCOIN_HEADER_BYTES
}

/// Fallible encoder for a Bitcoin header chain, enforcing
/// `MIN_GENESIS_CHAIN_HEADERS..=MAX_GENESIS_CHAIN_HEADERS`. Leaves `out` unchanged on error.
pub(crate) fn try_encode_btc_header_chain(
    headers: &[[u8; 80]],
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    if headers.len() < MIN_GENESIS_CHAIN_HEADERS {
        return Err(WireError::LengthUnderflow {
            len: headers.len(),
            min: MIN_GENESIS_CHAIN_HEADERS,
        });
    }
    if headers.len() > MAX_GENESIS_CHAIN_HEADERS {
        return Err(WireError::LengthOverflow {
            len: headers.len(),
            max: MAX_GENESIS_CHAIN_HEADERS,
        });
    }
    let count = u16::try_from(headers.len()).map_err(|_| WireError::LengthOverflow {
        len: headers.len(),
        max: usize::from(u16::MAX),
    })?;
    out.extend_from_slice(&count.to_le_bytes());
    for hdr in headers {
        out.extend_from_slice(hdr);
    }
    Ok(())
}

/// Writes a Bitcoin header chain as a `u16` little-endian count followed by the headers. Shared
/// by P2P `AnnounceGenesisProof` (`tag 27`) and RPC `UnlockGenesisWithHeaders` (`tag 190`).
pub(crate) fn encode_btc_header_chain(headers: &[[u8; 80]], out: &mut Vec<u8>) {
    out.extend_from_slice(&(headers.len().min(usize::from(u16::MAX)) as u16).to_le_bytes());
    for hdr in headers.iter().take(usize::from(u16::MAX)) {
        out.extend_from_slice(hdr);
    }
}

/// Reads a Bitcoin header chain written by [`encode_btc_header_chain`]. `None` when the count is
/// outside [`MIN_GENESIS_CHAIN_HEADERS`]`..=`[`MAX_GENESIS_CHAIN_HEADERS`] or the bytes that
/// follow are fewer than the count claims; nothing is allocated before both checks pass. The
/// old two-header form (160 bytes, no count) never decodes.
pub(crate) fn decode_btc_header_chain(bytes: &[u8], pos: &mut usize) -> Option<Vec<[u8; 80]>> {
    let raw = bytes.get(*pos..pos.checked_add(2)?)?;
    let count = usize::from(u16::from_le_bytes([raw[0], raw[1]]));
    if !(MIN_GENESIS_CHAIN_HEADERS..=MAX_GENESIS_CHAIN_HEADERS).contains(&count) {
        return None;
    }
    let start = *pos + 2;
    let body = bytes.get(start..start.checked_add(count * BITCOIN_HEADER_BYTES)?)?;
    let (headers, _) = body.as_chunks::<80>();
    *pos = start + body.len();
    Some(headers.to_vec())
}

/// High bit set on `ComputeShare` work tag when optional `S2-2.3` (`extra_nonce != 0`) or
/// `S2-4.1` (`release_digest.is_some()`) extension trailer follows the work payload.
/// Shares with `(extra_nonce == 0, release_digest == None)` omit this bit and emit exact legacy bytes.
const SHARE_WORK_TAG_EXT_BIT: u8 = 0x80;
/// Bit 0 of the `ComputeShare` extension flags byte: non-zero `extra_nonce: u64` follows (8 B LE).
const SHARE_EXT_FLAG_EXTRA_NONCE: u8 = 0x01;
/// Bit 1 of the `ComputeShare` extension flags byte: `release_digest: Hash32` follows (32 B).
const SHARE_EXT_FLAG_RELEASE_DIGEST: u8 = 0x02;
/// Mask of all defined bits in the `ComputeShare` extension flags byte.
const SHARE_EXT_FLAGS_MASK: u8 = SHARE_EXT_FLAG_EXTRA_NONCE | SHARE_EXT_FLAG_RELEASE_DIGEST;

#[inline]
const fn share_ext_flags(share: &ComputeShare) -> u8 {
    let mut flags = 0u8;
    if share.extra_nonce != 0 {
        flags |= SHARE_EXT_FLAG_EXTRA_NONCE;
    }
    if share.release_digest.is_some() {
        flags |= SHARE_EXT_FLAG_RELEASE_DIGEST;
    }
    flags
}

#[inline]
const fn share_ext_encoded_len(share: &ComputeShare) -> usize {
    let flags = share_ext_flags(share);
    if flags == 0 {
        return 0;
    }
    1 + if (flags & SHARE_EXT_FLAG_EXTRA_NONCE) != 0 {
        8
    } else {
        0
    } + if (flags & SHARE_EXT_FLAG_RELEASE_DIGEST) != 0 {
        32
    } else {
        0
    }
}

#[inline]
pub(super) const fn work_encoded_len(share: &ComputeShare) -> usize {
    // A reward address (work tags 6 and 7) follows the work. `EdgeRelay` and the retired
    // earn-only work can't carry one. Optional extended fields (`extra_nonce`, `release_digest`)
    // follow when `SHARE_WORK_TAG_EXT_BIT` is set.
    let reward = if share.reward.is_some() { 32 } else { 0 };
    let ext = share_ext_encoded_len(share);
    match share.work {
        WorkProof::CpuVm { .. } => 1 + 8 + 32 + reward + ext,
        WorkProof::RecursiveZkState { .. } => 1 + 4 + 8 + 32 + 32 + reward + ext,
        WorkProof::EdgeRelay { .. } => 1 + 4 + 32 + ext,
        WorkProof::EarnOnlyCpu { .. } => 1 + 8 + 32 + ext,
    }
}

/// Maximum extension bytes attached to a fast-path [`Transaction`].
pub const MAX_FAST_TX_EXTENSIONS_BYTES: usize = 16 * 1024;

#[inline]
pub(super) fn share_encoded_len(share: &ComputeShare) -> usize {
    32 + 8 + 2 + 32 + 32 + 4 + share.parents.len() * 32 + 8 + 4 + work_encoded_len(share)
}

#[inline]
pub(crate) fn fast_tx_head_encoded_len(kind: &TransactionKind) -> usize {
    let extra = match kind {
        TransactionKind::FastTransfer {
            innocence_nullifier: Some(_),
            ..
        } => 32,
        TransactionKind::FastTransfer {
            innocence_nullifier: None,
            ..
        } => 0,
        TransactionKind::BatchFastTransfer { outputs, .. } => {
            1 + outputs.len().saturating_sub(1) * 49
        }
        TransactionKind::DirectStealthTransfer { outputs, .. } => outputs.len() * 49,
        TransactionKind::VaultQueueWithdrawal { .. }
        | TransactionKind::VaultEmergencyCancel { .. } => 0,
    };
    32 * 4 + 1 + 16 * 2 + 8 + 1 + extra
}

#[inline]
pub(crate) fn fast_tx_tail_encoded_len(tx: &Transaction) -> usize {
    2 + 2 + 4 + tx.extensions.len()
}

#[inline]
pub(super) fn fast_tx_encoded_len(tx: &Transaction) -> usize {
    fast_tx_head_encoded_len(&tx.kind) + 4 + tx.signature_bytes.len() + fast_tx_tail_encoded_len(tx)
}

pub(super) fn try_encode_share(share: &ComputeShare, out: &mut Vec<u8>) -> Result<(), WireError> {
    let start = out.len();
    out.extend_from_slice(share.id.as_bytes());
    out.extend_from_slice(&share.epoch.0.to_le_bytes());
    out.extend_from_slice(&share.shard_id.to_le_bytes());
    out.extend_from_slice(share.author.as_bytes());
    out.extend_from_slice(&share.vrf_anchor);
    if let Err(err) = UniqueSorted32(0..=MAX_SHARE_PARENTS, Hash).try_put(&share.parents, out) {
        out.truncate(start);
        return Err(err);
    }
    out.extend_from_slice(&share.verified_weight.to_le_bytes());
    out.extend_from_slice(&share.signal_bits.to_le_bytes());
    let ext_flags = share_ext_flags(share);
    let ext_bit = if ext_flags != 0 {
        SHARE_WORK_TAG_EXT_BIT
    } else {
        0
    };
    match &share.work {
        WorkProof::CpuVm { nonce, digest } => {
            out.push((if share.reward.is_some() { 6 } else { 1 }) | ext_bit);
            out.extend_from_slice(&nonce.to_le_bytes());
            out.extend_from_slice(digest.as_bytes());
            if let Some(reward) = &share.reward {
                out.extend_from_slice(reward.as_bytes());
            }
        }
        WorkProof::RecursiveZkState {
            verified_tx_count,
            zk_nonce,
            state_root,
            proof_digest,
        } => {
            out.push((if share.reward.is_some() { 7 } else { 4 }) | ext_bit);
            out.extend_from_slice(&verified_tx_count.to_le_bytes());
            out.extend_from_slice(&zk_nonce.to_le_bytes());
            out.extend_from_slice(state_root.as_bytes());
            out.extend_from_slice(proof_digest.as_bytes());
            if let Some(reward) = &share.reward {
                out.extend_from_slice(reward.as_bytes());
            }
        }
        WorkProof::EdgeRelay {
            relayed_packets,
            receipt_root,
        } => {
            if share.reward.is_some() {
                out.truncate(start);
                return Err(WireError::InvalidDiscriminant(3));
            }
            out.push(3 | ext_bit);
            out.extend_from_slice(&relayed_packets.to_le_bytes());
            out.extend_from_slice(receipt_root.as_bytes());
        }
        WorkProof::EarnOnlyCpu { nonce, digest } => {
            if share.reward.is_some() {
                out.truncate(start);
                return Err(WireError::InvalidDiscriminant(5));
            }
            out.push(5 | ext_bit);
            out.extend_from_slice(&nonce.to_le_bytes());
            out.extend_from_slice(digest.as_bytes());
        }
    }
    if ext_flags != 0 {
        out.push(ext_flags);
        if share.extra_nonce != 0 {
            out.extend_from_slice(&share.extra_nonce.to_le_bytes());
        }
        if let Some(release_digest) = &share.release_digest {
            out.extend_from_slice(release_digest.as_bytes());
        }
    }
    Ok(())
}

pub(super) fn encode_share(share: &ComputeShare, out: &mut Vec<u8>) {
    out.extend_from_slice(share.id.as_bytes());
    out.extend_from_slice(&share.epoch.0.to_le_bytes());
    out.extend_from_slice(&share.shard_id.to_le_bytes());
    out.extend_from_slice(share.author.as_bytes());
    out.extend_from_slice(&share.vrf_anchor);
    let parents_len = u32::try_from(share.parents.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&parents_len.to_le_bytes());
    for p in &share.parents {
        out.extend_from_slice(p.as_bytes());
    }
    out.extend_from_slice(&share.verified_weight.to_le_bytes());
    out.extend_from_slice(&share.signal_bits.to_le_bytes());
    let ext_flags = share_ext_flags(share);
    let ext_bit = if ext_flags != 0 {
        SHARE_WORK_TAG_EXT_BIT
    } else {
        0
    };
    match &share.work {
        // Work committing to a reward address has tags of its own (6 and 7), followed by it.
        WorkProof::CpuVm { nonce, digest } => {
            out.push((if share.reward.is_some() { 6 } else { 1 }) | ext_bit);
            out.extend_from_slice(&nonce.to_le_bytes());
            out.extend_from_slice(digest.as_bytes());
            if let Some(reward) = &share.reward {
                out.extend_from_slice(reward.as_bytes());
            }
        }
        WorkProof::RecursiveZkState {
            verified_tx_count,
            zk_nonce,
            state_root,
            proof_digest,
        } => {
            out.push((if share.reward.is_some() { 7 } else { 4 }) | ext_bit);
            out.extend_from_slice(&verified_tx_count.to_le_bytes());
            out.extend_from_slice(&zk_nonce.to_le_bytes());
            out.extend_from_slice(state_root.as_bytes());
            out.extend_from_slice(proof_digest.as_bytes());
            if let Some(reward) = &share.reward {
                out.extend_from_slice(reward.as_bytes());
            }
        }
        // Relay work can't commit to a reward address, so a relay share naming one is refused by
        // every validator and never gossiped; it has no wire form.
        WorkProof::EdgeRelay {
            relayed_packets,
            receipt_root,
        } => {
            out.push(3 | ext_bit);
            out.extend_from_slice(&relayed_packets.to_le_bytes());
            out.extend_from_slice(receipt_root.as_bytes());
        }
        WorkProof::EarnOnlyCpu { nonce, digest } => {
            out.push(5 | ext_bit);
            out.extend_from_slice(&nonce.to_le_bytes());
            out.extend_from_slice(digest.as_bytes());
        }
    }
    if ext_flags != 0 {
        out.push(ext_flags);
        if share.extra_nonce != 0 {
            out.extend_from_slice(&share.extra_nonce.to_le_bytes());
        }
        if let Some(release_digest) = &share.release_digest {
            out.extend_from_slice(release_digest.as_bytes());
        }
    }
}

pub(super) fn decode_share(bytes: &[u8], pos: &mut usize) -> Option<ComputeShare> {
    let id = Hash32::from_bytes(take32(bytes, pos)?);
    let epoch = EpochId(take_u64(bytes, pos)?);
    let shard_id = take_u16(bytes, pos)?;
    let author = Address::from_bytes(take32(bytes, pos)?);
    let vrf_anchor = take32(bytes, pos)?;
    let parents = UniqueSorted32(0..=MAX_SHARE_PARENTS, Hash).take(bytes, pos)?;
    let verified_weight = take_u64(bytes, pos)?;
    let signal_bits = take_u32(bytes, pos)?;
    let w_tag = *bytes.get(*pos)?;
    *pos += 1;
    let has_ext = (w_tag & SHARE_WORK_TAG_EXT_BIT) != 0;
    let base_tag = w_tag & !SHARE_WORK_TAG_EXT_BIT;
    let mut reward = None;
    let work = match base_tag {
        1 => WorkProof::CpuVm {
            nonce: take_u64(bytes, pos)?,
            digest: Hash32::from_bytes(take32(bytes, pos)?),
        },
        3 => WorkProof::EdgeRelay {
            relayed_packets: take_u32(bytes, pos)?,
            receipt_root: Hash32::from_bytes(take32(bytes, pos)?),
        },
        4 => WorkProof::RecursiveZkState {
            verified_tx_count: take_u32(bytes, pos)?,
            zk_nonce: take_u64(bytes, pos)?,
            state_root: Hash32::from_bytes(take32(bytes, pos)?),
            proof_digest: Hash32::from_bytes(take32(bytes, pos)?),
        },
        5 => WorkProof::EarnOnlyCpu {
            nonce: take_u64(bytes, pos)?,
            digest: Hash32::from_bytes(take32(bytes, pos)?),
        },
        // Work that commits to a reward address (`ComputeShare::reward`): tag 1's or tag 4's
        // fields, then the address.
        6 => {
            let work = WorkProof::CpuVm {
                nonce: take_u64(bytes, pos)?,
                digest: Hash32::from_bytes(take32(bytes, pos)?),
            };
            reward = Some(Address::from_bytes(take32(bytes, pos)?));
            work
        }
        7 => {
            let work = WorkProof::RecursiveZkState {
                verified_tx_count: take_u32(bytes, pos)?,
                zk_nonce: take_u64(bytes, pos)?,
                state_root: Hash32::from_bytes(take32(bytes, pos)?),
                proof_digest: Hash32::from_bytes(take32(bytes, pos)?),
            };
            reward = Some(Address::from_bytes(take32(bytes, pos)?));
            work
        }
        _ => return None,
    };
    let (extra_nonce, release_digest) = if has_ext {
        let ext_flags = *bytes.get(*pos)?;
        *pos += 1;
        if ext_flags == 0 || (ext_flags & !SHARE_EXT_FLAGS_MASK) != 0 {
            return None;
        }
        let extra_nonce = if (ext_flags & SHARE_EXT_FLAG_EXTRA_NONCE) != 0 {
            let value = take_u64(bytes, pos)?;
            if value == 0 {
                return None;
            }
            value
        } else {
            0
        };
        let release_digest = if (ext_flags & SHARE_EXT_FLAG_RELEASE_DIGEST) != 0 {
            Some(Hash32::from_bytes(take32(bytes, pos)?))
        } else {
            None
        };
        (extra_nonce, release_digest)
    } else {
        (0, None)
    };
    Some(ComputeShare {
        id,
        epoch,
        author,
        parents,
        work,
        verified_weight,
        signal_bits,
        reward,
        vrf_anchor,
        shard_id,
        extra_nonce,
        release_digest,
    })
}

pub(crate) fn try_encode_fast_tx_head(
    id: &Hash32,
    kind: &TransactionKind,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    match kind {
        TransactionKind::FastTransfer {
            from,
            to_stealth,
            stealth_view_tag,
            amount,
            fee,
            nonce,
            commitment,
            innocence_nullifier,
        } => {
            out.extend_from_slice(id.as_bytes());
            out.extend_from_slice(from.as_bytes());
            out.extend_from_slice(to_stealth.as_bytes());
            out.push(*stealth_view_tag);
            out.extend_from_slice(&amount.bits().to_le_bytes());
            out.extend_from_slice(&fee.bits().to_le_bytes());
            out.extend_from_slice(&nonce.to_le_bytes());
            out.extend_from_slice(commitment.as_bytes());
            match innocence_nullifier {
                Some(n) => {
                    out.push(1);
                    out.extend_from_slice(n.as_bytes());
                }
                None => out.push(0),
            }
            Ok(())
        }
        TransactionKind::BatchFastTransfer {
            from,
            outputs,
            fee,
            nonce,
            expires_epoch,
        } => {
            if outputs.len() > MAX_BATCH_FAST_OUTPUTS {
                return Err(WireError::LengthOverflow {
                    len: outputs.len(),
                    max: MAX_BATCH_FAST_OUTPUTS,
                });
            }
            let word2_addr = outputs.first().map_or(Address::ZERO, |o| o.to_stealth);
            let byte_a = outputs.first().map_or(0, |o| o.stealth_view_tag);
            let amt_a = outputs.first().map_or(Amount::ZERO, |o| o.amount);
            let mut hash_d = [0u8; 32];
            hash_d[..8].copy_from_slice(&expires_epoch.0.to_le_bytes());

            out.extend_from_slice(id.as_bytes());
            out.extend_from_slice(from.as_bytes());
            out.extend_from_slice(word2_addr.as_bytes());
            out.push(byte_a);
            out.extend_from_slice(&amt_a.bits().to_le_bytes());
            out.extend_from_slice(&fee.bits().to_le_bytes());
            out.extend_from_slice(&nonce.to_le_bytes());
            out.extend_from_slice(&hash_d);
            let out_count = u8::try_from(outputs.len()).map_err(|_| WireError::LengthOverflow {
                len: outputs.len(),
                max: MAX_BATCH_FAST_OUTPUTS,
            })?;
            out.push(2);
            out.push(out_count);
            for o in outputs.iter().skip(1) {
                out.extend_from_slice(o.to_stealth.as_bytes());
                out.push(o.stealth_view_tag);
                out.extend_from_slice(&o.amount.bits().to_le_bytes());
            }
            Ok(())
        }
        TransactionKind::DirectStealthTransfer {
            input_one_time_address,
            input_amount,
            spend_pub,
            stealth_tweak,
            outputs,
            fee,
            expires_epoch,
        } => {
            if outputs.is_empty() {
                return Err(WireError::LengthUnderflow { len: 0, min: 1 });
            }
            if outputs.len() > MAX_DIRECT_STEALTH_OUTPUTS {
                return Err(WireError::LengthOverflow {
                    len: outputs.len(),
                    max: MAX_DIRECT_STEALTH_OUTPUTS,
                });
            }
            let out_count = u8::try_from(outputs.len()).map_err(|_| WireError::LengthOverflow {
                len: outputs.len(),
                max: MAX_DIRECT_STEALTH_OUTPUTS,
            })?;
            out.extend_from_slice(id.as_bytes());
            out.extend_from_slice(input_one_time_address.as_bytes());
            out.extend_from_slice(spend_pub);
            out.push(out_count);
            out.extend_from_slice(&input_amount.bits().to_le_bytes());
            out.extend_from_slice(&fee.bits().to_le_bytes());
            out.extend_from_slice(&expires_epoch.0.to_le_bytes());
            out.extend_from_slice(stealth_tweak);
            out.push(3);
            for o in outputs {
                out.extend_from_slice(o.to_stealth.as_bytes());
                out.push(o.stealth_view_tag);
                out.extend_from_slice(&o.amount.bits().to_le_bytes());
            }
            Ok(())
        }
        TransactionKind::VaultQueueWithdrawal { .. }
        | TransactionKind::VaultEmergencyCancel { .. } => Err(WireError::InvalidDiscriminant(0xff)),
    }
}

pub(crate) fn encode_fast_tx_head(id: &Hash32, kind: &TransactionKind, out: &mut Vec<u8>) {
    let _ = try_encode_fast_tx_head(id, kind, out);
}

fn decode_stealth_output(bytes: &[u8], pos: &mut usize) -> Option<StealthTransferOutput> {
    let to_stealth = Address::from_bytes(take32(bytes, pos)?);
    let stealth_view_tag = *bytes.get(*pos)?;
    *pos += 1;
    let amount = Amount::from_bits(take_u128(bytes, pos)?);
    Some(StealthTransferOutput {
        to_stealth,
        stealth_view_tag,
        amount,
    })
}

pub(crate) fn decode_fast_tx_head(
    bytes: &[u8],
    pos: &mut usize,
) -> Option<(Hash32, TransactionKind)> {
    let id = Hash32::from_bytes(take32(bytes, pos)?);
    let word1_addr = Address::from_bytes(take32(bytes, pos)?);
    let word2_addr = Address::from_bytes(take32(bytes, pos)?);
    let byte_a = *bytes.get(*pos)?;
    *pos += 1;
    let amt_a = Amount::from_bits(take_u128(bytes, pos)?);
    let amt_b = Amount::from_bits(take_u128(bytes, pos)?);
    let u64_c = take_u64(bytes, pos)?;
    let hash_d = Hash32::from_bytes(take32(bytes, pos)?);
    let disc_tag = *bytes.get(*pos)?;
    *pos += 1;

    let kind = match disc_tag {
        0 => TransactionKind::FastTransfer {
            from: word1_addr,
            to_stealth: word2_addr,
            stealth_view_tag: byte_a,
            amount: amt_a,
            fee: amt_b,
            nonce: u64_c,
            commitment: hash_d,
            innocence_nullifier: None,
        },
        1 => {
            let nullifier = Hash32::from_bytes(take32(bytes, pos)?);
            TransactionKind::FastTransfer {
                from: word1_addr,
                to_stealth: word2_addr,
                stealth_view_tag: byte_a,
                amount: amt_a,
                fee: amt_b,
                nonce: u64_c,
                commitment: hash_d,
                innocence_nullifier: Some(nullifier),
            }
        }
        2 => {
            if hash_d.as_bytes()[8..] != [0u8; 24] {
                return None;
            }
            let exp_bytes: [u8; 8] = hash_d.as_bytes()[..8].try_into().ok()?;
            let expires_epoch = EpochId(u64::from_le_bytes(exp_bytes));
            let count = *bytes.get(*pos)? as usize;
            *pos += 1;
            if count > MAX_BATCH_FAST_OUTPUTS {
                return None;
            }
            let outputs = if count == 0 {
                if word2_addr != Address::ZERO || byte_a != 0 || !amt_a.is_zero() {
                    return None;
                }
                Vec::new()
            } else {
                let mut outs = Vec::with_capacity(count);
                outs.push(StealthTransferOutput {
                    to_stealth: word2_addr,
                    stealth_view_tag: byte_a,
                    amount: amt_a,
                });
                for _ in 1..count {
                    outs.push(decode_stealth_output(bytes, pos)?);
                }
                outs
            };
            TransactionKind::BatchFastTransfer {
                from: word1_addr,
                outputs,
                fee: amt_b,
                nonce: u64_c,
                expires_epoch,
            }
        }
        3 => {
            let count = byte_a as usize;
            if !(1..=MAX_DIRECT_STEALTH_OUTPUTS).contains(&count) {
                return None;
            }
            let mut outputs = Vec::with_capacity(count);
            for _ in 0..count {
                outputs.push(decode_stealth_output(bytes, pos)?);
            }
            TransactionKind::DirectStealthTransfer {
                input_one_time_address: word1_addr,
                input_amount: amt_a,
                spend_pub: *word2_addr.as_bytes(),
                stealth_tweak: *hash_d.as_bytes(),
                outputs,
                fee: amt_b,
                expires_epoch: EpochId(u64_c),
            }
        }
        _ => return None,
    };
    Some((id, kind))
}

pub(crate) fn try_encode_fast_tx_tail(
    tx: &Transaction,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    let start = out.len();
    out.extend_from_slice(&tx.version.to_le_bytes());
    out.extend_from_slice(&tx.shard_id.to_le_bytes());
    if let Err(err) = try_push_bytes(out, &tx.extensions, MAX_FAST_TX_EXTENSIONS_BYTES) {
        out.truncate(start);
        return Err(err);
    }
    Ok(())
}

pub(crate) fn encode_fast_tx_tail(tx: &Transaction, out: &mut Vec<u8>) {
    out.extend_from_slice(&tx.version.to_le_bytes());
    out.extend_from_slice(&tx.shard_id.to_le_bytes());
    push_bytes(out, &tx.extensions);
}

pub(crate) fn decode_fast_tx_tail(
    bytes: &[u8],
    pos: &mut usize,
) -> Option<(u16, ShardId, Vec<u8>)> {
    let version = take_u16(bytes, pos)?;
    let shard_id = take_u16(bytes, pos)?;
    let extensions = take_bytes_bounded(bytes, pos, MAX_FAST_TX_EXTENSIONS_BYTES)?;
    Some((version, shard_id, extensions))
}

pub(super) fn try_encode_fast_tx(tx: &Transaction, out: &mut Vec<u8>) -> Result<(), WireError> {
    let start = out.len();
    if let Err(err) = try_encode_fast_tx_head(&tx.id, &tx.kind, out)
        .and_then(|()| try_push_bytes(out, &tx.signature_bytes, MAX_ACCOUNT_SIG_BYTES))
        .and_then(|()| try_encode_fast_tx_tail(tx, out))
    {
        out.truncate(start);
        return Err(err);
    }
    Ok(())
}

pub(super) fn encode_fast_tx(tx: &Transaction, out: &mut Vec<u8>) {
    encode_fast_tx_head(&tx.id, &tx.kind, out);
    push_bytes(out, &tx.signature_bytes);
    encode_fast_tx_tail(tx, out);
}

pub(super) fn decode_fast_tx(bytes: &[u8], pos: &mut usize) -> Option<Transaction> {
    let (id, kind) = decode_fast_tx_head(bytes, pos)?;
    let signature_bytes = take_bytes_bounded(bytes, pos, MAX_ACCOUNT_SIG_BYTES)?;
    let (version, shard_id, extensions) = decode_fast_tx_tail(bytes, pos)?;
    Some(Transaction {
        version,
        shard_id,
        id,
        kind,
        signature_bytes,
        extensions,
    })
}

pub(super) fn try_push_bytes(out: &mut Vec<u8>, data: &[u8], max: usize) -> Result<(), WireError> {
    let cap = max.min(u32::MAX as usize);
    if data.len() > cap {
        return Err(WireError::LengthOverflow {
            len: data.len(),
            max: cap,
        });
    }
    let len = u32::try_from(data.len()).map_err(|_| WireError::LengthOverflow {
        len: data.len(),
        max: u32::MAX as usize,
    })?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}

pub(super) fn push_bytes(out: &mut Vec<u8>, data: &[u8]) {
    let len = data.len().min(u32::MAX as usize);
    out.extend_from_slice(&(len as u32).to_le_bytes());
    out.extend_from_slice(&data[..len]);
}

pub(super) fn take32(bytes: &[u8], pos: &mut usize) -> Option<[u8; 32]> {
    let end = pos.checked_add(32)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    s.try_into().ok()
}

pub(super) fn take_u16(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    let end = pos.checked_add(2)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u16::from_le_bytes(s.try_into().ok()?))
}

pub(super) fn take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

pub(super) fn take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

pub(super) fn take_u128(bytes: &[u8], pos: &mut usize) -> Option<u128> {
    let end = pos.checked_add(16)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u128::from_le_bytes(s.try_into().ok()?))
}

/// Largest contract record in a sync item (a compaction chunk of 16 pool notes is about
/// 28 KB; 1,024 pool roots are 32 KB).
pub const MAX_SYNC_CONTRACT_RECORD_BYTES: usize = 96 * 1024;

/// Largest contract RPC a peer gossips (`768 KiB`, accommodating `SLH-DSA-256s` agile multisig
/// vault/key rotation ops `tags 114 & 213`, extension batches with 2D DA `tag 117`, and STARK
/// emergency exits plus RPC framing, `[E-04]`, `RA2-HIGH-02`).
pub const MAX_GOSSIPED_CONTRACT_RPC_BYTES: usize = 768 * 1024;

pub(super) fn take_bytes_bounded(bytes: &[u8], pos: &mut usize, max: usize) -> Option<Vec<u8>> {
    let len = take_u32(bytes, pos)? as usize;
    if len > max {
        return None;
    }
    let end = pos.checked_add(len)?;
    let s = bytes.get(*pos..end)?.to_vec();
    *pos = end;
    Some(s)
}
