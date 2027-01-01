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

//! **Canonical Cross-Shard Receipts & Outbound Merkle Commitments (Stage-2 #9a).**
//!
//! Defines the deterministic receipt structure, nullifier derivation, backpressure-capped
//! (`<= 1,024`) outbound Merkle root, and inclusion proof verifier for asynchronous cross-shard
//! asset and message transfers.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::fmt;
use xcr_codec::wire::{Codec, U16, U64, WireError};
use xcr_crypto::domain_hash;
use xcr_primitives::{Address, Amount, Hash32};

use crate::wire::{Addr, Amt, Hash};

/// Hard backpressure cap on outbound cross-shard receipts emitted per shard per epoch.
pub const MAX_OUTBOUND_RECEIPTS_PER_SHARD_EPOCH: usize = 1_024;

/// Maximum Merkle proof depth (`2^10 = 1_024 = MAX_OUTBOUND_RECEIPTS_PER_SHARD_EPOCH`).
pub const MAX_RECEIPT_PROOF_DEPTH: usize = 10;

/// Errors returned when validating outbound cross-shard receipts or building Merkle proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrossShardError {
    /// Outbound receipt count exceeds [`MAX_OUTBOUND_RECEIPTS_PER_SHARD_EPOCH`].
    TooManyReceipts { count: usize, max: usize },
    /// Two receipts share the same `(source_shard, source_epoch, sequence)` tuple.
    DuplicateSequence {
        source_shard: u16,
        source_epoch: u64,
        sequence: u64,
    },
    /// Requested leaf index is out of bounds for the receipt slice.
    IndexOutOfBounds { index: usize, len: usize },
}

impl fmt::Display for CrossShardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyReceipts { count, max } => {
                write!(f, "outbound receipt count {count} exceeds cap {max}")
            }
            Self::DuplicateSequence {
                source_shard,
                source_epoch,
                sequence,
            } => write!(
                f,
                "duplicate cross-shard receipt sequence {sequence} on shard {source_shard} epoch {source_epoch}"
            ),
            Self::IndexOutOfBounds { index, len } => {
                write!(f, "receipt index {index} out of bounds for len {len}")
            }
        }
    }
}

impl core::error::Error for CrossShardError {}

/// Canonical Layer-1 cross-shard transfer / message receipt emitted by `source_shard` during
/// `source_epoch` for asynchronous verification and claim on `dest_shard`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrossShardReceipt {
    pub source_shard: u16,
    pub dest_shard: u16,
    pub source_epoch: u64,
    pub sequence: u64,
    pub sender: Address,
    pub recipient: Address,
    pub asset_id: Hash32,
    pub amount: Amount,
    pub payload_hash: Hash32,
}

impl CrossShardReceipt {
    /// Exact canonical encoded byte length (`2 + 2 + 8 + 8 + 32 + 32 + 32 + 16 + 32 = 164`).
    pub const ENCODED_LEN: usize = 2 + 2 + 8 + 8 + 32 + 32 + 32 + 16 + 32;

    /// Appends canonical bytes for `self` into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        let start = out.len();
        let res = (|| {
            U16.try_put(&self.source_shard, out)?;
            U16.try_put(&self.dest_shard, out)?;
            U64.try_put(&self.source_epoch, out)?;
            U64.try_put(&self.sequence, out)?;
            Addr.try_put(&self.sender, out)?;
            Addr.try_put(&self.recipient, out)?;
            Hash.try_put(&self.asset_id, out)?;
            Amt.try_put(&self.amount, out)?;
            Hash.try_put(&self.payload_hash, out)?;
            Ok(())
        })();
        if res.is_err() {
            out.truncate(start);
        }
        res
    }

    /// Encodes `self` into canonical bytes (`ENCODED_LEN = 164`).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        U16.put(&self.source_shard, &mut out);
        U16.put(&self.dest_shard, &mut out);
        U64.put(&self.source_epoch, &mut out);
        U64.put(&self.sequence, &mut out);
        Addr.put(&self.sender, &mut out);
        Addr.put(&self.recipient, &mut out);
        Hash.put(&self.asset_id, &mut out);
        Amt.put(&self.amount, &mut out);
        Hash.put(&self.payload_hash, &mut out);
        out
    }

    /// Decodes a [`CrossShardReceipt`] at `*pos`, leaving `*pos` unchanged on failure.
    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let mut cur = *pos;
        let source_shard = U16.take(bytes, &mut cur)?;
        let dest_shard = U16.take(bytes, &mut cur)?;
        let source_epoch = U64.take(bytes, &mut cur)?;
        let sequence = U64.take(bytes, &mut cur)?;
        let sender = Addr.take(bytes, &mut cur)?;
        let recipient = Addr.take(bytes, &mut cur)?;
        let asset_id = Hash.take(bytes, &mut cur)?;
        let amount = Amt.take(bytes, &mut cur)?;
        let payload_hash = Hash.take(bytes, &mut cur)?;
        *pos = cur;
        Some(Self {
            source_shard,
            dest_shard,
            source_epoch,
            sequence,
            sender,
            recipient,
            asset_id,
            amount,
            payload_hash,
        })
    }

    /// Decodes a canonical [`CrossShardReceipt`], rejecting short inputs and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let receipt = Self::decode_at(bytes, &mut pos)?;
        (pos == bytes.len()).then_some(receipt)
    }

    /// Canonical content-addressed receipt identifier.
    pub fn receipt_id(&self) -> Hash32 {
        domain_hash("XCR.CROSS_SHARD.RECEIPT_ID.V1", &[&self.encode()])
    }

    /// Domain-separated replay-prevention nullifier recorded on `dest_shard` once claimed.
    pub fn receipt_nullifier(&self) -> Hash32 {
        let id = self.receipt_id();
        domain_hash(
            "XCR.CROSS_SHARD.RECEIPT_NULLIFIER.V1",
            &[
                &self.source_shard.to_le_bytes(),
                &self.dest_shard.to_le_bytes(),
                &self.source_epoch.to_le_bytes(),
                &self.sequence.to_le_bytes(),
                id.as_bytes(),
            ],
        )
    }
}

/// Binary Merkle inclusion proof for a [`CrossShardReceipt`] against an outbound epoch root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossShardReceiptProof {
    pub leaf_index: u32,
    pub siblings: Vec<Hash32>,
}

impl CrossShardReceiptProof {
    /// Canonical encoding: `leaf_index (u32 LE) || depth (u8) || depth * Hash32`.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.siblings.len() > MAX_RECEIPT_PROOF_DEPTH {
            return None;
        }
        let depth = u8::try_from(self.siblings.len()).ok()?;
        let mut out =
            Vec::with_capacity(5usize.saturating_add(self.siblings.len().saturating_mul(32)));
        out.extend_from_slice(&self.leaf_index.to_le_bytes());
        out.push(depth);
        for s in &self.siblings {
            out.extend_from_slice(s.as_bytes());
        }
        Some(out)
    }

    /// Decodes a canonical [`CrossShardReceiptProof`], enforcing depth cap and exact length.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 5 {
            return None;
        }
        let leaf_index = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
        let depth = usize::from(bytes[4]);
        if depth > MAX_RECEIPT_PROOF_DEPTH || bytes.len() != 5 + depth * 32 {
            return None;
        }
        let mut siblings = Vec::with_capacity(depth);
        for i in 0..depth {
            let start = 5 + i * 32;
            let h: [u8; 32] = bytes[start..start + 32].try_into().ok()?;
            siblings.push(Hash32::from_bytes(h));
        }
        Some(Self {
            leaf_index,
            siblings,
        })
    }
}

#[inline]
fn receipt_merkle_leaf(receipt: &CrossShardReceipt) -> Hash32 {
    domain_hash("XCR.CROSS_SHARD.MERKLE_LEAF.V1", &[&receipt.encode()])
}

#[inline]
fn receipt_merkle_node(left: &Hash32, right: &Hash32) -> Hash32 {
    domain_hash(
        "XCR.CROSS_SHARD.MERKLE_NODE.V1",
        &[left.as_bytes(), right.as_bytes()],
    )
}

#[inline]
fn receipt_merkle_pad() -> Hash32 {
    domain_hash("XCR.CROSS_SHARD.MERKLE_PAD.V1", &[])
}

fn validate_outbound_receipts(receipts: &[CrossShardReceipt]) -> Result<(), CrossShardError> {
    if receipts.len() > MAX_OUTBOUND_RECEIPTS_PER_SHARD_EPOCH {
        return Err(CrossShardError::TooManyReceipts {
            count: receipts.len(),
            max: MAX_OUTBOUND_RECEIPTS_PER_SHARD_EPOCH,
        });
    }
    let mut seen = BTreeSet::new();
    for r in receipts {
        let key = (r.source_shard, r.source_epoch, r.sequence);
        if !seen.insert(key) {
            return Err(CrossShardError::DuplicateSequence {
                source_shard: r.source_shard,
                source_epoch: r.source_epoch,
                sequence: r.sequence,
            });
        }
    }
    Ok(())
}

/// Computes the canonical domain-separated binary Merkle root over outbound receipts for a shard
/// epoch, enforcing the [`MAX_OUTBOUND_RECEIPTS_PER_SHARD_EPOCH`] (1,024) backpressure cap and
/// rejecting duplicate `(source_shard, source_epoch, sequence)` entries.
///
/// An empty receipt slice commits to [`Hash32::ZERO`].
pub fn compute_outbound_receipts_root(
    receipts: &[CrossShardReceipt],
) -> Result<Hash32, CrossShardError> {
    validate_outbound_receipts(receipts)?;
    if receipts.is_empty() {
        return Ok(Hash32::ZERO);
    }
    let pad = receipt_merkle_pad();
    let mut level: Vec<Hash32> = receipts.iter().map(receipt_merkle_leaf).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0usize;
        while i < level.len() {
            let left = &level[i];
            let right = if i + 1 < level.len() {
                &level[i + 1]
            } else {
                &pad
            };
            next.push(receipt_merkle_node(left, right));
            i += 2;
        }
        level = next;
    }
    Ok(level[0])
}

/// Builds a canonical [`CrossShardReceiptProof`] for `receipts[index]`, enforcing the same
/// backpressure cap and duplicate-sequence rules as [`compute_outbound_receipts_root`].
pub fn build_cross_shard_receipt_proof(
    receipts: &[CrossShardReceipt],
    index: usize,
) -> Result<CrossShardReceiptProof, CrossShardError> {
    validate_outbound_receipts(receipts)?;
    if index >= receipts.len() {
        return Err(CrossShardError::IndexOutOfBounds {
            index,
            len: receipts.len(),
        });
    }
    let pad = receipt_merkle_pad();
    let mut level: Vec<Hash32> = receipts.iter().map(receipt_merkle_leaf).collect();
    let mut siblings = Vec::new();
    let mut cur_idx = index;
    while level.len() > 1 {
        let sibling_idx = cur_idx ^ 1;
        let sibling = if sibling_idx < level.len() {
            level[sibling_idx]
        } else {
            pad
        };
        siblings.push(sibling);

        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0usize;
        while i < level.len() {
            let left = &level[i];
            let right = if i + 1 < level.len() {
                &level[i + 1]
            } else {
                &pad
            };
            next.push(receipt_merkle_node(left, right));
            i += 2;
        }
        level = next;
        cur_idx >>= 1;
    }
    Ok(CrossShardReceiptProof {
        leaf_index: index as u32,
        siblings,
    })
}

/// Verifies a [`CrossShardReceiptProof`] demonstrating that `receipt` is included in
/// `expected_root`. Rejects proofs exceeding [`MAX_RECEIPT_PROOF_DEPTH`] or carrying out-of-range
/// `leaf_index` bits.
#[must_use]
pub fn verify_cross_shard_receipt_proof(
    receipt: &CrossShardReceipt,
    proof: &CrossShardReceiptProof,
    expected_root: &Hash32,
) -> bool {
    let depth = proof.siblings.len();
    if depth > MAX_RECEIPT_PROOF_DEPTH || *expected_root == Hash32::ZERO {
        return false;
    }
    if (proof.leaf_index as usize) >= (1usize << depth) {
        return false;
    }
    let mut acc = receipt_merkle_leaf(receipt);
    let mut idx = proof.leaf_index;
    for sibling in &proof.siblings {
        acc = if (idx & 1) == 0 {
            receipt_merkle_node(&acc, sibling)
        } else {
            receipt_merkle_node(sibling, &acc)
        };
        idx >>= 1;
    }
    acc == *expected_root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_receipt(seq: u64) -> CrossShardReceipt {
        CrossShardReceipt {
            source_shard: 1,
            dest_shard: 2,
            source_epoch: 42,
            sequence: seq,
            sender: Address::from_bytes([0x11; 32]),
            recipient: Address::from_bytes([0x22; 32]),
            asset_id: Hash32::ZERO,
            amount: Amount::from_bits(1_000 + u128::from(seq)),
            payload_hash: Hash32([seq as u8; 32]),
        }
    }

    #[test]
    fn cross_shard_receipt_roundtrip_and_domain_separated_ids() {
        let r = mk_receipt(7);
        let raw = r.encode();
        assert_eq!(raw.len(), CrossShardReceipt::ENCODED_LEN);
        assert_eq!(CrossShardReceipt::decode(&raw), Some(r));

        // Short and trailing-byte inputs reject cleanly.
        assert!(CrossShardReceipt::decode(&raw[..raw.len() - 1]).is_none());
        let mut extra = raw;
        extra.push(0);
        assert!(CrossShardReceipt::decode(&extra).is_none());

        // receipt_id and receipt_nullifier are distinct and sensitive to sequence.
        let id = r.receipt_id();
        let nul = r.receipt_nullifier();
        assert_ne!(id, Hash32::ZERO);
        assert_ne!(nul, Hash32::ZERO);
        assert_ne!(id, nul);
        assert_ne!(id, mk_receipt(8).receipt_id());
        assert_ne!(nul, mk_receipt(8).receipt_nullifier());
    }

    #[test]
    fn cross_shard_merkle_inclusion_proofs_verify_and_reject_tampering() {
        assert_eq!(compute_outbound_receipts_root(&[]), Ok(Hash32::ZERO));

        // Verify odd and even receipt counts (1, 2, 3, 5).
        for count in [1usize, 2, 3, 5] {
            let receipts: Vec<CrossShardReceipt> = (0..count as u64).map(mk_receipt).collect();
            let root = compute_outbound_receipts_root(&receipts).unwrap();
            assert_ne!(root, Hash32::ZERO);
            for (idx, r) in receipts.iter().enumerate() {
                let proof = build_cross_shard_receipt_proof(&receipts, idx).unwrap();
                let encoded_proof = proof.encode().unwrap();
                assert_eq!(
                    CrossShardReceiptProof::decode(&encoded_proof),
                    Some(proof.clone())
                );
                assert!(verify_cross_shard_receipt_proof(r, &proof, &root));

                // Mutated amount must fail verification.
                let mut forged = *r;
                forged.amount = Amount::from_bits(forged.amount.bits() + 1);
                assert!(!verify_cross_shard_receipt_proof(&forged, &proof, &root));

                // Wrong root fails verification.
                assert!(!verify_cross_shard_receipt_proof(
                    r,
                    &proof,
                    &Hash32([0xee; 32])
                ));

                // Out-of-range leaf_index fails verification.
                let mut bad_idx = proof.clone();
                bad_idx.leaf_index = 1u32 << proof.siblings.len();
                assert!(!verify_cross_shard_receipt_proof(r, &bad_idx, &root));
            }
        }
    }

    #[test]
    fn cross_shard_rejects_duplicate_sequence_and_enforces_1024_backpressure_cap() {
        // Duplicate sequence on same (source_shard, source_epoch) rejected.
        let r0 = mk_receipt(5);
        let mut r1 = mk_receipt(5);
        r1.amount = Amount::from_bits(9_999);
        assert_eq!(
            compute_outbound_receipts_root(&[r0, r1]),
            Err(CrossShardError::DuplicateSequence {
                source_shard: 1,
                source_epoch: 42,
                sequence: 5,
            })
        );

        // Exactly 1,024 receipts succeed and prove at depth 10.
        let max_batch: Vec<CrossShardReceipt> = (0..MAX_OUTBOUND_RECEIPTS_PER_SHARD_EPOCH as u64)
            .map(mk_receipt)
            .collect();
        let root = compute_outbound_receipts_root(&max_batch).unwrap();
        let last_idx = MAX_OUTBOUND_RECEIPTS_PER_SHARD_EPOCH - 1;
        let proof = build_cross_shard_receipt_proof(&max_batch, last_idx).unwrap();
        assert_eq!(proof.siblings.len(), MAX_RECEIPT_PROOF_DEPTH);
        assert!(verify_cross_shard_receipt_proof(
            &max_batch[last_idx],
            &proof,
            &root
        ));

        // 1,025 receipts trigger backpressure rejection.
        let mut over = max_batch;
        over.push(mk_receipt(MAX_OUTBOUND_RECEIPTS_PER_SHARD_EPOCH as u64));
        assert_eq!(
            compute_outbound_receipts_root(&over),
            Err(CrossShardError::TooManyReceipts {
                count: MAX_OUTBOUND_RECEIPTS_PER_SHARD_EPOCH + 1,
                max: MAX_OUTBOUND_RECEIPTS_PER_SHARD_EPOCH,
            })
        );
    }
}
