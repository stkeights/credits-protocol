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

//! Canonical non-panicking wire codec for Suite-`0x02` [`ZkFoldBatchProof`] STARK proofs carried
//! over P2P (`P2pMessage::GossipZkFoldBatchProof`, tag `92`) and epoch seal attachments.

use alloc::vec::Vec;
use xcr_codec::wire::WireError;
use xcr_ponc::{
    MAX_ZK_FOLD_PROOF_BYTES, MAX_ZK_STEP_COMMITMENTS, MAX_ZK_VERIFIED_TX_COUNT, ZkFoldBatchProof,
};
use xcr_primitives::{Address, EpochId, Hash32};

/// 4-byte wire magic prefix (`"XCZK"`) for canonical [`ZkFoldBatchProof`] envelopes.
pub const ZK_FOLD_BATCH_PROOF_WIRE_MAGIC: [u8; 4] = *b"XCZK";
/// Retired pre-`HI-05` wire schema version (`1`, lacking `worker` binding).
pub const ZK_FOLD_BATCH_PROOF_WIRE_VERSION_V1: u8 = 1;
/// Retired pre-`RA2-HIGH-02` wire schema version (`2`, lacking `signal_bits` & `release_digest`
/// transcript binding).
pub const ZK_FOLD_BATCH_PROOF_WIRE_VERSION_V2: u8 = 2;
/// Canonical wire schema version (`3`, binding non-zero `worker`, `signal_bits`, and optional
/// `release_digest`, `HI-05`, `RA2-HIGH-02`), matching
/// [`xcr_ponc::ZK_FOLD_BATCH_PROOF_BYTES_VERSION`].
pub const ZK_FOLD_BATCH_PROOF_WIRE_VERSION_V3: u8 = 3;
/// Minimum fixed header length before optional `release_digest` payload, `step_commitments`, and
/// `proof_bytes`:
/// `magic(4) + version(1) + epoch(8) + worker(32) + signal_bits(4) + release_digest_tag(1) +
///  epoch_seed(32) + prev_state_root(32) + tx_batch_root(32) + new_state_root(32) +
///  verified_tx_count(4) + step_commitments_len(4) + proof_bytes_len(4) = 190` bytes.
pub const ZK_FOLD_BATCH_PROOF_WIRE_MIN_BYTES: usize = 4 + 1 + 8 + 32 + 4 + 1 + 32 * 4 + 4 + 4 + 4;
/// Maximum canonical wire length of one [`ZkFoldBatchProof`] envelope.
pub const MAX_ZK_FOLD_BATCH_PROOF_WIRE_BYTES: usize = ZK_FOLD_BATCH_PROOF_WIRE_MIN_BYTES
    + 32
    + MAX_ZK_STEP_COMMITMENTS * 32
    + MAX_ZK_FOLD_PROOF_BYTES;

const _: () = assert!(MAX_ZK_FOLD_BATCH_PROOF_WIRE_BYTES <= crate::MAX_FRAGMENTED_PACKET_BYTES);

/// Exact canonical encoded byte length of `proof`.
#[inline]
#[must_use]
pub fn zk_fold_batch_proof_encoded_len(proof: &ZkFoldBatchProof) -> usize {
    ZK_FOLD_BATCH_PROOF_WIRE_MIN_BYTES
        + if proof.release_digest.is_some() {
            32
        } else {
            0
        }
        + proof.step_commitments.len() * 32
        + proof.proof_bytes.len()
}

/// Validates structural wire bounds on `proof` before encoding.
pub(crate) fn validate_zk_fold_batch_proof_wire(proof: &ZkFoldBatchProof) -> Result<(), WireError> {
    if proof.worker == Address::ZERO {
        return Err(WireError::InvalidDiscriminant(0));
    }
    if proof.verified_tx_count == 0 {
        return Err(WireError::LengthUnderflow { len: 0, min: 1 });
    }
    if proof.verified_tx_count > MAX_ZK_VERIFIED_TX_COUNT {
        return Err(WireError::LengthOverflow {
            len: proof.verified_tx_count as usize,
            max: MAX_ZK_VERIFIED_TX_COUNT as usize,
        });
    }
    if proof.step_commitments.is_empty() {
        return Err(WireError::LengthUnderflow { len: 0, min: 1 });
    }
    if proof.step_commitments.len() > MAX_ZK_STEP_COMMITMENTS {
        return Err(WireError::LengthOverflow {
            len: proof.step_commitments.len(),
            max: MAX_ZK_STEP_COMMITMENTS,
        });
    }
    if proof.proof_bytes.is_empty() {
        return Err(WireError::LengthUnderflow { len: 0, min: 1 });
    }
    if proof.proof_bytes.len() > MAX_ZK_FOLD_PROOF_BYTES {
        return Err(WireError::LengthOverflow {
            len: proof.proof_bytes.len(),
            max: MAX_ZK_FOLD_PROOF_BYTES,
        });
    }
    Ok(())
}

/// Appends canonical wire bytes for `proof` to `out`, returning [`WireError`] without mutating
/// `out` if any field violates wire bounds.
pub fn try_encode_zk_fold_batch_proof_into(
    proof: &ZkFoldBatchProof,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    validate_zk_fold_batch_proof_wire(proof)?;
    let step_len =
        u32::try_from(proof.step_commitments.len()).map_err(|_| WireError::LengthOverflow {
            len: proof.step_commitments.len(),
            max: MAX_ZK_STEP_COMMITMENTS,
        })?;
    let proof_len =
        u32::try_from(proof.proof_bytes.len()).map_err(|_| WireError::LengthOverflow {
            len: proof.proof_bytes.len(),
            max: MAX_ZK_FOLD_PROOF_BYTES,
        })?;
    out.reserve(zk_fold_batch_proof_encoded_len(proof));
    out.extend_from_slice(&ZK_FOLD_BATCH_PROOF_WIRE_MAGIC);
    out.push(ZK_FOLD_BATCH_PROOF_WIRE_VERSION_V3);
    out.extend_from_slice(&proof.epoch.0.to_le_bytes());
    out.extend_from_slice(proof.worker.as_bytes());
    out.extend_from_slice(&proof.signal_bits.to_le_bytes());
    match &proof.release_digest {
        None => out.push(0),
        Some(rd) => {
            out.push(1);
            out.extend_from_slice(rd.as_bytes());
        }
    }
    out.extend_from_slice(proof.epoch_seed.as_bytes());
    out.extend_from_slice(proof.prev_state_root.as_bytes());
    out.extend_from_slice(proof.tx_batch_root.as_bytes());
    out.extend_from_slice(proof.new_state_root.as_bytes());
    out.extend_from_slice(&proof.verified_tx_count.to_le_bytes());
    out.extend_from_slice(&step_len.to_le_bytes());
    for cm in &proof.step_commitments {
        out.extend_from_slice(cm.as_bytes());
    }
    out.extend_from_slice(&proof_len.to_le_bytes());
    out.extend_from_slice(&proof.proof_bytes);
    Ok(())
}

/// Encodes `proof` into canonical non-panicking wire bytes.
pub fn encode_zk_fold_batch_proof(proof: &ZkFoldBatchProof) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::with_capacity(zk_fold_batch_proof_encoded_len(proof));
    try_encode_zk_fold_batch_proof_into(proof, &mut out)?;
    Ok(out)
}

/// Decodes a canonical [`ZkFoldBatchProof`] at `*pos`, leaving `*pos` unchanged on failure.
pub fn decode_zk_fold_batch_proof_at(bytes: &[u8], pos: &mut usize) -> Option<ZkFoldBatchProof> {
    let mut cur = *pos;
    let take = |cur: &mut usize, n: usize| -> Option<&[u8]> {
        let end = cur.checked_add(n)?;
        let slice = bytes.get(*cur..end)?;
        *cur = end;
        Some(slice)
    };
    if take(&mut cur, 4)? != ZK_FOLD_BATCH_PROOF_WIRE_MAGIC {
        return None;
    }
    if take(&mut cur, 1)?[0] != ZK_FOLD_BATCH_PROOF_WIRE_VERSION_V3 {
        return None;
    }
    let epoch = EpochId(u64::from_le_bytes(take(&mut cur, 8)?.try_into().ok()?));
    let worker = Address::from_bytes(take(&mut cur, 32)?.try_into().ok()?);
    if worker == Address::ZERO {
        return None;
    }
    let signal_bits = u32::from_le_bytes(take(&mut cur, 4)?.try_into().ok()?);
    let release_digest = match take(&mut cur, 1)?[0] {
        0 => None,
        1 => Some(Hash32::from_bytes(take(&mut cur, 32)?.try_into().ok()?)),
        _ => return None,
    };
    let epoch_seed = Hash32::from_bytes(take(&mut cur, 32)?.try_into().ok()?);
    let prev_state_root = Hash32::from_bytes(take(&mut cur, 32)?.try_into().ok()?);
    let tx_batch_root = Hash32::from_bytes(take(&mut cur, 32)?.try_into().ok()?);
    let new_state_root = Hash32::from_bytes(take(&mut cur, 32)?.try_into().ok()?);
    let verified_tx_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().ok()?);
    if verified_tx_count == 0 || verified_tx_count > MAX_ZK_VERIFIED_TX_COUNT {
        return None;
    }
    let step_count = u32::from_le_bytes(take(&mut cur, 4)?.try_into().ok()?) as usize;
    if step_count == 0 || step_count > MAX_ZK_STEP_COMMITMENTS {
        return None;
    }
    let needed_step_bytes = step_count.checked_mul(32)?;
    if bytes.len().saturating_sub(cur) < needed_step_bytes {
        return None;
    }
    let mut step_commitments = Vec::with_capacity(step_count);
    for _ in 0..step_count {
        step_commitments.push(Hash32::from_bytes(take(&mut cur, 32)?.try_into().ok()?));
    }
    let proof_len = u32::from_le_bytes(take(&mut cur, 4)?.try_into().ok()?) as usize;
    if proof_len == 0 || proof_len > MAX_ZK_FOLD_PROOF_BYTES {
        return None;
    }
    let proof_bytes = take(&mut cur, proof_len)?.to_vec();
    *pos = cur;
    Some(ZkFoldBatchProof {
        epoch,
        worker,
        signal_bits,
        release_digest,
        epoch_seed,
        prev_state_root,
        tx_batch_root,
        new_state_root,
        verified_tx_count,
        step_commitments,
        proof_bytes,
    })
}

/// Decodes a complete canonical [`ZkFoldBatchProof`] envelope, rejecting trailing bytes.
pub fn decode_zk_fold_batch_proof(bytes: &[u8]) -> Option<ZkFoldBatchProof> {
    if bytes.len() > MAX_ZK_FOLD_BATCH_PROOF_WIRE_BYTES {
        return None;
    }
    let mut pos = 0usize;
    let proof = decode_zk_fold_batch_proof_at(bytes, &mut pos)?;
    (pos == bytes.len()).then_some(proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn zk_fold_batch_proof_wire_roundtrip_and_bounds() {
        let worker = Address::from_bytes([0x55; 32]);
        let tx_digests = [
            Hash32::from_bytes([0x11; 32]),
            Hash32::from_bytes([0x22; 32]),
        ];
        let release_digest = Some(Hash32::from_bytes([0x66; 32]));
        let real_proof = ZkFoldBatchProof::prove(
            EpochId(7),
            worker,
            Hash32::from_bytes([0x33; 32]),
            Hash32::from_bytes([0x44; 32]),
            &tx_digests,
            0b1010,
            release_digest,
        )
        .expect("prove real Suite-0x02 ZkFoldBatchProof");
        assert!(real_proof.verify());

        let wire = encode_zk_fold_batch_proof(&real_proof).expect("encode ZkFoldBatchProof");
        assert_eq!(wire.len(), zk_fold_batch_proof_encoded_len(&real_proof));
        // Must match `ZkFoldBatchProof::to_bytes()` bit-for-bit.
        assert_eq!(wire, real_proof.to_bytes().expect("to_bytes"));
        let decoded = decode_zk_fold_batch_proof(&wire).expect("decode ZkFoldBatchProof");
        assert_eq!(decoded, real_proof);
        assert!(decoded.verify());

        // Also round-trip `release_digest == None` bit-for-bit with `to_bytes()`.
        let none_rel_proof = ZkFoldBatchProof::prove(
            EpochId(7),
            worker,
            Hash32::from_bytes([0x33; 32]),
            Hash32::from_bytes([0x44; 32]),
            &tx_digests,
            0,
            None,
        )
        .expect("prove ZkFoldBatchProof with release_digest=None");
        let none_wire = encode_zk_fold_batch_proof(&none_rel_proof).expect("encode None release");
        assert_eq!(none_wire, none_rel_proof.to_bytes().expect("to_bytes None"));
        assert_eq!(decode_zk_fold_batch_proof(&none_wire), Some(none_rel_proof));

        // Trailing garbage, bad magic, retired v1/v2/bad version, bad Option tag, zero worker,
        // empty/oversized proof_bytes fail closed.
        let mut trailing = wire.clone();
        trailing.push(0x00);
        assert!(decode_zk_fold_batch_proof(&trailing).is_none());

        let mut bad_magic = wire.clone();
        bad_magic[0] ^= 0xff;
        assert!(decode_zk_fold_batch_proof(&bad_magic).is_none());

        let mut retired_v1 = wire.clone();
        retired_v1[4] = ZK_FOLD_BATCH_PROOF_WIRE_VERSION_V1;
        assert!(decode_zk_fold_batch_proof(&retired_v1).is_none());

        let mut retired_v2 = wire.clone();
        retired_v2[4] = ZK_FOLD_BATCH_PROOF_WIRE_VERSION_V2;
        assert!(decode_zk_fold_batch_proof(&retired_v2).is_none());

        let mut bad_ver = wire.clone();
        bad_ver[4] = 99;
        assert!(decode_zk_fold_batch_proof(&bad_ver).is_none());

        let mut bad_rel_tag = wire.clone();
        bad_rel_tag[4 + 1 + 8 + 32 + 4] = 2;
        assert!(decode_zk_fold_batch_proof(&bad_rel_tag).is_none());

        let mut zero_worker_wire = wire;
        zero_worker_wire[4 + 1 + 8..4 + 1 + 8 + 32].fill(0);
        assert!(decode_zk_fold_batch_proof(&zero_worker_wire).is_none());

        let mut zero_worker_proof = real_proof.clone();
        zero_worker_proof.worker = Address::ZERO;
        assert!(encode_zk_fold_batch_proof(&zero_worker_proof).is_err());

        let mut bad_proof = real_proof;
        bad_proof.proof_bytes = Vec::new();
        assert!(encode_zk_fold_batch_proof(&bad_proof).is_err());

        bad_proof.proof_bytes = vec![1u8; MAX_ZK_FOLD_PROOF_BYTES + 1];
        assert!(encode_zk_fold_batch_proof(&bad_proof).is_err());

        // `RA2-LOW-05`: Truncated header declaring `MAX_ZK_STEP_COMMITMENTS` with zero body bytes
        // MUST fail closed immediately without pre-allocating `step_count` slots.
        let mut truncated = Vec::new();
        truncated.extend_from_slice(&ZK_FOLD_BATCH_PROOF_WIRE_MAGIC);
        truncated.push(ZK_FOLD_BATCH_PROOF_WIRE_VERSION_V3);
        truncated.extend_from_slice(&7u64.to_le_bytes());
        truncated.extend_from_slice(worker.as_bytes());
        truncated.extend_from_slice(&0u32.to_le_bytes());
        truncated.push(0u8);
        truncated.extend_from_slice(&[0x11; 32]);
        truncated.extend_from_slice(&[0x22; 32]);
        truncated.extend_from_slice(&[0x33; 32]);
        truncated.extend_from_slice(&[0x44; 32]);
        truncated.extend_from_slice(&1u32.to_le_bytes());
        truncated.extend_from_slice(&(MAX_ZK_STEP_COMMITMENTS as u32).to_le_bytes());
        assert!(decode_zk_fold_batch_proof(&truncated).is_none());
    }
}
