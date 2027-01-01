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

// Frozen. A change here breaks the network.
//! Hard-turnstile extension-rollup verification hook (`S-05`).
//!
//! Enforces strict bridge conservation: an extension rollup may never withdraw more of any asset
//! than is currently locked in its Layer-1 turnstile account.

use alloc::vec::Vec;
use xcr_codec::wire::{Codec, Flag, U8, U16, U64, WireError};
use xcr_crypto::chain_domain_hash;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

use crate::wire::{Addr, Amt, Hash};

/// Domain tag for [`extension_batch_digest`].
pub const EXTENSION_BATCH_TAG: &str = "XCR.EXTENSION.BATCH.V1";

/// Domain tag for [`extension_batch_digest_with_da`] committing to 2D DA blob fields.
pub const EXTENSION_BATCH_DA_TAG: &str = "XCR.EXTENSION.BATCH_DA.V2";

/// Hard upper bound on 2D DA shred count per extension-rollup batch submission.
pub const MAX_DA_SHRED_COUNT: u16 = 4_096;

/// Hard upper bound on the number of withdrawals inside an [`ExtensionBatchSubmission`].
pub const MAX_WITHDRAWALS: usize = 1_024;

/// Goldilocks STARK proof suite with SHA3-384 commitments (`xcr_stark::PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`).
pub const PROOF_SUITE_GOLDILOCKS_SHA3_384_V1: u8 = 0x02;

/// Recursive STARK aggregation proof suite (`xcr_stark::PROOF_SUITE_GOLDILOCKS_RECURSIVE_AGG_V1`).
pub const PROOF_SUITE_RECURSIVE_STARK: u8 = 0x04;

/// On-chain registry record for a registered extension rollup (`S-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtensionRegistryEntry {
    pub extension_id: Hash32,
    pub verifier_suite_id: u8,
    pub state_root: Hash32,
    pub batch_nonce: u64,
    pub owner: Address,
    pub bond: Amount,
    pub paused: bool,
}

impl ExtensionRegistryEntry {
    /// Exact canonical encoded byte length (`32 + 1 + 32 + 8 + 32 + 16 + 1 = 122`).
    pub const ENCODED_LEN: usize = 32 + 1 + 32 + 8 + 32 + 16 + 1;

    /// Constructs a new unpaused [`ExtensionRegistryEntry`] starting at `batch_nonce = 0`.
    pub const fn new(
        extension_id: Hash32,
        verifier_suite_id: u8,
        state_root: Hash32,
        owner: Address,
        bond: Amount,
    ) -> Self {
        Self {
            extension_id,
            verifier_suite_id,
            state_root,
            batch_nonce: 0,
            owner,
            bond,
            paused: false,
        }
    }

    /// Appends canonical bytes for `self` into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        let start = out.len();
        let res = (|| {
            Hash.try_put(&self.extension_id, out)?;
            U8.try_put(&self.verifier_suite_id, out)?;
            Hash.try_put(&self.state_root, out)?;
            U64.try_put(&self.batch_nonce, out)?;
            Addr.try_put(&self.owner, out)?;
            Amt.try_put(&self.bond, out)?;
            Flag.try_put(&self.paused, out)?;
            Ok(())
        })();
        if res.is_err() {
            out.truncate(start);
        }
        res
    }

    /// Encodes `self` into canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        Hash.put(&self.extension_id, &mut out);
        U8.put(&self.verifier_suite_id, &mut out);
        Hash.put(&self.state_root, &mut out);
        U64.put(&self.batch_nonce, &mut out);
        Addr.put(&self.owner, &mut out);
        Amt.put(&self.bond, &mut out);
        Flag.put(&self.paused, &mut out);
        out
    }

    /// Decodes an [`ExtensionRegistryEntry`] at `*pos`, leaving `*pos` unchanged on failure.
    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let mut cur = *pos;
        let extension_id = Hash.take(bytes, &mut cur)?;
        let verifier_suite_id = U8.take(bytes, &mut cur)?;
        let state_root = Hash.take(bytes, &mut cur)?;
        let batch_nonce = U64.take(bytes, &mut cur)?;
        let owner = Addr.take(bytes, &mut cur)?;
        let bond = Amt.take(bytes, &mut cur)?;
        let paused = Flag.take(bytes, &mut cur)?;
        *pos = cur;
        Some(Self {
            extension_id,
            verifier_suite_id,
            state_root,
            batch_nonce,
            owner,
            bond,
            paused,
        })
    }

    /// Decodes a canonical [`ExtensionRegistryEntry`], rejecting trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let entry = Self::decode_at(bytes, &mut pos)?;
        (pos == bytes.len()).then_some(entry)
    }
}

/// Batch state-transition and withdrawal submission for an extension rollup (`S-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionBatchSubmission {
    pub extension_id: Hash32,
    pub batch_nonce: u64,
    pub prev_state_root: Hash32,
    pub new_state_root: Hash32,
    /// `(recipient, asset_id, amount)` tuples (`asset_id == Hash32::ZERO` denotes native `XCR`).
    pub withdrawals: Vec<(Address, Hash32, Amount)>,
    pub proof_suite_id: u8,
    pub proof: Vec<u8>,
}

impl ExtensionBatchSubmission {
    /// Canonical encoded byte size hint used for weight-scaled batch fee calculation.
    pub fn encoded_len_hint(&self) -> usize {
        // extension_id(32) + batch_nonce(8) + prev_root(32) + new_root(32) + proof_suite_id(1)
        // + withdrawals_len(4) + withdrawals(len * 80) + proof_len(4) + proof.len()
        113usize
            .saturating_add(self.withdrawals.len().saturating_mul(32 + 32 + 16))
            .saturating_add(self.proof.len())
    }
}

/// Hard-turnstile conservation check: `withdrawal_sum` must never exceed `locked`.
#[inline]
#[must_use]
pub const fn check_turnstile_conservation(locked: Amount, withdrawal_sum: Amount) -> bool {
    withdrawal_sum.bits() <= locked.bits()
}

/// Sums all withdrawals in `withdrawals` matching `asset_id` using checked `u128` arithmetic.
pub fn sum_withdrawals_for_asset(
    withdrawals: &[(Address, Hash32, Amount)],
    asset_id: &Hash32,
) -> Option<Amount> {
    let mut total = Amount::ZERO;
    for (_, aid, amt) in withdrawals {
        if aid == asset_id {
            total = total.checked_add(*amt)?;
        }
    }
    Some(total)
}

/// Canonical digest committing to an [`ExtensionBatchSubmission`] (excluding `proof`).
pub fn extension_batch_digest(
    chain: &ChainDomain,
    submission: &ExtensionBatchSubmission,
) -> Hash32 {
    let w_count = u32::try_from(submission.withdrawals.len()).unwrap_or(u32::MAX);
    let mut flat = Vec::with_capacity((w_count as usize).saturating_mul(32 + 32 + 16));
    for (recipient, asset_id, amount) in submission.withdrawals.iter().take(w_count as usize) {
        flat.extend_from_slice(recipient.as_bytes());
        flat.extend_from_slice(asset_id.as_bytes());
        flat.extend_from_slice(&amount.bits().to_le_bytes());
    }
    chain_domain_hash(
        EXTENSION_BATCH_TAG,
        chain,
        &[
            submission.extension_id.as_bytes(),
            &submission.batch_nonce.to_le_bytes(),
            submission.prev_state_root.as_bytes(),
            submission.new_state_root.as_bytes(),
            &[submission.proof_suite_id],
            &w_count.to_le_bytes(),
            &flat,
        ],
    )
}

/// 2D Erasure-Coded Data Availability (DA) commitment accompanying an [`ExtensionBatchSubmission`]
/// (`Stage-2 #5a`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtensionDaCommitment {
    /// Commitment root over the 2D erasure-coded DA blob for this rollup batch.
    pub blob_commitment: Hash32,
    /// Number of erasure-coded DA shreds published for this batch (`0` when no DA blob attached).
    pub shred_count: u16,
}

impl ExtensionDaCommitment {
    /// Exact canonical encoded byte length (`32 + 2 = 34`).
    pub const ENCODED_LEN: usize = 32 + 2;

    /// Returns `true` when no DA commitment is attached (`Hash32::ZERO` and `0` shreds).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.shred_count == 0 && self.blob_commitment.0[0] == 0 && self.is_zero_root()
    }

    #[inline]
    const fn is_zero_root(&self) -> bool {
        let mut i = 0usize;
        while i < 32 {
            if self.blob_commitment.0[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Returns `true` when this commitment is structurally valid: either absent (both zero) or
    /// carries a non-zero `blob_commitment` with `1 <= shred_count <= MAX_DA_SHRED_COUNT`.
    #[inline]
    pub const fn is_valid(&self) -> bool {
        if self.is_zero_root() {
            self.shred_count == 0
        } else {
            self.shred_count > 0 && self.shred_count <= MAX_DA_SHRED_COUNT
        }
    }

    /// Appends canonical bytes for `self` into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        let start = out.len();
        let res = (|| {
            Hash.try_put(&self.blob_commitment, out)?;
            U16.try_put(&self.shred_count, out)?;
            Ok(())
        })();
        if res.is_err() {
            out.truncate(start);
        }
        res
    }

    /// Encodes `self` into canonical bytes (`ENCODED_LEN = 34`).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(self.blob_commitment.as_bytes());
        out.extend_from_slice(&self.shred_count.to_le_bytes());
        out
    }

    /// Decodes an [`ExtensionDaCommitment`] at `*pos`, leaving `*pos` unchanged on failure.
    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let mut cur = *pos;
        let blob_commitment = Hash.take(bytes, &mut cur)?;
        let shred_count = U16.take(bytes, &mut cur)?;
        *pos = cur;
        Some(Self {
            blob_commitment,
            shred_count,
        })
    }

    /// Decodes a canonical [`ExtensionDaCommitment`], rejecting short inputs and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let da = Self::decode_at(bytes, &mut pos)?;
        (pos == bytes.len()).then_some(da)
    }
}

/// Canonical digest committing to an [`ExtensionBatchSubmission`] (excluding `proof`) together
/// with its 2D DA [`ExtensionDaCommitment`]. Uses a distinct domain tag ([`EXTENSION_BATCH_DA_TAG`])
/// so it never aliases [`extension_batch_digest`].
pub fn extension_batch_digest_with_da(
    chain: &ChainDomain,
    submission: &ExtensionBatchSubmission,
    da: &ExtensionDaCommitment,
) -> Hash32 {
    let w_count = u32::try_from(submission.withdrawals.len()).unwrap_or(u32::MAX);
    let mut flat = Vec::with_capacity((w_count as usize).saturating_mul(32 + 32 + 16));
    for (recipient, asset_id, amount) in submission.withdrawals.iter().take(w_count as usize) {
        flat.extend_from_slice(recipient.as_bytes());
        flat.extend_from_slice(asset_id.as_bytes());
        flat.extend_from_slice(&amount.bits().to_le_bytes());
    }
    chain_domain_hash(
        EXTENSION_BATCH_DA_TAG,
        chain,
        &[
            submission.extension_id.as_bytes(),
            &submission.batch_nonce.to_le_bytes(),
            submission.prev_state_root.as_bytes(),
            submission.new_state_root.as_bytes(),
            &[submission.proof_suite_id],
            &w_count.to_le_bytes(),
            &flat,
            da.blob_commitment.as_bytes(),
            &da.shred_count.to_le_bytes(),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turnstile_conservation_blocks_overdraw_and_overflow() {
        let locked = Amount::from_credits(100).unwrap();
        assert!(check_turnstile_conservation(locked, Amount::ZERO));
        assert!(check_turnstile_conservation(locked, locked));
        assert!(!check_turnstile_conservation(
            locked,
            Amount::from_bits(locked.bits() + 1)
        ));

        let a = Address::from_bytes([1; 32]);
        let xcr = Hash32::ZERO;
        assert_eq!(
            sum_withdrawals_for_asset(
                &[(a, xcr, Amount::MAX), (a, xcr, Amount::from_bits(1))],
                &xcr
            ),
            None
        );

        let entry = ExtensionRegistryEntry {
            batch_nonce: 42,
            ..ExtensionRegistryEntry::new(
                Hash32([0xAA; 32]),
                PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
                Hash32([0xBB; 32]),
                a,
                locked,
            )
        };
        let raw = entry.encode();
        assert_eq!(raw.len(), ExtensionRegistryEntry::ENCODED_LEN);
        assert_eq!(ExtensionRegistryEntry::decode(&raw), Some(entry));
        let mut with_tail = raw;
        with_tail.push(0);
        assert!(ExtensionRegistryEntry::decode(&with_tail).is_none());
    }

    #[test]
    fn extension_da_commitment_roundtrip_validation_and_digest_binding() {
        let empty = ExtensionDaCommitment::default();
        assert!(empty.is_empty());
        assert!(empty.is_valid());

        let da = ExtensionDaCommitment {
            blob_commitment: Hash32([0x5a; 32]),
            shred_count: 256,
        };
        assert!(!da.is_empty());
        assert!(da.is_valid());
        let raw = da.encode();
        assert_eq!(raw.len(), ExtensionDaCommitment::ENCODED_LEN);
        assert_eq!(ExtensionDaCommitment::decode(&raw), Some(da));
        assert!(ExtensionDaCommitment::decode(&raw[..33]).is_none());

        // Invalid half-set or over-cap DA commitments rejected by is_valid().
        assert!(
            !ExtensionDaCommitment {
                blob_commitment: Hash32::ZERO,
                shred_count: 1,
            }
            .is_valid()
        );
        assert!(
            !ExtensionDaCommitment {
                blob_commitment: Hash32([1; 32]),
                shred_count: 0,
            }
            .is_valid()
        );
        assert!(
            !ExtensionDaCommitment {
                blob_commitment: Hash32([1; 32]),
                shred_count: MAX_DA_SHRED_COUNT + 1,
            }
            .is_valid()
        );

        let sub = ExtensionBatchSubmission {
            extension_id: Hash32([0x11; 32]),
            batch_nonce: 3,
            prev_state_root: Hash32([0x22; 32]),
            new_state_root: Hash32([0x33; 32]),
            withdrawals: alloc::vec![(
                Address::from_bytes([0x44; 32]),
                Hash32::ZERO,
                Amount::from_bits(1_000),
            )],
            proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            proof: alloc::vec![0xaa, 0xbb],
        };
        let d_base = extension_batch_digest(&crate::TEST_CHAIN, &sub);
        let d_da = extension_batch_digest_with_da(&crate::TEST_CHAIN, &sub, &da);
        let d_da_diff_shreds = extension_batch_digest_with_da(
            &crate::TEST_CHAIN,
            &sub,
            &ExtensionDaCommitment {
                shred_count: 257,
                ..da
            },
        );
        let d_da_diff_root = extension_batch_digest_with_da(
            &crate::TEST_CHAIN,
            &sub,
            &ExtensionDaCommitment {
                blob_commitment: Hash32([0x5b; 32]),
                ..da
            },
        );
        assert_ne!(d_base, d_da);
        assert_ne!(d_da, d_da_diff_shreds);
        assert_ne!(d_da, d_da_diff_root);
    }
}
