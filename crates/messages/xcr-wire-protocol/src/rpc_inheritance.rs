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

//! Wire format for protocol-native multi-recipient heartbeat legacy splits.
//!
//! This file holds the records those messages carry and the layout of each. The messages
//! themselves are lines of `rpc/request_table.rs` and `rpc/response_table.rs`.

use alloc::vec::Vec;
use xcr_codec::struct_codec;
use xcr_codec::wire::WireError;
use xcr_contracts::wire::{
    Addr, Amt, Bytes, Codec, Epoch, Flag01, Hash, List8, MultisigSig, NonEmptyBytes, Opt, Pubkey,
    Raw, SampleMode, Sampler, U8, U16, U64,
};
use xcr_crypto::PublicKey;
use xcr_primitives::{
    Address, Amount, EpochId, Hash32, KEM_ALG_ML_KEM_768, KEM_ALG_ML_KEM_1024, LEGACY_BPS_TOTAL,
    LEGACY_KEM_CT_BYTES, LEGACY_KEM_CT_ML_KEM_1024_BYTES, LEGACY_NOTE_SEALED_BYTES,
    LEGACY_POLICY_VERSION_V1, LegacyAllocation, LegacySplitPolicy, MAX_LEGACY_RECIPIENTS,
};

use crate::rpc::fields::AtMost;
use crate::rpc_vault::MAX_VAULT_OR_LEGACY_SIG_BYTES;

/// A signature on a legacy cancel: the owner's, a guardian's WOTS+ signature or a multisig.
const VAULT_SIG: NonEmptyBytes = NonEmptyBytes(MAX_VAULT_OR_LEGACY_SIG_BYTES);

/// Maximum finalized legacy entries returned per `FinalizedLegacyPage`.
pub const MAX_FINALIZED_LEGACY_PAGE: usize = 16;
/// Most bytes of entries in one `FinalizedLegacyPage`. An entry with quantum-safe recipients
/// is about 1.7 KB for each of them, so sixteen entries can be far larger than the 128 KiB a
/// packet carries; a page therefore ends at this many bytes as well as at
/// [`MAX_FINALIZED_LEGACY_PAGE`] entries. One entry of the largest size always fits.
pub const MAX_FINALIZED_LEGACY_PAGE_BYTES: usize = 96 * 1024;
const _: () = assert!(
    32 + 8
        + 32
        + 1
        + MAX_LEGACY_RECIPIENTS
            * (32
                + 2
                + 1
                + 32
                + 1
                + 4
                + LEGACY_KEM_CT_ML_KEM_1024_BYTES
                + LEGACY_NOTE_SEALED_BYTES)
        <= MAX_FINALIZED_LEGACY_PAGE_BYTES
);
const _: () = assert!(MAX_FINALIZED_LEGACY_PAGE_BYTES + 1024 <= crate::MAX_FRAGMENTED_PACKET_BYTES);

/// Sets, updates, or clears (`clear = true`) an account's stealth-blinded `LegacySplitPolicy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacySetPolicyWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub clear: bool,
    pub policy: Option<LegacySplitPolicy>,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Zero-fee signed check-in resetting `last_active_epoch` for `owner`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofOfLifeWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub epoch: EpochId,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// An owner asking for the status of their own Legacy Split plan: `sig` is the owner's
/// signature over `xcr_contracts::legacy_and_vault::legacy_status_query_digest(network,
/// owner, epoch)`, and a node answers only for an epoch within one of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyStatusQueryWire {
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub epoch: EpochId,
    pub sig: Vec<u8>,
}

/// Live owner (or WOTS+ Guardian) veto aborting a pending legacy claim during `grace_epochs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyCancelClaimWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub actor_pubkey: PublicKey,
    pub is_guardian_wots: bool,
    pub epoch: EpochId,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Metadata-only status for `owner` checking their own Heartbeat Legacy Split plan (never exposes
/// recipient ciphertexts or percentages over RPC while the owner is alive).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyOwnerStatusWire {
    pub owner: Address,
    pub has_policy: bool,
    pub recipient_count: u8,
    pub inactivity_epochs: u64,
    pub grace_epochs: u64,
    pub last_active_epoch: u64,
    pub claim_started_epoch: Option<u64>,
    pub finalized_epoch: Option<u64>,
    pub active_epoch: u64,
}

/// One **finalized** legacy distribution entry (`finalized_epoch.is_some()` strictly!), allowing
/// recipients (family, friends, charities, foundations) to scan their stealth envelopes and
/// decrypt their fixed-size `512`-byte personal notes *only* after distribution has completed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedLegacyEntryWire {
    pub deceased_owner: Address,
    pub finalized_epoch: u64,
    pub pool_owner_commitment: Hash32,
    pub allocations: Vec<LegacyAllocation>,
}

/// A recipient's share in basis points: 1 to 10,000.
struct ShareBps;
impl Codec<u16> for ShareBps {
    fn put(&self, value: &u16, out: &mut Vec<u8>) {
        U16.put(value, out);
    }
    fn try_put(&self, value: &u16, out: &mut Vec<u8>) -> Result<(), WireError> {
        if *value == 0 {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        if *value > LEGACY_BPS_TOTAL {
            return Err(WireError::LengthOverflow {
                len: usize::from(*value),
                max: usize::from(LEGACY_BPS_TOTAL),
            });
        }
        U16.put(value, out);
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<u16> {
        U16.take(bytes, pos)
            .filter(|bps| (1..=10_000).contains(bps))
    }
    fn len(&self, _: &u16) -> usize {
        2
    }
    fn sample(&self, s: &mut Sampler) -> u16 {
        1 + (s.next() % 10_000) as u16
    }
}

/// One recipient of a legacy split, including `kem_alg` and validating ciphertext length.
pub(crate) struct Allocation;
impl Codec<LegacyAllocation> for Allocation {
    fn put(&self, value: &LegacyAllocation, out: &mut Vec<u8>) {
        Addr.put(&value.destination, out);
        ShareBps.put(&value.share_bps, out);
        U8.put(&value.kem_alg, out);
        Raw.put(&value.ephemeral_pub, out);
        U8.put(&value.view_tag, out);
        let len = u32::try_from(value.kem_ciphertext.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&value.kem_ciphertext[..len as usize]);
        Raw.put(&value.sealed_note, out);
    }
    fn try_put(&self, value: &LegacyAllocation, out: &mut Vec<u8>) -> Result<(), WireError> {
        if value.kem_ciphertext.is_empty() {
            if !matches!(value.kem_alg, 0 | KEM_ALG_ML_KEM_768 | KEM_ALG_ML_KEM_1024) {
                return Err(WireError::InvalidDiscriminant(value.kem_alg));
            }
        } else {
            let expected = match value.kem_alg {
                KEM_ALG_ML_KEM_768 => LEGACY_KEM_CT_BYTES,
                KEM_ALG_ML_KEM_1024 => LEGACY_KEM_CT_ML_KEM_1024_BYTES,
                other => return Err(WireError::InvalidDiscriminant(other)),
            };
            if value.kem_ciphertext.len() < expected {
                return Err(WireError::LengthUnderflow {
                    len: value.kem_ciphertext.len(),
                    min: expected,
                });
            }
            if value.kem_ciphertext.len() > expected {
                return Err(WireError::LengthOverflow {
                    len: value.kem_ciphertext.len(),
                    max: expected,
                });
            }
        }
        let start = out.len();
        Addr.put(&value.destination, out);
        if let Err(err) = ShareBps.try_put(&value.share_bps, out).and_then(|()| {
            U8.put(&value.kem_alg, out);
            Raw.put(&value.ephemeral_pub, out);
            U8.put(&value.view_tag, out);
            Bytes(LEGACY_KEM_CT_ML_KEM_1024_BYTES).try_put(&value.kem_ciphertext, out)
        }) {
            out.truncate(start);
            return Err(err);
        }
        Raw.put(&value.sealed_note, out);
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<LegacyAllocation> {
        let destination = Addr.take(bytes, pos)?;
        let share_bps = ShareBps.take(bytes, pos)?;
        let kem_alg = U8.take(bytes, pos)?;
        let ephemeral_pub = Raw.take(bytes, pos)?;
        let view_tag = U8.take(bytes, pos)?;
        let kem_ciphertext = Bytes(LEGACY_KEM_CT_ML_KEM_1024_BYTES).take(bytes, pos)?;
        if kem_ciphertext.is_empty() {
            if !matches!(kem_alg, 0 | KEM_ALG_ML_KEM_768 | KEM_ALG_ML_KEM_1024) {
                return None;
            }
        } else {
            let expected = match kem_alg {
                KEM_ALG_ML_KEM_768 => LEGACY_KEM_CT_BYTES,
                KEM_ALG_ML_KEM_1024 => LEGACY_KEM_CT_ML_KEM_1024_BYTES,
                _ => return None,
            };
            if kem_ciphertext.len() != expected {
                return None;
            }
        }
        let sealed_note = Raw.take(bytes, pos)?;
        Some(LegacyAllocation {
            destination,
            share_bps,
            kem_alg,
            ephemeral_pub,
            view_tag,
            kem_ciphertext,
            sealed_note,
        })
    }
    fn len(&self, value: &LegacyAllocation) -> usize {
        32 + 2 + 1 + 32 + 1 + 4 + value.kem_ciphertext.len() + LEGACY_NOTE_SEALED_BYTES
    }
    fn min_encoded_bytes(&self) -> usize {
        32 + 2 + 1 + 32 + 1 + 4 + LEGACY_NOTE_SEALED_BYTES
    }
    fn sample(&self, s: &mut Sampler) -> LegacyAllocation {
        let (kem_alg, kem_ciphertext) = match s.mode {
            SampleMode::Smallest => (KEM_ALG_ML_KEM_768, Vec::new()),
            SampleMode::Typical => {
                if s.next() & 1 == 0 {
                    (KEM_ALG_ML_KEM_768, Vec::new())
                } else {
                    (KEM_ALG_ML_KEM_768, s.bytes(LEGACY_KEM_CT_BYTES))
                }
            }
            SampleMode::Largest => (
                KEM_ALG_ML_KEM_1024,
                s.bytes(LEGACY_KEM_CT_ML_KEM_1024_BYTES),
            ),
        };
        LegacyAllocation {
            destination: Addr.sample(s),
            share_bps: ShareBps.sample(s),
            kem_alg,
            ephemeral_pub: Raw.sample(s),
            view_tag: U8.sample(s),
            kem_ciphertext,
            sealed_note: Raw.sample(s),
        }
    }
}

/// The recipients of one split: 1 to [`MAX_LEGACY_RECIPIENTS`].
const ALLOCATIONS: List8<Allocation> = List8(1..=MAX_LEGACY_RECIPIENTS, Allocation);

/// A legacy split plan, including `version` and enforcing `sum(share_bps) == 10_000` and
/// `deeds_recipient_index < allocations.len()` on decode.
pub(crate) struct Policy;
impl Codec<LegacySplitPolicy> for Policy {
    fn put(&self, value: &LegacySplitPolicy, out: &mut Vec<u8>) {
        U8.put(&value.version, out);
        Addr.put(&value.owner, out);
        U64.put(&value.inactivity_epochs, out);
        U64.put(&value.grace_epochs, out);
        U8.put(&value.deeds_recipient_index, out);
        Hash.put(&value.pool_owner_commitment, out);
        let count = u8::try_from(value.allocations.len()).unwrap_or(u8::MAX);
        U8.put(&count, out);
        for alloc in value.allocations.iter().take(usize::from(count)) {
            Allocation.put(alloc, out);
        }
    }
    fn try_put(&self, value: &LegacySplitPolicy, out: &mut Vec<u8>) -> Result<(), WireError> {
        if value.version != LEGACY_POLICY_VERSION_V1 {
            return Err(WireError::InvalidDiscriminant(value.version));
        }
        if value.allocations.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        if value.allocations.len() > MAX_LEGACY_RECIPIENTS {
            return Err(WireError::LengthOverflow {
                len: value.allocations.len(),
                max: MAX_LEGACY_RECIPIENTS,
            });
        }
        if usize::from(value.deeds_recipient_index) >= value.allocations.len() {
            return Err(WireError::InvalidDiscriminant(value.deeds_recipient_index));
        }
        let sum: u32 = value
            .allocations
            .iter()
            .map(|a| u32::from(a.share_bps))
            .sum();
        if sum != u32::from(LEGACY_BPS_TOTAL) {
            return Err(WireError::InvalidDiscriminant(0));
        }
        let start = out.len();
        U8.put(&value.version, out);
        Addr.put(&value.owner, out);
        U64.put(&value.inactivity_epochs, out);
        U64.put(&value.grace_epochs, out);
        U8.put(&value.deeds_recipient_index, out);
        Hash.put(&value.pool_owner_commitment, out);
        if let Err(err) = ALLOCATIONS.try_put(&value.allocations, out) {
            out.truncate(start);
            return Err(err);
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<LegacySplitPolicy> {
        let version = U8.take(bytes, pos)?;
        if version != LEGACY_POLICY_VERSION_V1 {
            return None;
        }
        let owner = Addr.take(bytes, pos)?;
        let inactivity_epochs = U64.take(bytes, pos)?;
        let grace_epochs = U64.take(bytes, pos)?;
        let deeds_recipient_index = U8.take(bytes, pos)?;
        let pool_owner_commitment = Hash.take(bytes, pos)?;
        let allocations = ALLOCATIONS.take(bytes, pos)?;
        if usize::from(deeds_recipient_index) >= allocations.len() {
            return None;
        }
        let sum: u32 = allocations.iter().map(|a| u32::from(a.share_bps)).sum();
        if sum != u32::from(LEGACY_BPS_TOTAL) {
            return None;
        }
        Some(LegacySplitPolicy {
            version,
            owner,
            allocations,
            inactivity_epochs,
            grace_epochs,
            deeds_recipient_index,
            pool_owner_commitment,
        })
    }
    fn len(&self, value: &LegacySplitPolicy) -> usize {
        1 + 32 + 8 + 8 + 1 + 32 + ALLOCATIONS.len(&value.allocations)
    }
    fn sample(&self, s: &mut Sampler) -> LegacySplitPolicy {
        let count = match s.mode {
            SampleMode::Smallest => 1,
            SampleMode::Typical => (1 + (s.next() as usize % 4)).min(MAX_LEGACY_RECIPIENTS),
            SampleMode::Largest => MAX_LEGACY_RECIPIENTS,
        };
        let mut allocations: Vec<LegacyAllocation> =
            (0..count).map(|_| Allocation.sample(s)).collect();
        let base = LEGACY_BPS_TOTAL / count as u16;
        let rem = LEGACY_BPS_TOTAL - base * count as u16;
        for alloc in &mut allocations {
            alloc.share_bps = base;
        }
        allocations[0].share_bps += rem;
        LegacySplitPolicy {
            version: LEGACY_POLICY_VERSION_V1,
            owner: Addr.sample(s),
            inactivity_epochs: U64.sample(s),
            grace_epochs: U64.sample(s),
            deeds_recipient_index: (s.next() as usize % count) as u8,
            pool_owner_commitment: Hash.sample(s),
            allocations,
        }
    }
}

/// A request either clears the plan or carries a new one, never both and never neither.
fn clears_or_sets(request: &LegacySetPolicyWire) -> bool {
    request.clear != request.policy.is_some()
}

struct_codec! {
    pub(crate) SetPolicy for LegacySetPolicyWire {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, clear: Flag01, policy: Opt(Policy),
        fee: Amt, salt: Raw, sig: MultisigSig,
    } accept clears_or_sets
}

struct_codec! {
    pub(crate) Heartbeat for ProofOfLifeWire {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, epoch: Epoch, salt: Raw, sig: MultisigSig,
    }
}

struct_codec! {
    pub(crate) StatusQuery for LegacyStatusQueryWire {
        owner: Addr, owner_pubkey: Pubkey, epoch: Epoch, sig: MultisigSig,
    }
}

struct_codec! {
    pub(crate) CancelClaim for LegacyCancelClaimWire {
        tx_id: Hash, owner: Addr, actor_pubkey: Pubkey, is_guardian_wots: Flag01, epoch: Epoch,
        salt: Raw, sig: VAULT_SIG,
    }
}

struct_codec! {
    /// An owner's view of their own plan. `recipient_count` is at most
    /// [`MAX_LEGACY_RECIPIENTS`].
    pub(crate) OwnerStatus for LegacyOwnerStatusWire {
        owner: Addr, has_policy: Flag01, recipient_count: AtMost(MAX_LEGACY_RECIPIENTS as u8),
        inactivity_epochs: U64, grace_epochs: U64, last_active_epoch: U64,
        claim_started_epoch: Opt(U64), finalized_epoch: Opt(U64), active_epoch: U64,
    }
}

struct_codec! {
    /// One finalized distribution.
    pub(crate) FinalizedEntry for FinalizedLegacyEntryWire {
        deceased_owner: Addr, finalized_epoch: U64, pool_owner_commitment: Hash,
        allocations: ALLOCATIONS,
    }
}

impl FinalizedLegacyEntryWire {
    /// Bytes this entry takes in a `FinalizedLegacyPage`, as counted against
    /// [`MAX_FINALIZED_LEGACY_PAGE_BYTES`].
    pub fn wire_len(&self) -> usize {
        FinalizedEntry.len(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use xcr_primitives::inheritance::{LEGACY_NOTE_SEALED_BYTES, LegacyAllocation};

    fn sample_alloc(share_bps: u16) -> LegacyAllocation {
        LegacyAllocation {
            destination: Address([0x11; 32]),
            share_bps,
            kem_alg: KEM_ALG_ML_KEM_768,
            ephemeral_pub: [0x22; 32],
            view_tag: 7,
            kem_ciphertext: Vec::new(),
            sealed_note: [0x33; LEGACY_NOTE_SEALED_BYTES],
        }
    }

    #[test]
    fn policy_try_put_enforces_deeds_index_and_bps_sum_matching_take() {
        let valid = LegacySplitPolicy {
            version: LEGACY_POLICY_VERSION_V1,
            owner: Address([0x01; 32]),
            allocations: vec![sample_alloc(4_000), sample_alloc(6_000)],
            inactivity_epochs: 1_000,
            grace_epochs: 100,
            deeds_recipient_index: 1,
            pool_owner_commitment: Hash32([0xaa; 32]),
        };
        let mut buf = Vec::new();
        Policy
            .try_put(&valid, &mut buf)
            .expect("valid policy encodes");
        let mut pos = 0;
        assert_eq!(Policy.take(&buf, &mut pos), Some(valid.clone()));
        assert_eq!(pos, buf.len());

        // `deeds_recipient_index >= allocations.len()` rejected with `out` untouched.
        let mut bad_idx = valid.clone();
        bad_idx.deeds_recipient_index = 2;
        let mut out = vec![0x99];
        assert!(Policy.try_put(&bad_idx, &mut out).is_err());
        assert_eq!(out, vec![0x99]);

        // `sum(share_bps) != 10_000` (both 9_999 and 10_001) rejected with `out` untouched.
        for bad_sum in [5_999u16, 6_001] {
            let mut bad_bps = valid.clone();
            bad_bps.allocations[1].share_bps = bad_sum;
            let mut out = vec![0x88];
            assert!(Policy.try_put(&bad_bps, &mut out).is_err());
            assert_eq!(out, vec![0x88]);
        }
    }
}
