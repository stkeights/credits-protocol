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

//! **Handover certificates**: a checkpoint committee vouching for the next checkpoint seal.
//!
//! Every seal is certified by the committee of its own epoch, and that committee was elected by
//! the seal before it, so a node that checks a chain of seals must otherwise walk every one of
//! them. At checkpoint epochs (every `checkpoint_interval` epochs, `xcr_epoch_kernel::seal_chain`) the
//! members of the committee that the previous checkpoint seal elected sign one more message:
//! that the checkpoint seal `to_seal_id` follows the checkpoint seal `from_seal_id`. Signatures
//! from members holding a quorum of that committee's weight form a [`HandoverCertificate`], and
//! a joiner that trusts the earlier checkpoint learns the later one, and the committee it
//! elects, from that certificate alone, without the seals in between.
//!
//! An honest member signs only a checkpoint seal it applied itself, which a certificate of its
//! own committee had decided. Two handovers from one checkpoint to different seals therefore
//! need members holding more than a third of the weight to sign twice, the same bound as two
//! certified seals for one epoch.

use super::messages::{take_array, take_signature, take_u16, take_u64};
use super::*;
use alloc::vec::Vec;

const HANDOVER_TAG: &str = "XCR.CONSENSUS.SEAL_HANDOVER.V1";

/// The message a checkpoint committee member signs: the checkpoint seal `to_seal_id` of epoch
/// `to_epoch` follows the checkpoint seal `from_seal_id` of epoch `from_epoch`, on this network
/// and run.
pub fn seal_handover_message(
    chain: &ChainDomain,
    from_epoch: EpochId,
    from_seal_id: &Hash32,
    to_epoch: EpochId,
    to_seal_id: &Hash32,
) -> Hash32 {
    chain_domain_hash(
        HANDOVER_TAG,
        chain,
        &[
            &from_epoch.0.to_le_bytes(),
            from_seal_id.as_bytes(),
            &to_epoch.0.to_le_bytes(),
            to_seal_id.as_bytes(),
        ],
    )
}

/// One member's signed handover from checkpoint `from_epoch` to checkpoint `to_epoch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoverVote {
    pub from_epoch: EpochId,
    pub from_seal_id: Hash32,
    pub to_epoch: EpochId,
    pub to_seal_id: Hash32,
    pub validator: Address,
    pub signature: Vec<u8>,
}

impl HandoverVote {
    pub fn signing_message(&self, chain: &ChainDomain) -> Hash32 {
        seal_handover_message(
            chain,
            self.from_epoch,
            &self.from_seal_id,
            self.to_epoch,
            &self.to_seal_id,
        )
    }

    /// The signer's weight if it is a member of `committee`, the committee the seal of
    /// `from_epoch` elected, and signed this vote.
    #[must_use]
    pub fn verify(&self, chain: &ChainDomain, committee: &QuorumCommittee) -> Option<u64> {
        self.verify_cached(chain, committee, None)
    }

    /// [`Self::verify`] with an optional [`xcr_crypto::PreparedKeyCache`].
    #[must_use]
    pub fn verify_cached(
        &self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        cache: Option<&xcr_crypto::PreparedKeyCache>,
    ) -> Option<u64> {
        if committee.epoch.0 != self.from_epoch.0.checked_add(1)?
            || self.to_epoch <= self.from_epoch
        {
            return None;
        }
        verify_member_signature_cached(
            committee,
            &self.validator,
            &self.signing_message(chain),
            &self.signature,
            cache,
        )
    }

    /// [`Self::verify`] additionally enforcing `to_epoch - from_epoch == checkpoint_interval`.
    #[must_use]
    pub fn verify_with_interval(
        &self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        checkpoint_interval: u64,
    ) -> Option<u64> {
        if checkpoint_interval == 0
            || self.to_epoch.0.checked_sub(self.from_epoch.0) != Some(checkpoint_interval)
        {
            return None;
        }
        self.verify(chain, committee)
    }

    /// Checked wire encoder returning `Err` if `to_epoch <= from_epoch` or `signature` violates
    /// [`MAX_SEAL_SIGNATURE_BYTES`] / `u16::MAX`.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), &'static str> {
        if self.to_epoch <= self.from_epoch {
            return Err("HandoverVote to_epoch must exceed from_epoch");
        }
        if self.signature.is_empty() || self.signature.len() > MAX_SEAL_SIGNATURE_BYTES {
            return Err("HandoverVote signature length out of bounds");
        }
        let sig_len =
            u16::try_from(self.signature.len()).map_err(|_| "HandoverVote signature > u16::MAX")?;
        out.extend_from_slice(&self.from_epoch.0.to_le_bytes());
        out.extend_from_slice(self.from_seal_id.as_bytes());
        out.extend_from_slice(&self.to_epoch.0.to_le_bytes());
        out.extend_from_slice(self.to_seal_id.as_bytes());
        out.extend_from_slice(self.validator.as_bytes());
        out.extend_from_slice(&sig_len.to_le_bytes());
        out.extend_from_slice(&self.signature);
        Ok(())
    }

    /// `from epoch (8) ‖ from seal id (32) ‖ to epoch (8) ‖ to seal id (32) ‖ validator (32) ‖
    /// signature length (2) ‖ signature`. Prefer [`Self::try_encode_into`] for untrusted inputs.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let sig_len = u16::try_from(self.signature.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&self.from_epoch.0.to_le_bytes());
        out.extend_from_slice(self.from_seal_id.as_bytes());
        out.extend_from_slice(&self.to_epoch.0.to_le_bytes());
        out.extend_from_slice(self.to_seal_id.as_bytes());
        out.extend_from_slice(self.validator.as_bytes());
        out.extend_from_slice(&sig_len.to_le_bytes());
        out.extend_from_slice(&self.signature[..usize::from(sig_len)]);
    }

    pub fn encoded_len(&self) -> usize {
        8 + 32 + 8 + 32 + 32 + 2 + self.signature.len()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let from_epoch = EpochId(take_u64(bytes, pos)?);
        let from_seal_id = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        let to_epoch = EpochId(take_u64(bytes, pos)?);
        let to_seal_id = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        let validator = Address::from_bytes(take_array::<32>(bytes, pos)?);
        let signature = take_signature(bytes, pos)?;
        (to_epoch > from_epoch).then_some(Self {
            from_epoch,
            from_seal_id,
            to_epoch,
            to_seal_id,
            validator,
            signature,
        })
    }
}

/// One member's signature inside a [`HandoverCertificate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoverSignature {
    pub validator: Address,
    pub signature: Vec<u8>,
}

/// Proof that the committee elected by the checkpoint seal of `from_epoch` vouches for the
/// checkpoint seal of `to_epoch`: handover signatures from distinct members whose weight reaches
/// that committee's quorum threshold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoverCertificate {
    pub from_epoch: EpochId,
    pub from_seal_id: Hash32,
    pub to_epoch: EpochId,
    pub to_seal_id: Hash32,
    pub signatures: Vec<HandoverSignature>,
}

impl HandoverCertificate {
    /// Assembles a verified [`HandoverCertificate`] from any subset of `votes` naming the same
    /// handover whose distinct verified signers in `committee` reach its quorum threshold
    /// (`MED-02`). Invalid, forged, wrong-epoch, or conflicting minority votes (including a
    /// poisoned `votes[0]`) are ignored rather than aborting certificate assembly.
    pub fn from_votes(
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        votes: &[HandoverVote],
    ) -> Option<Self> {
        if votes.is_empty() {
            return None;
        }
        type HandoverKey = (EpochId, Hash32, EpochId, Hash32);
        type HandoverGroup = (u128, BTreeMap<Address, Vec<u8>>);
        let threshold = u128::from(committee.quorum_threshold());
        let mut groups: BTreeMap<HandoverKey, HandoverGroup> = BTreeMap::new();
        for vote in votes {
            let Some(weight) = vote.verify(chain, committee) else {
                continue;
            };
            let key = (
                vote.from_epoch,
                vote.from_seal_id,
                vote.to_epoch,
                vote.to_seal_id,
            );
            let (total, sigs) = groups.entry(key).or_insert_with(|| (0, BTreeMap::new()));
            if let alloc::collections::btree_map::Entry::Vacant(entry) = sigs.entry(vote.validator)
            {
                entry.insert(vote.signature.clone());
                *total = total.saturating_add(u128::from(weight));
            }
        }
        let ((from_epoch, from_seal_id, to_epoch, to_seal_id), (_, sigs)) = groups
            .into_iter()
            .filter(|(_, (total, _))| *total >= threshold)
            .max_by(|(ka, (wa, _)), (kb, (wb, _))| wa.cmp(wb).then_with(|| kb.cmp(ka)))?;
        let certificate = Self {
            from_epoch,
            from_seal_id,
            to_epoch,
            to_seal_id,
            signatures: sigs
                .into_iter()
                .map(|(validator, signature)| HandoverSignature {
                    validator,
                    signature,
                })
                .collect(),
        };
        certificate.verify(chain, committee).then_some(certificate)
    }

    /// `true` if `committee` is the committee the seal of `from_epoch` elected, every signature
    /// comes from a distinct member of it and verifies, and the signers' weight reaches
    /// [`QuorumCommittee::quorum_threshold`].
    #[must_use]
    pub fn verify(&self, chain: &ChainDomain, committee: &QuorumCommittee) -> bool {
        self.verify_cached(chain, committee, None)
    }

    /// [`Self::verify`] with an optional [`xcr_crypto::PreparedKeyCache`].
    #[must_use]
    pub fn verify_cached(
        &self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        cache: Option<&xcr_crypto::PreparedKeyCache>,
    ) -> bool {
        if self.from_epoch.0.checked_add(1) != Some(committee.epoch.0)
            || self.to_epoch <= self.from_epoch
            || self.signatures.is_empty()
            || self.signatures.len() > committee.members().len()
        {
            return false;
        }
        let message = seal_handover_message(
            chain,
            self.from_epoch,
            &self.from_seal_id,
            self.to_epoch,
            &self.to_seal_id,
        );
        let mut seen = BTreeSet::new();
        let mut weight: u128 = 0;
        for signed in &self.signatures {
            if !seen.insert(signed.validator) {
                return false;
            }
            match verify_member_signature_cached(
                committee,
                &signed.validator,
                &message,
                &signed.signature,
                cache,
            ) {
                Some(w) => weight += u128::from(w),
                None => return false,
            }
        }
        weight >= u128::from(committee.quorum_threshold())
    }

    /// [`Self::verify`] additionally enforcing `to_epoch - from_epoch == checkpoint_interval`.
    #[must_use]
    pub fn verify_with_interval(
        &self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        checkpoint_interval: u64,
    ) -> bool {
        if checkpoint_interval == 0
            || self.to_epoch.0.checked_sub(self.from_epoch.0) != Some(checkpoint_interval)
        {
            return false;
        }
        self.verify(chain, committee)
    }

    /// The members of `committee` whose handover signatures verify against their keys in it,
    /// each with its weight there. `committee` may be any committee, as for
    /// [`SealCertificate::signers_in`].
    pub fn signers_in(
        &self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
    ) -> BTreeMap<Address, u64> {
        let message = seal_handover_message(
            chain,
            self.from_epoch,
            &self.from_seal_id,
            self.to_epoch,
            &self.to_seal_id,
        );
        let mut signers = BTreeMap::new();
        for signed in &self.signatures {
            if signers.contains_key(&signed.validator) {
                continue;
            }
            if let Some(weight) =
                verify_member_signature(committee, &signed.validator, &message, &signed.signature)
            {
                signers.insert(signed.validator, weight);
            }
        }
        signers
    }

    /// Checked wire encoder returning `Err` if epoch ordering, signature count, or any signature
    /// length violates protocol bounds. Rolls back `out` on error.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), &'static str> {
        if self.to_epoch <= self.from_epoch {
            return Err("HandoverCertificate to_epoch must exceed from_epoch");
        }
        if self.signatures.is_empty() || self.signatures.len() > crate::COMMITTEE_DECODE_BOUND {
            return Err("HandoverCertificate signature count out of bounds");
        }
        let count = u16::try_from(self.signatures.len())
            .map_err(|_| "HandoverCertificate signatures > u16::MAX")?;
        let start = out.len();
        out.extend_from_slice(&self.from_epoch.0.to_le_bytes());
        out.extend_from_slice(self.from_seal_id.as_bytes());
        out.extend_from_slice(&self.to_epoch.0.to_le_bytes());
        out.extend_from_slice(self.to_seal_id.as_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for signed in &self.signatures {
            if signed.signature.is_empty() || signed.signature.len() > MAX_SEAL_SIGNATURE_BYTES {
                out.truncate(start);
                return Err("HandoverSignature length out of bounds");
            }
            let Ok(sig_len) = u16::try_from(signed.signature.len()) else {
                out.truncate(start);
                return Err("HandoverSignature > u16::MAX");
            };
            out.extend_from_slice(signed.validator.as_bytes());
            out.extend_from_slice(&sig_len.to_le_bytes());
            out.extend_from_slice(&signed.signature);
        }
        Ok(())
    }

    /// `from epoch (8) ‖ from seal id (32) ‖ to epoch (8) ‖ to seal id (32) ‖ count (2) ‖
    /// signatures`, each `validator (32) ‖ signature length (2) ‖ signature`. Prefer
    /// [`Self::try_encode_into`] for untrusted inputs.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let count = u16::try_from(self.signatures.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&self.from_epoch.0.to_le_bytes());
        out.extend_from_slice(self.from_seal_id.as_bytes());
        out.extend_from_slice(&self.to_epoch.0.to_le_bytes());
        out.extend_from_slice(self.to_seal_id.as_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for signed in self.signatures.iter().take(usize::from(count)) {
            let sig_len = u16::try_from(signed.signature.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(signed.validator.as_bytes());
            out.extend_from_slice(&sig_len.to_le_bytes());
            out.extend_from_slice(&signed.signature[..usize::from(sig_len)]);
        }
    }

    pub fn encoded_len(&self) -> usize {
        8 + 32
            + 8
            + 32
            + 2
            + self
                .signatures
                .iter()
                .map(|s| 32 + 2 + s.signature.len())
                .sum::<usize>()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let from_epoch = EpochId(take_u64(bytes, pos)?);
        let from_seal_id = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        let to_epoch = EpochId(take_u64(bytes, pos)?);
        let to_seal_id = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        if to_epoch <= from_epoch {
            return None;
        }
        let count = take_u16(bytes, pos)? as usize;
        if count == 0 || count > crate::COMMITTEE_DECODE_BOUND {
            return None;
        }
        let mut signatures = Vec::with_capacity(count);
        for _ in 0..count {
            let validator = Address::from_bytes(take_array::<32>(bytes, pos)?);
            let signature = take_signature(bytes, pos)?;
            signatures.push(HandoverSignature {
                validator,
                signature,
            });
        }
        Some(Self {
            from_epoch,
            from_seal_id,
            to_epoch,
            to_seal_id,
            signatures,
        })
    }
}
