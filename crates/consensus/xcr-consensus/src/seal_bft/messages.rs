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

//! What the committee sends: proposals, votes, the certificate of a decision, and proof that a
//! member voted twice. Each checks its own signature and has one byte layout.

use super::*;
use alloc::vec::Vec;

/// A proposer's signed nomination of one seal for one round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealProposal {
    pub epoch: EpochId,
    pub round: u32,
    /// The earlier round in which this seal gathered a prevote quorum, when it is re-proposed.
    pub valid_round: Option<u32>,
    pub seal_id: Hash32,
    pub proposer: Address,
    pub signature: Vec<u8>,
}

impl SealProposal {
    pub fn signing_message(&self, chain: &ChainDomain) -> Hash32 {
        seal_proposal_message(
            chain,
            self.epoch,
            self.round,
            self.valid_round,
            &self.seal_id,
        )
    }

    /// `true` if the proposer is a member of `committee` and signed this proposal.
    #[must_use]
    pub fn verify_signature(&self, chain: &ChainDomain, committee: &QuorumCommittee) -> bool {
        self.verify_signature_cached(chain, committee, None)
    }

    /// [`Self::verify_signature`] with an optional [`xcr_crypto::PreparedKeyCache`].
    #[must_use]
    pub fn verify_signature_cached(
        &self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        cache: Option<&xcr_crypto::PreparedKeyCache>,
    ) -> bool {
        committee.epoch == self.epoch
            && verify_member_signature_cached(
                committee,
                &self.proposer,
                &self.signing_message(chain),
                &self.signature,
                cache,
            )
            .is_some()
    }

    /// Checked wire encoder returning `Err` if `signature` violates [`MAX_SEAL_SIGNATURE_BYTES`]
    /// or overflows `u16`.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), &'static str> {
        if self.signature.is_empty() || self.signature.len() > MAX_SEAL_SIGNATURE_BYTES {
            return Err("SealProposal signature length out of bounds");
        }
        let sig_len =
            u16::try_from(self.signature.len()).map_err(|_| "SealProposal signature > u16::MAX")?;
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.round.to_le_bytes());
        out.push(u8::from(self.valid_round.is_some()));
        out.extend_from_slice(&self.valid_round.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(self.seal_id.as_bytes());
        out.extend_from_slice(self.proposer.as_bytes());
        out.extend_from_slice(&sig_len.to_le_bytes());
        out.extend_from_slice(&self.signature);
        Ok(())
    }

    /// `epoch (8) ‖ round (4) ‖ has valid round (1) ‖ valid round (4) ‖ seal id (32) ‖
    /// proposer (32) ‖ signature length (2) ‖ signature`. Prefer [`Self::try_encode_into`] for
    /// untrusted inputs.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let sig_len = u16::try_from(self.signature.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.round.to_le_bytes());
        out.push(u8::from(self.valid_round.is_some()));
        out.extend_from_slice(&self.valid_round.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(self.seal_id.as_bytes());
        out.extend_from_slice(self.proposer.as_bytes());
        out.extend_from_slice(&sig_len.to_le_bytes());
        out.extend_from_slice(&self.signature[..usize::from(sig_len)]);
    }

    pub fn encoded_len(&self) -> usize {
        8 + 4 + 1 + 4 + 32 + 32 + 2 + self.signature.len()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(take_u64(bytes, pos)?);
        let round = take_u32(bytes, pos)?;
        let has_valid_round = take_flag(bytes, pos)?;
        let raw_valid_round = take_u32(bytes, pos)?;
        if !has_valid_round && raw_valid_round != 0 {
            return None;
        }
        let seal_id = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        let proposer = Address::from_bytes(take_array::<32>(bytes, pos)?);
        let signature = take_signature(bytes, pos)?;
        Some(Self {
            epoch,
            round,
            valid_round: has_valid_round.then_some(raw_valid_round),
            seal_id,
            proposer,
            signature,
        })
    }
}

/// One validator's signed prevote or precommit. `seal_id` is `None` for a nil vote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealVote {
    pub epoch: EpochId,
    pub round: u32,
    pub kind: SealVoteKind,
    pub seal_id: Option<Hash32>,
    /// The state root the validator's ledger had right after it applied the previous seal
    /// (zero if it holds none). See [`seal_vote_message`].
    pub state_root: Hash32,
    pub validator: Address,
    pub signature: Vec<u8>,
    /// Optional validator wall-clock sample for BFT median seal clock (`CLAIM-SAFE-10b`).
    pub reported_unix: Option<u64>,
    /// Optional wide state commitment (`V2_384` or `V3_512`) for `CLAIM-SAFE-14`.
    /// Must be `None` for 256-bit V1 commitments (`Some(StateCommitment::V1_256(_))` is rejected).
    pub wide_state_commitment: Option<StateCommitment>,
}

impl SealVote {
    /// Legacy V2 32-byte signing digest (for votes without `reported_unix` or
    /// `wide_state_commitment`).
    pub fn signing_message(&self, chain: &ChainDomain) -> Hash32 {
        seal_vote_message(
            chain,
            self.epoch,
            self.round,
            self.kind,
            self.seal_id.as_ref(),
            &self.state_root,
        )
    }

    /// Canonical signing bytes covering V2 (32B) or V3 (32B/48B/64B) vote payloads.
    pub fn signing_bytes(&self, chain: &ChainDomain) -> Vec<u8> {
        seal_vote_signing_bytes(
            chain,
            self.epoch,
            self.round,
            self.kind,
            self.seal_id,
            self.state_root,
            self.reported_unix,
            self.wide_state_commitment,
        )
    }

    /// Whether this vote's optional clock sample and state-commitment width match the active rules.
    pub fn matches_policy(&self, require_clock_samples: bool, expected_width: DigestWidth) -> bool {
        ext_matches_policy(
            self.reported_unix,
            self.wide_state_commitment,
            require_clock_samples,
            expected_width,
        )
    }

    /// The validator's weight if it is a member of `committee` and signed this vote.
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
        if committee.epoch != self.epoch
            || matches!(self.wide_state_commitment, Some(StateCommitment::V1_256(_)))
        {
            return None;
        }
        let message = self.signing_bytes(chain);
        verify_member_signature_bytes_cached(
            committee,
            &self.validator,
            &message,
            &self.signature,
            cache,
        )
    }

    /// Checked V1 wire encoder returning `Err` if `signature` violates [`MAX_SEAL_SIGNATURE_BYTES`]
    /// or overflows `u16`.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), &'static str> {
        if self.signature.is_empty() || self.signature.len() > MAX_SEAL_SIGNATURE_BYTES {
            return Err("SealVote signature length out of bounds");
        }
        let sig_len =
            u16::try_from(self.signature.len()).map_err(|_| "SealVote signature > u16::MAX")?;
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.round.to_le_bytes());
        out.push(self.kind as u8);
        encode_optional_id(self.seal_id.as_ref(), out);
        out.extend_from_slice(self.state_root.as_bytes());
        out.extend_from_slice(self.validator.as_bytes());
        out.extend_from_slice(&sig_len.to_le_bytes());
        out.extend_from_slice(&self.signature);
        Ok(())
    }

    /// Checked extended V2 wire encoder returning `Err` on invalid signature length or forbidden
    /// `V1_256` wide commitment tag.
    pub fn try_encode_extended_into(&self, out: &mut Vec<u8>) -> Result<(), &'static str> {
        if matches!(self.wide_state_commitment, Some(StateCommitment::V1_256(_))) {
            return Err("SealVote wide_state_commitment cannot use V1_256 tag");
        }
        self.try_encode_into(out)?;
        encode_ext_tail(self.reported_unix, self.wide_state_commitment, out);
        Ok(())
    }

    /// Plain V1 wire layout (byte-identical when `reported_unix` and `wide_state_commitment` are `None`):
    /// `epoch (8) ‖ round (4) ‖ kind (1) ‖ has seal id (1) ‖ seal id (32) ‖ state root (32) ‖
    /// validator (32) ‖ signature length (2) ‖ signature`. Prefer [`Self::try_encode_into`] for
    /// untrusted inputs.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let sig_len = u16::try_from(self.signature.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.round.to_le_bytes());
        out.push(self.kind as u8);
        encode_optional_id(self.seal_id.as_ref(), out);
        out.extend_from_slice(self.state_root.as_bytes());
        out.extend_from_slice(self.validator.as_bytes());
        out.extend_from_slice(&sig_len.to_le_bytes());
        out.extend_from_slice(&self.signature[..usize::from(sig_len)]);
    }

    pub fn encoded_len(&self) -> usize {
        8 + 4 + 1 + 1 + 32 + 32 + 32 + 2 + self.signature.len()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(take_u64(bytes, pos)?);
        let round = take_u32(bytes, pos)?;
        let kind = SealVoteKind::from_u8(take_array::<1>(bytes, pos)?[0])?;
        let seal_id = decode_optional_id(bytes, pos)?;
        let state_root = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        let validator = Address::from_bytes(take_array::<32>(bytes, pos)?);
        let signature = take_signature(bytes, pos)?;
        Some(Self {
            epoch,
            round,
            kind,
            seal_id,
            state_root,
            validator,
            signature,
            reported_unix: None,
            wide_state_commitment: None,
        })
    }

    /// Extended V2 wire layout (P2P tag 67 `SealVoteV2`): V1 body followed by bitmask `flags`
    /// (`0x00..=0x03`), optional `reported_unix (8)` when `flags & 0x01 != 0`, and optional
    /// `wide_state_commitment` (`49`B tag 2 or `65`B tag 3) when `flags & 0x02 != 0`.
    pub fn encode_extended_into(&self, out: &mut Vec<u8>) {
        self.encode_into(out);
        encode_ext_tail(self.reported_unix, self.wide_state_commitment, out);
    }

    pub fn encoded_extended_len(&self) -> usize {
        self.encoded_len() + ext_tail_len(self.reported_unix, self.wide_state_commitment)
    }

    pub fn decode_extended_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let mut vote = Self::decode_from(bytes, pos)?;
        let (reported_unix, wide_state_commitment) = decode_ext_tail(bytes, pos)?;
        vote.reported_unix = reported_unix;
        vote.wide_state_commitment = wide_state_commitment;
        Some(vote)
    }
}

/// One member's precommit inside a [`SealCertificate`]: its signature, the 256-bit state root it
/// signed with ([`SealVote::state_root`]), optional median-clock sample (`CLAIM-SAFE-10b`), and
/// optional wide (`384`/`512`-bit) state commitment (`CLAIM-SAFE-14`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealPrecommit {
    pub validator: Address,
    pub state_root: Hash32,
    pub signature: Vec<u8>,
    /// Validator wall-clock sample committed under [`VOTE_TAG_V3`] when `median_seal_clock` is active.
    pub reported_unix: Option<u64>,
    /// Optional wide state commitment (`V2_384` or `V3_512`) committed under [`VOTE_TAG_V3`].
    pub wide_state_commitment: Option<StateCommitment>,
}

impl SealPrecommit {
    /// Whether this precommit's clock sample and state-commitment width match the active policy.
    pub fn matches_policy(&self, require_clock_samples: bool, expected_width: DigestWidth) -> bool {
        ext_matches_policy(
            self.reported_unix,
            self.wide_state_commitment,
            require_clock_samples,
            expected_width,
        )
    }
}

/// Proof that the epoch committee decided one seal: precommits for `seal_id` in one `round`
/// from distinct members whose weight reaches the quorum threshold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealCertificate {
    pub epoch: EpochId,
    pub round: u32,
    pub seal_id: Hash32,
    pub precommits: Vec<SealPrecommit>,
}

impl SealCertificate {
    /// `true` if every precommit comes from a distinct member of `committee` (which must be the
    /// committee of the certificate's epoch), every signature verifies (under V2 when both
    /// optional extensions are `None`, or under [`VOTE_TAG_V3`] otherwise), and the signers'
    /// weight reaches [`QuorumCommittee::quorum_threshold`].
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
        if committee.epoch != self.epoch
            || self.precommits.is_empty()
            || self.precommits.len() > committee.members().len()
        {
            return false;
        }
        let mut seen = BTreeSet::new();
        let mut weight: u128 = 0;
        for precommit in &self.precommits {
            if !seen.insert(precommit.validator)
                || matches!(
                    precommit.wide_state_commitment,
                    Some(StateCommitment::V1_256(_))
                )
            {
                return false;
            }
            let message = seal_vote_signing_bytes(
                chain,
                self.epoch,
                self.round,
                SealVoteKind::Precommit,
                Some(self.seal_id),
                precommit.state_root,
                precommit.reported_unix,
                precommit.wide_state_commitment,
            );
            match verify_member_signature_bytes_cached(
                committee,
                &precommit.validator,
                &message,
                &precommit.signature,
                cache,
            ) {
                Some(w) => weight += u128::from(w),
                None => return false,
            }
        }
        weight >= u128::from(committee.quorum_threshold())
    }

    /// [`Self::verify`] together with protocol-rule policy checks for median-clock samples
    /// and state-commitment digest width (policy is checked *before* ML-DSA-65 verification).
    #[must_use]
    pub fn verify_with_policy(
        &self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        require_clock_samples: bool,
        expected_width: DigestWidth,
    ) -> bool {
        if !self
            .precommits
            .iter()
            .all(|p| p.matches_policy(require_clock_samples, expected_width))
        {
            return false;
        }
        self.verify(chain, committee)
    }

    /// Computes the committee-weighted median Unix timestamp across this certificate's precommit
    /// clock samples using the same deduplicating `u128` weighted-median rule as
    /// [`crate::ConsensusClock`]. Returns `None` unless distinct sampled members of `committee`
    /// reach [`QuorumCommittee::quorum_threshold`].
    pub fn weighted_median_unix(&self, committee: &QuorumCommittee) -> Option<u64> {
        if committee.epoch != self.epoch {
            return None;
        }
        let mut samples = Vec::with_capacity(self.precommits.len());
        for p in &self.precommits {
            let Some(ts) = p.reported_unix else {
                continue;
            };
            let Some(member) = committee.get_member(&p.validator) else {
                continue;
            };
            samples.push(crate::ValidatorTimeSample {
                validator: p.validator,
                weight: member.weight,
                reported_unix: ts,
            });
        }
        crate::bft_median_clock::weighted_median_unix(
            &samples,
            u128::from(committee.quorum_threshold()),
        )
    }

    /// Whether precommits in this certificate holding more than a third of `committee`'s weight
    /// attest `commitment`.
    ///
    /// - For [`StateCommitment::V1_256`]`(h)`: checks `wide_state_commitment.is_none() && p.state_root == *h`
    ///   (and `!commitment.is_zero()`).
    /// - For [`StateCommitment::V2_384`] / [`StateCommitment::V3_512`]: checks
    ///   `p.wide_state_commitment == Some(*commitment)` (and `!commitment.is_zero()`).
    pub fn attests_state_commitment(
        &self,
        committee: &QuorumCommittee,
        commitment: &StateCommitment,
    ) -> bool {
        if commitment.is_zero() {
            return false;
        }
        let mut seen = BTreeSet::new();
        let weight: u128 = self
            .precommits
            .iter()
            .filter(|p| {
                let matches = match commitment {
                    StateCommitment::V1_256(h) => {
                        p.wide_state_commitment.is_none() && p.state_root == *h
                    }
                    StateCommitment::V2_384(_) | StateCommitment::V3_512(_) => {
                        p.wide_state_commitment == Some(*commitment)
                    }
                };
                matches && seen.insert(p.validator)
            })
            .filter_map(|p| committee.get_member(&p.validator))
            .map(|m| u128::from(m.weight))
            .sum();
        weight * 3 > u128::from(committee.total_weight())
    }

    /// Whether precommits in this certificate holding more than a third of `committee`'s
    /// weight name `state_root`. Members with less than a third of the weight may be faulty,
    /// so then at least one honest member held exactly that state when the epoch opened. Only
    /// meaningful for a certificate that [`Self::verify`] accepts against `committee`.
    pub fn attests_state_root(&self, committee: &QuorumCommittee, state_root: &Hash32) -> bool {
        self.attests_state_commitment(committee, &StateCommitment::v1(*state_root))
    }

    /// The members of `committee` whose precommits in this certificate verify against their
    /// keys in it, each with its weight there, in address order. Unlike [`Self::verify`],
    /// `committee` may be any committee: a node that still waits on its own Epoch 0 asks which
    /// members of the committee that seal elected have signed seals of another chain
    /// (`xcr_epoch_kernel::seal_chain::backs_rival_genesis`). Precommits from anyone else, and ones
    /// that do not verify, are left out.
    pub fn signers_in(
        &self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
    ) -> BTreeMap<Address, u64> {
        let mut signers = BTreeMap::new();
        for precommit in &self.precommits {
            if signers.contains_key(&precommit.validator)
                || matches!(
                    precommit.wide_state_commitment,
                    Some(StateCommitment::V1_256(_))
                )
            {
                continue;
            }
            let message = seal_vote_signing_bytes(
                chain,
                self.epoch,
                self.round,
                SealVoteKind::Precommit,
                Some(self.seal_id),
                precommit.state_root,
                precommit.reported_unix,
                precommit.wide_state_commitment,
            );
            if let Some(weight) = verify_member_signature_bytes(
                committee,
                &precommit.validator,
                &message,
                &precommit.signature,
            ) {
                signers.insert(precommit.validator, weight);
            }
        }
        signers
    }

    /// `epoch (8) ‖ round (4) ‖ seal id (32) ‖ count (2) ‖ precommits`, each `validator (32) ‖
    /// state root (32) ‖ signature length (2) ‖ signature ‖ ext_flags (1) [‖ reported_unix (8)]
    /// [‖ wide_state_commitment (49 or 65)]`.
    ///
    /// `ext_flags` is a bitmask: `0x00` = neither (byte-identical to V1), `0x01` = `reported_unix`
    /// follows, `0x02` = `wide_state_commitment` (`V2_384` tag 2 or `V3_512` tag 3) follows,
    /// `0x03` = both follow in order. Any bit `> 0x03` or `V1_256` tag is rejected on decode.
    /// Checked encoder returning `Err` if precommit count, any signature length, or any wide
    /// commitment tag violates protocol bounds. Rolls back `out` on error.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), &'static str> {
        if self.precommits.is_empty() || self.precommits.len() > crate::COMMITTEE_DECODE_BOUND {
            return Err("SealCertificate precommit count out of bounds");
        }
        let count = u16::try_from(self.precommits.len())
            .map_err(|_| "SealCertificate precommits > u16::MAX")?;
        let start = out.len();
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.round.to_le_bytes());
        out.extend_from_slice(self.seal_id.as_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for p in &self.precommits {
            if p.signature.is_empty()
                || p.signature.len() > MAX_SEAL_SIGNATURE_BYTES
                || matches!(p.wide_state_commitment, Some(StateCommitment::V1_256(_)))
            {
                out.truncate(start);
                return Err("SealPrecommit violates bounds or commitment tag");
            }
            let Ok(sig_len) = u16::try_from(p.signature.len()) else {
                out.truncate(start);
                return Err("SealPrecommit signature > u16::MAX");
            };
            out.extend_from_slice(p.validator.as_bytes());
            out.extend_from_slice(p.state_root.as_bytes());
            out.extend_from_slice(&sig_len.to_le_bytes());
            out.extend_from_slice(&p.signature);
            encode_ext_tail(p.reported_unix, p.wide_state_commitment, out);
        }
        Ok(())
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let count = u16::try_from(self.precommits.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.round.to_le_bytes());
        out.extend_from_slice(self.seal_id.as_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for p in self.precommits.iter().take(usize::from(count)) {
            let sig_len = u16::try_from(p.signature.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(p.validator.as_bytes());
            out.extend_from_slice(p.state_root.as_bytes());
            out.extend_from_slice(&sig_len.to_le_bytes());
            out.extend_from_slice(&p.signature[..usize::from(sig_len)]);
            encode_ext_tail(p.reported_unix, p.wide_state_commitment, out);
        }
    }

    pub fn encoded_len(&self) -> usize {
        8 + 4
            + 32
            + 2
            + self
                .precommits
                .iter()
                .map(|p| {
                    32 + 32
                        + 2
                        + p.signature.len()
                        + ext_tail_len(p.reported_unix, p.wide_state_commitment)
                })
                .sum::<usize>()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(take_u64(bytes, pos)?);
        let round = take_u32(bytes, pos)?;
        let seal_id = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        let count = take_u16(bytes, pos)? as usize;
        if count == 0 || count > crate::COMMITTEE_DECODE_BOUND {
            return None;
        }
        let mut precommits = Vec::with_capacity(count);
        for _ in 0..count {
            let validator = Address::from_bytes(take_array::<32>(bytes, pos)?);
            let state_root = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
            let signature = take_signature(bytes, pos)?;
            let (reported_unix, wide_state_commitment) = decode_ext_tail(bytes, pos)?;
            precommits.push(SealPrecommit {
                validator,
                state_root,
                signature,
                reported_unix,
                wide_state_commitment,
            });
        }
        Some(Self {
            epoch,
            round,
            seal_id,
            precommits,
        })
    }
}

/// One member's prevote inside a [`PolkaCertificate`] justifying a proposal's `valid_round`
/// across arbitrary round gaps (`C-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealPolkaVote {
    pub validator: Address,
    pub state_root: Hash32,
    pub signature: Vec<u8>,
    pub reported_unix: Option<u64>,
    pub wide_state_commitment: Option<StateCommitment>,
}

/// Compact cryptographic proof that `seal_id` gathered a `>= floor(2W/3) + 1` quorum of prevotes
/// in `round` (a Tendermint polka). Carrying or verifying a `PolkaCertificate` lets unlocked or
/// older-locked validators unlock and prevote a re-proposed seal even when `valid_round < round - 2`
/// (`C-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolkaCertificate {
    pub epoch: EpochId,
    pub round: u32,
    pub seal_id: Hash32,
    pub prevotes: Vec<SealPolkaVote>,
}

impl PolkaCertificate {
    #[must_use]
    pub fn verify(&self, chain: &ChainDomain, committee: &QuorumCommittee) -> bool {
        self.verify_cached(chain, committee, None)
    }

    #[must_use]
    pub fn verify_cached(
        &self,
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        cache: Option<&xcr_crypto::PreparedKeyCache>,
    ) -> bool {
        if committee.epoch != self.epoch
            || self.prevotes.is_empty()
            || self.prevotes.len() > committee.members().len()
        {
            return false;
        }
        let mut seen = BTreeSet::new();
        let mut weight: u128 = 0;
        for pv in &self.prevotes {
            if !seen.insert(pv.validator)
                || matches!(pv.wide_state_commitment, Some(StateCommitment::V1_256(_)))
            {
                return false;
            }
            let message = seal_vote_signing_bytes(
                chain,
                self.epoch,
                self.round,
                SealVoteKind::Prevote,
                Some(self.seal_id),
                pv.state_root,
                pv.reported_unix,
                pv.wide_state_commitment,
            );
            match verify_member_signature_bytes_cached(
                committee,
                &pv.validator,
                &message,
                &pv.signature,
                cache,
            ) {
                Some(w) => weight += u128::from(w),
                None => return false,
            }
        }
        weight >= u128::from(committee.quorum_threshold())
    }

    /// Checked encoder returning `Err` if prevote count, any signature length, or any wide
    /// commitment tag violates protocol bounds. Rolls back `out` on error.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), &'static str> {
        if self.prevotes.is_empty() || self.prevotes.len() > crate::COMMITTEE_DECODE_BOUND {
            return Err("PolkaCertificate prevote count out of bounds");
        }
        let count = u16::try_from(self.prevotes.len())
            .map_err(|_| "PolkaCertificate prevotes > u16::MAX")?;
        let start = out.len();
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.round.to_le_bytes());
        out.extend_from_slice(self.seal_id.as_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for p in &self.prevotes {
            if p.signature.is_empty()
                || p.signature.len() > MAX_SEAL_SIGNATURE_BYTES
                || matches!(p.wide_state_commitment, Some(StateCommitment::V1_256(_)))
            {
                out.truncate(start);
                return Err("SealPolkaVote violates bounds or commitment tag");
            }
            let Ok(sig_len) = u16::try_from(p.signature.len()) else {
                out.truncate(start);
                return Err("SealPolkaVote signature > u16::MAX");
            };
            out.extend_from_slice(p.validator.as_bytes());
            out.extend_from_slice(p.state_root.as_bytes());
            out.extend_from_slice(&sig_len.to_le_bytes());
            out.extend_from_slice(&p.signature);
            encode_ext_tail(p.reported_unix, p.wide_state_commitment, out);
        }
        Ok(())
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let count = u16::try_from(self.prevotes.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.round.to_le_bytes());
        out.extend_from_slice(self.seal_id.as_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for p in self.prevotes.iter().take(usize::from(count)) {
            let sig_len = u16::try_from(p.signature.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(p.validator.as_bytes());
            out.extend_from_slice(p.state_root.as_bytes());
            out.extend_from_slice(&sig_len.to_le_bytes());
            out.extend_from_slice(&p.signature[..usize::from(sig_len)]);
            encode_ext_tail(p.reported_unix, p.wide_state_commitment, out);
        }
    }

    pub fn encoded_len(&self) -> usize {
        8 + 4
            + 32
            + 2
            + self
                .prevotes
                .iter()
                .map(|p| {
                    32 + 32
                        + 2
                        + p.signature.len()
                        + ext_tail_len(p.reported_unix, p.wide_state_commitment)
                })
                .sum::<usize>()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(take_u64(bytes, pos)?);
        let round = take_u32(bytes, pos)?;
        let seal_id = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
        let count = take_u16(bytes, pos)? as usize;
        if count == 0 || count > crate::COMMITTEE_DECODE_BOUND {
            return None;
        }
        let mut prevotes = Vec::with_capacity(count);
        for _ in 0..count {
            let validator = Address::from_bytes(take_array::<32>(bytes, pos)?);
            let state_root = Hash32::from_bytes(take_array::<32>(bytes, pos)?);
            let signature = take_signature(bytes, pos)?;
            let (reported_unix, wide_state_commitment) = decode_ext_tail(bytes, pos)?;
            prevotes.push(SealPolkaVote {
                validator,
                state_root,
                signature,
                reported_unix,
                wide_state_commitment,
            });
        }
        Some(Self {
            epoch,
            round,
            seal_id,
            prevotes,
        })
    }
}

/// Two conflicting messages signed by one committee member for the same round: proof that the
/// member is faulty.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealEquivocation {
    Proposal {
        first: SealProposal,
        second: SealProposal,
    },
    Vote {
        first: SealVote,
        second: SealVote,
    },
}

impl SealEquivocation {
    /// The faulty member, if both messages verify against `committee` and really conflict.
    #[must_use]
    pub fn verify(&self, chain: &ChainDomain, committee: &QuorumCommittee) -> Option<Address> {
        match self {
            Self::Proposal { first, second } => {
                let conflicting = first.epoch == second.epoch
                    && first.round == second.round
                    && first.proposer == second.proposer
                    && (first.seal_id != second.seal_id || first.valid_round != second.valid_round);
                (conflicting
                    && first.verify_signature(chain, committee)
                    && second.verify_signature(chain, committee))
                .then_some(first.proposer)
            }
            Self::Vote { first, second } => {
                let conflicting = first.epoch == second.epoch
                    && first.round == second.round
                    && first.kind == second.kind
                    && first.validator == second.validator
                    && (first.seal_id != second.seal_id
                        || first.state_root != second.state_root
                        || first.reported_unix != second.reported_unix
                        || first.wide_state_commitment != second.wide_state_commitment);
                (conflicting
                    && first.verify(chain, committee).is_some()
                    && second.verify(chain, committee).is_some())
                .then_some(first.validator)
            }
        }
    }
}

pub(super) fn ext_matches_policy(
    reported_unix: Option<u64>,
    wide_state_commitment: Option<StateCommitment>,
    require_clock_samples: bool,
    expected_width: DigestWidth,
) -> bool {
    if reported_unix.is_some() != require_clock_samples {
        return false;
    }
    match expected_width {
        DigestWidth::Bits256 => wide_state_commitment.is_none(),
        DigestWidth::Bits384 => matches!(wide_state_commitment, Some(StateCommitment::V2_384(_))),
        DigestWidth::Bits512 => matches!(wide_state_commitment, Some(StateCommitment::V3_512(_))),
    }
}

pub(super) fn encode_ext_tail(
    reported_unix: Option<u64>,
    wide_state_commitment: Option<StateCommitment>,
    out: &mut Vec<u8>,
) {
    let mut flags = 0u8;
    if reported_unix.is_some() {
        flags |= 0x01;
    }
    if wide_state_commitment.is_some() {
        flags |= 0x02;
    }
    out.push(flags);
    if let Some(ts) = reported_unix {
        out.extend_from_slice(&ts.to_le_bytes());
    }
    if let Some(c) = wide_state_commitment {
        out.extend_from_slice(&c.to_bytes());
    }
}

pub(super) fn ext_tail_len(
    reported_unix: Option<u64>,
    wide_state_commitment: Option<StateCommitment>,
) -> usize {
    1 + if reported_unix.is_some() { 8 } else { 0 }
        + match wide_state_commitment {
            None => 0,
            Some(StateCommitment::V1_256(_)) => 33,
            Some(StateCommitment::V2_384(_)) => 49,
            Some(StateCommitment::V3_512(_)) => 65,
        }
}

pub(super) fn decode_ext_tail(
    bytes: &[u8],
    pos: &mut usize,
) -> Option<(Option<u64>, Option<StateCommitment>)> {
    let flags = take_u8(bytes, pos)?;
    if flags > 0x03 {
        return None;
    }
    let reported_unix = if (flags & 0x01) != 0 {
        Some(take_u64(bytes, pos)?)
    } else {
        None
    };
    let wide_state_commitment = if (flags & 0x02) != 0 {
        let tag = take_u8(bytes, pos)?;
        match tag {
            StateCommitment::TAG_V2_384 => {
                Some(StateCommitment::V2_384(take_array::<48>(bytes, pos)?))
            }
            StateCommitment::TAG_V3_512 => {
                Some(StateCommitment::V3_512(take_array::<64>(bytes, pos)?))
            }
            _ => return None,
        }
    } else {
        None
    };
    Some((reported_unix, wide_state_commitment))
}

pub(super) fn encode_optional_id(id: Option<&Hash32>, out: &mut Vec<u8>) {
    match id {
        Some(id) => {
            out.push(1);
            out.extend_from_slice(id.as_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; 32]);
        }
    }
}

pub(super) fn decode_optional_id(bytes: &[u8], pos: &mut usize) -> Option<Option<Hash32>> {
    let present = take_flag(bytes, pos)?;
    let raw = take_array::<32>(bytes, pos)?;
    if !present && raw != [0u8; 32] {
        return None;
    }
    Some(present.then_some(Hash32::from_bytes(raw)))
}

pub(super) fn take_flag(bytes: &[u8], pos: &mut usize) -> Option<bool> {
    match take_array::<1>(bytes, pos)?[0] {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

pub(super) fn take_signature(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = take_u16(bytes, pos)? as usize;
    if len == 0 || len > MAX_SEAL_SIGNATURE_BYTES {
        return None;
    }
    let signature = bytes.get(*pos..pos.checked_add(len)?)?.to_vec();
    *pos += len;
    Some(signature)
}

pub(super) fn take_array<const N: usize>(bytes: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    let arr = bytes.get(*pos..pos.checked_add(N)?)?.try_into().ok()?;
    *pos += N;
    Some(arr)
}

pub(super) fn take_u8(bytes: &[u8], pos: &mut usize) -> Option<u8> {
    take_array::<1>(bytes, pos).map(|a| a[0])
}

pub(super) fn take_u16(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    take_array::<2>(bytes, pos).map(u16::from_le_bytes)
}

pub(super) fn take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    take_array::<4>(bytes, pos).map(u32::from_le_bytes)
}

pub(super) fn take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    take_array::<8>(bytes, pos).map(u64::from_le_bytes)
}
