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

//! Timeouts, the actions the engine asks its host to take, and the votes a validator must
//! remember across a restart.

use super::*;
use alloc::vec::Vec;

/// Base timeouts for the three steps of a round. Each later round waits `round_delta_ms`
/// longer, so validators on a slow network eventually overlap in the same round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealTimeouts {
    pub propose_ms: u64,
    pub prevote_ms: u64,
    pub precommit_ms: u64,
    pub round_delta_ms: u64,
}

impl Default for SealTimeouts {
    fn default() -> Self {
        Self {
            propose_ms: 3_000,
            prevote_ms: 1_000,
            precommit_ms: 1_000,
            round_delta_ms: 500,
        }
    }
}

impl SealTimeouts {
    /// The timeout for `step` in `round`, capped at [`MAX_SEAL_TIMEOUT_MS`].
    pub fn for_step(&self, step: SealStep, round: u32) -> u64 {
        let base = match step {
            SealStep::Propose => self.propose_ms,
            SealStep::Prevote => self.prevote_ms,
            SealStep::Precommit | SealStep::Decided => self.precommit_ms,
        };
        base.saturating_add(self.round_delta_ms.saturating_mul(u64::from(round)))
            .clamp(1, MAX_SEAL_TIMEOUT_MS)
    }
}

/// What the host must do after feeding the engine an event.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealAction {
    /// This validator is the round's proposer. With `seal_id: None` the host builds a new seal
    /// candidate; with `Some` it re-proposes that seal, which it has already validated. Either
    /// way it signs a [`SealProposal`] with these fields, gossips it and feeds it back through
    /// [`SealEngine::on_proposal`].
    Propose {
        round: u32,
        valid_round: Option<u32>,
        seal_id: Option<Hash32>,
    },
    /// Sign this vote, persist [`SealEngine::safety_state`], gossip the vote and feed it back
    /// through [`SealEngine::on_vote`].
    Vote {
        round: u32,
        kind: SealVoteKind,
        seal_id: Option<Hash32>,
    },
    /// Call [`SealEngine::on_timeout`] with this round and step after `after_ms`.
    ScheduleTimeout {
        round: u32,
        step: SealStep,
        after_ms: u64,
    },
    /// The committee decided this seal. The engine takes no further part in the epoch.
    Decided(SealCertificate),
    /// A committee member signed conflicting messages.
    Equivocation(SealEquivocation),
}

/// The part of a validator's state that must survive a restart: what it is locked on, the latest
/// polka-certified valid seal it may re-propose (`CONS-05`), every vote it has signed in this
/// epoch, any optional V3 vote metadata (`reported_unix`, `wide_state_commitment`), and every
/// signed proposal `(round -> (valid_round, seal_id))` (`HIGH-01`) so a restarted proposer or
/// validator re-emits the exact same payload and never self-equivocates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealSafetyState {
    pub epoch: EpochId,
    pub locked: Option<(u32, Hash32)>,
    pub valid: Option<(u32, Hash32)>,
    pub signed: BTreeMap<(u32, SealVoteKind), Option<Hash32>>,
    pub signed_metadata: BTreeMap<(u32, SealVoteKind), (Option<u64>, Option<StateCommitment>)>,
    /// Proposals this validator has already signed in `epoch` (`round -> (valid_round, seal_id)`),
    /// preventing proposal equivocation if the proposer crashes before prevoting (`HIGH-01`).
    pub proposed: BTreeMap<u32, (Option<u32>, Hash32)>,
}

const SAFETY_V2_FLAG_BIT: u8 = 0x80;
const SAFETY_V3_FLAG_BIT: u8 = 0x40;
const SAFETY_V4_FLAG_BIT: u8 = 0x20;

impl SealSafetyState {
    /// Returns the persisted `(valid_round, seal_id)` this validator already proposed in `round`,
    /// if any (`HIGH-01`).
    pub fn signed_proposal(&self, round: u32) -> Option<(Option<u32>, Hash32)> {
        self.proposed.get(&round).copied()
    }

    /// Atomically records this validator's signed proposal for `round` before gossiping (`HIGH-01`).
    /// Returns `false` if a conflicting `(valid_round, seal_id)` was already recorded for `round`.
    pub fn record_own_proposal(
        &mut self,
        round: u32,
        valid_round: Option<u32>,
        seal_id: Hash32,
    ) -> bool {
        if let Some(&existing) = self.proposed.get(&round)
            && existing != (valid_round, seal_id)
        {
            return false;
        }
        self.proposed.insert(round, (valid_round, seal_id));
        true
    }

    /// Returns the persisted `(reported_unix, wide_state_commitment)` metadata for a vote signed
    /// in `(round, kind)`, or `Some((None, None))` if `(round, kind)` was signed without V3
    /// extensions, or `None` if no vote was signed for `(round, kind)`.
    pub fn signed_vote_metadata(
        &self,
        round: u32,
        kind: SealVoteKind,
    ) -> Option<(Option<u64>, Option<StateCommitment>)> {
        if let Some(&meta) = self.signed_metadata.get(&(round, kind)) {
            return Some(meta);
        }
        self.signed
            .contains_key(&(round, kind))
            .then_some((None, None))
    }

    /// Records the `(reported_unix, wide_state_commitment)` metadata for a vote signed in
    /// `(round, kind)`. Preserves the first recorded metadata for a `(round, kind)` slot so a
    /// restarted validator can never overwrite its signed timestamp or wide commitment.
    pub fn record_signed_vote_metadata(
        &mut self,
        round: u32,
        kind: SealVoteKind,
        reported_unix: Option<u64>,
        wide_state_commitment: Option<StateCommitment>,
    ) {
        if matches!(wide_state_commitment, Some(StateCommitment::V1_256(_))) {
            return;
        }
        if reported_unix.is_some() || wide_state_commitment.is_some() {
            self.signed_metadata
                .entry((round, kind))
                .or_insert((reported_unix, wide_state_commitment));
        }
    }

    /// Atomically records this validator's vote and optional V3 metadata for `(round, kind)` before
    /// signing or gossiping. Returns `false` if a conflicting `seal_id` was already recorded for
    /// `(round, kind)`; preserves the first recorded metadata on idempotent calls.
    pub fn record_own_vote(
        &mut self,
        round: u32,
        kind: SealVoteKind,
        seal_id: Option<Hash32>,
        reported_unix: Option<u64>,
        wide_state_commitment: Option<StateCommitment>,
    ) -> bool {
        if let Some(&existing) = self.signed.get(&(round, kind))
            && existing != seal_id
        {
            return false;
        }
        self.signed.insert((round, kind), seal_id);
        self.record_signed_vote_metadata(round, kind, reported_unix, wide_state_commitment);
        true
    }

    /// V4 wire layout (`0xE0` bits on the lock flag byte):
    /// V3 body followed by `proposed_count (4) ‖ proposals`, each
    /// `round (4) ‖ has_valid_round (1) ‖ valid_round (4) ‖ seal_id (32)`.
    /// [`Self::decode`] also accepts legacy V1 (`0`/`1`), V2 (`0x80`/`0x81`), and V3 (`0xC0`/`0xC1`)
    /// `seal_votes.bin` bytes cleanly.
    pub fn encode(&self) -> Vec<u8> {
        let skip = self.signed.len().saturating_sub(MAX_SAFETY_STATE_VOTES);
        let kept = self.signed.len() - skip;
        let prop_skip = self.proposed.len().saturating_sub(MAX_SAFETY_STATE_VOTES);
        let prop_kept = self.proposed.len() - prop_skip;
        let mut out =
            Vec::with_capacity(90 + kept.saturating_mul(39) + prop_kept.saturating_mul(41));
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        let zero = Hash32::from_bytes([0u8; 32]);
        let (flag, round, id) = match &self.locked {
            Some((round, id)) => (1u8, *round, id),
            None => (0u8, 0, &zero),
        };
        out.push(SAFETY_V2_FLAG_BIT | SAFETY_V3_FLAG_BIT | SAFETY_V4_FLAG_BIT | flag);
        out.extend_from_slice(&round.to_le_bytes());
        out.extend_from_slice(id.as_bytes());
        let (v_flag, v_round, v_id) = match &self.valid {
            Some((round, id)) => (1u8, *round, id),
            None => (0u8, 0, &zero),
        };
        out.push(v_flag);
        out.extend_from_slice(&v_round.to_le_bytes());
        out.extend_from_slice(v_id.as_bytes());
        out.extend_from_slice(&u32::try_from(kept).unwrap_or(u32::MAX).to_le_bytes());
        for (&(round, kind), id) in self.signed.iter().skip(skip) {
            out.extend_from_slice(&round.to_le_bytes());
            out.push(kind as u8);
            encode_optional_id(id.as_ref(), &mut out);
            let (reported_unix, wide_state_commitment) = self
                .signed_metadata
                .get(&(round, kind))
                .copied()
                .unwrap_or((None, None));
            encode_ext_tail(reported_unix, wide_state_commitment, &mut out);
        }
        out.extend_from_slice(&u32::try_from(prop_kept).unwrap_or(u32::MAX).to_le_bytes());
        for (&round, &(valid_round, seal_id)) in self.proposed.iter().skip(prop_skip) {
            out.extend_from_slice(&round.to_le_bytes());
            out.push(u8::from(valid_round.is_some()));
            out.extend_from_slice(&valid_round.unwrap_or(0).to_le_bytes());
            out.extend_from_slice(seal_id.as_bytes());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let epoch = EpochId(take_u64(bytes, &mut pos)?);
        let raw_lock_byte = take_array::<1>(bytes, &mut pos)?[0];
        let (is_v2, is_v3, is_v4, is_locked) = match raw_lock_byte {
            0 => (false, false, false, false),
            1 => (false, false, false, true),
            b if b == SAFETY_V2_FLAG_BIT => (true, false, false, false),
            b if b == (SAFETY_V2_FLAG_BIT | 1) => (true, false, false, true),
            b if b == (SAFETY_V2_FLAG_BIT | SAFETY_V3_FLAG_BIT) => (true, true, false, false),
            b if b == (SAFETY_V2_FLAG_BIT | SAFETY_V3_FLAG_BIT | 1) => (true, true, false, true),
            b if b == (SAFETY_V2_FLAG_BIT | SAFETY_V3_FLAG_BIT | SAFETY_V4_FLAG_BIT) => {
                (true, true, true, false)
            }
            b if b == (SAFETY_V2_FLAG_BIT | SAFETY_V3_FLAG_BIT | SAFETY_V4_FLAG_BIT | 1) => {
                (true, true, true, true)
            }
            _ => return None,
        };
        let locked_round = take_u32(bytes, &mut pos)?;
        let locked_id = Hash32::from_bytes(take_array::<32>(bytes, &mut pos)?);
        let locked = is_locked.then_some((locked_round, locked_id));
        let valid = if is_v2 {
            let is_valid = take_flag(bytes, &mut pos)?;
            let valid_round = take_u32(bytes, &mut pos)?;
            let valid_id = Hash32::from_bytes(take_array::<32>(bytes, &mut pos)?);
            is_valid.then_some((valid_round, valid_id))
        } else {
            locked
        };
        let count = take_u32(bytes, &mut pos)? as usize;
        if count > MAX_SAFETY_STATE_VOTES {
            return None;
        }
        let mut signed = BTreeMap::new();
        let mut signed_metadata = BTreeMap::new();
        for _ in 0..count {
            let round = take_u32(bytes, &mut pos)?;
            let kind = SealVoteKind::from_u8(take_array::<1>(bytes, &mut pos)?[0])?;
            let id = decode_optional_id(bytes, &mut pos)?;
            if signed.insert((round, kind), id).is_some() {
                return None;
            }
            if is_v3 {
                let (reported_unix, wide_state_commitment) = decode_ext_tail(bytes, &mut pos)?;
                if reported_unix.is_some() || wide_state_commitment.is_some() {
                    signed_metadata.insert((round, kind), (reported_unix, wide_state_commitment));
                }
            }
        }
        let mut proposed = BTreeMap::new();
        if is_v4 {
            let prop_count = take_u32(bytes, &mut pos)? as usize;
            if prop_count > MAX_SAFETY_STATE_VOTES {
                return None;
            }
            for _ in 0..prop_count {
                let round = take_u32(bytes, &mut pos)?;
                let has_vr = take_flag(bytes, &mut pos)?;
                let raw_vr = take_u32(bytes, &mut pos)?;
                if !has_vr && raw_vr != 0 {
                    return None;
                }
                let seal_id = Hash32::from_bytes(take_array::<32>(bytes, &mut pos)?);
                if proposed
                    .insert(round, (has_vr.then_some(raw_vr), seal_id))
                    .is_some()
                {
                    return None;
                }
            }
        }
        if pos != bytes.len() {
            return None;
        }
        Some(Self {
            epoch,
            locked,
            valid,
            signed,
            signed_metadata,
            proposed,
        })
    }
}
