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

//! Pure, zero-I/O, `#![no_std]` owner-authenticated reward routing policy (`XCRPOL01` /
//! `XCR_REWARD_POLICY_V1`) and `pay_to.pub` target codecs.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: `pay_to.pub` byte layouts, `XCRPOL01` binary framing,
//!   `XCR_REWARD_POLICY_V1` text framing, `"XCR.NODE.REWARD_POLICY.V1"` signing digests, and
//!   deterministic smooth weighted round-robin target selection are shared across nodes, wallets,
//!   and consoles. Changing them breaks backwards compatibility with persisted operator policies.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::hex::{hex_decode, hex_encode};
use xcr_crypto::{Keypair, MAX_AGILE_SIG_BYTES, PublicKey, SignatureScheme, domain_hash};
use xcr_primitives::{EpochId, Hash32};

/// Filename of the plain reward destination file (`33`-byte `PublicKey` or UTF-8 `@handle.xcr`).
pub const PAY_TO_FILE: &str = "pay_to.pub";
/// Filename of the owner-signed reward routing policy file (`XCRPOL01`).
pub const PAY_TO_POLICY_FILE: &str = "pay_to.policy";
/// 8-byte binary header magic of `pay_to.policy`.
pub const REWARD_POLICY_MAGIC: [u8; 8] = *b"XCRPOL01";
/// Canonical text format header for [`SignedRewardPolicy::to_text`] / [`SignedRewardPolicy::from_text`].
pub const REWARD_POLICY_TEXT_FORMAT: &str = "XCR_REWARD_POLICY_V1";
/// Domain-separation tag authenticating [`SignedRewardPolicy`] signatures.
pub const REWARD_POLICY_DOMAIN: &str = "XCR.NODE.REWARD_POLICY.V1";
/// Maximum weighted payout targets permitted in one [`SignedRewardPolicy`].
pub const MAX_REWARD_POLICY_TARGETS: usize = 32;
/// Maximum serialized signature byte length accepted in [`SignedRewardPolicy`]
/// (`MAX_AGILE_SIG_BYTES = 36,864`, accommodating `SLH-DSA-256s` `29,857 B` signatures).
pub const MAX_REWARD_POLICY_SIG_BYTES: usize = MAX_AGILE_SIG_BYTES;
/// Total-weight threshold for smooth weighted round-robin scheduling in [`SignedRewardPolicy`].
pub const MAX_SMOOTH_SCHEDULE_TOTAL_WEIGHT: u64 = 1_024;
/// Maximum byte length accepted by [`SignedRewardPolicy::from_text`] (`128 KiB`, accommodating
/// `32` targets plus hex-encoded `MAX_AGILE_SIG_BYTES`).
pub const MAX_REWARD_POLICY_TEXT_BYTES: usize = 128 * 1024;
/// Maximum non-empty lines accepted by [`SignedRewardPolicy::from_text`].
const MAX_REWARD_POLICY_TEXT_LINES: usize = 64;

/// Error returned by pure [`SignedRewardPolicy`] signing, serialization, or parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RewardPolicyError {
    /// Caller supplied an out-of-range or invalid input.
    InvalidInput(&'static str),
    /// Encoded bytes or text failed magic, bounds, structural, or cryptographic verification.
    InvalidData(&'static str),
}

impl RewardPolicyError {
    /// Short human-readable diagnostic message.
    #[inline]
    pub const fn message(self) -> &'static str {
        match self {
            Self::InvalidInput(msg) | Self::InvalidData(msg) => msg,
        }
    }
}

impl fmt::Display for RewardPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for RewardPolicyError {}

/// Encodes a [`PublicKey`] as 33 bytes (`scheme[1] || merkle_root[32]`) for `pay_to.pub` and
/// `XCRPOL01`.
#[must_use]
pub fn pay_to_bytes(pk: &PublicKey) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = pk.scheme as u8;
    out[1..].copy_from_slice(pk.merkle_root.as_bytes());
    out
}

/// Decodes a 33-byte [`PublicKey`] from `pay_to.pub` or `XCRPOL01`.
#[must_use]
pub fn pay_to_pubkey(bytes: &[u8]) -> Option<PublicKey> {
    if bytes.len() != 33 {
        return None;
    }
    let scheme = SignatureScheme::from_u8(bytes[0])?;
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes[1..]);
    Some(PublicKey {
        scheme,
        merkle_root: Hash32(root),
    })
}

/// Encodes a human-readable `@handle.xcr` string in canonical UTF-8 form for `pay_to.pub`.
#[must_use]
pub fn pay_to_handle_bytes(raw_handle: &str) -> Option<Vec<u8>> {
    let norm = crate::handles::normalize_xcr_handle(raw_handle)?;
    Some(format!("@{norm}.xcr").into_bytes())
}

/// Destination named by `pay_to.pub` or an entry in [`SignedRewardPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RewardTarget {
    /// Direct 33-byte account public key (follows rotated active spend key in the ledger).
    Pubkey(PublicKey),
    /// Canonical lowercase normalized handle (`"alice"` for `@alice.xcr`).
    Handle(String),
}

impl RewardTarget {
    /// Builds a [`RewardTarget::Handle`] after normalizing `raw_handle`.
    #[must_use]
    pub fn from_handle(raw_handle: &str) -> Option<Self> {
        crate::handles::normalize_xcr_handle(raw_handle).map(Self::Handle)
    }

    /// Returns a canonicalized clone of this target, or `None` if an embedded handle is invalid.
    #[must_use]
    pub fn normalized(&self) -> Option<Self> {
        match self {
            Self::Pubkey(pk) => Some(Self::Pubkey(*pk)),
            Self::Handle(raw) => Self::from_handle(raw),
        }
    }

    /// Returns `true` if a handle target is already in canonical normalized form.
    #[must_use]
    pub fn is_canonical(&self) -> bool {
        match self {
            Self::Pubkey(_) => true,
            Self::Handle(h) => {
                crate::handles::normalize_xcr_handle(h).as_deref() == Some(h.as_str())
            }
        }
    }
}

/// Parses `pay_to.pub` bytes as either a 33-byte [`PublicKey`] or a UTF-8 `@handle.xcr` target.
#[must_use]
pub fn pay_to_target(bytes: &[u8]) -> Option<RewardTarget> {
    if let Some(pk) = pay_to_pubkey(bytes) {
        return Some(RewardTarget::Pubkey(pk));
    }
    let text = core::str::from_utf8(bytes).ok()?;
    RewardTarget::from_handle(text)
}

/// Weighted payout entry inside a [`SignedRewardPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewardTargetSpec {
    pub target: RewardTarget,
    pub weight: u16,
}

impl RewardTargetSpec {
    /// Creates a weighted direct-key reward destination (`weight >= 1`).
    #[must_use]
    pub fn pubkey(pk: PublicKey, weight: u16) -> Option<Self> {
        (weight >= 1).then_some(Self {
            target: RewardTarget::Pubkey(pk),
            weight,
        })
    }

    /// Creates a weighted `@handle.xcr` reward destination (`weight >= 1`), normalizing the handle.
    #[must_use]
    pub fn handle(raw_handle: &str, weight: u16) -> Option<Self> {
        if weight == 0 {
            return None;
        }
        Some(Self {
            target: RewardTarget::from_handle(raw_handle)?,
            weight,
        })
    }

    /// Returns a normalized clone of this spec (`weight >= 1` and canonical handle).
    #[must_use]
    pub fn normalized(&self) -> Option<Self> {
        if self.weight == 0 {
            return None;
        }
        Some(Self {
            target: self.target.normalized()?,
            weight: self.weight,
        })
    }
}

/// Computes the domain-separated signing digest (`"XCR.NODE.REWARD_POLICY.V1"`) for a reward
/// policy.
#[must_use]
pub fn reward_policy_digest(
    owner_pubkey: &PublicKey,
    revision: u64,
    targets: &[RewardTargetSpec],
) -> Hash32 {
    let mut canonical =
        Vec::with_capacity(64usize.saturating_add(targets.len().saturating_mul(40)));
    canonical.extend_from_slice(&pay_to_bytes(owner_pubkey));
    canonical.extend_from_slice(&revision.to_le_bytes());
    let target_count = u32::try_from(targets.len()).unwrap_or(u32::MAX);
    canonical.extend_from_slice(&target_count.to_le_bytes());
    for spec in targets.iter().take(target_count as usize) {
        canonical.extend_from_slice(&spec.weight.to_le_bytes());
        match &spec.target {
            RewardTarget::Pubkey(pk) => {
                canonical.push(1u8);
                canonical.extend_from_slice(&pay_to_bytes(pk));
            }
            RewardTarget::Handle(norm) => {
                canonical.push(2u8);
                let h_len = u16::try_from(norm.len()).unwrap_or(u16::MAX);
                canonical.extend_from_slice(&h_len.to_le_bytes());
                canonical.extend_from_slice(&norm.as_bytes()[..usize::from(h_len)]);
            }
        }
    }
    domain_hash(REWARD_POLICY_DOMAIN, &[&canonical])
}

/// Owner-authenticated reward routing policy persisted in `pay_to.policy` (`XCRPOL01`) or
/// exchanged as `XCR_REWARD_POLICY_V1` text.
///
/// # Examples
///
/// ```
/// use xcr_contracts::keys::account_keypair;
/// use xcr_contracts::reward_policy::{RewardTargetSpec, SignedRewardPolicy};
/// use xcr_primitives::EpochId;
///
/// let owner_seed = [0x11; 32];
/// let target_pk = account_keypair(&[0x22; 32]).public_key();
/// let policy = SignedRewardPolicy::sign(
///     &owner_seed,
///     1,
///     vec![RewardTargetSpec::pubkey(target_pk, 1).unwrap()],
/// )
/// .unwrap();
/// assert!(policy.verify());
/// let decoded = SignedRewardPolicy::from_bytes(&policy.to_bytes()).unwrap();
/// assert_eq!(decoded, policy);
/// assert!(decoded.select_target(EpochId(0)).is_some());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRewardPolicy {
    pub owner_pubkey: PublicKey,
    pub revision: u64,
    pub targets: Vec<RewardTargetSpec>,
    pub signature_bytes: Vec<u8>,
}

impl SignedRewardPolicy {
    /// Signs a reward policy with the hybrid account keypair derived from `account_seed`.
    pub fn sign(
        account_seed: &[u8; 32],
        revision: u64,
        targets: Vec<RewardTargetSpec>,
    ) -> Result<Self, RewardPolicyError> {
        let mut kp = crate::keys::account_keypair(account_seed);
        Self::sign_with_keypair(&mut kp, revision, targets)
    }

    /// Signs a reward policy using `kp`, normalizing any handle targets and rejecting empty or
    /// zero-weight target lists.
    pub fn sign_with_keypair(
        kp: &mut Keypair,
        revision: u64,
        targets: Vec<RewardTargetSpec>,
    ) -> Result<Self, RewardPolicyError> {
        if targets.is_empty() || targets.len() > MAX_REWARD_POLICY_TARGETS {
            return Err(RewardPolicyError::InvalidInput(
                "reward policy must contain 1..=32 targets",
            ));
        }
        let mut normalized_targets = Vec::with_capacity(targets.len());
        for spec in &targets {
            let Some(clean) = spec.normalized() else {
                return Err(RewardPolicyError::InvalidInput(
                    "reward policy target has zero weight or invalid @handle.xcr",
                ));
            };
            normalized_targets.push(clean);
        }
        let owner_pubkey = kp.public_key();
        let digest = reward_policy_digest(&owner_pubkey, revision, &normalized_targets);
        let signature_bytes = crate::keys::sign_self_contained(kp, digest.as_bytes());
        Ok(Self {
            owner_pubkey,
            revision,
            targets: normalized_targets,
            signature_bytes,
        })
    }

    /// Verifies target invariants and the self-contained post-quantum/hybrid owner signature.
    #[must_use]
    pub fn verify(&self) -> bool {
        if self.targets.is_empty()
            || self.targets.len() > MAX_REWARD_POLICY_TARGETS
            || self.signature_bytes.is_empty()
            || self.signature_bytes.len() > MAX_REWARD_POLICY_SIG_BYTES
        {
            return false;
        }
        if self
            .targets
            .iter()
            .any(|t| t.weight == 0 || !t.target.is_canonical())
        {
            return false;
        }
        let digest = reward_policy_digest(&self.owner_pubkey, self.revision, &self.targets);
        let owner_addr = self.owner_pubkey.to_address();
        crate::handles::verify_handle_sig(
            &self.owner_pubkey,
            &owner_addr,
            &digest,
            &self.signature_bytes,
        )
    }

    /// Deterministically selects the active [`RewardTargetSpec`] for `epoch` using GCD-reduced
    /// smooth weighted round-robin scheduling.
    #[must_use]
    pub fn select_target(&self, epoch: EpochId) -> Option<&RewardTargetSpec> {
        if self.targets.is_empty() || self.targets.iter().any(|t| t.weight == 0) {
            return None;
        }
        if self.targets.len() == 1 {
            return self.targets.first();
        }
        let mut g = u64::from(self.targets[0].weight);
        for spec in &self.targets[1..] {
            g = gcd_u64(g, u64::from(spec.weight));
        }
        let g = g.max(1);
        let reduced: Vec<u64> = self
            .targets
            .iter()
            .map(|t| (u64::from(t.weight) / g).max(1))
            .collect();
        let total: u64 = reduced.iter().copied().try_fold(0u64, u64::checked_add)?;
        if total == 0 {
            return self.targets.first();
        }
        let slot = epoch.0 % total;
        if total <= MAX_SMOOTH_SCHEDULE_TOTAL_WEIGHT {
            let n = reduced.len();
            let mut current = vec![0i64; n];
            let total_i64 = i64::try_from(total).ok()?;
            let mut chosen = 0usize;
            for _ in 0..=slot {
                let mut best_idx = 0usize;
                for i in 0..n {
                    let step = i64::try_from(reduced[i]).ok()?;
                    current[i] = current[i].saturating_add(step);
                    if current[i] > current[best_idx] {
                        best_idx = i;
                    }
                }
                current[best_idx] = current[best_idx].saturating_sub(total_i64);
                chosen = best_idx;
            }
            return self.targets.get(chosen);
        }
        let mut acc = 0u64;
        for (idx, &w) in reduced.iter().enumerate() {
            acc = acc.saturating_add(w);
            if slot < acc {
                return self.targets.get(idx);
            }
        }
        self.targets.last()
    }

    /// Serializes this policy into its versioned `XCRPOL01` binary envelope.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            64usize
                .saturating_add(self.targets.len().saturating_mul(36))
                .saturating_add(self.signature_bytes.len()),
        );
        out.extend_from_slice(&REWARD_POLICY_MAGIC);
        out.extend_from_slice(&pay_to_bytes(&self.owner_pubkey));
        out.extend_from_slice(&self.revision.to_le_bytes());
        let count = u16::try_from(self.targets.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&count.to_le_bytes());
        for spec in self.targets.iter().take(usize::from(count)) {
            out.extend_from_slice(&spec.weight.to_le_bytes());
            match &spec.target {
                RewardTarget::Pubkey(pk) => {
                    out.push(1u8);
                    out.extend_from_slice(&pay_to_bytes(pk));
                }
                RewardTarget::Handle(norm) => {
                    out.push(2u8);
                    let h_len = u8::try_from(norm.len()).unwrap_or(u8::MAX);
                    out.push(h_len);
                    out.extend_from_slice(&norm.as_bytes()[..usize::from(h_len)]);
                }
            }
        }
        let sig_len = u32::try_from(self.signature_bytes.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&sig_len.to_le_bytes());
        out.extend_from_slice(&self.signature_bytes[..sig_len as usize]);
        out
    }

    /// Decodes and cryptographically verifies an `XCRPOL01` binary policy envelope.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, RewardPolicyError> {
        let bad = RewardPolicyError::InvalidData;
        if raw.len() < 8 + 33 + 8 + 2 + 4 || raw.get(..8) != Some(&REWARD_POLICY_MAGIC[..]) {
            return Err(bad("invalid pay_to.policy header"));
        }
        let mut pos = 8usize;
        let owner_end = pos.checked_add(33).ok_or(bad("policy offset overflow"))?;
        let owner_pubkey = raw
            .get(pos..owner_end)
            .and_then(pay_to_pubkey)
            .ok_or(bad("invalid policy owner key"))?;
        pos = owner_end;
        let rev_end = pos.checked_add(8).ok_or(bad("policy offset overflow"))?;
        let revision = u64::from_le_bytes(
            raw.get(pos..rev_end)
                .ok_or(bad("truncated policy revision"))?
                .try_into()
                .map_err(|_| bad("truncated policy revision"))?,
        );
        pos = rev_end;
        let count_end = pos.checked_add(2).ok_or(bad("policy offset overflow"))?;
        let count = u16::from_le_bytes(
            raw.get(pos..count_end)
                .ok_or(bad("truncated policy target count"))?
                .try_into()
                .map_err(|_| bad("truncated policy target count"))?,
        ) as usize;
        pos = count_end;
        if count == 0 || count > MAX_REWARD_POLICY_TARGETS {
            return Err(bad("invalid policy target count"));
        }
        let mut targets = Vec::with_capacity(count);
        for _ in 0..count {
            let hdr_end = pos
                .checked_add(3)
                .ok_or(bad("policy target offset overflow"))?;
            let hdr = raw
                .get(pos..hdr_end)
                .ok_or(bad("truncated policy target"))?;
            let weight = u16::from_le_bytes([hdr[0], hdr[1]]);
            if weight == 0 {
                return Err(bad("policy target weight cannot be zero"));
            }
            let kind = hdr[2];
            pos = hdr_end;
            let target = match kind {
                1 => {
                    let end = pos
                        .checked_add(33)
                        .ok_or(bad("policy pubkey offset overflow"))?;
                    let pk = raw
                        .get(pos..end)
                        .ok_or(bad("truncated policy pubkey target"))
                        .and_then(|s| {
                            pay_to_pubkey(s).ok_or(bad("invalid policy target pubkey"))
                        })?;
                    pos = end;
                    RewardTarget::Pubkey(pk)
                }
                2 => {
                    let h_len =
                        *raw.get(pos).ok_or(bad("truncated policy handle length"))? as usize;
                    pos = pos
                        .checked_add(1)
                        .ok_or(bad("policy handle offset overflow"))?;
                    let end = pos
                        .checked_add(h_len)
                        .ok_or(bad("policy handle offset overflow"))?;
                    let handle_slice = raw
                        .get(pos..end)
                        .ok_or(bad("truncated policy handle bytes"))?;
                    let text = core::str::from_utf8(handle_slice)
                        .map_err(|_| bad("non-utf8 policy handle"))?;
                    pos = end;
                    if crate::handles::normalize_xcr_handle(text).as_deref() != Some(text) {
                        return Err(bad("non-canonical policy handle"));
                    }
                    RewardTarget::Handle(text.to_owned())
                }
                _ => return Err(bad("unknown policy target variant")),
            };
            targets.push(RewardTargetSpec { target, weight });
        }
        let sig_len_end = pos
            .checked_add(4)
            .ok_or(bad("policy signature length offset overflow"))?;
        let sig_len = u32::from_le_bytes(
            raw.get(pos..sig_len_end)
                .ok_or(bad("truncated policy signature length"))?
                .try_into()
                .map_err(|_| bad("truncated policy signature length"))?,
        ) as usize;
        pos = sig_len_end;
        let sig_end = pos
            .checked_add(sig_len)
            .ok_or(bad("policy signature end overflow"))?;
        if sig_len == 0 || sig_len > MAX_REWARD_POLICY_SIG_BYTES || sig_end != raw.len() {
            return Err(bad("invalid policy signature length"));
        }
        let sig_slice = raw
            .get(pos..sig_end)
            .ok_or(bad("invalid policy signature length"))?;
        let policy = Self {
            owner_pubkey,
            revision,
            targets,
            signature_bytes: sig_slice.to_vec(),
        };
        if !policy.verify() {
            return Err(bad("pay_to.policy signature verification failed"));
        }
        Ok(policy)
    }

    /// Serializes this policy into its canonical key-value text format (`XCR_REWARD_POLICY_V1`).
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = String::with_capacity(
            256usize
                .saturating_add(self.targets.len().saturating_mul(80))
                .saturating_add(self.signature_bytes.len().saturating_mul(2)),
        );
        out.push_str(&format!("format={REWARD_POLICY_TEXT_FORMAT}\n"));
        out.push_str(&format!(
            "owner_pubkey={}\n",
            hex_encode(&pay_to_bytes(&self.owner_pubkey))
        ));
        out.push_str(&format!("revision={}\n", self.revision));
        for spec in &self.targets {
            match &spec.target {
                RewardTarget::Pubkey(pk) => {
                    out.push_str(&format!(
                        "target={}:pubkey:{}\n",
                        spec.weight,
                        hex_encode(&pay_to_bytes(pk))
                    ));
                }
                RewardTarget::Handle(norm) => {
                    out.push_str(&format!("target={}:handle:{norm}\n", spec.weight));
                }
            }
        }
        out.push_str(&format!(
            "signature={}\n",
            hex_encode(&self.signature_bytes)
        ));
        out
    }

    /// Parses and cryptographically verifies a canonical `XCR_REWARD_POLICY_V1` text document.
    pub fn from_text(text: &str) -> Result<Self, RewardPolicyError> {
        let bad = RewardPolicyError::InvalidData;
        if text.len() > MAX_REWARD_POLICY_TEXT_BYTES {
            return Err(bad("reward policy text exceeds maximum size"));
        }
        let mut seen_scalars = BTreeSet::new();
        let mut format_ok = false;
        let mut owner_pubkey = None;
        let mut revision = None;
        let mut targets = Vec::new();
        let mut signature_bytes = None;
        let mut line_count = 0usize;

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            line_count = line_count
                .checked_add(1)
                .ok_or(bad("reward policy line count overflow"))?;
            if line_count > MAX_REWARD_POLICY_TEXT_LINES {
                return Err(bad("reward policy text exceeds maximum line count"));
            }
            let (key, val) = line
                .split_once('=')
                .ok_or(bad("malformed reward policy line"))?;
            let (key, val) = (key.trim(), val.trim());
            if key == "target" {
                if targets.len() >= MAX_REWARD_POLICY_TARGETS {
                    return Err(bad("reward policy exceeds maximum targets"));
                }
                let (weight_raw, rest) = val
                    .split_once(':')
                    .ok_or(bad("malformed reward policy target"))?;
                let (kind, payload) = rest
                    .split_once(':')
                    .ok_or(bad("malformed reward policy target kind"))?;
                let weight = weight_raw
                    .parse::<u16>()
                    .map_err(|_| bad("invalid reward policy target weight"))?;
                if weight == 0 {
                    return Err(bad("policy target weight cannot be zero"));
                }
                let target = match kind {
                    "pubkey" => {
                        if payload.len() != 66 {
                            return Err(bad("invalid reward policy target pubkey length"));
                        }
                        let pk_bytes = hex_decode(payload)
                            .ok_or(bad("invalid hex in reward policy target pubkey"))?;
                        let pk = pay_to_pubkey(&pk_bytes)
                            .ok_or(bad("invalid reward policy target pubkey"))?;
                        RewardTarget::Pubkey(pk)
                    }
                    "handle" => {
                        if crate::handles::normalize_xcr_handle(payload).as_deref() != Some(payload)
                        {
                            return Err(bad("non-canonical policy handle"));
                        }
                        RewardTarget::Handle(payload.to_owned())
                    }
                    _ => return Err(bad("unknown policy target variant")),
                };
                targets.push(RewardTargetSpec { target, weight });
                continue;
            }

            if !seen_scalars.insert(key) {
                return Err(bad("duplicate reward policy field"));
            }
            match key {
                "format" => format_ok = val == REWARD_POLICY_TEXT_FORMAT,
                "owner_pubkey" => {
                    if val.len() != 66 {
                        return Err(bad("invalid reward policy owner_pubkey length"));
                    }
                    let pk_bytes =
                        hex_decode(val).ok_or(bad("invalid hex in reward policy owner_pubkey"))?;
                    owner_pubkey =
                        Some(pay_to_pubkey(&pk_bytes).ok_or(bad("invalid policy owner key"))?);
                }
                "revision" => {
                    revision = Some(
                        val.parse::<u64>()
                            .map_err(|_| bad("invalid reward policy revision"))?,
                    );
                }
                "signature" => {
                    if val.is_empty()
                        || val.len() > MAX_REWARD_POLICY_SIG_BYTES * 2
                        || !val.len().is_multiple_of(2)
                    {
                        return Err(bad("invalid policy signature length"));
                    }
                    let sig =
                        hex_decode(val).ok_or(bad("invalid hex in reward policy signature"))?;
                    signature_bytes = Some(sig);
                }
                _ => return Err(bad("unknown reward policy field")),
            }
        }

        if !format_ok {
            return Err(bad("invalid reward policy format header"));
        }
        let policy = Self {
            owner_pubkey: owner_pubkey.ok_or(bad("missing reward policy owner_pubkey"))?,
            revision: revision.ok_or(bad("missing reward policy revision"))?,
            targets,
            signature_bytes: signature_bytes.ok_or(bad("missing reward policy signature"))?,
        };
        if !policy.verify() {
            return Err(bad("pay_to.policy signature verification failed"));
        }
        Ok(policy)
    }
}

const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pay_to_pubkey_and_handle_roundtrip_and_reject_malformed_inputs() {
        let pk = crate::keys::account_keypair(&[0x41; 32]).public_key();
        let bytes = pay_to_bytes(&pk);
        assert_eq!(bytes.len(), 33);
        assert_eq!(pay_to_pubkey(&bytes), Some(pk));
        assert_eq!(pay_to_target(&bytes), Some(RewardTarget::Pubkey(pk)));

        assert_eq!(pay_to_pubkey(&[]), None);
        assert_eq!(pay_to_pubkey(&[0u8; 32]), None);
        assert_eq!(pay_to_pubkey(&[0u8; 33]), None);
        assert_eq!(pay_to_pubkey(&[0xff; 33]), None);

        let handle_bytes = pay_to_handle_bytes("@Alice.XCR").expect("valid handle");
        assert_eq!(handle_bytes, b"@alice.xcr");
        assert_eq!(pay_to_pubkey(&handle_bytes), None);
        assert_eq!(
            pay_to_target(&handle_bytes),
            Some(RewardTarget::Handle("alice".to_owned()))
        );
        assert_eq!(pay_to_handle_bytes("ab"), None);
        assert_eq!(pay_to_target(b"not a valid handle!!"), None);
    }

    #[test]
    fn signed_reward_policy_binary_and_text_roundtrip_schedule_and_tamper_rejection() {
        let owner_seed = [0x11; 32];
        let other_pk = crate::keys::account_keypair(&[0x22; 32]).public_key();

        // Empty targets & zero weights fail cleanly.
        assert!(SignedRewardPolicy::sign(&owner_seed, 1, Vec::new()).is_err());
        assert!(RewardTargetSpec::pubkey(other_pk, 0).is_none());
        assert!(RewardTargetSpec::handle("@alice.xcr", 0).is_none());
        assert!(RewardTargetSpec::handle("ab", 1).is_none());

        let policy = SignedRewardPolicy::sign(
            &owner_seed,
            7,
            vec![
                RewardTargetSpec::pubkey(other_pk, 50).unwrap(),
                RewardTargetSpec::handle("@Alice.XCR", 50).unwrap(),
            ],
        )
        .expect("sign policy");
        assert!(policy.verify());

        // Smooth weighted 50/50 schedule alternates cleanly every epoch.
        assert_eq!(
            policy.select_target(EpochId(0)).unwrap().target,
            RewardTarget::Pubkey(other_pk)
        );
        assert_eq!(
            policy.select_target(EpochId(1)).unwrap().target,
            RewardTarget::Handle("alice".to_owned())
        );
        assert_eq!(
            policy.select_target(EpochId(2)).unwrap().target,
            RewardTarget::Pubkey(other_pk)
        );

        // XCRPOL01 binary round-trip.
        let bin = policy.to_bytes();
        assert_eq!(&bin[..8], &REWARD_POLICY_MAGIC);
        assert_eq!(SignedRewardPolicy::from_bytes(&bin), Ok(policy.clone()));

        // Tamper revision, handle, signature, or append trailing garbage -> rejected.
        let mut tampered_rev = bin.clone();
        tampered_rev[8 + 33] ^= 0x01;
        assert!(SignedRewardPolicy::from_bytes(&tampered_rev).is_err());

        let mut tampered_sig = bin.clone();
        let last = tampered_sig.len() - 1;
        tampered_sig[last] ^= 0xff;
        assert!(SignedRewardPolicy::from_bytes(&tampered_sig).is_err());

        let mut trailing = bin.clone();
        trailing.push(0x00);
        assert!(SignedRewardPolicy::from_bytes(&trailing).is_err());

        assert!(SignedRewardPolicy::from_bytes(&bin[..bin.len() - 1]).is_err());

        // XCR_REWARD_POLICY_V1 text round-trip.
        let text = policy.to_text();
        assert_eq!(SignedRewardPolicy::from_text(&text), Ok(policy.clone()));

        // Tampered revision, duplicate scalar, unknown field, non-canonical handle -> rejected.
        let bad_rev_text = text.replace("revision=7", "revision=8");
        assert!(SignedRewardPolicy::from_text(&bad_rev_text).is_err());

        let dup_text = format!("{text}revision=7\n");
        assert!(SignedRewardPolicy::from_text(&dup_text).is_err());

        let unknown_field = format!("{text}extra=1\n");
        assert!(SignedRewardPolicy::from_text(&unknown_field).is_err());

        let non_canonical_handle = text.replace(":handle:alice", ":handle:@Alice.XCR");
        assert!(SignedRewardPolicy::from_text(&non_canonical_handle).is_err());

        // Exceeding MAX_REWARD_POLICY_TARGETS (32) fails cleanly.
        let too_many: Vec<_> = (0..=MAX_REWARD_POLICY_TARGETS)
            .map(|_| RewardTargetSpec::pubkey(other_pk, 1).unwrap())
            .collect();
        assert!(SignedRewardPolicy::sign(&owner_seed, 9, too_many).is_err());
    }
}
