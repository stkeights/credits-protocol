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

//! Signed release archive manifest (`XCR_ARCHIVES_V1`) wire codec and verification.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Archive manifest grammar and signing domains are verified by
//!   deployed binaries; incompatible edits break trust in future updates.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::hex::hex_encode;
use xcr_crypto::{
    Signature, SignatureScheme, ct_eq_slice, domain_hash, schnorr_sign, sha256, sign_agile_envelope,
};
use xcr_primitives::Hash32;

use super::authority::{
    MAX_RELEASE_MULTISIG_SIG_BYTES, ReleaseAuthority, decode_hex_32, decode_hex_64,
    decode_hex_bounded, derive_hybrid_release_keypair, derive_release_signing_keypair,
    derive_slh_dsa_256s_release_keypair,
};
// ── Archive Manifest (XCR_ARCHIVES_V1) ──────────────────────────────────────────────────────────

pub const ARCHIVE_MANIFEST_FORMAT: &str = "XCR_ARCHIVES_V1";
pub const MAX_RELEASE_ARCHIVES: usize = 32;
pub const MAX_ARCHIVE_NAME_BYTES: usize = 128;
/// Hard byte cap on a parsed `XCR_ARCHIVES_V1` manifest text (`640 KiB`, sized for hex-encoded
/// `SLH-DSA-SHAKE-256s` (`0x07`) threshold release multisig signatures, `[E-04]`).
pub const MAX_ARCHIVE_MANIFEST_BYTES: usize = 640 * 1024;
const _: () = assert!(8 * 1024 + 2 * MAX_RELEASE_MULTISIG_SIG_BYTES <= MAX_ARCHIVE_MANIFEST_BYTES);
/// Maximum lines accepted in a parsed `XCR_ARCHIVES_V1` manifest text.
pub const MAX_ARCHIVE_MANIFEST_LINES: usize = MAX_RELEASE_ARCHIVES + 8;

pub const ARCHIVE_DOMAIN_BODY: &str = "XCR.RELEASE.ARCHIVES.V1";
pub const ARCHIVE_DOMAIN_CLASSICAL: &str = "XCR.RELEASE.ARCHIVES.CLASSICAL.V1";
pub const ARCHIVE_DOMAIN_AUTHORITY: &str = "XCR.RELEASE.ARCHIVES.AUTHORITY.V1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseArchive {
    pub target: String,
    pub file_name: String,
    pub sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveCheckError {
    BadSignature,
    WrongChannel,
    WrongTag,
    TagTooOld,
    NoSuchTarget,
    DigestMismatch,
}

impl fmt::Display for ArchiveCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadSignature => {
                "the archive manifest does not match the authentication key and the release key"
            }
            Self::WrongChannel => "the archive manifest is for another channel",
            Self::WrongTag => "the archive manifest is for another release",
            Self::TagTooOld => "the archive manifest is older than the minimum allowed release",
            Self::NoSuchTarget => "the archive manifest lists no archive for this target",
            Self::DigestMismatch => {
                "the downloaded archive does not match the SHA-256 in the signed manifest"
            }
        })
    }
}

fn parse_version_tag(tag: &str) -> Option<(Vec<u64>, Option<&str>)> {
    if !is_plain_name(tag) {
        return None;
    }
    let body = tag.strip_prefix('v').unwrap_or(tag);
    let (nums_str, suffix) = match body.split_once('-') {
        Some((n, s)) => {
            if s.is_empty() {
                return None;
            }
            (n, Some(s))
        }
        None => (body, None),
    };
    if nums_str.is_empty() {
        return None;
    }
    let mut nums = Vec::new();
    for part in nums_str.split('.') {
        if part.is_empty() || (part.len() > 1 && part.starts_with('0')) {
            return None;
        }
        nums.push(part.parse::<u64>().ok()?);
        if nums.len() > 8 {
            return None;
        }
    }
    Some((nums, suffix))
}

pub fn is_valid_version_tag(tag: &str) -> bool {
    parse_version_tag(tag).is_some()
}

pub fn release_tag_at_least(tag: &str, min_tag: &str) -> bool {
    let (Some((a_nums, a_suf)), Some((b_nums, b_suf))) =
        (parse_version_tag(tag), parse_version_tag(min_tag))
    else {
        return false;
    };
    let len = a_nums.len().max(b_nums.len());
    for i in 0..len {
        let av = a_nums.get(i).copied().unwrap_or(0);
        let bv = b_nums.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            core::cmp::Ordering::Greater => return true,
            core::cmp::Ordering::Less => return false,
            core::cmp::Ordering::Equal => {}
        }
    }
    match (a_suf, b_suf) {
        (None, None) | (None, Some(_)) => true,
        (Some(_), None) => false,
        (Some(asuf), Some(bsuf)) => asuf >= bsuf,
    }
}

fn is_plain_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ARCHIVE_NAME_BYTES
        && !s.starts_with(['.', '-'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseArchiveManifest {
    tag: String,
    channel: String,
    archives: Vec<ReleaseArchive>,
    pub classical_sig: Option<[u8; 64]>,
    pub authority_commitment: Option<[u8; 32]>,
    pub authority_sig: Option<Vec<u8>>,
}

/// Alias matching concise naming conventions.
pub type ArchiveManifest = ReleaseArchiveManifest;

#[derive(Clone, Copy, Debug)]
pub struct ArchiveExpectation<'a> {
    pub target: &'a str,
    pub channel: Option<&'a str>,
    pub tag: Option<&'a str>,
    pub min_tag: Option<&'a str>,
}

impl ReleaseArchiveManifest {
    pub fn new(
        tag: impl Into<String>,
        channel: impl Into<String>,
        mut archives: Vec<ReleaseArchive>,
    ) -> Option<Self> {
        let (tag, channel) = (tag.into(), channel.into());
        if !is_plain_name(&tag)
            || !is_plain_name(&channel)
            || archives.is_empty()
            || archives.len() > MAX_RELEASE_ARCHIVES
            || !archives
                .iter()
                .all(|a| is_plain_name(&a.target) && is_plain_name(&a.file_name))
        {
            return None;
        }
        archives.sort_by(|a, b| a.target.cmp(&b.target));
        let mut names: Vec<&str> = archives.iter().map(|a| a.file_name.as_str()).collect();
        names.sort_unstable();
        if archives.windows(2).any(|w| w[0].target == w[1].target)
            || names.windows(2).any(|w| w[0] == w[1])
        {
            return None;
        }
        Some(Self {
            tag,
            channel,
            archives,
            classical_sig: None,
            authority_commitment: None,
            authority_sig: None,
        })
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn channel(&self) -> &str {
        &self.channel
    }

    pub fn archives(&self) -> &[ReleaseArchive] {
        &self.archives
    }

    pub fn archive(&self, target: &str) -> Option<&ReleaseArchive> {
        self.archives.iter().find(|a| a.target == target)
    }

    fn body_digest(&self) -> Hash32 {
        let count = u32::try_from(self.archives.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes();
        let mut parts: Vec<&[u8]> = vec![self.tag.as_bytes(), self.channel.as_bytes(), &count];
        for a in &self.archives {
            parts.extend([a.target.as_bytes(), a.file_name.as_bytes(), &a.sha256[..]]);
        }
        domain_hash(ARCHIVE_DOMAIN_BODY, &parts)
    }

    pub fn classical_signing_digest(&self) -> Hash32 {
        domain_hash(ARCHIVE_DOMAIN_CLASSICAL, &[self.body_digest().as_bytes()])
    }

    pub fn authority_signing_digest(&self, authority: &ReleaseAuthority) -> Hash32 {
        self.digest_for_commitment(authority.commitment())
    }

    fn digest_for_commitment(&self, commitment: &[u8; 32]) -> Hash32 {
        domain_hash(
            ARCHIVE_DOMAIN_AUTHORITY,
            &[self.body_digest().as_bytes(), commitment],
        )
    }

    pub fn sign_classical(&mut self, master_seed: &[u8; 32]) {
        let (secret, public) = derive_release_signing_keypair(master_seed);
        let digest = self.classical_signing_digest();
        self.classical_sig = Some(schnorr_sign(&secret, &public, digest.as_bytes()));
        self.authority_commitment = None;
        self.authority_sig = None;
    }

    pub fn sign_single(&mut self, master_seed: &[u8; 32]) -> ReleaseAuthority {
        self.sign_classical(master_seed);
        let (mut keypair, commitment) = derive_hybrid_release_keypair(master_seed);
        let digest = self.digest_for_commitment(&commitment);
        #[allow(clippy::expect_used)]
        // INVARIANT: derive_hybrid_release_keypair returns a HybridSchnorr25519MlDsa65 keypair.
        let sig = keypair
            .sign_publishing_key_bundle(digest.as_bytes())
            .expect("hybrid release keypair publishes its bundle");
        self.authority_commitment = Some(commitment);
        self.authority_sig = Some(sig.to_bytes());
        ReleaseAuthority::single_signer(master_seed)
    }

    /// Signs the archive manifest with a post-lattice `SLH-DSA-SHAKE-256s` (`0x07`) single-signer
    /// authority derived from `master_seed` (`[E-04]`).
    pub fn sign_single_slh_dsa_256s(&mut self, master_seed: &[u8; 32]) -> ReleaseAuthority {
        self.sign_classical(master_seed);
        let (mut keypair, commitment) = derive_slh_dsa_256s_release_keypair(master_seed);
        let digest = self.digest_for_commitment(&commitment);
        #[allow(clippy::expect_used)]
        // INVARIANT: derive_slh_dsa_256s_release_keypair returns a stateless SLH-DSA-256s keypair.
        let sig = sign_agile_envelope(&mut keypair, digest.as_bytes())
            .expect("SLH-DSA-256s release keypair produces valid envelope");
        self.authority_commitment = Some(commitment);
        self.authority_sig = Some(sig);
        ReleaseAuthority::single_signer_slh_dsa_256s(master_seed)
    }

    pub fn attach_authority_signature(
        &mut self,
        authority: &ReleaseAuthority,
        signature: &Signature,
    ) -> bool {
        let mut signed = self.clone();
        signed.authority_commitment = Some(*authority.commitment());
        signed.authority_sig = Some(signature.to_bytes());
        if !signed.verify(authority) {
            return false;
        }
        *self = signed;
        true
    }

    #[must_use]
    pub fn verify(&self, authority: &ReleaseAuthority) -> bool {
        let (Some(classical), Some(commitment), Some(sig)) = (
            &self.classical_sig,
            &self.authority_commitment,
            &self.authority_sig,
        ) else {
            return false;
        };
        authority.verify_classical(self.classical_signing_digest().as_bytes(), classical)
            && ct_eq_slice(commitment, authority.commitment())
            && authority
                .verify_quantum_safe(self.authority_signing_digest(authority).as_bytes(), sig)
    }

    pub fn check_archive(
        &self,
        authority: &ReleaseAuthority,
        expect: &ArchiveExpectation<'_>,
        archive_bytes: &[u8],
    ) -> Result<&ReleaseArchive, ArchiveCheckError> {
        let archive = self.check_listing(authority, expect)?;
        if !ct_eq_slice(&sha256(archive_bytes), &archive.sha256) {
            return Err(ArchiveCheckError::DigestMismatch);
        }
        Ok(archive)
    }

    pub fn check_listing(
        &self,
        authority: &ReleaseAuthority,
        expect: &ArchiveExpectation<'_>,
    ) -> Result<&ReleaseArchive, ArchiveCheckError> {
        if !self.verify(authority) {
            return Err(ArchiveCheckError::BadSignature);
        }
        if expect.channel.is_some_and(|c| c != self.channel) {
            return Err(ArchiveCheckError::WrongChannel);
        }
        if expect.tag.is_some_and(|t| t != self.tag) {
            return Err(ArchiveCheckError::WrongTag);
        }
        if expect
            .min_tag
            .is_some_and(|min| !release_tag_at_least(&self.tag, min))
        {
            return Err(ArchiveCheckError::TagTooOld);
        }
        self.archive(expect.target)
            .ok_or(ArchiveCheckError::NoSuchTarget)
    }

    pub fn to_manifest_text(&self) -> String {
        let mut text = format!(
            "format={ARCHIVE_MANIFEST_FORMAT}\ntag={}\nchannel={}\n",
            self.tag, self.channel
        );
        for a in &self.archives {
            text.push_str(&format!(
                "archive={} {} {}\n",
                a.target,
                a.file_name,
                hex_encode(&a.sha256)
            ));
        }
        if let Some(sig) = &self.classical_sig {
            text.push_str(&format!("classical_sig={}\n", hex_encode(sig)));
        }
        if let (Some(commitment), Some(sig)) = (&self.authority_commitment, &self.authority_sig) {
            text.push_str(&format!(
                "authority_commitment={}\nauthority_sig={}\n",
                hex_encode(commitment),
                hex_encode(sig)
            ));
        }
        text
    }

    pub fn from_manifest_text(text: &str) -> Option<Self> {
        if text.len() > MAX_ARCHIVE_MANIFEST_BYTES {
            return None;
        }
        let mut lines = text.strip_suffix('\n')?.split('\n');
        if lines.next()? != format!("format={ARCHIVE_MANIFEST_FORMAT}") {
            return None;
        }
        let tag = lines.next()?.strip_prefix("tag=")?;
        let channel = lines.next()?.strip_prefix("channel=")?;
        let mut archives = Vec::new();
        let (mut classical_sig, mut authority_commitment, mut authority_sig) = (None, None, None);
        let mut line_count = 3usize;
        for line in lines {
            line_count = line_count.checked_add(1)?;
            if line_count > MAX_ARCHIVE_MANIFEST_LINES {
                return None;
            }
            if let Some(rest) = line.strip_prefix("archive=") {
                if classical_sig.is_some() || archives.len() >= MAX_RELEASE_ARCHIVES {
                    return None;
                }
                let mut fields = rest.split(' ');
                let (target, file_name, sha) = (fields.next()?, fields.next()?, fields.next()?);
                if fields.next().is_some() {
                    return None;
                }
                archives.push(ReleaseArchive {
                    target: target.to_owned(),
                    file_name: file_name.to_owned(),
                    sha256: decode_hex_32(sha)?,
                });
            } else if let Some(v) = line.strip_prefix("classical_sig=") {
                if classical_sig.is_some() {
                    return None;
                }
                classical_sig = Some(decode_hex_64(v)?);
            } else if let Some(v) = line.strip_prefix("authority_commitment=") {
                if authority_commitment.is_some() {
                    return None;
                }
                authority_commitment = Some(decode_hex_32(v)?);
            } else {
                if authority_sig.is_some() {
                    return None;
                }
                let raw = decode_hex_bounded(
                    line.strip_prefix("authority_sig=")?,
                    1,
                    MAX_RELEASE_MULTISIG_SIG_BYTES,
                )?;
                let quantum_safe = raw
                    .first()
                    .and_then(|b| SignatureScheme::from_u8(*b))
                    .is_some_and(SignatureScheme::is_quantum_safe_account);
                if !quantum_safe {
                    return None;
                }
                authority_sig = Some(raw);
            }
        }
        if authority_commitment.is_some() != authority_sig.is_some() {
            return None;
        }
        let mut manifest = Self::new(tag, channel, archives)?;
        manifest.classical_sig = classical_sig;
        manifest.authority_commitment = authority_commitment;
        manifest.authority_sig = authority_sig;
        (manifest.to_manifest_text() == text).then_some(manifest)
    }
}
