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

//! Signed desktop update manifest (`XCR_UPDATE_V1`) wire codec and verification.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Desktop update manifest grammar and signing domains are verified by
//!   deployed binaries; incompatible edits break trust in future updates.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use xcr_codec::hex::hex_encode_into;
use xcr_crypto::{
    Signature, SignatureScheme, ct_eq_slice, domain_hash, schnorr_sign, sha256, sign_agile_envelope,
};
use xcr_primitives::Hash32;

use super::authority::{
    MAX_RELEASE_MULTISIG_SIG_BYTES, ReleaseAuthority, decode_hex_32, decode_hex_64,
    decode_hex_bounded, derive_hybrid_release_keypair, derive_release_signing_keypair,
    derive_slh_dsa_256s_release_keypair,
};
use super::node_manifest::{
    MAX_RELEASE_NOTES_BYTES, MAX_RELEASE_URL_BYTES, MAX_RELEASE_VERSION_BYTES,
};
// ── Desktop Update Manifest (XCR_UPDATE_V1) ─────────────────────────────────────────────────────

pub const UPDATE_MANIFEST_FORMAT: &str = "XCR_UPDATE_V1";
pub const DEFAULT_PROTOCOL_VERSION: u16 = 1;
/// Hard byte cap on a parsed `XCR_UPDATE_V1` desktop update manifest text (`640 KiB`, sized for
/// hex-encoded `SLH-DSA-SHAKE-256s` (`0x07`) threshold release multisig signatures, `[E-04]`).
pub const MAX_DESKTOP_UPDATE_MANIFEST_BYTES: usize = 640 * 1024;
const _: () =
    assert!(8 * 1024 + 2 * MAX_RELEASE_MULTISIG_SIG_BYTES <= MAX_DESKTOP_UPDATE_MANIFEST_BYTES);
/// Maximum non-empty key=value lines (and comment lines) accepted in a desktop update manifest.
pub const MAX_DESKTOP_UPDATE_MANIFEST_LINES: usize = 64;

pub const DESKTOP_UPDATE_DOMAIN_V1: &str = "XCR.DESKTOP.UPDATE_MANIFEST.V1";
pub const DESKTOP_UPDATE_DOMAIN_V2: &str = "XCR.DESKTOP.UPDATE_MANIFEST.V2";
pub const DESKTOP_UPDATE_DOMAIN_V3: &str = "XCR.DESKTOP.UPDATE_MANIFEST.V3";
pub const DESKTOP_UPDATE_MULTI_OS_DOMAIN: &str = "XCR.DESKTOP.UPDATE_MANIFEST.MULTI_OS.V1";
pub const DESKTOP_UPDATE_DOMAIN_V2_MULTI: &str = "XCR.DESKTOP.UPDATE_MANIFEST.V2.MULTI";
pub const DESKTOP_UPDATE_DOMAIN_V3_MULTI: &str = "XCR.DESKTOP.UPDATE_MANIFEST.V3.MULTI";

fn sanitize_manifest_notes(notes: &str) -> String {
    notes
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseProtocol {
    pub protocol_version: u16,
    pub required_by_epoch: Option<u64>,
}

impl Default for ReleaseProtocol {
    fn default() -> Self {
        Self {
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            required_by_epoch: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopUpdateManifest {
    pub version: String,
    pub build_number: u64,
    pub windows_x86_64_url: String,
    pub windows_x86_64_sha256: [u8; 32],
    pub notes: String,
    pub schnorr_sig: [u8; 64],
    pub protocol_version: u16,
    pub required_by_epoch: Option<u64>,
    pub schnorr_sig_v2: Option<[u8; 64]>,
    pub hybrid_commitment_v3: Option<[u8; 32]>,
    pub hybrid_sig_v3: Option<Vec<u8>>,
    pub macos_aarch64: Option<(String, [u8; 32])>,
    pub macos_x86_64: Option<(String, [u8; 32])>,
    pub linux_x86_64: Option<(String, [u8; 32])>,
}

impl DesktopUpdateManifest {
    pub fn display_version(&self) -> String {
        if self.version.split('.').count() >= 4 || self.version.contains('+') {
            self.version.clone()
        } else {
            format!("{}.{}", self.version, self.build_number)
        }
    }

    pub fn signing_digest(
        version: &str,
        build_number: u64,
        windows_x86_64_url: &str,
        windows_x86_64_sha256: &[u8; 32],
        notes: &str,
    ) -> Hash32 {
        domain_hash(
            DESKTOP_UPDATE_DOMAIN_V1,
            &[
                version.as_bytes(),
                &build_number.to_le_bytes(),
                windows_x86_64_url.as_bytes(),
                windows_x86_64_sha256,
                notes.as_bytes(),
            ],
        )
    }

    pub fn signing_digest_v2(
        version: &str,
        build_number: u64,
        windows_x86_64_url: &str,
        windows_x86_64_sha256: &[u8; 32],
        notes: &str,
        protocol: ReleaseProtocol,
    ) -> Hash32 {
        let mut epoch = [0u8; 9];
        if let Some(e) = protocol.required_by_epoch {
            epoch[0] = 1;
            epoch[1..].copy_from_slice(&e.to_le_bytes());
        }
        domain_hash(
            DESKTOP_UPDATE_DOMAIN_V2,
            &[
                version.as_bytes(),
                &build_number.to_le_bytes(),
                windows_x86_64_url.as_bytes(),
                windows_x86_64_sha256,
                notes.as_bytes(),
                &protocol.protocol_version.to_le_bytes(),
                &epoch,
            ],
        )
    }

    pub fn signing_digest_v3(
        version: &str,
        build_number: u64,
        windows_x86_64_url: &str,
        windows_x86_64_sha256: &[u8; 32],
        notes: &str,
        protocol: ReleaseProtocol,
        hybrid_commitment: &[u8; 32],
    ) -> Hash32 {
        let mut epoch = [0u8; 9];
        if let Some(e) = protocol.required_by_epoch {
            epoch[0] = 1;
            epoch[1..].copy_from_slice(&e.to_le_bytes());
        }
        domain_hash(
            DESKTOP_UPDATE_DOMAIN_V3,
            &[
                version.as_bytes(),
                &build_number.to_le_bytes(),
                windows_x86_64_url.as_bytes(),
                windows_x86_64_sha256,
                notes.as_bytes(),
                &protocol.protocol_version.to_le_bytes(),
                &epoch,
                hybrid_commitment,
            ],
        )
    }

    pub fn protocol(&self) -> ReleaseProtocol {
        ReleaseProtocol {
            protocol_version: self.protocol_version,
            required_by_epoch: self.required_by_epoch,
        }
    }

    pub fn sign_for_binary(
        master_seed: &[u8; 32],
        version: impl Into<String>,
        build_number: u64,
        windows_x86_64_url: impl Into<String>,
        notes: impl Into<String>,
        binary_bytes: &[u8],
    ) -> (Self, ReleaseAuthority) {
        Self::sign_for_binary_with_protocol(
            master_seed,
            version,
            build_number,
            windows_x86_64_url,
            notes,
            binary_bytes,
            ReleaseProtocol::default(),
        )
    }

    pub fn sign_for_binary_with_protocol(
        master_seed: &[u8; 32],
        version: impl Into<String>,
        build_number: u64,
        windows_x86_64_url: impl Into<String>,
        notes: impl Into<String>,
        binary_bytes: &[u8],
        protocol: ReleaseProtocol,
    ) -> (Self, ReleaseAuthority) {
        let (mut manifest, _) = Self::sign_classical_for_binary(
            master_seed,
            version,
            build_number,
            windows_x86_64_url,
            notes,
            binary_bytes,
            protocol,
        );
        manifest.attach_v3_hybrid(master_seed);
        (manifest, ReleaseAuthority::single_signer(master_seed))
    }

    pub fn sign_classical_for_binary(
        master_seed: &[u8; 32],
        version: impl Into<String>,
        build_number: u64,
        windows_x86_64_url: impl Into<String>,
        notes: impl Into<String>,
        binary_bytes: &[u8],
        protocol: ReleaseProtocol,
    ) -> (Self, [u8; 32]) {
        let version = version.into();
        let windows_x86_64_url = windows_x86_64_url.into();
        let notes = sanitize_manifest_notes(&notes.into());
        let windows_x86_64_sha256 = sha256(binary_bytes);
        let (secret, pub_bytes) = derive_release_signing_keypair(master_seed);
        let digest = Self::signing_digest(
            &version,
            build_number,
            &windows_x86_64_url,
            &windows_x86_64_sha256,
            &notes,
        );
        let aux_v1 = domain_hash(
            "XCR.RELEASE.CLASSICAL_HEDGE.V1",
            &[secret.as_bytes(), digest.as_bytes()],
        );
        let schnorr_sig =
            xcr_crypto::schnorr_sign_hedged(&secret, &pub_bytes, digest.as_bytes(), &aux_v1.0);
        let digest_v2 = Self::signing_digest_v2(
            &version,
            build_number,
            &windows_x86_64_url,
            &windows_x86_64_sha256,
            &notes,
            protocol,
        );
        let aux_v2 = domain_hash(
            "XCR.RELEASE.CLASSICAL_HEDGE.V1",
            &[secret.as_bytes(), digest_v2.as_bytes()],
        );
        let schnorr_sig_v2 =
            xcr_crypto::schnorr_sign_hedged(&secret, &pub_bytes, digest_v2.as_bytes(), &aux_v2.0);
        (
            Self {
                version,
                build_number,
                windows_x86_64_url,
                windows_x86_64_sha256,
                notes,
                schnorr_sig,
                protocol_version: protocol.protocol_version,
                required_by_epoch: protocol.required_by_epoch,
                schnorr_sig_v2: Some(schnorr_sig_v2),
                hybrid_commitment_v3: None,
                hybrid_sig_v3: None,
                macos_aarch64: None,
                macos_x86_64: None,
                linux_x86_64: None,
            },
            pub_bytes,
        )
    }

    #[inline]
    pub const fn has_multi_os_artifacts(&self) -> bool {
        self.macos_aarch64.is_some() || self.macos_x86_64.is_some() || self.linux_x86_64.is_some()
    }

    fn multi_os_extension_digest(&self) -> Hash32 {
        let encode_opt = |opt: &Option<(String, [u8; 32])>| -> Vec<u8> {
            match opt {
                None => vec![0u8],
                Some((u, h)) => {
                    let mut v = Vec::with_capacity(37usize.saturating_add(u.len()));
                    v.push(1u8);
                    let len = u32::try_from(u.len()).unwrap_or(u32::MAX);
                    v.extend_from_slice(&len.to_le_bytes());
                    v.extend_from_slice(u.as_bytes());
                    v.extend_from_slice(h);
                    v
                }
            }
        };
        let ma = encode_opt(&self.macos_aarch64);
        let mx = encode_opt(&self.macos_x86_64);
        let lx = encode_opt(&self.linux_x86_64);
        domain_hash(DESKTOP_UPDATE_MULTI_OS_DOMAIN, &[&ma, &mx, &lx])
    }

    fn effective_digest_v2(&self) -> Hash32 {
        let base = Self::signing_digest_v2(
            &self.version,
            self.build_number,
            &self.windows_x86_64_url,
            &self.windows_x86_64_sha256,
            &self.notes,
            self.protocol(),
        );
        if self.has_multi_os_artifacts() {
            let ext = self.multi_os_extension_digest();
            domain_hash(
                DESKTOP_UPDATE_DOMAIN_V2_MULTI,
                &[base.as_bytes(), ext.as_bytes()],
            )
        } else {
            base
        }
    }

    fn effective_digest_v3(&self, hybrid_commitment: &[u8; 32]) -> Hash32 {
        let base = Self::signing_digest_v3(
            &self.version,
            self.build_number,
            &self.windows_x86_64_url,
            &self.windows_x86_64_sha256,
            &self.notes,
            self.protocol(),
            hybrid_commitment,
        );
        if self.has_multi_os_artifacts() {
            let ext = self.multi_os_extension_digest();
            domain_hash(
                DESKTOP_UPDATE_DOMAIN_V3_MULTI,
                &[base.as_bytes(), ext.as_bytes()],
            )
        } else {
            base
        }
    }

    pub fn resign_multi_os(&mut self, master_seed: &[u8; 32]) {
        self.resign_classical(master_seed);
        self.attach_v3_hybrid(master_seed);
    }

    pub fn resign_classical(&mut self, master_seed: &[u8; 32]) {
        let (secret, pub_bytes) = derive_release_signing_keypair(master_seed);
        let d2 = self.effective_digest_v2();
        self.schnorr_sig_v2 = Some(schnorr_sign(&secret, &pub_bytes, d2.as_bytes()));
        self.hybrid_commitment_v3 = None;
        self.hybrid_sig_v3 = None;
    }

    pub fn artifact_for_os_arch(&self, os: &str, arch: &str) -> Option<(&str, &[u8; 32])> {
        match (os, arch) {
            ("windows", "x86_64") => Some((&self.windows_x86_64_url, &self.windows_x86_64_sha256)),
            ("macos", "aarch64") => self.macos_aarch64.as_ref().map(|(u, h)| (u.as_str(), h)),
            ("macos", "x86_64") => self.macos_x86_64.as_ref().map(|(u, h)| (u.as_str(), h)),
            ("linux", "x86_64") => self.linux_x86_64.as_ref().map(|(u, h)| (u.as_str(), h)),
            _ => None,
        }
    }

    #[must_use]
    pub fn verify_downloaded_binary_for_os_arch(
        &self,
        os: &str,
        arch: &str,
        authority: &ReleaseAuthority,
        downloaded_bytes: &[u8],
    ) -> bool {
        if !self.verify(authority) {
            return false;
        }
        let Some((url, expected_sha)) = self.artifact_for_os_arch(os, arch) else {
            return false;
        };
        if !url.starts_with("https://") {
            return false;
        }
        let actual_hash = sha256(downloaded_bytes);
        ct_eq_slice(&actual_hash, expected_sha)
    }

    pub fn attach_v3_hybrid(&mut self, hybrid_seed: &[u8; 32]) -> [u8; 32] {
        let (mut kp, commitment) = derive_hybrid_release_keypair(hybrid_seed);
        let digest_v3 = self.effective_digest_v3(&commitment);
        #[allow(clippy::expect_used)]
        // INVARIANT: derive_hybrid_release_keypair returns a HybridSchnorr25519MlDsa65 keypair.
        let sig = kp
            .sign_publishing_key_bundle(digest_v3.as_bytes())
            .expect("hybrid release keypair publishes bundle");
        self.hybrid_commitment_v3 = Some(commitment);
        self.hybrid_sig_v3 = Some(sig.to_bytes());
        commitment
    }

    /// Attaches a post-lattice `SLH-DSA-SHAKE-256s` (`0x07`) V3 authority signature (`[E-04]`).
    pub fn attach_v3_slh_dsa_256s(&mut self, seed: &[u8; 32]) -> [u8; 32] {
        let (mut kp, commitment) = derive_slh_dsa_256s_release_keypair(seed);
        let digest_v3 = self.effective_digest_v3(&commitment);
        #[allow(clippy::expect_used)]
        // INVARIANT: derive_slh_dsa_256s_release_keypair returns a stateless SLH-DSA-256s keypair.
        let sig = sign_agile_envelope(&mut kp, digest_v3.as_bytes())
            .expect("SLH-DSA-256s release keypair signs envelope");
        self.hybrid_commitment_v3 = Some(commitment);
        self.hybrid_sig_v3 = Some(sig);
        commitment
    }

    pub fn authority_signing_digest(&self, authority: &ReleaseAuthority) -> Hash32 {
        self.effective_digest_v3(authority.commitment())
    }

    pub fn attach_authority_signature(
        &mut self,
        authority: &ReleaseAuthority,
        signature: &Signature,
    ) -> bool {
        let mut signed = self.clone();
        signed.hybrid_commitment_v3 = Some(*authority.commitment());
        signed.hybrid_sig_v3 = Some(signature.to_bytes());
        if !signed.verify(authority) {
            return false;
        }
        *self = signed;
        true
    }

    fn urls_are_https(&self) -> bool {
        self.windows_x86_64_url.starts_with("https://")
            && [&self.macos_aarch64, &self.macos_x86_64, &self.linux_x86_64]
                .into_iter()
                .flatten()
                .all(|(u, _)| u.starts_with("https://"))
    }

    /// Verifies that `url` is a clean `https://` URL without control chars, whitespace, or `@`
    /// userinfo smuggling, and whose ASCII-lowercased host (without port) matches an entry in
    /// `allowed_hosts` (`X-09`). Host lists live in caller repos so `xcr-protocol` stays free of
    /// mutable post-launch operational DNS lists.
    #[must_use]
    pub fn is_allowed_artifact_url(url: &str, allowed_hosts: &[&str]) -> bool {
        let Some(rest) = url.strip_prefix("https://") else {
            return false;
        };
        if rest.is_empty()
            || url
                .chars()
                .any(|c| c.is_control() || c.is_ascii_whitespace())
        {
            return false;
        }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return false;
        }
        let host = if authority.starts_with('[') {
            return false;
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if host.is_empty() {
            return false;
        }
        allowed_hosts
            .iter()
            .any(|allowed| host.eq_ignore_ascii_case(allowed))
    }

    /// Like [`Self::verify`], additionally enforcing that every artifact URL belongs to
    /// `allowed_hosts` (`X-09`).
    #[must_use]
    pub fn verify_with_allowed_hosts(
        &self,
        authority: &ReleaseAuthority,
        allowed_hosts: &[&str],
    ) -> bool {
        self.verify(authority)
            && Self::is_allowed_artifact_url(&self.windows_x86_64_url, allowed_hosts)
            && [&self.macos_aarch64, &self.macos_x86_64, &self.linux_x86_64]
                .into_iter()
                .flatten()
                .all(|(u, _)| Self::is_allowed_artifact_url(u, allowed_hosts))
    }

    /// Like [`Self::verify_downloaded_binary_for_os_arch`], additionally enforcing that all
    /// manifest artifact URLs match `allowed_hosts` (`X-09`).
    #[must_use]
    pub fn verify_downloaded_binary_for_os_arch_with_allowed_hosts(
        &self,
        os: &str,
        arch: &str,
        authority: &ReleaseAuthority,
        allowed_hosts: &[&str],
        downloaded_bytes: &[u8],
    ) -> bool {
        self.verify_with_allowed_hosts(authority, allowed_hosts)
            && self.verify_downloaded_binary_for_os_arch(os, arch, authority, downloaded_bytes)
    }

    fn verify_authority_signature(&self, authority: &ReleaseAuthority) -> bool {
        let (Some(comm), Some(sig_bytes)) = (&self.hybrid_commitment_v3, &self.hybrid_sig_v3)
        else {
            return false;
        };
        if !ct_eq_slice(comm, authority.commitment()) {
            return false;
        }
        let digest_v3 = self.authority_signing_digest(authority);
        authority.verify_quantum_safe(digest_v3.as_bytes(), sig_bytes)
    }

    fn verify_classical_signatures(&self, authority: &ReleaseAuthority) -> bool {
        let digest = Self::signing_digest(
            &self.version,
            self.build_number,
            &self.windows_x86_64_url,
            &self.windows_x86_64_sha256,
            &self.notes,
        );
        if !authority.verify_classical(digest.as_bytes(), &self.schnorr_sig) {
            return false;
        }
        match &self.schnorr_sig_v2 {
            Some(sig_v2) => {
                authority.verify_classical(self.effective_digest_v2().as_bytes(), sig_v2)
            }
            None => self.protocol() == ReleaseProtocol::default() && !self.has_multi_os_artifacts(),
        }
    }

    #[must_use]
    pub fn verify(&self, authority: &ReleaseAuthority) -> bool {
        !self.version.is_empty()
            && !self.version.chars().any(char::is_control)
            && !self.notes.chars().any(char::is_control)
            && !self.windows_x86_64_url.chars().any(char::is_control)
            && [&self.macos_aarch64, &self.macos_x86_64, &self.linux_x86_64]
                .into_iter()
                .flatten()
                .all(|(u, _)| !u.chars().any(char::is_control))
            && self.urls_are_https()
            && self.verify_classical_signatures(authority)
            && self.verify_authority_signature(authority)
    }

    #[must_use]
    pub fn verify_downloaded_binary(
        &self,
        authority: &ReleaseAuthority,
        downloaded_bytes: &[u8],
    ) -> bool {
        if !self.verify(authority) {
            return false;
        }
        let actual_hash = sha256(downloaded_bytes);
        ct_eq_slice(&actual_hash, &self.windows_x86_64_sha256)
    }

    pub fn to_manifest_text(&self) -> String {
        let sha_hex = Hash32(self.windows_x86_64_sha256).to_hex();
        let (sig_halves, _) = self.schnorr_sig.as_chunks::<32>();
        let sig_lo = Hash32::from_bytes(sig_halves[0]).to_hex();
        let sig_hi = Hash32::from_bytes(sig_halves[1]).to_hex();
        let clean_notes = sanitize_manifest_notes(&self.notes);
        let mut text = format!(
            "format={UPDATE_MANIFEST_FORMAT}\nversion={}\nbuild_number={}\nwindows_x86_64_url={}\nwindows_x86_64_sha256={sha_hex}\nwindows_x86_64_sig={sig_lo}{sig_hi}\nnotes={clean_notes}\n",
            self.version, self.build_number, self.windows_x86_64_url
        );
        if let Some(sig_v2) = &self.schnorr_sig_v2 {
            text.push_str(&format!("protocol_version={}\n", self.protocol_version));
            if let Some(epoch) = self.required_by_epoch {
                text.push_str(&format!("required_by_epoch={epoch}\n"));
            }
            text.push_str("schnorr_sig_v2=");
            hex_encode_into(&mut text, sig_v2);
            text.push('\n');
        }
        if let Some((u, h)) = &self.macos_aarch64 {
            text.push_str(&format!(
                "macos_aarch64_url={u}\nmacos_aarch64_sha256={}\n",
                Hash32(*h).to_hex()
            ));
        }
        if let Some((u, h)) = &self.macos_x86_64 {
            text.push_str(&format!(
                "macos_x86_64_url={u}\nmacos_x86_64_sha256={}\n",
                Hash32(*h).to_hex()
            ));
        }
        if let Some((u, h)) = &self.linux_x86_64 {
            text.push_str(&format!(
                "linux_x86_64_url={u}\nlinux_x86_64_sha256={}\n",
                Hash32(*h).to_hex()
            ));
        }
        if let (Some(comm_v3), Some(sig_v3)) = (&self.hybrid_commitment_v3, &self.hybrid_sig_v3) {
            text.push_str("hybrid_commitment_v3=");
            hex_encode_into(&mut text, comm_v3);
            text.push('\n');
            text.push_str("hybrid_sig_v3=");
            hex_encode_into(&mut text, sig_v3);
            text.push('\n');
        }
        text
    }

    pub fn from_manifest_text(text: &str) -> Option<Self> {
        if text.len() > MAX_DESKTOP_UPDATE_MANIFEST_BYTES {
            return None;
        }
        let mut fmt_ok = false;
        let mut version = String::new();
        let mut build_number = None;
        let mut url = String::new();
        let mut sha_bytes = None;
        let mut sig_bytes = None;
        let mut notes = String::new();
        let mut protocol_version = None;
        let mut required_by_epoch = None;
        let mut sig_v2 = None;
        let mut hybrid_commitment_v3 = None;
        let mut hybrid_sig_v3 = None;
        let mut macos_aarch64_url = None;
        let mut macos_aarch64_sha = None;
        let mut macos_x86_64_url = None;
        let mut macos_x86_64_sha = None;
        let mut linux_x86_64_url = None;
        let mut linux_x86_64_sha = None;

        let mut seen_keys = BTreeSet::new();
        let mut field_lines = 0usize;
        let mut comment_lines = 0usize;
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('#') {
                comment_lines = comment_lines.checked_add(1)?;
                if comment_lines > MAX_DESKTOP_UPDATE_MANIFEST_LINES {
                    return None;
                }
                continue;
            }
            field_lines = field_lines.checked_add(1)?;
            if field_lines > MAX_DESKTOP_UPDATE_MANIFEST_LINES {
                return None;
            }
            let Some((key, val)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let v = val.trim();
            match key {
                "format" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    fmt_ok = v == UPDATE_MANIFEST_FORMAT;
                }
                "version" => {
                    if !seen_keys.insert(key) || v.len() > MAX_RELEASE_VERSION_BYTES {
                        return None;
                    }
                    version = v.to_owned();
                }
                "build_number" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    build_number = v.parse::<u64>().ok();
                }
                "windows_x86_64_url" => {
                    if !seen_keys.insert(key) || v.len() > MAX_RELEASE_URL_BYTES {
                        return None;
                    }
                    url = v.to_owned();
                }
                "windows_x86_64_sha256" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    sha_bytes = decode_hex_32(v);
                }
                "windows_x86_64_sig" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    sig_bytes = decode_hex_64(v);
                }
                "notes" => {
                    if !seen_keys.insert(key) || v.len() > MAX_RELEASE_NOTES_BYTES {
                        return None;
                    }
                    notes = v.to_owned();
                }
                "protocol_version" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    protocol_version = Some(v.parse::<u16>().ok()?);
                }
                "required_by_epoch" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    required_by_epoch = Some(v.parse::<u64>().ok()?);
                }
                "schnorr_sig_v2" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    sig_v2 = Some(decode_hex_64(v)?);
                }
                "macos_aarch64_url" => {
                    if !seen_keys.insert(key) || v.len() > MAX_RELEASE_URL_BYTES {
                        return None;
                    }
                    macos_aarch64_url = Some(v.to_owned());
                }
                "macos_aarch64_sha256" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    macos_aarch64_sha = Some(decode_hex_32(v)?);
                }
                "macos_x86_64_url" => {
                    if !seen_keys.insert(key) || v.len() > MAX_RELEASE_URL_BYTES {
                        return None;
                    }
                    macos_x86_64_url = Some(v.to_owned());
                }
                "macos_x86_64_sha256" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    macos_x86_64_sha = Some(decode_hex_32(v)?);
                }
                "linux_x86_64_url" => {
                    if !seen_keys.insert(key) || v.len() > MAX_RELEASE_URL_BYTES {
                        return None;
                    }
                    linux_x86_64_url = Some(v.to_owned());
                }
                "linux_x86_64_sha256" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    linux_x86_64_sha = Some(decode_hex_32(v)?);
                }
                "hybrid_commitment_v3" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    hybrid_commitment_v3 = Some(decode_hex_32(v)?);
                }
                "hybrid_sig_v3" => {
                    if !seen_keys.insert(key) {
                        return None;
                    }
                    let raw = decode_hex_bounded(v, 1, MAX_RELEASE_MULTISIG_SIG_BYTES)?;
                    let quantum_safe = raw
                        .first()
                        .and_then(|b| SignatureScheme::from_u8(*b))
                        .is_some_and(SignatureScheme::is_quantum_safe_account);
                    if !quantum_safe {
                        return None;
                    }
                    hybrid_sig_v3 = Some(raw);
                }
                _ => {}
            }
        }

        if !fmt_ok || version.is_empty() || url.is_empty() {
            return None;
        }
        if macos_aarch64_url.is_some() != macos_aarch64_sha.is_some()
            || macos_x86_64_url.is_some() != macos_x86_64_sha.is_some()
            || linux_x86_64_url.is_some() != linux_x86_64_sha.is_some()
        {
            return None;
        }
        let macos_aarch64 = macos_aarch64_url.zip(macos_aarch64_sha);
        let macos_x86_64 = macos_x86_64_url.zip(macos_x86_64_sha);
        let linux_x86_64 = linux_x86_64_url.zip(linux_x86_64_sha);
        let has_multi = macos_aarch64.is_some() || macos_x86_64.is_some() || linux_x86_64.is_some();
        let has_v2 = protocol_version.is_some()
            || required_by_epoch.is_some()
            || sig_v2.is_some()
            || has_multi;
        if has_v2 && (sig_v2.is_none() || protocol_version.is_none()) {
            return None;
        }
        if hybrid_commitment_v3.is_some() != hybrid_sig_v3.is_some() {
            return None;
        }
        Some(Self {
            version,
            build_number: build_number?,
            windows_x86_64_url: url,
            windows_x86_64_sha256: sha_bytes?,
            notes,
            schnorr_sig: sig_bytes?,
            protocol_version: protocol_version.unwrap_or(DEFAULT_PROTOCOL_VERSION),
            required_by_epoch,
            schnorr_sig_v2: sig_v2,
            hybrid_commitment_v3,
            hybrid_sig_v3,
            macos_aarch64,
            macos_x86_64,
            linux_x86_64,
        })
    }
}
