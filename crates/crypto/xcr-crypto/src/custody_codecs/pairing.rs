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

//! Pure, zero-I/O, `#![no_std]` mutually-authenticated post-quantum device pairing codecs
//! (`xcrpair2:` / `xcrpaired2:`, fixing `C-29a`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Changing pairing URI prefixes, transcript domains, SAS derivation, or
//!   bundle framing breaks cross-device wallet pairing interoperability (no L1 consensus fork).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::hex::{hex_decode, hex_encode};
use xcr_primitives::{Address, Hash32};

use crate::chacha20poly1305::{open_in_place, seal_in_place};
use crate::constant_time::ct_eq_slice;
use crate::domain_hash::domain_hash;
use crate::ml_kem::{ML_KEM_768, MlKemDecapsulationKey};
use crate::signing_keys::{Keypair, MAX_AGILE_SIG_BYTES, PublicKey, Signature, SignatureScheme};
use crate::zeroize::{ZeroizingSeed, zeroize_bytes, zeroize_vec};

use super::{extract_self_contained_pubkey, is_zero_nonce};

// ============================================================================================== //
// 8. Mutually-Authenticated PQ Device Pairing (`xcrpair2:` / `xcrpaired2:`, FIXES `C-29a`)       //
// ============================================================================================== //

/// Legacy V1 pairing URI prefixes (`xcrpair1:` / `xcrpaired1:`).
pub const PAIRING_REQUEST_PREFIX_V1: &str = "xcrpair1:";
pub const PAIRING_BUNDLE_PREFIX_V1: &str = "xcrpaired1:";
pub const PAIRING_WORDS_DOMAIN_V1: &str = "XCR.PAIRING.WORDS.V1";
pub const PAIRING_TRANSCRIPT_DOMAIN_V1: &str = "XCR.PAIRING.TRANSCRIPT.V1";
pub const PAIRING_AEAD_KEY_DOMAIN_V1: &str = "XCR.PAIRING.AEAD_KEY.V1";

/// Hardened V2 mutually-authenticated PQ device pairing URI prefixes (`C-29a`).
pub const PAIRING_REQUEST_PREFIX_V2: &str = "xcrpair2:";
pub const PAIRING_BUNDLE_PREFIX_V2: &str = "xcrpaired2:";
pub const PAIRING_WORDS_DOMAIN_V2: &str = "XCR.PAIRING.WORDS.V2";
pub const PAIRING_TRANSCRIPT_DOMAIN_V2: &str = "XCR.PAIRING.TRANSCRIPT.V2";
pub const PAIRING_AEAD_KEY_DOMAIN_V2: &str = "XCR.PAIRING.AEAD_KEY.V2";
pub const PAIRING_CONFIRM_SAS_DOMAIN_V2: &str = "XCR.PAIRING.CONFIRM_SAS.V2";
pub const PAIRING_SENDER_AUTH_DOMAIN_V2: &str = "XCR.PAIRING.SENDER_AUTH.V2";

/// Number of 11-bit words in both the request verification code and the mutual confirmation SAS
/// (`6 * 11 = 66 bits`).
pub const PAIRING_WORD_COUNT: usize = 6;
/// Maximum UTF-8 byte length of an optional `@handle.xcr` hint in a pairing bundle.
pub const MAX_PAIRING_HANDLE_HINT_BYTES: usize = 64;
/// Maximum serialized scoped-grant payload bytes carried inside [`PairingPayload::ScopedDeviceGrant`]
/// (`u16::MAX = 65,535`, accommodating `SLH-DSA-256s` `LimitedKeyGrant::to_uri()` payloads ~`59.9 KiB`
/// inside the existing `u16` length-prefixed framing).
pub const MAX_PAIRING_GRANT_BYTES: usize = u16::MAX as usize;
/// Maximum raw wire bytes of a valid `xcrpaired2:` bundle.
pub const MAX_PAIRING_BUNDLE_WIRE_BYTES: usize = ML_KEM_768.ciphertext_bytes
    + 1
    + 32
    + 1
    + 12
    + (32
        + 2
        + MAX_PAIRING_GRANT_BYTES
        + 1
        + 2
        + MAX_PAIRING_HANDLE_HINT_BYTES
        + 2
        + MAX_AGILE_SIG_BYTES)
    + 16;
/// Maximum hex body length of `xcrpaired2:<hex>` enforced BEFORE calling `hex_decode`.
pub const MAX_PAIRING_BUNDLE_HEX_LEN: usize = 2 * MAX_PAIRING_BUNDLE_WIRE_BYTES;
/// Exact hex body length of `xcrpair2:<hex>` (`ML-KEM-768` encapsulation key = `2,368` hex chars).
pub const PAIRING_REQUEST_HEX_LEN: usize = 2 * ML_KEM_768.encapsulation_key_bytes;

const PAIRING_PAYLOAD_TAG_SCOPED_GRANT: u8 = 1;
const PAIRING_PAYLOAD_TAG_FULL_MASTER_SEED: u8 = 2;

/// Unpacks the top 66 bits of a 32-byte digest into six 11-bit wordlist indices (`0..2048`).
fn unpack_six_11bit_indices(digest: &[u8; 32]) -> [u16; PAIRING_WORD_COUNT] {
    let mut out = [0u16; PAIRING_WORD_COUNT];
    for (w_idx, slot) in out.iter_mut().enumerate() {
        let bit_pos = w_idx * 11;
        let mut val = 0u16;
        for b in 0..11usize {
            let cur = bit_pos + b;
            let bit = (digest[cur >> 3] >> (7 - (cur & 7))) & 1;
            val = (val << 1) | u16::from(bit);
        }
        *slot = val;
    }
    out
}

fn indices_to_le_bytes(indices: &[u16; PAIRING_WORD_COUNT]) -> [u8; PAIRING_WORD_COUNT * 2] {
    let mut buf = [0u8; PAIRING_WORD_COUNT * 2];
    for (i, &w) in indices.iter().enumerate() {
        buf[i * 2..i * 2 + 2].copy_from_slice(&w.to_le_bytes());
    }
    buf
}

/// Derives the 6 11-bit word indices for a V1 `xcrpair1:` request key (`XCR.PAIRING.WORDS.V1`).
#[must_use]
pub fn derive_pairing_word_indices_v1(encaps_key_bytes: &[u8]) -> [u16; PAIRING_WORD_COUNT] {
    unpack_six_11bit_indices(&domain_hash(PAIRING_WORDS_DOMAIN_V1, &[encaps_key_bytes]).0)
}

/// Derives the 6 11-bit word indices for a V2 `xcrpair2:` request key (`XCR.PAIRING.WORDS.V2`).
#[must_use]
pub fn derive_pairing_word_indices_v2(encaps_key_bytes: &[u8]) -> [u16; PAIRING_WORD_COUNT] {
    unpack_six_11bit_indices(&domain_hash(PAIRING_WORDS_DOMAIN_V2, &[encaps_key_bytes]).0)
}

/// Constant-time comparison of two 6-word pairing codes (request code or confirmation SAS).
#[must_use]
pub fn ct_eq_pairing_indices(
    lhs: &[u16; PAIRING_WORD_COUNT],
    rhs: &[u16; PAIRING_WORD_COUNT],
) -> bool {
    let a = indices_to_le_bytes(lhs);
    let b = indices_to_le_bytes(rhs);
    ct_eq_slice(&a, &b)
}

/// Secret payload transferred by a mutually-authenticated V2 device pairing (`C-29a`).
///
/// Zeroized on drop, intentionally omits `Debug`.
pub enum PairingPayload {
    /// **Recommended default (`C-29a`):** transfers a fresh scoped device sub-key seed plus an
    /// optional serialized `LimitedKeyGrant` (spending cap / expiry / opcode allow-list), so
    /// compromising the companion device NEVER exposes the wallet's root `master_seed`.
    ScopedDeviceGrant {
        device_subkey_seed: ZeroizingSeed,
        grant_bytes: Vec<u8>,
    },
    /// Full-authority wallet migration transferring the root `master_seed`. Must only be used
    /// after explicit user confirmation for full device replacement.
    FullMasterSeed(ZeroizingSeed),
}

impl Drop for PairingPayload {
    fn drop(&mut self) {
        match self {
            Self::ScopedDeviceGrant { grant_bytes, .. } => zeroize_vec(grant_bytes),
            Self::FullMasterSeed(_) => {}
        }
    }
}

impl PairingPayload {
    fn kind_tag(&self) -> u8 {
        match self {
            Self::ScopedDeviceGrant { .. } => PAIRING_PAYLOAD_TAG_SCOPED_GRANT,
            Self::FullMasterSeed(_) => PAIRING_PAYLOAD_TAG_FULL_MASTER_SEED,
        }
    }
}

/// Result of completing a mutually-authenticated V2 pairing on the new device.
pub struct CompletedPairingV2 {
    /// Cryptographically verified account address of the approving sender device.
    pub sender_address: Address,
    /// Verified PQ public key of the approving sender device.
    pub sender_pubkey: PublicKey,
    /// Decrypted secret payload (scoped device grant or full master seed).
    pub payload: PairingPayload,
    /// Optional `@handle.xcr` hint.
    pub handle_hint: Option<String>,
    /// PAKE/KEM-derived 6-word mutual confirmation SAS indices verified by both devices.
    pub confirmation_sas: [u16; PAIRING_WORD_COUNT],
}

/// Result produced on the approving device by [`super::approve_device_pairing_v2`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovedPairingBundleV2 {
    /// Encoded `xcrpaired2:<hex>` URI to deliver to the new device.
    pub bundle_uri: String,
    /// 6-word PAKE/KEM-derived mutual confirmation SAS (`66 bits`) that the approving device MUST
    /// display so the user confirms it on the new device before importing (`C-29a`).
    pub confirmation_sas: [u16; PAIRING_WORD_COUNT],
}

/// Errors returned by mutually-authenticated V2 device pairing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevicePairingError {
    InvalidRequestPrefix,
    InvalidBundlePrefix,
    MalformedHex,
    InvalidEncapsulationKey,
    RequestWordsMismatch,
    UnsupportedSenderScheme,
    HandleHintTooLong,
    GrantTooLong,
    InvalidBundleLength,
    DecapsulationFailed,
    AuthenticationFailed,
    ConfirmationSasMismatch,
    UnexpectedSender,
    SenderSignatureInvalid,
    MalformedPayload,
}

impl fmt::Display for DevicePairingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidRequestPrefix => "invalid pairing request prefix (expected `xcrpair2:`)",
            Self::InvalidBundlePrefix => "invalid pairing bundle prefix (expected `xcrpaired2:`)",
            Self::MalformedHex => "malformed hex in pairing URI",
            Self::InvalidEncapsulationKey => "invalid ML-KEM-768 encapsulation key",
            Self::RequestWordsMismatch => {
                "SECURITY ALERT: 6-word pairing request code mismatch (possible MITM substitution)"
            }
            Self::UnsupportedSenderScheme => {
                "approving sender must use a self-contained PQ account key (Hybrid65/Hybrid87/SLH-DSA-256s)"
            }
            Self::HandleHintTooLong => "handle hint exceeds 64 bytes",
            Self::GrantTooLong => "scoped device grant exceeds maximum size",
            Self::InvalidBundleLength => "invalid `xcrpaired2:` bundle length",
            Self::DecapsulationFailed => "ML-KEM-768 decapsulation failed",
            Self::AuthenticationFailed => "pairing bundle AEAD authentication failed",
            Self::ConfirmationSasMismatch => {
                "SECURITY ALERT: mutual confirmation SAS mismatch; refusing unauthenticated bundle"
            }
            Self::UnexpectedSender => "pairing bundle was signed by an unexpected sender address",
            Self::SenderSignatureInvalid => "pairing bundle sender PQ signature is invalid",
            Self::MalformedPayload => "malformed pairing bundle payload framing",
        })
    }
}

impl core::error::Error for DevicePairingError {}

fn pairing_transcript_v2(
    ek: &[u8],
    kem_ct: &[u8],
    sender_pubkey: &PublicKey,
    payload_kind: u8,
) -> [u8; 32] {
    domain_hash(
        PAIRING_TRANSCRIPT_DOMAIN_V2,
        &[
            ek,
            kem_ct,
            &[sender_pubkey.scheme as u8],
            sender_pubkey.merkle_root.as_bytes(),
            &[payload_kind],
        ],
    )
    .0
}

fn pairing_confirm_sas_v2(
    shared_secret: &[u8; 32],
    transcript: &[u8; 32],
) -> ([u8; 32], [u16; PAIRING_WORD_COUNT]) {
    let sas_digest = domain_hash(PAIRING_CONFIRM_SAS_DOMAIN_V2, &[shared_secret, transcript]).0;
    let sas_indices = unpack_six_11bit_indices(&sas_digest);
    (sas_digest, sas_indices)
}

fn pairing_sender_auth_digest_v2(transcript: &[u8; 32], sas_digest: &[u8; 32]) -> Hash32 {
    domain_hash(PAIRING_SENDER_AUTH_DOMAIN_V2, &[transcript, sas_digest])
}

/// Single-use, `#![no_std]` ephemeral `ML-KEM-768` pairing session held on the new device (`C-29a`).
///
/// Consumed by value on [`Self::complete`], guaranteeing single-use ephemeral key erasure at
/// compile time, and zeroized automatically on drop even if abandoned.
pub struct DevicePairingSessionV2 {
    encaps_key: Vec<u8>,
    decaps_key: MlKemDecapsulationKey,
    request_word_indices: [u16; PAIRING_WORD_COUNT],
}

impl fmt::Debug for DevicePairingSessionV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevicePairingSessionV2")
            .field("encaps_key_len", &self.encaps_key.len())
            .field("request_word_indices", &self.request_word_indices)
            .finish_non_exhaustive()
    }
}

impl DevicePairingSessionV2 {
    /// Generates a fresh ephemeral `ML-KEM-768` pairing session from OS CSPRNG.
    #[must_use]
    pub fn new() -> Self {
        let (encaps_key, decaps_key) = ML_KEM_768.keygen();
        let request_word_indices = derive_pairing_word_indices_v2(&encaps_key);
        Self {
            encaps_key,
            decaps_key,
            request_word_indices,
        }
    }

    /// Deterministic constructor from explicit `(d, z)` `ML-KEM-768` keygen seeds.
    #[must_use]
    pub fn from_keygen_seeds(d: &[u8; 32], z: &[u8; 32]) -> Self {
        let (encaps_key, decaps_key) = ML_KEM_768.keygen_internal(d, z);
        let request_word_indices = derive_pairing_word_indices_v2(&encaps_key);
        Self {
            encaps_key,
            decaps_key,
            request_word_indices,
        }
    }

    #[must_use]
    pub fn encapsulation_key_bytes(&self) -> &[u8] {
        &self.encaps_key
    }

    #[must_use]
    pub const fn request_word_indices(&self) -> &[u16; PAIRING_WORD_COUNT] {
        &self.request_word_indices
    }

    /// Serializes the pairing request URI (`xcrpair2:<hex>`).
    #[must_use]
    pub fn request_uri(&self) -> String {
        format!(
            "{PAIRING_REQUEST_PREFIX_V2}{}",
            hex_encode(&self.encaps_key)
        )
    }

    /// Completes mutually-authenticated V2 pairing on the new device (`C-29a`), consuming `self`
    /// so the ephemeral `ML-KEM-768` secret key is immediately zeroized on return.
    ///
    /// Enforces [`MAX_PAIRING_BUNDLE_HEX_LEN`] BEFORE invoking `hex_decode`, and enforces all
    /// three security gates (AEAD, PAKE/KEM confirmation SAS, and sender PQ signature) before
    /// returning the decrypted payload.
    pub fn complete(
        self,
        bundle_uri: &str,
        expected_confirmation_sas: &[u16; PAIRING_WORD_COUNT],
        expected_sender_address: Option<&Address>,
    ) -> Result<CompletedPairingV2, DevicePairingError> {
        let hex_body = bundle_uri
            .trim()
            .strip_prefix(PAIRING_BUNDLE_PREFIX_V2)
            .ok_or(DevicePairingError::InvalidBundlePrefix)?;
        let ct_len = ML_KEM_768.ciphertext_bytes;
        // Wire header: `kem_ct (1088) || sender_scheme (1) || sender_root (32) || payload_kind (1)
        // || nonce (12) || ciphertext || tag (16)`.
        let header_len = ct_len + 1 + 32 + 1 + 12;
        let min_wire_len = header_len + 32 + 16;
        if hex_body.len() < 2 * min_wire_len || hex_body.len() > MAX_PAIRING_BUNDLE_HEX_LEN {
            return Err(DevicePairingError::InvalidBundleLength);
        }
        let wire = hex_decode(hex_body).ok_or(DevicePairingError::MalformedHex)?;
        if wire.len() < min_wire_len || wire.len() > MAX_PAIRING_BUNDLE_WIRE_BYTES {
            return Err(DevicePairingError::InvalidBundleLength);
        }

        let kem_ct = &wire[..ct_len];
        let scheme = SignatureScheme::from_u8(wire[ct_len])
            .ok_or(DevicePairingError::UnsupportedSenderScheme)?;
        let sender_root: [u8; 32] = wire[ct_len + 1..ct_len + 33]
            .try_into()
            .map_err(|_| DevicePairingError::InvalidBundleLength)?;
        let sender_pubkey = PublicKey {
            scheme,
            merkle_root: Hash32::from_bytes(sender_root),
        };
        let sender_address = sender_pubkey.to_address();
        if let Some(expected_addr) = expected_sender_address
            && &sender_address != expected_addr
        {
            return Err(DevicePairingError::UnexpectedSender);
        }
        let payload_kind = wire[ct_len + 33];
        if !matches!(
            payload_kind,
            PAIRING_PAYLOAD_TAG_SCOPED_GRANT | PAIRING_PAYLOAD_TAG_FULL_MASTER_SEED
        ) {
            return Err(DevicePairingError::MalformedPayload);
        }
        let nonce: [u8; 12] = wire[ct_len + 34..header_len]
            .try_into()
            .map_err(|_| DevicePairingError::InvalidBundleLength)?;
        if is_zero_nonce(&nonce) {
            return Err(DevicePairingError::AuthenticationFailed);
        }
        let tag_offset = wire.len() - 16;
        let tag: [u8; 16] = wire[tag_offset..]
            .try_into()
            .map_err(|_| DevicePairingError::InvalidBundleLength)?;
        let mut pt = wire[header_len..tag_offset].to_vec();

        let mut shared_secret = ML_KEM_768
            .decapsulate(&self.decaps_key, kem_ct)
            .map_err(|_| {
                zeroize_vec(&mut pt);
                DevicePairingError::DecapsulationFailed
            })?;
        let transcript =
            pairing_transcript_v2(&self.encaps_key, kem_ct, &sender_pubkey, payload_kind);
        let (mut sas_digest, confirmation_sas) =
            pairing_confirm_sas_v2(&shared_secret, &transcript);
        let mut aead_key =
            domain_hash(PAIRING_AEAD_KEY_DOMAIN_V2, &[&shared_secret, &transcript]).0;
        zeroize_bytes(&mut shared_secret);

        if !ct_eq_pairing_indices(&confirmation_sas, expected_confirmation_sas) {
            zeroize_bytes(&mut sas_digest);
            zeroize_bytes(&mut aead_key);
            zeroize_vec(&mut pt);
            return Err(DevicePairingError::ConfirmationSasMismatch);
        }

        let opened = open_in_place(&aead_key, &nonce, &transcript, &mut pt, &tag);
        zeroize_bytes(&mut aead_key);
        if !opened {
            zeroize_bytes(&mut sas_digest);
            zeroize_vec(&mut pt);
            return Err(DevicePairingError::AuthenticationFailed);
        }

        let parsed = (|| -> Result<(PairingPayload, Option<String>), DevicePairingError> {
            let mut pos = 0usize;
            fn take<'a>(
                buf: &'a [u8],
                p: &mut usize,
                n: usize,
            ) -> Result<&'a [u8], DevicePairingError> {
                let end = p
                    .checked_add(n)
                    .ok_or(DevicePairingError::MalformedPayload)?;
                let s = buf
                    .get(*p..end)
                    .ok_or(DevicePairingError::MalformedPayload)?;
                *p = end;
                Ok(s)
            }
            let mut seed_raw: [u8; 32] = take(&pt, &mut pos, 32)?
                .try_into()
                .map_err(|_| DevicePairingError::MalformedPayload)?;
            let seed = ZeroizingSeed::new(seed_raw);
            zeroize_bytes(&mut seed_raw);

            let grant_len = u16::from_le_bytes(
                take(&pt, &mut pos, 2)?
                    .try_into()
                    .map_err(|_| DevicePairingError::MalformedPayload)?,
            ) as usize;
            if grant_len > MAX_PAIRING_GRANT_BYTES {
                return Err(DevicePairingError::GrantTooLong);
            }
            let grant_bytes = take(&pt, &mut pos, grant_len)?.to_vec();
            let payload = match payload_kind {
                PAIRING_PAYLOAD_TAG_SCOPED_GRANT => PairingPayload::ScopedDeviceGrant {
                    device_subkey_seed: seed,
                    grant_bytes,
                },
                PAIRING_PAYLOAD_TAG_FULL_MASTER_SEED => {
                    if !grant_bytes.is_empty() {
                        return Err(DevicePairingError::MalformedPayload);
                    }
                    PairingPayload::FullMasterSeed(seed)
                }
                _ => return Err(DevicePairingError::MalformedPayload),
            };

            let has_hint = take(&pt, &mut pos, 1)?[0];
            let hint_len = u16::from_le_bytes(
                take(&pt, &mut pos, 2)?
                    .try_into()
                    .map_err(|_| DevicePairingError::MalformedPayload)?,
            ) as usize;
            let handle_hint = match has_hint {
                0 if hint_len == 0 => None,
                1 if hint_len > 0 && hint_len <= MAX_PAIRING_HANDLE_HINT_BYTES => {
                    let s = core::str::from_utf8(take(&pt, &mut pos, hint_len)?)
                        .map_err(|_| DevicePairingError::MalformedPayload)?;
                    Some(s.to_string())
                }
                _ => return Err(DevicePairingError::MalformedPayload),
            };

            let sig_len = u16::from_le_bytes(
                take(&pt, &mut pos, 2)?
                    .try_into()
                    .map_err(|_| DevicePairingError::MalformedPayload)?,
            ) as usize;
            if sig_len == 0 || sig_len > MAX_AGILE_SIG_BYTES {
                return Err(DevicePairingError::SenderSignatureInvalid);
            }
            let sig_bytes = take(&pt, &mut pos, sig_len)?;
            if pos != pt.len() {
                return Err(DevicePairingError::MalformedPayload);
            }

            let sig = Signature::from_bytes(sig_bytes)
                .ok_or(DevicePairingError::SenderSignatureInvalid)?;
            let embedded_pk = extract_self_contained_pubkey(&sig)
                .ok_or(DevicePairingError::SenderSignatureInvalid)?;
            if embedded_pk != sender_pubkey {
                return Err(DevicePairingError::SenderSignatureInvalid);
            }
            let auth_digest = pairing_sender_auth_digest_v2(&transcript, &sas_digest);
            if !sender_pubkey.verify(auth_digest.as_bytes(), &sig) {
                return Err(DevicePairingError::SenderSignatureInvalid);
            }
            Ok((payload, handle_hint))
        })();

        zeroize_bytes(&mut sas_digest);
        zeroize_vec(&mut pt);
        let (payload, handle_hint) = parsed?;
        Ok(CompletedPairingV2 {
            sender_address,
            sender_pubkey,
            payload,
            handle_hint,
            confirmation_sas,
        })
    }
}

impl Default for DevicePairingSessionV2 {
    fn default() -> Self {
        Self::new()
    }
}

/// Pure, explicit-nonce implementation of V2 device pairing approval (`C-29a`).
///
/// Enforces exact [`PAIRING_REQUEST_HEX_LEN`] BEFORE invoking `hex_decode`, and rejects an
/// all-zero `nonce`.
pub fn approve_device_pairing_v2_with_nonce(
    request_uri: &str,
    expected_request_words: &[u16; PAIRING_WORD_COUNT],
    sender_keypair: &mut Keypair,
    payload: &PairingPayload,
    handle_hint: Option<&str>,
    nonce: [u8; 12],
) -> Result<ApprovedPairingBundleV2, DevicePairingError> {
    if is_zero_nonce(&nonce) {
        return Err(DevicePairingError::AuthenticationFailed);
    }
    let hex_body = request_uri
        .trim()
        .strip_prefix(PAIRING_REQUEST_PREFIX_V2)
        .ok_or(DevicePairingError::InvalidRequestPrefix)?;
    if hex_body.len() != PAIRING_REQUEST_HEX_LEN {
        return Err(DevicePairingError::InvalidEncapsulationKey);
    }
    let ek = hex_decode(hex_body).ok_or(DevicePairingError::MalformedHex)?;
    if ek.len() != ML_KEM_768.encapsulation_key_bytes || !ML_KEM_768.check_encapsulation_key(&ek) {
        return Err(DevicePairingError::InvalidEncapsulationKey);
    }
    let derived_words = derive_pairing_word_indices_v2(&ek);
    if !ct_eq_pairing_indices(&derived_words, expected_request_words) {
        return Err(DevicePairingError::RequestWordsMismatch);
    }

    let sender_pubkey = sender_keypair.public_key();
    if !matches!(
        sender_pubkey.scheme,
        SignatureScheme::HybridSchnorr25519MlDsa65
            | SignatureScheme::HybridMlDsa87
            | SignatureScheme::SlhDsa256s
    ) {
        return Err(DevicePairingError::UnsupportedSenderScheme);
    }

    let clean_hint = match handle_hint.map(str::trim).filter(|h| !h.is_empty()) {
        Some(h) if h.len() > MAX_PAIRING_HANDLE_HINT_BYTES => {
            return Err(DevicePairingError::HandleHintTooLong);
        }
        other => other,
    };

    let (seed_bytes, grant_slice): (&[u8; 32], &[u8]) = match payload {
        PairingPayload::ScopedDeviceGrant {
            device_subkey_seed,
            grant_bytes,
        } => {
            if grant_bytes.len() > MAX_PAIRING_GRANT_BYTES {
                return Err(DevicePairingError::GrantTooLong);
            }
            (device_subkey_seed.as_bytes(), grant_bytes.as_slice())
        }
        PairingPayload::FullMasterSeed(seed) => (seed.as_bytes(), &[]),
    };
    let payload_kind = payload.kind_tag();

    let (mut shared_secret, kem_ct) = ML_KEM_768
        .encapsulate(&ek)
        .map_err(|_| DevicePairingError::InvalidEncapsulationKey)?;
    let transcript = pairing_transcript_v2(&ek, &kem_ct, &sender_pubkey, payload_kind);
    let (mut sas_digest, confirmation_sas) = pairing_confirm_sas_v2(&shared_secret, &transcript);
    let mut aead_key = domain_hash(PAIRING_AEAD_KEY_DOMAIN_V2, &[&shared_secret, &transcript]).0;
    zeroize_bytes(&mut shared_secret);

    let auth_digest = pairing_sender_auth_digest_v2(&transcript, &sas_digest);
    zeroize_bytes(&mut sas_digest);
    let sender_sig = sender_keypair
        .sign_self_contained(auth_digest.as_bytes())
        .ok_or(DevicePairingError::UnsupportedSenderScheme)?
        .to_bytes();
    let sig_len =
        u16::try_from(sender_sig.len()).map_err(|_| DevicePairingError::UnsupportedSenderScheme)?;

    let hint_bytes = clean_hint.map_or(&[][..], str::as_bytes);
    let mut pt = Vec::with_capacity(
        32 + 2 + grant_slice.len() + 1 + 2 + hint_bytes.len() + 2 + sender_sig.len(),
    );
    pt.extend_from_slice(seed_bytes);
    pt.extend_from_slice(&(grant_slice.len() as u16).to_le_bytes());
    pt.extend_from_slice(grant_slice);
    pt.push(u8::from(clean_hint.is_some()));
    pt.extend_from_slice(&(hint_bytes.len() as u16).to_le_bytes());
    pt.extend_from_slice(hint_bytes);
    pt.extend_from_slice(&sig_len.to_le_bytes());
    pt.extend_from_slice(&sender_sig);

    let tag = seal_in_place(&aead_key, &nonce, &transcript, &mut pt);
    zeroize_bytes(&mut aead_key);

    let mut wire = Vec::with_capacity(kem_ct.len() + 1 + 32 + 1 + 12 + pt.len() + 16);
    wire.extend_from_slice(&kem_ct);
    wire.push(sender_pubkey.scheme as u8);
    wire.extend_from_slice(sender_pubkey.merkle_root.as_bytes());
    wire.push(payload_kind);
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&pt);
    wire.extend_from_slice(&tag);
    zeroize_vec(&mut pt);

    Ok(ApprovedPairingBundleV2 {
        bundle_uri: format!("{PAIRING_BUNDLE_PREFIX_V2}{}", hex_encode(&wire)),
        confirmation_sas,
    })
}
