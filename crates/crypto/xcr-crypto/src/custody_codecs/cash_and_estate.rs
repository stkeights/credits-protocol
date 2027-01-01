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

//! Pure, zero-I/O, `#![no_std]` cash-link (`xcrcash1_`) and estate-seal (`xcrestate1_`) codecs.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]` & `[CUSTODY-STORAGE-FROZEN]`: Changing cash-link Argon2id parameters,
//!   checksum domains, or estate-seal AEAD AAD breaks off-chain cash-link and inheritance cards.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::base64url::{b64url_decode, b64url_encode};
use xcr_primitives::{Address, Amount, Hash32};

use crate::argon2::{Argon2Params, Argon2Variant, argon2};
use crate::chacha20poly1305::{open_in_place, seal_in_place};
use crate::constant_time::ct_eq_slice;
use crate::domain_hash::domain_hash;
use crate::zeroize::{ZeroizingSeed, zeroize_bytes, zeroize_vec};

use super::is_zero_nonce;

// ============================================================================================== //
// 3. Cash Links (`xcrcash1_`, Argon2id `XCR.CASH_LINK.*`)                                        //
// ============================================================================================== //

pub const CASH_LINK_PREFIX: &str = "xcrcash1_";
pub const CASH_LINK_VERSION: u8 = 2;
pub const CASH_LINK_KDF_MEMORY_KIB: u32 = 64 * 1024;
pub const CASH_LINK_DEFAULT_KDF_ROUNDS: u8 = 8;
pub const CASH_LINK_MAX_KDF_ROUNDS: u8 = 32;
pub const CASH_LINK_MIN_PIN_CHARS: usize = 4;
pub const CASH_LINK_MAX_PIN_BYTES: usize = 128;
pub const CASH_LINK_KDF_SALT_DOMAIN: &str = "XCR.CASH_LINK.KDF_SALT.V2";
pub const CASH_LINK_ARGON2_AD: &[u8] = b"XCR.CASH_LINK.ARGON2ID.V2";
pub const CASH_LINK_CLAIM_SEED_DOMAIN: &str = "XCR.CASH_LINK.CLAIM_SEED.V2";
pub const CASH_LINK_CHECKSUM_DOMAIN: &str = "XCR.CASH_LINK.CHECKSUM.V1";
pub const CASH_LINK_CODE_BYTES: usize = 1 + 1 + 1 + 32 + 32 + 32 + 16 + 8 + 4;
/// Hard ceiling on the base64url body length of `xcrcash1_<code>` (127 bytes encodes to 170 chars;
/// 512 bytes tolerates wrapped SMS/QR whitespace while rejecting OOM payloads before decoding).
pub const MAX_CASH_LINK_TEXT_BODY_LEN: usize = 512;
const CASH_LINK_FLAG_PIN_REQUIRED: u8 = 1;

/// Errors returned by cash-link PIN normalization, KDF derivation, or code decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CashLinkCodecError {
    Malformed,
    BadChecksum,
    UnsupportedVersion(u8),
    RetiredVersion(u8),
    BadKdfRounds(u8),
    PinTooShort,
    PinTooLong,
    PinNotPlainText,
}

impl fmt::Display for CashLinkCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed cash link code"),
            Self::BadChecksum => f.write_str("cash link checksum mismatch"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported cash link version {v}"),
            Self::RetiredVersion(v) => write!(f, "retired cash link version {v}"),
            Self::BadKdfRounds(r) => write!(f, "invalid cash link KDF rounds {r}"),
            Self::PinTooShort => f.write_str("cash link PIN too short"),
            Self::PinTooLong => f.write_str("cash link PIN too long"),
            Self::PinNotPlainText => f.write_str("cash link PIN must be printable ASCII"),
        }
    }
}

impl core::error::Error for CashLinkCodecError {}

/// Validates and trims a cash-link PIN (`4..=128` printable ASCII bytes).
pub fn normalize_cash_link_pin(pin: &str) -> Result<&str, CashLinkCodecError> {
    let pin = pin.trim();
    if !pin.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(CashLinkCodecError::PinNotPlainText);
    }
    if pin.len() < CASH_LINK_MIN_PIN_CHARS {
        return Err(CashLinkCodecError::PinTooShort);
    }
    if pin.len() > CASH_LINK_MAX_PIN_BYTES {
        return Err(CashLinkCodecError::PinTooLong);
    }
    Ok(pin)
}

/// Derives a cash-link claim seed using RFC 9106 Argon2id (`64 MiB`, `kdf_rounds` passes, `1` lane).
pub fn derive_cash_link_seed(
    secret: &[u8; 32],
    pin: Option<&str>,
    kdf_rounds: u8,
) -> Result<ZeroizingSeed, CashLinkCodecError> {
    derive_cash_link_seed_with_mem(secret, pin, kdf_rounds, CASH_LINK_KDF_MEMORY_KIB)
}

/// Parameterized variant of [`derive_cash_link_seed`] allowing lower memory in unit tests.
pub fn derive_cash_link_seed_with_mem(
    secret: &[u8; 32],
    pin: Option<&str>,
    kdf_rounds: u8,
    m_kib: u32,
) -> Result<ZeroizingSeed, CashLinkCodecError> {
    if kdf_rounds == 0 || kdf_rounds > CASH_LINK_MAX_KDF_ROUNDS {
        return Err(CashLinkCodecError::BadKdfRounds(kdf_rounds));
    }
    let pin = pin.map(normalize_cash_link_pin).transpose()?;
    let (pin_tag, pin_bytes) = match pin {
        Some(p) => (1u8, p.as_bytes()),
        None => (0u8, &[][..]),
    };
    let mut password = Vec::with_capacity(1 + pin_bytes.len());
    password.push(pin_tag);
    password.extend_from_slice(pin_bytes);
    let mut salt = domain_hash(
        CASH_LINK_KDF_SALT_DOMAIN,
        &[&[CASH_LINK_VERSION], &[kdf_rounds], secret],
    )
    .0;
    let mut state = [0u8; 32];
    let run = argon2(
        Argon2Variant::Id,
        Argon2Params {
            m_kib,
            t: u32::from(kdf_rounds),
            p: 1,
        },
        &password,
        &salt,
        secret,
        CASH_LINK_ARGON2_AD,
        &mut state,
    );
    zeroize_vec(&mut password);
    zeroize_bytes(&mut salt);
    run.map_err(|_| CashLinkCodecError::BadKdfRounds(kdf_rounds))?;
    let mut seed = domain_hash(CASH_LINK_CLAIM_SEED_DOMAIN, &[&state]).0;
    zeroize_bytes(&mut state);
    let wrapped = ZeroizingSeed::new(seed);
    zeroize_bytes(&mut seed);
    Ok(wrapped)
}

/// Binary cash-link record carried inside `xcrcash1_<code>`.
#[derive(Clone, PartialEq, Eq)]
pub struct CashLinkRecord {
    pub secret: [u8; 32],
    pub claim_id: Hash32,
    pub sender: Address,
    pub amount: Amount,
    pub expiry_unix: u64,
    pub pin_required: bool,
    pub kdf_rounds: u8,
}

impl Drop for CashLinkRecord {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret);
    }
}

impl fmt::Debug for CashLinkRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CashLinkRecord")
            .field("secret", &"<hidden>")
            .field("claim_id", &self.claim_id)
            .field("sender", &self.sender)
            .field("amount", &self.amount)
            .field("expiry_unix", &self.expiry_unix)
            .field("pin_required", &self.pin_required)
            .field("kdf_rounds", &self.kdf_rounds)
            .finish()
    }
}

/// Computes the 4-byte cash-link checksum over `body` (`123` bytes).
#[must_use]
pub fn cash_link_checksum(body: &[u8]) -> [u8; 4] {
    let h = domain_hash(CASH_LINK_CHECKSUM_DOMAIN, &[body]).0;
    [h[0], h[1], h[2], h[3]]
}

impl CashLinkRecord {
    /// Encodes into the 127-byte binary cash-link code (before base64url).
    #[must_use]
    pub fn to_code_bytes(&self) -> [u8; CASH_LINK_CODE_BYTES] {
        let mut raw = [0u8; CASH_LINK_CODE_BYTES];
        raw[0] = CASH_LINK_VERSION;
        raw[1] = if self.pin_required {
            CASH_LINK_FLAG_PIN_REQUIRED
        } else {
            0
        };
        raw[2] = self.kdf_rounds;
        raw[3..35].copy_from_slice(&self.secret);
        raw[35..67].copy_from_slice(self.claim_id.as_bytes());
        raw[67..99].copy_from_slice(self.sender.as_bytes());
        raw[99..115].copy_from_slice(&self.amount.bits().to_le_bytes());
        raw[115..123].copy_from_slice(&self.expiry_unix.to_le_bytes());
        let sum = cash_link_checksum(&raw[..123]);
        raw[123..127].copy_from_slice(&sum);
        raw
    }

    /// Encodes into `xcrcash1_<base64url>`.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut raw = self.to_code_bytes();
        let text = format!("{CASH_LINK_PREFIX}{}", b64url_encode(&raw));
        zeroize_bytes(&mut raw);
        text
    }

    /// Decodes from the 127-byte binary cash-link payload.
    pub fn from_code_bytes(raw: &[u8]) -> Result<Self, CashLinkCodecError> {
        match raw.first() {
            Some(&CASH_LINK_VERSION) => {}
            Some(&v) if v < CASH_LINK_VERSION && raw.len() == CASH_LINK_CODE_BYTES => {
                return Err(CashLinkCodecError::RetiredVersion(v));
            }
            Some(&v) if raw.len() >= CASH_LINK_CODE_BYTES => {
                return Err(CashLinkCodecError::UnsupportedVersion(v));
            }
            _ => return Err(CashLinkCodecError::Malformed),
        }
        if raw.len() != CASH_LINK_CODE_BYTES {
            return Err(CashLinkCodecError::Malformed);
        }
        let (body, sum) = raw.split_at(CASH_LINK_CODE_BYTES - 4);
        if !ct_eq_slice(&cash_link_checksum(body), sum) {
            return Err(CashLinkCodecError::BadChecksum);
        }
        let flags = body[1];
        if flags & !CASH_LINK_FLAG_PIN_REQUIRED != 0 {
            return Err(CashLinkCodecError::Malformed);
        }
        let kdf_rounds = body[2];
        if kdf_rounds == 0 || kdf_rounds > CASH_LINK_MAX_KDF_ROUNDS {
            return Err(CashLinkCodecError::BadKdfRounds(kdf_rounds));
        }
        let amount = Amount::from_bits(u128::from_le_bytes(
            body[99..115]
                .try_into()
                .map_err(|_| CashLinkCodecError::Malformed)?,
        ));
        if amount.is_zero() {
            return Err(CashLinkCodecError::Malformed);
        }
        Ok(Self {
            secret: body[3..35]
                .try_into()
                .map_err(|_| CashLinkCodecError::Malformed)?,
            claim_id: Hash32::from_bytes(
                body[35..67]
                    .try_into()
                    .map_err(|_| CashLinkCodecError::Malformed)?,
            ),
            sender: Address::from_bytes(
                body[67..99]
                    .try_into()
                    .map_err(|_| CashLinkCodecError::Malformed)?,
            ),
            amount,
            expiry_unix: u64::from_le_bytes(
                body[115..123]
                    .try_into()
                    .map_err(|_| CashLinkCodecError::Malformed)?,
            ),
            pin_required: flags & CASH_LINK_FLAG_PIN_REQUIRED != 0,
            kdf_rounds,
        })
    }

    /// Decodes from `xcrcash1_<base64url>`, enforcing [`MAX_CASH_LINK_TEXT_BODY_LEN`] BEFORE
    /// invoking `b64url_decode` to prevent OOM on untrusted inputs.
    pub fn from_text(text: &str) -> Result<Self, CashLinkCodecError> {
        let code = text
            .trim()
            .strip_prefix(CASH_LINK_PREFIX)
            .ok_or(CashLinkCodecError::Malformed)?;
        if code.len() > MAX_CASH_LINK_TEXT_BODY_LEN {
            return Err(CashLinkCodecError::Malformed);
        }
        let mut raw = b64url_decode(code).ok_or(CashLinkCodecError::Malformed)?;
        let out = Self::from_code_bytes(&raw);
        zeroize_vec(&mut raw);
        out
    }
}

// ============================================================================================== //
// 4. Estate Seal (`xcrestate1_`, `XCR.ESTATE.SEAL.*`)                                            //
// ============================================================================================== //

pub const ESTATE_CARD_PREFIX: &str = "xcrestate1_";
pub const ESTATE_CARD_VERSION: u8 = 1;
pub const ESTATE_SEAL_AAD_PREFIX: &[u8] = b"XCR.ESTATE.SEAL.AAD.V1";
pub const ESTATE_SEAL_KEY_DOMAIN: &str = "XCR.ESTATE.SEAL.KEY.V1";
pub const ESTATE_SEAL_NONCE_DOMAIN: &str = "XCR.ESTATE.SEAL.NONCE.V1";
pub const ESTATE_SEAL_SHARES_DOMAIN: &str = "XCR.ESTATE.SEAL.SHARES.V1";
pub const ESTATE_SEAL_ID_DOMAIN: &str = "XCR.ESTATE.SEAL.ID.V1";
pub const ESTATE_SEAL_CARD_CHK_DOMAIN: &str = "XCR.ESTATE.SEAL.CARD_CHK.V1";
pub const MAX_ESTATE_KEY_BYTES: usize = 8_192;
pub const MAX_ESTATE_LETTER_BYTES: usize = 510;

/// Builds the AEAD associated data for an estate seal (`XCR.ESTATE.SEAL.AAD.V1 || v || k || n`).
#[must_use]
pub fn estate_seal_aad(version: u8, threshold: u8, total_cards: u8) -> Vec<u8> {
    let mut aad = ESTATE_SEAL_AAD_PREFIX.to_vec();
    aad.extend_from_slice(&[version, threshold, total_cards]);
    aad
}

/// Computes the 8-byte anonymous estate ID from ciphertext metadata.
#[must_use]
pub fn estate_id_of(
    version: u8,
    threshold: u8,
    total_cards: u8,
    nonce: &[u8; 12],
    sealed: &[u8],
    tag: &[u8; 16],
) -> [u8; 8] {
    let h = domain_hash(
        ESTATE_SEAL_ID_DOMAIN,
        &[&[version, threshold, total_cards], nonce, sealed, tag],
    );
    let mut id = [0u8; 8];
    id.copy_from_slice(&h.0[..8]);
    id
}

/// Computes the 4-byte estate guardian card checksum over the card body.
#[must_use]
pub fn estate_card_checksum(body: &[u8]) -> [u8; 4] {
    let h = domain_hash(ESTATE_SEAL_CARD_CHK_DOMAIN, &[body]);
    let mut out = [0u8; 4];
    out.copy_from_slice(&h.0[..4]);
    out
}

/// Seals encoded estate kit plaintext bytes with ChaCha20-Poly1305, returning `(ciphertext, tag)`.
/// Rejects an all-zero nonce.
pub fn try_seal_estate_kit_bytes(
    key: &[u8; 32],
    nonce: &[u8; 12],
    version: u8,
    threshold: u8,
    total_cards: u8,
    plain_kit: &[u8],
) -> Option<(Vec<u8>, [u8; 16])> {
    if is_zero_nonce(nonce) {
        return None;
    }
    let aad = estate_seal_aad(version, threshold, total_cards);
    let mut ct = plain_kit.to_vec();
    let tag = seal_in_place(key, nonce, &aad, &mut ct);
    Some((ct, tag))
}

/// Opens an estate kit sealed by [`try_seal_estate_kit_bytes`].
pub fn open_estate_kit_bytes(
    key: &[u8; 32],
    nonce: &[u8; 12],
    version: u8,
    threshold: u8,
    total_cards: u8,
    sealed: &[u8],
    tag: &[u8; 16],
) -> Option<Vec<u8>> {
    if is_zero_nonce(nonce) {
        return None;
    }
    let aad = estate_seal_aad(version, threshold, total_cards);
    let mut pt = sealed.to_vec();
    if !open_in_place(key, nonce, &aad, &mut pt, tag) {
        zeroize_vec(&mut pt);
        return None;
    }
    Some(pt)
}
