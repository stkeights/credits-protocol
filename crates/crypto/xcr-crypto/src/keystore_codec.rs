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

//! Pure, deterministic, zero-I/O `#![no_std]` wallet keystore byte codecs for `XCRENC06`
//! (two-slot Argon2id + ChaCha20-Poly1305), `XCRENC05` (one-slot Argon2id), legacy
//! `XCRENC01`–`XCRENC04` read-only/migration codecs, plaintext `XCRSEED1`, and versioned
//! key-file header inspection (`KeyFileFamily`).
//!
//! Post-launch change impact: `[CUSTODY-STORAGE-FROZEN]`
//! (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! All `XCRSEED1` and `XCRENC01`–`XCRENC06` magics, KDF parameters, AEAD associated data, and
//! slot layouts are permanently frozen on disk. Introduce a new version magic (`XCRENC07`)
//! rather than mutating existing formats.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use core::fmt;
use core::ops::Range;

use crate::argon2::{Argon2Params, Argon2Variant, argon2};
use crate::chacha20poly1305::{open_in_place, seal_in_place};
use crate::constant_time::ct_eq_slice;
use crate::domain_hash::domain_hash;
use crate::zeroize::{ZeroizingSeed, zeroize_bytes, zeroize_slice};

// ============================================================================================== //
// Versioned Key-File Header Inspection (`KeyFileFamily`)                                         //
// ============================================================================================== //

/// One family of versioned Credits key files: magic prefix, version width, and newest version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyFileFamily {
    /// Magic prefix before the decimal version (e.g. `"XCRENC"`).
    pub name: &'static str,
    /// Number of decimal digits in a binary header (`2` for `XCRENC06`), or `0` for text files
    /// whose version runs to the first whitespace or EOF (`XCR_GUARDIAN_KEY_V1 ...`).
    pub digits: usize,
    /// Newest format version this build reads and writes.
    pub newest: u32,
    /// Human-readable file kind for diagnostics.
    pub what: &'static str,
}

/// Plaintext wallet seed file: `XCRSEED1` + 32-byte master seed.
pub const PLAIN_WALLET: KeyFileFamily = KeyFileFamily {
    name: "XCRSEED",
    digits: 1,
    newest: 1,
    what: "wallet file",
};

/// Passphrase-sealed wallet file: `XCRENC01`..`XCRENC06`.
pub const SEALED_WALLET: KeyFileFamily = KeyFileFamily {
    name: "XCRENC",
    digits: 2,
    newest: 6,
    what: "wallet file",
};

/// Node peer/validator identity file: `XCRNKEY1` + 32-byte seed.
pub const NODE_IDENTITY: KeyFileFamily = KeyFileFamily {
    name: "XCRNKEY",
    digits: 1,
    newest: 1,
    what: "node identity file",
};

/// Device guardian key record (`XCR_GUARDIAN_KEY_V1 ...`).
pub const GUARDIAN_KEY: KeyFileFamily = KeyFileFamily {
    name: "XCR_GUARDIAN_KEY_V",
    digits: 0,
    newest: 1,
    what: "guardian key file",
};

/// WOTS+ next-unused-leaf record (`XCR_WOTS_NEXT_LEAF_V1 ...`).
pub const WOTS_LEAF_COUNTER: KeyFileFamily = KeyFileFamily {
    name: "XCR_WOTS_NEXT_LEAF_V",
    digits: 0,
    newest: 1,
    what: "guardian key usage record",
};

/// Every versioned key-file family.
pub const KEY_FILE_FAMILIES: [KeyFileFamily; 5] = [
    PLAIN_WALLET,
    SEALED_WALLET,
    NODE_IDENTITY,
    GUARDIAN_KEY,
    WOTS_LEAF_COUNTER,
];

impl KeyFileFamily {
    /// Parses the version number from `raw`'s header if it begins with this family's prefix.
    pub fn version(&self, raw: &[u8]) -> Option<u32> {
        let rest = raw.strip_prefix(self.name.as_bytes())?;
        let digits = if self.digits == 0 {
            let n = rest.iter().take_while(|b| b.is_ascii_digit()).count();
            match rest.get(n) {
                None => &rest[..n],
                Some(b) if b.is_ascii_whitespace() => &rest[..n],
                Some(_) => return None,
            }
        } else {
            rest.get(..self.digits)?
        };
        if digits.is_empty() || digits.len() > 9 || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        core::str::from_utf8(digits).ok()?.parse().ok()
    }

    /// Returns `Some(version)` when `raw` carries a version strictly newer than [`Self::newest`].
    pub fn newer_version(&self, raw: &[u8]) -> Option<u32> {
        self.version(raw).filter(|v| *v > self.newest)
    }

    /// Formats the magic string for `version` (e.g. `"XCRENC06"`, `"XCR_GUARDIAN_KEY_V1"`).
    pub fn magic(&self, version: u32) -> String {
        format!("{}{:0width$}", self.name, version, width = self.digits)
    }
}

// ============================================================================================== //
// Format Magics, Sizes, KDF Parameters & Error/Role Types                                        //
// ============================================================================================== //

/// Plaintext unencrypted wallet file magic (`40` bytes: `XCRSEED1 || 32B seed`).
pub const PLAIN_WALLET_MAGIC: [u8; 8] = *b"XCRSEED1";
/// Length of a plaintext `XCRSEED1` wallet file.
pub const PLAIN_WALLET_LEN: usize = 40;

/// Legacy v1 one-slot magic (`80` bytes, `64 KiB` scratchpad KDF). Read-only.
pub const ENCRYPTED_WALLET_MAGIC: [u8; 8] = *b"XCRENC01";
/// Legacy v2 two-slot magic (`152` bytes, `64 KiB` scratchpad KDF). Read-only.
pub const PAIRED_WALLET_MAGIC: [u8; 8] = *b"XCRENC02";
/// Legacy v3 one-slot magic (`80` bytes, `16 MiB` scratchpad KDF). Read-only.
pub const HARDENED_WALLET_MAGIC: [u8; 8] = *b"XCRENC03";
/// Legacy v4 two-slot magic (`152` bytes, `16 MiB` scratchpad KDF). Read-only.
pub const PAIRED_HARDENED_WALLET_MAGIC: [u8; 8] = *b"XCRENC04";

/// One-slot Argon2id + ChaCha20-Poly1305 magic (`85` bytes).
pub const ONE_SLOT_WALLET_MAGIC: [u8; 8] = *b"XCRENC05";
/// Two-slot Argon2id + ChaCha20-Poly1305 magic (`150` bytes).
pub const PAIRED_ARGON2_WALLET_MAGIC: [u8; 8] = *b"XCRENC06";

/// Argon2id keystore header length: `magic (8B) || m_kib (4B LE) || t (4B LE) || p (4B LE)`.
pub const KEYSTORE_HEADER_LEN: usize = 8 + 4 + 4 + 4;
/// One Argon2id keystore slot length: `salt (16B) || ct(seed || role) (33B) || poly1305_tag (16B)`.
pub const KEYSTORE_SLOT_LEN: usize = 16 + 33 + 16;
/// Full length of a one-slot `XCRENC05` keystore (`85` bytes).
pub const ONE_SLOT_WALLET_LEN: usize = KEYSTORE_HEADER_LEN + KEYSTORE_SLOT_LEN;
/// Full length of a two-slot `XCRENC06` keystore (`150` bytes).
pub const PAIRED_WALLET_LEN: usize = KEYSTORE_HEADER_LEN + 2 * KEYSTORE_SLOT_LEN;

/// Full length of a legacy one-slot `XCRENC01` / `XCRENC03` keystore (`80` bytes).
pub const ENCRYPTED_WALLET_LEN: usize = 80;
/// One legacy two-slot `XCRENC02` / `XCRENC04` slot length (`72` bytes).
pub const LEGACY_SLOT_LEN: usize = 16 + 8 + 32 + 16;
/// Full length of a legacy two-slot `XCRENC02` / `XCRENC04` keystore (`152` bytes).
pub const LEGACY_PAIRED_WALLET_LEN: usize = 8 + 2 * LEGACY_SLOT_LEN;

/// Production Argon2id KDF cost for new keystores: `64 MiB`, `3` passes, `1` lane.
pub const KEYSTORE_KDF: Argon2Params = Argon2Params {
    m_kib: 64 * 1024,
    t: 3,
    p: 1,
};

/// Associated data bound into Argon2id keystore key derivation (`XCRENC05` / `XCRENC06`).
pub const KEYSTORE_ARGON2ID_AD: &[u8] = b"XCR.KEYSTORE.ARGON2ID.V1";

/// Maximum Argon2id memory accepted from an untrusted keystore header (`256 MiB`, `ID-03` / `BI-M03`).
pub const MAX_KDF_MEM_KIB: u32 = 262_144;
/// Alias for [`MAX_KDF_MEM_KIB`] (`256 MiB`).
pub const KEYSTORE_KDF_MAX_KIB: u32 = MAX_KDF_MEM_KIB;
/// Maximum Argon2id passes accepted from an untrusted keystore header.
pub const KEYSTORE_KDF_MAX_PASSES: u32 = 64;
/// Maximum Argon2id lanes accepted from an untrusted keystore header.
pub const KEYSTORE_KDF_MAX_LANES: u32 = 16;
/// Maximum Argon2id work factor (`mem_kib * passes`) accepted from an untrusted keystore header
/// (`524,288` KiB-passes = `512` MiB-passes, `ID-03` / `BI-M03`).
pub const KEYSTORE_KDF_MAX_WORK_FACTOR: u64 = 524_288;

/// Number of `u64` words in the legacy `XCRENC03` / `XCRENC04` scratchpad (`16 MiB`).
pub const HARDENED_KDF_WORDS: usize = 2 * 1_024 * 1_024;
/// Legacy `XCRENC03` / `XCRENC04` scratchpad mixing steps.
pub const HARDENED_KDF_MIX_STEPS: u64 = 4_096;
/// Legacy `XCRENC03` / `XCRENC04` SHA-256 stretching rounds.
pub const HARDENED_KDF_HASH_ROUNDS: u32 = 4_096;

/// Errors returned when sealing or opening wallet keystore byte slices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeystoreError {
    MalformedHeader,
    PasswordRequired,
    InvalidPassword,
    EmptyPassword,
    LegacyDecoyNeedsPin,
    NewerFormat([u8; 8]),
    /// A passphrase was supplied while opening an unencrypted `XCRSEED1` file; refused to prevent
    /// silent file-substitution downgrade (`ID-03`).
    UnexpectedPlaintext,
    /// Two slots in a paired keystore shared identical passphrases or identical/zero salts (`ID-03`).
    DuplicatePassphraseOrSalt,
}

impl fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedHeader => f.write_str("unrecognized wallet file header"),
            Self::PasswordRequired => f.write_str(
                "wallet is encrypted; give its passphrase (`--password-stdin`, or type it when asked)",
            ),
            Self::InvalidPassword => f.write_str("incorrect wallet passphrase (AEAD MAC mismatch)"),
            Self::EmptyPassword => f.write_str("passphrase must not be empty"),
            Self::LegacyDecoyNeedsPin => f.write_str(
                "this wallet file is in an older format and has a duress PIN; set the duress PIN again (or remove it) to move the file to the current format before changing the password",
            ),
            Self::NewerFormat(magic) => write!(
                f,
                "this wallet file was written by a newer version of Credits (format {}); upgrade Credits to open it. The file was left as it is",
                String::from_utf8_lossy(magic)
            ),
            Self::UnexpectedPlaintext => f.write_str(
                "wallet file is unencrypted plaintext (XCRSEED1), refusing supplied passphrase to prevent downgrade",
            ),
            Self::DuplicatePassphraseOrSalt => f.write_str(
                "paired keystore main and decoy slots must use distinct passphrases and distinct non-zero salts",
            ),
        }
    }
}

impl core::error::Error for KeystoreError {}

/// Role sealed into a wallet keystore slot (authenticated under its passphrase).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SlotRole {
    /// Standalone wallet with random noise in the sibling slot.
    Alone = 0,
    /// Primary wallet paired with a duress decoy in the sibling slot.
    Guarded = 1,
    /// Duress decoy opened by the duress PIN.
    Decoy = 2,
}

const _: () = {
    assert!(core::mem::size_of::<SlotRole>() == 1);
};

impl SlotRole {
    pub const ALL: [Self; 3] = [Self::Alone, Self::Guarded, Self::Decoy];

    /// Role byte sealed inside an `XCRENC06` slot.
    #[inline]
    pub const fn code(self) -> u8 {
        match self {
            Self::Alone => 0,
            Self::Guarded => 1,
            Self::Decoy => 2,
        }
    }

    /// Parses an `XCRENC06` role byte.
    #[inline]
    pub const fn from_code(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Alone),
            1 => Some(Self::Guarded),
            2 => Some(Self::Decoy),
            _ => None,
        }
    }

    /// Legacy `XCRENC02` / `XCRENC04` slot check domain tag.
    #[inline]
    pub const fn check_domain(self) -> &'static str {
        match self {
            Self::Alone => "XCR.DURESS.SLOT_CHECK.ALONE.V1",
            Self::Guarded => "XCR.DURESS.SLOT_CHECK.GUARDED.V1",
            Self::Decoy => "XCR.DURESS.SLOT_CHECK.DECOY.V1",
        }
    }

    /// Returns `true` iff this slot is a duress decoy.
    #[inline]
    pub const fn is_decoy(self) -> bool {
        matches!(self, Self::Decoy)
    }
}

/// An opened wallet slot with its zeroizing seed, role, and slot index (`None` for one-slot/plain).
pub struct OpenedWallet {
    pub seed: ZeroizingSeed,
    pub role: SlotRole,
    pub slot: Option<usize>,
}

impl fmt::Debug for OpenedWallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedWallet")
            .field("role", &self.role)
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}

// ============================================================================================== //
// Format Classification & Header Helpers                                                         //
// ============================================================================================== //

/// Returns `Some(magic)` if `raw` begins with a `XCRSEED` (>1) or `XCRENC` (>06) magic written
/// by a newer version of Credits.
pub fn newer_wallet_format(raw: &[u8]) -> Option<[u8; 8]> {
    let newer =
        PLAIN_WALLET.newer_version(raw).is_some() || SEALED_WALLET.newer_version(raw).is_some();
    if newer {
        raw.get(..8).and_then(|s| s.try_into().ok())
    } else {
        None
    }
}

/// Returns `true` if `raw` is a legacy v1 one-slot `XCRENC01` keystore.
#[inline]
pub fn is_one_slot_wallet_bytes(raw: &[u8]) -> bool {
    raw.len() == ENCRYPTED_WALLET_LEN && raw[..8] == ENCRYPTED_WALLET_MAGIC
}

/// Returns `true` if `raw` is a legacy v3 one-slot `XCRENC03` keystore.
#[inline]
pub fn is_hardened_wallet_bytes(raw: &[u8]) -> bool {
    raw.len() == ENCRYPTED_WALLET_LEN && raw[..8] == HARDENED_WALLET_MAGIC
}

/// Returns `true` if `raw` is a one-slot Argon2id `XCRENC05` keystore.
#[inline]
pub fn is_argon2_one_slot_wallet_bytes(raw: &[u8]) -> bool {
    raw.len() == ONE_SLOT_WALLET_LEN && raw[..8] == ONE_SLOT_WALLET_MAGIC
}

/// Returns `true` if `raw` is a current two-slot Argon2id `XCRENC06` keystore.
#[inline]
pub fn is_current_paired_wallet_bytes(raw: &[u8]) -> bool {
    raw.len() == PAIRED_WALLET_LEN && raw[..8] == PAIRED_ARGON2_WALLET_MAGIC
}

/// Returns `true` if `raw` is a legacy two-slot `XCRENC02` or `XCRENC04` keystore.
#[inline]
pub fn is_legacy_paired_wallet_bytes(raw: &[u8]) -> bool {
    raw.len() == LEGACY_PAIRED_WALLET_LEN
        && (raw[..8] == PAIRED_HARDENED_WALLET_MAGIC || raw[..8] == PAIRED_WALLET_MAGIC)
}

/// Returns `true` if `raw` is any two-slot keystore (`XCRENC06`, `XCRENC04`, or `XCRENC02`).
#[inline]
pub fn is_paired_wallet_bytes(raw: &[u8]) -> bool {
    is_current_paired_wallet_bytes(raw) || is_legacy_paired_wallet_bytes(raw)
}

/// Returns `true` if `raw` is any encrypted keystore (`XCRENC01`–`XCRENC06`).
#[inline]
pub fn is_encrypted_wallet_bytes(raw: &[u8]) -> bool {
    is_one_slot_wallet_bytes(raw)
        || is_hardened_wallet_bytes(raw)
        || is_argon2_one_slot_wallet_bytes(raw)
        || is_paired_wallet_bytes(raw)
}

/// Returns `true` if `raw` is any recognized wallet file (`XCRSEED1` or `XCRENC01`–`XCRENC06`).
#[inline]
pub fn is_wallet_file_bytes(raw: &[u8]) -> bool {
    is_encrypted_wallet_bytes(raw)
        || (raw.len() == PLAIN_WALLET_LEN && raw[..8] == PLAIN_WALLET_MAGIC)
}

/// Returns `true` when an encrypted keystore should be upgraded to `XCRENC06` at [`KEYSTORE_KDF`].
pub fn keystore_needs_upgrade(raw: &[u8]) -> bool {
    if !is_encrypted_wallet_bytes(raw) {
        return false;
    }
    if !is_current_paired_wallet_bytes(raw) {
        return true;
    }
    match parse_keystore_header(raw) {
        Some((_, p)) => p.m_kib < KEYSTORE_KDF.m_kib || p.t < KEYSTORE_KDF.t,
        None => true,
    }
}

/// Byte range of slot `slot` (`0` or `1`) in an `XCRENC06` keystore.
#[inline]
pub const fn slot_range(slot: usize) -> Range<usize> {
    let start = KEYSTORE_HEADER_LEN + slot * KEYSTORE_SLOT_LEN;
    start..start + KEYSTORE_SLOT_LEN
}

/// Byte range of slot `slot` (`0` or `1`) in a legacy `XCRENC02` / `XCRENC04` keystore.
#[inline]
pub const fn legacy_slot_range(slot: usize) -> Range<usize> {
    let start = 8 + slot * LEGACY_SLOT_LEN;
    start..start + LEGACY_SLOT_LEN
}

/// Encodes the 20-byte Argon2id keystore header (`magic || m_kib || t || p`).
pub fn keystore_header(magic: &[u8; 8], params: Argon2Params) -> [u8; KEYSTORE_HEADER_LEN] {
    let mut h = [0u8; KEYSTORE_HEADER_LEN];
    h[..8].copy_from_slice(magic);
    h[8..12].copy_from_slice(&params.m_kib.to_le_bytes());
    h[12..16].copy_from_slice(&params.t.to_le_bytes());
    h[16..20].copy_from_slice(&params.p.to_le_bytes());
    h
}

/// Parses and validates a 20-byte Argon2id keystore header against RFC 9106 limits and explicit
/// caller-supplied DoS caps.
pub fn parse_keystore_header_with_limits(
    raw: &[u8],
    max_kib: u32,
    max_passes: u32,
    max_lanes: u32,
    max_work_kib_passes: u64,
) -> Option<([u8; KEYSTORE_HEADER_LEN], Argon2Params)> {
    let h: [u8; KEYSTORE_HEADER_LEN] = raw.get(..KEYSTORE_HEADER_LEN)?.try_into().ok()?;
    let word = |i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    let params = Argon2Params {
        m_kib: word(8),
        t: word(12),
        p: word(16),
    };
    let work = u64::from(params.m_kib).saturating_mul(u64::from(params.t));
    if params.validate().is_err()
        || params.m_kib > max_kib
        || params.t > max_passes
        || params.p > max_lanes
        || work > max_work_kib_passes
    {
        return None;
    }
    Some((h, params))
}

/// Parses and validates a 20-byte Argon2id keystore header against RFC 9106 limits and safe
/// untrusted DoS caps (`m_kib <= 256 MiB`, `m_kib * t <= 512 MiB-passes`, `ID-03`).
pub fn parse_keystore_header(raw: &[u8]) -> Option<([u8; KEYSTORE_HEADER_LEN], Argon2Params)> {
    parse_keystore_header_with_limits(
        raw,
        KEYSTORE_KDF_MAX_KIB,
        KEYSTORE_KDF_MAX_PASSES,
        KEYSTORE_KDF_MAX_LANES,
        KEYSTORE_KDF_MAX_WORK_FACTOR,
    )
}

// ============================================================================================== //
// Argon2id (`XCRENC05` / `XCRENC06`) KDF & Deterministic Seal / Open                             //
// ============================================================================================== //

/// Derives the 32-byte ChaCha20-Poly1305 slot key via Argon2id bound to [`KEYSTORE_ARGON2ID_AD`].
pub fn derive_keystore_key(
    passphrase: &str,
    salt: &[u8; 16],
    params: Argon2Params,
) -> Result<[u8; 32], KeystoreError> {
    let mut out = [0u8; 32];
    argon2(
        Argon2Variant::Id,
        params,
        passphrase.as_bytes(),
        salt,
        &[],
        KEYSTORE_ARGON2ID_AD,
        &mut out,
    )
    .map_err(|_| KeystoreError::MalformedHeader)?;
    Ok(out)
}

/// Encodes a 40-byte plaintext `XCRSEED1` wallet record.
#[inline]
pub fn seal_plain_wallet(seed: &[u8; 32]) -> [u8; PLAIN_WALLET_LEN] {
    let mut out = [0u8; PLAIN_WALLET_LEN];
    out[..8].copy_from_slice(&PLAIN_WALLET_MAGIC);
    out[8..].copy_from_slice(seed);
    out
}

/// Deterministically seals `(seed, role)` into one 65-byte Argon2id + ChaCha20-Poly1305 slot
/// using caller-provided fresh `salt`.
pub fn seal_keystore_slot_with_salt(
    header: &[u8; KEYSTORE_HEADER_LEN],
    seed: &[u8; 32],
    role: u8,
    passphrase: &str,
    salt: [u8; 16],
) -> Result<[u8; KEYSTORE_SLOT_LEN], KeystoreError> {
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    let (_, params) = parse_keystore_header(header).ok_or(KeystoreError::MalformedHeader)?;
    let mut key = derive_keystore_key(passphrase, &salt, params)?;
    let mut body = [0u8; 33];
    body[..32].copy_from_slice(seed);
    body[32] = role;
    let tag = seal_in_place(&key, &[0u8; 12], header, &mut body);
    zeroize_bytes(&mut key);
    let mut out = [0u8; KEYSTORE_SLOT_LEN];
    out[..16].copy_from_slice(&salt);
    out[16..49].copy_from_slice(&body);
    out[49..].copy_from_slice(&tag);
    zeroize_bytes(&mut body);
    Ok(out)
}

/// Deterministically seals a one-slot `XCRENC05` keystore (`85` bytes) with caller-provided `params`
/// and fresh `salt`.
pub fn seal_one_slot_wallet_with_salt(
    seed: &[u8; 32],
    passphrase: &str,
    params: Argon2Params,
    salt: [u8; 16],
) -> Result<[u8; ONE_SLOT_WALLET_LEN], KeystoreError> {
    let header = keystore_header(&ONE_SLOT_WALLET_MAGIC, params);
    let slot = seal_keystore_slot_with_salt(&header, seed, 0, passphrase, salt)?;
    let mut out = [0u8; ONE_SLOT_WALLET_LEN];
    out[..KEYSTORE_HEADER_LEN].copy_from_slice(&header);
    out[KEYSTORE_HEADER_LEN..].copy_from_slice(&slot);
    Ok(out)
}

/// Deterministically seals a two-slot `XCRENC06` standalone wallet (`150` bytes): places `seed`
/// (`SlotRole::Alone`) in `slot_index & 1` using `salt`, and fills the sibling slot with
/// caller-supplied `noise_slot`.
pub fn seal_paired_wallet_with_entropy(
    seed: &[u8; 32],
    passphrase: &str,
    params: Argon2Params,
    slot_index: usize,
    salt: [u8; 16],
    noise_slot: [u8; KEYSTORE_SLOT_LEN],
) -> Result<[u8; PAIRED_WALLET_LEN], KeystoreError> {
    let mine = slot_index & 1;
    let header = keystore_header(&PAIRED_ARGON2_WALLET_MAGIC, params);
    let slot =
        seal_keystore_slot_with_salt(&header, seed, SlotRole::Alone.code(), passphrase, salt)?;
    let mut out = [0u8; PAIRED_WALLET_LEN];
    out[..KEYSTORE_HEADER_LEN].copy_from_slice(&header);
    out[slot_range(mine)].copy_from_slice(&slot);
    out[slot_range(1 - mine)].copy_from_slice(&noise_slot);
    Ok(out)
}

/// Deterministically seals a two-slot `XCRENC06` wallet with both a `Guarded` main slot and a
/// `Decoy` slot (`150` bytes).
///
/// Rejects equal passphrases, equal salts, or all-zero salts so the fixed AEAD nonce `[0u8; 12]`
/// can never reuse a `(key, nonce)` pair across slots (`ID-03`).
#[allow(clippy::too_many_arguments)]
pub fn seal_paired_wallet_with_decoy_entropy(
    main_seed: &[u8; 32],
    main_passphrase: &str,
    decoy_seed: &[u8; 32],
    decoy_passphrase: &str,
    params: Argon2Params,
    main_slot_index: usize,
    main_salt: [u8; 16],
    decoy_salt: [u8; 16],
) -> Result<[u8; PAIRED_WALLET_LEN], KeystoreError> {
    if main_passphrase.is_empty() || decoy_passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    if ct_eq_slice(main_passphrase.as_bytes(), decoy_passphrase.as_bytes())
        || ct_eq_slice(&main_salt, &decoy_salt)
        || ct_eq_slice(&main_salt, &[0u8; 16])
        || ct_eq_slice(&decoy_salt, &[0u8; 16])
    {
        return Err(KeystoreError::DuplicatePassphraseOrSalt);
    }
    let mine = main_slot_index & 1;
    let header = keystore_header(&PAIRED_ARGON2_WALLET_MAGIC, params);
    let main_slot = seal_keystore_slot_with_salt(
        &header,
        main_seed,
        SlotRole::Guarded.code(),
        main_passphrase,
        main_salt,
    )?;
    let decoy_slot = seal_keystore_slot_with_salt(
        &header,
        decoy_seed,
        SlotRole::Decoy.code(),
        decoy_passphrase,
        decoy_salt,
    )?;
    let mut out = [0u8; PAIRED_WALLET_LEN];
    out[..KEYSTORE_HEADER_LEN].copy_from_slice(&header);
    out[slot_range(mine)].copy_from_slice(&main_slot);
    out[slot_range(1 - mine)].copy_from_slice(&decoy_slot);
    Ok(out)
}

/// Attempts to open one 65-byte Argon2id keystore slot with `passphrase`.
///
/// Always executes the full Argon2id derivation. Returns `Ok(None)` if authentication fails.
pub fn open_keystore_slot(
    header: &[u8; KEYSTORE_HEADER_LEN],
    slot: &[u8],
    passphrase: &str,
) -> Result<Option<(ZeroizingSeed, u8)>, KeystoreError> {
    let (_, params) = parse_keystore_header(header).ok_or(KeystoreError::MalformedHeader)?;
    if slot.len() != KEYSTORE_SLOT_LEN {
        return Err(KeystoreError::MalformedHeader);
    }
    let salt: [u8; 16] = slot
        .get(..16)
        .and_then(|s| s.try_into().ok())
        .ok_or(KeystoreError::MalformedHeader)?;
    let tag: [u8; 16] = slot
        .get(49..65)
        .and_then(|s| s.try_into().ok())
        .ok_or(KeystoreError::MalformedHeader)?;
    let mut body = [0u8; 33];
    body.copy_from_slice(&slot[16..49]);
    let mut key = derive_keystore_key(passphrase, &salt, params)?;
    let ok = open_in_place(&key, &[0u8; 12], header, &mut body, &tag);
    zeroize_bytes(&mut key);
    if !ok {
        zeroize_bytes(&mut body);
        return Ok(None);
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&body[..32]);
    let role = body[32];
    zeroize_bytes(&mut body);
    let wrapped = ZeroizingSeed::new(seed);
    zeroize_bytes(&mut seed);
    Ok(Some((wrapped, role)))
}

/// Attempts to open one `XCRENC06` slot and validate its [`SlotRole`] byte.
pub fn open_slot(
    header: &[u8; KEYSTORE_HEADER_LEN],
    slot: &[u8],
    passphrase: &str,
) -> Result<Option<(ZeroizingSeed, SlotRole)>, KeystoreError> {
    Ok(open_keystore_slot(header, slot, passphrase)?
        .and_then(|(seed, code)| SlotRole::from_code(code).map(|r| (seed, r))))
}

// ============================================================================================== //
// Legacy `XCRENC01`–`XCRENC04` KDFs & Decoders (Frozen Read-Only Compatibility)                  //
// ============================================================================================== //

/// Legacy v1/v2 KDF (`XCRENC01` / `XCRENC02`): `64 KiB` scratchpad + `1,024` SHA-256 rounds.
pub fn derive_passphrase_kek(passphrase: &str, salt: &[u8; 16]) -> [u8; 32] {
    let mut seed0 = domain_hash(
        "XCR.KEYSTORE.KDF_INIT.V1",
        &[passphrase.as_bytes(), salt.as_slice()],
    )
    .0;

    const WORDS: usize = 8_192;
    const MASK: usize = WORDS - 1;
    let mut pad = vec![0u64; WORDS];
    let (seed_words, _) = seed0.as_chunks::<8>();
    let mut s0 = u64::from_le_bytes(seed_words[0]);
    let mut s1 = u64::from_le_bytes(seed_words[1]);
    let mut s2 = u64::from_le_bytes(seed_words[2]);
    let mut s3 = u64::from_le_bytes(seed_words[3]);

    for slot in &mut pad {
        s0 = s0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        s1 ^= s0.rotate_left(17);
        s2 = s2.wrapping_add(s1);
        s3 ^= s2.rotate_left(31);
        *slot = s0 ^ s3;
    }

    let mut acc = s0 ^ s1 ^ s2 ^ s3;
    for r in 0..4_096u64 {
        let idx = (acc as usize) & MASK;
        let val = pad[idx];
        acc = acc
            .wrapping_mul(0x517c_c1b7_2722_0a95)
            .wrapping_add(val ^ r)
            .rotate_left(23);
        pad[(idx.wrapping_add(r as usize)) & MASK] = val.wrapping_add(acc);
    }

    let mut cur = domain_hash(
        "XCR.KEYSTORE.KDF_FOLD.V1",
        &[&seed0, salt.as_slice(), &acc.to_le_bytes()],
    )
    .0;
    for round in 0..1_024u32 {
        cur = domain_hash(
            "XCR.KEYSTORE.KDF_ITER.V1",
            &[&cur, salt.as_slice(), &round.to_le_bytes()],
        )
        .0;
    }
    zeroize_slice(&mut pad);
    zeroize_bytes(&mut seed0);
    cur
}

/// Legacy v3/v4 KDF (`XCRENC03` / `XCRENC04`): `16 MiB` scratchpad + `4,096` SHA-256 rounds.
pub fn derive_passphrase_kek_v3(passphrase: &str, salt: &[u8; 16]) -> [u8; 32] {
    const MASK: usize = HARDENED_KDF_WORDS - 1;
    let mut seed0 = domain_hash(
        "XCR.KEYSTORE.KDF_INIT.V3",
        &[passphrase.as_bytes(), salt.as_slice()],
    )
    .0;

    let mut pad = vec![0u64; HARDENED_KDF_WORDS];
    let (seed_words, _) = seed0.as_chunks::<8>();
    let mut s0 = u64::from_le_bytes(seed_words[0]);
    let mut s1 = u64::from_le_bytes(seed_words[1]);
    let mut s2 = u64::from_le_bytes(seed_words[2]);
    let mut s3 = u64::from_le_bytes(seed_words[3]);

    for block in pad.as_chunks_mut::<8>().0 {
        s0 = s0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        s1 ^= s0.rotate_left(17);
        s2 = s2.wrapping_add(s1);
        s3 ^= s2.rotate_left(31);
        block[0] = s0 ^ s3;
        block[1] = s1.wrapping_add(s2);
        s0 = s0.wrapping_add(0xbf58_476d_1ce4_e5b9);
        s1 ^= s0.rotate_left(29);
        s2 = s2.wrapping_add(s1);
        s3 ^= s2.rotate_left(13);
        block[2] = s0 ^ s2;
        block[3] = s1 ^ s3;
        s0 = s0.wrapping_add(0x94d0_49bb_1331_11eb);
        s1 ^= s0.rotate_left(23);
        s2 = s2.wrapping_add(s1);
        s3 ^= s2.rotate_left(41);
        block[4] = s0.wrapping_add(s3);
        block[5] = s2 ^ s1;
        block[6] = s3.rotate_left(11) ^ s0;
        block[7] = s2.rotate_left(37) ^ s1;
    }

    let mut acc = s0 ^ s1 ^ s2 ^ s3;
    for r in 0..HARDENED_KDF_MIX_STEPS {
        let idx_a = (acc as usize) & MASK;
        let idx_b = ((acc >> 21) as usize ^ idx_a.wrapping_mul(13)) & MASK;
        let va = pad[idx_a];
        let vb = pad[idx_b];
        acc = acc
            .wrapping_mul(0x517c_c1b7_2722_0a95)
            .wrapping_add(va ^ vb.rotate_left(19) ^ r)
            .rotate_left(23);
        pad[(idx_a.wrapping_add(r as usize)) & MASK] = va.wrapping_add(acc);
        pad[idx_b] = vb ^ acc.rotate_left(11);
    }

    let mut fold_bytes = [0u8; 512];
    let stride = HARDENED_KDF_WORDS / 64;
    for (i, dst) in fold_bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let pick = (i * stride + ((acc as usize) & (stride - 1))) & MASK;
        *dst = pad[pick].to_le_bytes();
    }

    let mut cur = domain_hash(
        "XCR.KEYSTORE.KDF_FOLD.V3",
        &[&seed0, salt.as_slice(), &acc.to_le_bytes(), &fold_bytes],
    )
    .0;
    for round in 0..HARDENED_KDF_HASH_ROUNDS {
        cur = domain_hash(
            "XCR.KEYSTORE.KDF_ITER.V3",
            &[&cur, salt.as_slice(), &round.to_le_bytes()],
        )
        .0;
    }
    zeroize_slice(&mut pad);
    zeroize_bytes(&mut fold_bytes);
    zeroize_bytes(&mut seed0);
    cur
}

/// Deterministically builds a legacy 80-byte `XCRENC01` keystore (for migration tests & interop).
pub fn seal_legacy_xcrenc01(
    seed: &[u8; 32],
    passphrase: &str,
    salt: [u8; 16],
    nonce: u64,
) -> Result<[u8; ENCRYPTED_WALLET_LEN], KeystoreError> {
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    let mut kek = derive_passphrase_kek(passphrase, &salt);
    let nonce_bytes = nonce.to_le_bytes();
    let mut ks = domain_hash("XCR.KEYSTORE.STREAM.V1", &[&kek, &salt, &nonce_bytes]).0;
    let mut ct = [0u8; 32];
    for i in 0..32 {
        ct[i] = seed[i] ^ ks[i];
    }
    zeroize_bytes(&mut ks);
    let mac = domain_hash(
        "XCR.KEYSTORE.MAC.V1",
        &[&kek, &ENCRYPTED_WALLET_MAGIC, &salt, &nonce_bytes, &ct],
    )
    .0;
    zeroize_bytes(&mut kek);

    let mut out = [0u8; ENCRYPTED_WALLET_LEN];
    out[0..8].copy_from_slice(&ENCRYPTED_WALLET_MAGIC);
    out[8..24].copy_from_slice(&salt);
    out[24..32].copy_from_slice(&nonce_bytes);
    out[32..64].copy_from_slice(&ct);
    out[64..80].copy_from_slice(&mac[..16]);
    Ok(out)
}

/// Deterministically builds a legacy 80-byte `XCRENC03` keystore (for migration tests & interop).
pub fn seal_legacy_xcrenc03(
    seed: &[u8; 32],
    passphrase: &str,
    salt: [u8; 16],
    nonce: u64,
) -> Result<[u8; ENCRYPTED_WALLET_LEN], KeystoreError> {
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    let mut kek = derive_passphrase_kek_v3(passphrase, &salt);
    let nonce_bytes = nonce.to_le_bytes();
    let mut ks = domain_hash("XCR.KEYSTORE.STREAM.V3", &[&kek, &salt, &nonce_bytes]).0;
    let mut ct = [0u8; 32];
    for i in 0..32 {
        ct[i] = seed[i] ^ ks[i];
    }
    zeroize_bytes(&mut ks);
    let mac = domain_hash(
        "XCR.KEYSTORE.MAC.V3",
        &[&kek, &HARDENED_WALLET_MAGIC, &salt, &nonce_bytes, &ct],
    )
    .0;
    zeroize_bytes(&mut kek);

    let mut out = [0u8; ENCRYPTED_WALLET_LEN];
    out[0..8].copy_from_slice(&HARDENED_WALLET_MAGIC);
    out[8..24].copy_from_slice(&salt);
    out[24..32].copy_from_slice(&nonce_bytes);
    out[32..64].copy_from_slice(&ct);
    out[64..80].copy_from_slice(&mac[..16]);
    Ok(out)
}

/// Opens a legacy 80-byte `XCRENC01` keystore.
pub(crate) fn open_legacy_xcrenc01(raw: &[u8], pass: &str) -> Result<ZeroizingSeed, KeystoreError> {
    if !is_one_slot_wallet_bytes(raw) {
        return Err(KeystoreError::MalformedHeader);
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&raw[8..24]);
    let mut nonce_bytes = [0u8; 8];
    nonce_bytes.copy_from_slice(&raw[24..32]);
    let ct = &raw[32..64];
    let tag = &raw[64..80];

    let mut kek = derive_passphrase_kek(pass, &salt);
    let expected_mac = domain_hash(
        "XCR.KEYSTORE.MAC.V1",
        &[&kek, &ENCRYPTED_WALLET_MAGIC, &salt, &nonce_bytes, ct],
    )
    .0;
    if !ct_eq_slice(tag, &expected_mac[..16]) {
        zeroize_bytes(&mut kek);
        return Err(KeystoreError::InvalidPassword);
    }
    let mut ks = domain_hash("XCR.KEYSTORE.STREAM.V1", &[&kek, &salt, &nonce_bytes]).0;
    let mut seed = [0u8; 32];
    for i in 0..32 {
        seed[i] = ct[i] ^ ks[i];
    }
    zeroize_bytes(&mut ks);
    zeroize_bytes(&mut kek);
    let wrapped = ZeroizingSeed::new(seed);
    zeroize_bytes(&mut seed);
    Ok(wrapped)
}

/// Opens a legacy 80-byte `XCRENC03` keystore.
pub(crate) fn open_legacy_xcrenc03(raw: &[u8], pass: &str) -> Result<ZeroizingSeed, KeystoreError> {
    if !is_hardened_wallet_bytes(raw) {
        return Err(KeystoreError::MalformedHeader);
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&raw[8..24]);
    let mut nonce_bytes = [0u8; 8];
    nonce_bytes.copy_from_slice(&raw[24..32]);
    let ct = &raw[32..64];
    let tag = &raw[64..80];

    let mut kek = derive_passphrase_kek_v3(pass, &salt);
    let expected_mac = domain_hash(
        "XCR.KEYSTORE.MAC.V3",
        &[&kek, &HARDENED_WALLET_MAGIC, &salt, &nonce_bytes, ct],
    )
    .0;
    if !ct_eq_slice(tag, &expected_mac[..16]) {
        zeroize_bytes(&mut kek);
        return Err(KeystoreError::InvalidPassword);
    }
    let mut ks = domain_hash("XCR.KEYSTORE.STREAM.V3", &[&kek, &salt, &nonce_bytes]).0;
    let mut seed = [0u8; 32];
    for i in 0..32 {
        seed[i] = ct[i] ^ ks[i];
    }
    zeroize_bytes(&mut ks);
    zeroize_bytes(&mut kek);
    let wrapped = ZeroizingSeed::new(seed);
    zeroize_bytes(&mut seed);
    Ok(wrapped)
}

fn legacy_slot_keystream(kek: &[u8; 32], salt: &[u8], nonce: &[u8]) -> [u8; 32] {
    domain_hash("XCR.DURESS.SLOT_STREAM.V1", &[kek, salt, nonce]).0
}

fn legacy_slot_check_value(
    magic: &[u8; 8],
    role: SlotRole,
    kek: &[u8; 32],
    salt: &[u8],
    nonce: &[u8],
    ct: &[u8],
) -> [u8; 32] {
    domain_hash(role.check_domain(), &[kek, magic, salt, nonce, ct]).0
}

/// Deterministically seals one 72-byte legacy `XCRENC02` / `XCRENC04` slot using caller-provided
/// `salt` and `nonce` (for migration tests and deterministic fixtures).
pub fn seal_legacy_slot_with_entropy(
    magic: &[u8; 8],
    seed: &[u8; 32],
    passphrase: &str,
    role: SlotRole,
    salt: [u8; 16],
    nonce: [u8; 8],
) -> Result<[u8; LEGACY_SLOT_LEN], KeystoreError> {
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    let mut kek = if *magic == PAIRED_HARDENED_WALLET_MAGIC {
        derive_passphrase_kek_v3(passphrase, &salt)
    } else {
        derive_passphrase_kek(passphrase, &salt)
    };
    let mut ks = legacy_slot_keystream(&kek, &salt, &nonce);
    let mut ct = [0u8; 32];
    for i in 0..32 {
        ct[i] = seed[i] ^ ks[i];
    }
    zeroize_bytes(&mut ks);
    let check = legacy_slot_check_value(magic, role, &kek, &salt, &nonce, &ct);
    zeroize_bytes(&mut kek);

    let mut out = [0u8; LEGACY_SLOT_LEN];
    out[..16].copy_from_slice(&salt);
    out[16..24].copy_from_slice(&nonce);
    out[24..56].copy_from_slice(&ct);
    out[56..72].copy_from_slice(&check[..16]);
    Ok(out)
}

/// Attempts to open one 72-byte legacy `XCRENC02` / `XCRENC04` slot with `passphrase`.
pub(crate) fn open_legacy_slot(
    magic: &[u8; 8],
    slot: &[u8],
    passphrase: &str,
) -> Option<(ZeroizingSeed, SlotRole)> {
    if slot.len() != LEGACY_SLOT_LEN {
        return None;
    }
    let salt16: [u8; 16] = slot[..16].try_into().ok()?;
    let nonce = &slot[16..24];
    let ct = &slot[24..56];
    let tag = &slot[56..72];
    let mut kek = if *magic == PAIRED_HARDENED_WALLET_MAGIC {
        derive_passphrase_kek_v3(passphrase, &salt16)
    } else {
        derive_passphrase_kek(passphrase, &salt16)
    };
    let mut found = None;
    for role in SlotRole::ALL {
        let expected = legacy_slot_check_value(magic, role, &kek, &salt16, nonce, ct);
        if ct_eq_slice(tag, &expected[..16]) && found.is_none() {
            found = Some(role);
        }
    }
    let out = found.map(|role| {
        let mut ks = legacy_slot_keystream(&kek, &salt16, nonce);
        let mut seed = [0u8; 32];
        for i in 0..32 {
            seed[i] = ct[i] ^ ks[i];
        }
        zeroize_bytes(&mut ks);
        let z = ZeroizingSeed::new(seed);
        zeroize_bytes(&mut seed);
        (z, role)
    });
    zeroize_bytes(&mut kek);
    out
}

// ============================================================================================== //
// Unified Wallet File Openers (`XCRSEED1`, `XCRENC01`–`XCRENC06`)                                //
// ============================================================================================== //

/// Opens a two-slot keystore (`XCRENC06`, `XCRENC04`, or `XCRENC02`), always evaluating both slots.
pub fn open_paired_wallet(raw: &[u8], passphrase: &str) -> Result<OpenedWallet, KeystoreError> {
    if let Some(magic) = newer_wallet_format(raw) {
        return Err(KeystoreError::NewerFormat(magic));
    }
    if !is_paired_wallet_bytes(raw) {
        return Err(KeystoreError::MalformedHeader);
    }
    if passphrase.is_empty() {
        return Err(KeystoreError::PasswordRequired);
    }
    let (a, b) = if is_current_paired_wallet_bytes(raw) {
        let (header, _) = parse_keystore_header(raw).ok_or(KeystoreError::MalformedHeader)?;
        (
            open_slot(&header, &raw[slot_range(0)], passphrase)?,
            open_slot(&header, &raw[slot_range(1)], passphrase)?,
        )
    } else {
        let magic: &[u8; 8] = raw
            .get(..8)
            .and_then(|s| s.try_into().ok())
            .ok_or(KeystoreError::MalformedHeader)?;
        (
            open_legacy_slot(magic, &raw[legacy_slot_range(0)], passphrase),
            open_legacy_slot(magic, &raw[legacy_slot_range(1)], passphrase),
        )
    };
    let pick = match (a, b) {
        (Some((s, r)), _) if !r.is_decoy() => Some((s, r, 0)),
        (_, Some((s, r))) if !r.is_decoy() => Some((s, r, 1)),
        (Some((s, r)), _) => Some((s, r, 0)),
        (_, Some((s, r))) => Some((s, r, 1)),
        _ => None,
    };
    pick.map(|(seed, role, slot)| OpenedWallet {
        seed,
        role,
        slot: Some(slot),
    })
    .ok_or(KeystoreError::InvalidPassword)
}

/// Opens any recognized wallet byte slice (`XCRSEED1` or `XCRENC01`–`XCRENC06`) and returns its
/// seed, role, and optional slot index.
pub fn open_any_wallet(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<OpenedWallet, KeystoreError> {
    if is_paired_wallet_bytes(raw) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeystoreError::PasswordRequired)?;
        return open_paired_wallet(raw, pass);
    }
    let seed = open_wallet_bytes(raw, passphrase)?;
    Ok(OpenedWallet {
        seed,
        role: SlotRole::Alone,
        slot: None,
    })
}

/// Opens any recognized wallet byte slice (`XCRSEED1` or `XCRENC01`–`XCRENC06`) and returns its seed.
pub fn open_wallet_bytes(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<ZeroizingSeed, KeystoreError> {
    if let Some(magic) = newer_wallet_format(raw) {
        return Err(KeystoreError::NewerFormat(magic));
    }
    if raw.len() == PLAIN_WALLET_LEN && raw[..8] == PLAIN_WALLET_MAGIC {
        // ID-03: Never silently ignore a supplied passphrase on an unencrypted plaintext file!
        if passphrase.is_some() {
            return Err(KeystoreError::UnexpectedPlaintext);
        }
        let mut s = [0u8; 32];
        s.copy_from_slice(&raw[8..40]);
        let wrapped = ZeroizingSeed::new(s);
        zeroize_bytes(&mut s);
        return Ok(wrapped);
    }
    if is_paired_wallet_bytes(raw) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeystoreError::PasswordRequired)?;
        return open_paired_wallet(raw, pass).map(|o| o.seed);
    }
    if is_argon2_one_slot_wallet_bytes(raw) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeystoreError::PasswordRequired)?;
        let (header, _) = parse_keystore_header(raw).ok_or(KeystoreError::MalformedHeader)?;
        return open_keystore_slot(&header, &raw[KEYSTORE_HEADER_LEN..], pass)?
            .map(|(seed, _)| seed)
            .ok_or(KeystoreError::InvalidPassword);
    }
    if is_hardened_wallet_bytes(raw) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeystoreError::PasswordRequired)?;
        return open_legacy_xcrenc03(raw, pass);
    }
    if is_one_slot_wallet_bytes(raw) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeystoreError::PasswordRequired)?;
        return open_legacy_xcrenc01(raw, pass);
    }
    Err(KeystoreError::MalformedHeader)
}

/// Alias for [`open_wallet_bytes`].
#[inline]
pub fn unseal_keystore(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<ZeroizingSeed, KeystoreError> {
    open_wallet_bytes(raw, passphrase)
}

const _: () = assert!(ENCRYPTED_WALLET_MAGIC[7] == b'1' && PAIRED_WALLET_MAGIC[7] == b'2');
const _: () = assert!(PAIRED_WALLET_LEN != LEGACY_PAIRED_WALLET_LEN);

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    const FIXTURE_SEED: [u8; 32] = *b"credits wallet fixture seed 0001";
    const FIXTURE_DECOY: [u8; 32] = *b"credits wallet fixture decoy 001";
    const FIXTURE_PASS: &str = "correct horse battery staple";
    const FIXTURE_PIN: &str = "2580";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn key_file_family_version_detection() {
        assert_eq!(SEALED_WALLET.version(b"XCRENC06rest"), Some(6));
        assert_eq!(SEALED_WALLET.version(b"XCRENC01"), Some(1));
        assert_eq!(SEALED_WALLET.version(b"XCRENC6"), None);
        assert_eq!(PLAIN_WALLET.version(b"XCRSEED1abc"), Some(1));
        assert_eq!(NODE_IDENTITY.version(b"XCRNKEY2"), Some(2));
        assert_eq!(GUARDIAN_KEY.version(b"XCR_GUARDIAN_KEY_V1 3 ab"), Some(1));
        assert_eq!(
            WOTS_LEAF_COUNTER.version(b"XCR_WOTS_NEXT_LEAF_V1 7\n"),
            Some(1)
        );
        assert_eq!(newer_wallet_format(b"XCRENC07xxxx"), Some(*b"XCRENC07"));
        assert_eq!(newer_wallet_format(b"XCRSEED2xxxx"), Some(*b"XCRSEED2"));
        assert_eq!(newer_wallet_format(b"XCRENC06xxxx"), None);
    }

    /// Exact byte-for-byte verification against the frozen `xcrseed1`, `xcrenc01`, `xcrenc02`,
    /// `xcrenc02-decoy`, `xcrenc03`, `xcrenc04`, `xcrenc04-decoy`, `xcrenc05`, `xcrenc06`, and
    /// `xcrenc06-decoy` fixtures from `xcr-core/crates/xcr-sdk/tests/vectors/wallet_files/`.
    #[test]
    fn frozen_wallet_file_vectors_open_and_reseal_bit_for_bit() {
        // 1. XCRSEED1 (40B)
        let xcrseed1 = unhex(
            "5843525345454431637265646974732077616c6c6574206669787475726520736565642030303031",
        );
        assert_eq!(&seal_plain_wallet(&FIXTURE_SEED)[..], &xcrseed1[..]);
        assert_eq!(
            open_wallet_bytes(&xcrseed1, None).unwrap().as_bytes(),
            &FIXTURE_SEED
        );
        assert!(!keystore_needs_upgrade(&xcrseed1));

        // 2. XCRENC01 (80B)
        let xcrenc01 = unhex(
            "584352454e433031010101010101010101010101010101010100000000000000\
             76f92c70e3199c82defb7d9c4ee93b558b7153e05dbaafb2ab133f9c5177de05\
             06653b6637b56cdd4049e3d9017d10d8",
        );
        assert_eq!(
            &seal_legacy_xcrenc01(&FIXTURE_SEED, FIXTURE_PASS, [1u8; 16], 1).unwrap()[..],
            &xcrenc01[..]
        );
        assert_eq!(
            open_wallet_bytes(&xcrenc01, Some(FIXTURE_PASS))
                .unwrap()
                .as_bytes(),
            &FIXTURE_SEED
        );
        assert!(keystore_needs_upgrade(&xcrenc01));

        // 3. XCRENC02 (152B) & XCRENC02-decoy (152B)
        let xcrenc02 = unhex(
            "584352454e4330322def7c342f890cd30feda33c79b1d84eea0694a41eb3fe2f\
             97aa4128ba84989551adb804bf5a2ca1e1fc876135f19c93c8bffd107c84a0cd\
             3f96dc403218019438cf9b9234f7f607f8ef60f7482e46a161e9c8d1e3d611a7\
             125171276e90706e807f02d8b80282b7e50c124a979a16ef6a795893c28cf8ba\
             35b5133dc6a7c7461d2ecfa0a3adf84ca3932758576bdf78",
        );
        let o2 = open_paired_wallet(&xcrenc02, FIXTURE_PASS).unwrap();
        assert_eq!(o2.seed.as_bytes(), &FIXTURE_SEED);
        assert_eq!(o2.role, SlotRole::Alone);

        let xcrenc02_decoy = unhex(
            "584352454e43303264ede9c5ae858f980a74eab6d71151638587b7be38cc9d9c\
             a586d756bee5bce65b8053f41453fa3d3eb95816f35d5741171ba74d604d0597\
             5648c87aa3801aead10e687145545d356e757d351ef0f67dbe2d8e60ec3719b0\
             5209c5507a6119a9fcea20b0ff10b7363a8c7fa2259a05f7ed5cf6f677daa7dc\
             670ae0ea3418d1608c200bda0cd83358a9ada917b561dfed",
        );
        let o2m = open_paired_wallet(&xcrenc02_decoy, FIXTURE_PASS).unwrap();
        assert_eq!(o2m.seed.as_bytes(), &FIXTURE_SEED);
        assert_eq!(o2m.role, SlotRole::Guarded);
        let o2d = open_paired_wallet(&xcrenc02_decoy, FIXTURE_PIN).unwrap();
        assert_eq!(o2d.seed.as_bytes(), &FIXTURE_DECOY);
        assert_eq!(o2d.role, SlotRole::Decoy);

        // 4. XCRENC03 (80B)
        let xcrenc03 = unhex(
            "584352454e433033030303030303030303030303030303030100000000000000\
             0a20e29fd10c7b25aa22bd7609acc7b91d27884016b0603c2412cbc86962226b\
             94f3d32480249f9612018a1d56ad1085",
        );
        assert_eq!(
            &seal_legacy_xcrenc03(&FIXTURE_SEED, FIXTURE_PASS, [3u8; 16], 1).unwrap()[..],
            &xcrenc03[..]
        );
        assert_eq!(
            open_wallet_bytes(&xcrenc03, Some(FIXTURE_PASS))
                .unwrap()
                .as_bytes(),
            &FIXTURE_SEED
        );

        // 5. XCRENC04 (152B) & XCRENC04-decoy (152B)
        let xcrenc04 = unhex(
            "584352454e433034cd644594c680ad0da5a885241c811e2f6b63ddaacffa43af\
             3cd24db9f23180862c9cb952402be2651fbc3e75034bff95adf618a8032478a1\
             885b190d0276ca68e25711622df98000578e98075de144962d87666fabc378f0\
             0191d8b6597f6d72834fcc139e7f80be705b0cd7ab99dca683cdfd2b43fcb02f\
             5847d1e4e97a2f411f6f1e68bfa7ad563e42a2bd779fb0bb",
        );
        let o4 = open_paired_wallet(&xcrenc04, FIXTURE_PASS).unwrap();
        assert_eq!(o4.seed.as_bytes(), &FIXTURE_SEED);
        assert_eq!(o4.role, SlotRole::Alone);

        let xcrenc04_decoy = unhex(
            "584352454e433034765551f6e7ac1ddba293f8b6a274cedd52890f4bec4d1e99\
             c6e8a38712b25ec92b1840c8a396c554e17cb633e915dcb50cf42ba7921983fa\
             c3c144665d744ac15a7848eddd2bcf9f2d9760a1d6ba58f874bbea931f108cd0\
             ec94182e764f9909cf15bc836f8f6b4d643b368d53a35d1218930d6d4831f007\
             3dda56d9fa791eb43ee3f6d8a5e84c8bc89ead20b5de9d63",
        );
        let o4m = open_paired_wallet(&xcrenc04_decoy, FIXTURE_PASS).unwrap();
        assert_eq!(o4m.seed.as_bytes(), &FIXTURE_SEED);
        assert_eq!(o4m.role, SlotRole::Guarded);
        let o4d = open_paired_wallet(&xcrenc04_decoy, FIXTURE_PIN).unwrap();
        assert_eq!(o4d.seed.as_bytes(), &FIXTURE_DECOY);
        assert_eq!(o4d.role, SlotRole::Decoy);

        // 6. XCRENC05 (85B)
        let xcrenc05 = unhex(
            "584352454e433035000001000300000001000000050505050505050505050505\
             050505051192e8a00416680305c1aa35d02836acea57d59a7306e0f9d9f62460\
             5760ac3209abc56cdf0d252853548811bebdbc0355",
        );
        let (_, p5) = parse_keystore_header(&xcrenc05).unwrap();
        assert_eq!(p5, KEYSTORE_KDF);
        let rebuilt5 =
            seal_one_slot_wallet_with_salt(&FIXTURE_SEED, FIXTURE_PASS, p5, [0x05; 16]).unwrap();
        assert_eq!(&rebuilt5[..], &xcrenc05[..]);
        assert_eq!(
            open_wallet_bytes(&xcrenc05, Some(FIXTURE_PASS))
                .unwrap()
                .as_bytes(),
            &FIXTURE_SEED
        );
        assert!(keystore_needs_upgrade(&xcrenc05));

        // 7. XCRENC06 (150B)
        let xcrenc06 = unhex(
            "584352454e4330360000010003000000010000000724415e7b98b5d2ef0c2946\
             63809dbad7f4112e4b6885a2bfdcf91633506d8aa7c4e1fe1b3855728facc9e6\
             03203d5a7794b1ceeb0825425f7c99b6d3f00d2a470606060606060606060606\
             0606060606be898a1e12dedfa01b81887f529632ac799bff247827fce9015c4d\
             7d3f4f69a3846cf33cb546934638824845929cb08375",
        );
        let (_, p6) = parse_keystore_header(&xcrenc06).unwrap();
        assert_eq!(p6, KEYSTORE_KDF);
        let noise0: [u8; KEYSTORE_SLOT_LEN] = xcrenc06[slot_range(0)].try_into().unwrap();
        let rebuilt6 =
            seal_paired_wallet_with_entropy(&FIXTURE_SEED, FIXTURE_PASS, p6, 1, [0x06; 16], noise0)
                .unwrap();
        assert_eq!(&rebuilt6[..], &xcrenc06[..]);
        let o6 = open_paired_wallet(&xcrenc06, FIXTURE_PASS).unwrap();
        assert_eq!(o6.seed.as_bytes(), &FIXTURE_SEED);
        assert_eq!(o6.role, SlotRole::Alone);
        assert_eq!(o6.slot, Some(1));
        assert!(!keystore_needs_upgrade(&xcrenc06));

        // 8. XCRENC06-decoy (150B)
        let xcrenc06_decoy = unhex(
            "584352454e433036000001000300000001000000161616161616161616161616\
             1616161634543553458c22f595d29ce59dd894c6236b1f4e42ff885c4910a798\
             dc4ddb28315dde7f1ea6dc1f013bacce79624203602626262626262626262626\
             26262626266a3be206ddec972eaba3cfadeb2ea4a89116cfd544994ae5b9f233\
             a7a236cb5323efa7a12253abf3096266d633b395f89d",
        );
        let rebuilt6d = seal_paired_wallet_with_decoy_entropy(
            &FIXTURE_SEED,
            FIXTURE_PASS,
            &FIXTURE_DECOY,
            FIXTURE_PIN,
            KEYSTORE_KDF,
            0,
            [0x16; 16],
            [0x26; 16],
        )
        .unwrap();
        assert_eq!(&rebuilt6d[..], &xcrenc06_decoy[..]);
        let o6m = open_paired_wallet(&xcrenc06_decoy, FIXTURE_PASS).unwrap();
        assert_eq!(o6m.seed.as_bytes(), &FIXTURE_SEED);
        assert_eq!(o6m.role, SlotRole::Guarded);
        assert_eq!(o6m.slot, Some(0));
        let o6d = open_paired_wallet(&xcrenc06_decoy, FIXTURE_PIN).unwrap();
        assert_eq!(o6d.seed.as_bytes(), &FIXTURE_DECOY);
        assert_eq!(o6d.role, SlotRole::Decoy);
        assert_eq!(o6d.slot, Some(1));
    }

    #[test]
    fn tamper_empty_password_and_newer_format_errors() {
        let fast = Argon2Params {
            m_kib: 64,
            t: 1,
            p: 1,
        };
        assert_eq!(
            seal_one_slot_wallet_with_salt(&FIXTURE_SEED, "", fast, [1; 16]).err(),
            Some(KeystoreError::EmptyPassword)
        );
        let f = seal_paired_wallet_with_entropy(
            &FIXTURE_SEED,
            "pw-fast",
            fast,
            0,
            [2; 16],
            [0xaa; KEYSTORE_SLOT_LEN],
        )
        .unwrap();
        assert!(keystore_needs_upgrade(&f));
        assert_eq!(
            open_any_wallet(&f, None).err(),
            Some(KeystoreError::PasswordRequired)
        );
        assert_eq!(
            open_paired_wallet(&f, "wrong").err(),
            Some(KeystoreError::InvalidPassword)
        );
        let mut tampered = f;
        tampered[12..16].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            open_paired_wallet(&tampered, "pw-fast").err(),
            Some(KeystoreError::InvalidPassword)
        );
        let mut huge = f;
        huge[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            open_paired_wallet(&huge, "pw-fast").err(),
            Some(KeystoreError::MalformedHeader)
        );
        assert_eq!(
            open_wallet_bytes(b"XCRENC07futurewallet", Some("pw")).err(),
            Some(KeystoreError::NewerFormat(*b"XCRENC07"))
        );
    }

    #[test]
    fn id03_rejects_passphrase_on_plaintext_dos_headers_and_duplicate_decoy_inputs() {
        let plain = seal_plain_wallet(&FIXTURE_SEED);
        assert_eq!(
            open_wallet_bytes(&plain, Some("user-passphrase")).err(),
            Some(KeystoreError::UnexpectedPlaintext)
        );
        assert_eq!(
            open_any_wallet(&plain, Some("user-passphrase")).err(),
            Some(KeystoreError::UnexpectedPlaintext)
        );
        assert_eq!(
            open_wallet_bytes(&plain, None).unwrap().as_bytes(),
            &FIXTURE_SEED
        );

        // Untrusted Argon2id DoS cap: > 256 MiB or > 512 MiB-passes must be rejected.
        let over_mem = keystore_header(
            &PAIRED_ARGON2_WALLET_MAGIC,
            Argon2Params {
                m_kib: MAX_KDF_MEM_KIB + 8,
                t: 1,
                p: 1,
            },
        );
        assert!(parse_keystore_header(&over_mem).is_none());

        let over_work = keystore_header(
            &PAIRED_ARGON2_WALLET_MAGIC,
            Argon2Params {
                m_kib: MAX_KDF_MEM_KIB,
                t: 3, // 768 MiB-passes > 512 MiB-passes cap
                p: 1,
            },
        );
        assert!(parse_keystore_header(&over_work).is_none());

        let at_cap = keystore_header(
            &PAIRED_ARGON2_WALLET_MAGIC,
            Argon2Params {
                m_kib: MAX_KDF_MEM_KIB,
                t: 2, // exactly 512 MiB-passes
                p: 1,
            },
        );
        assert!(parse_keystore_header(&at_cap).is_some());

        // Equal passphrases, equal salts, or zero salts under the fixed nonce must be refused.
        let fast = Argon2Params {
            m_kib: 64,
            t: 1,
            p: 1,
        };
        assert_eq!(
            seal_paired_wallet_with_decoy_entropy(
                &FIXTURE_SEED,
                "same-pw",
                &FIXTURE_DECOY,
                "same-pw",
                fast,
                0,
                [0x11; 16],
                [0x22; 16],
            )
            .err(),
            Some(KeystoreError::DuplicatePassphraseOrSalt)
        );
        assert_eq!(
            seal_paired_wallet_with_decoy_entropy(
                &FIXTURE_SEED,
                "pw-main",
                &FIXTURE_DECOY,
                "pw-decoy",
                fast,
                0,
                [0x11; 16],
                [0x11; 16],
            )
            .err(),
            Some(KeystoreError::DuplicatePassphraseOrSalt)
        );
        assert_eq!(
            seal_paired_wallet_with_decoy_entropy(
                &FIXTURE_SEED,
                "pw-main",
                &FIXTURE_DECOY,
                "pw-decoy",
                fast,
                0,
                [0x00; 16],
                [0x22; 16],
            )
            .err(),
            Some(KeystoreError::DuplicatePassphraseOrSalt)
        );
    }
}
