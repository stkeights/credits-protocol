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

//! Watch-only & cold-treasury audit descriptors (`xcrwatch1:` URI and `XCRWCH01` `.watch` byte codec).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Changing the `xcrwatch1:` wire layout, `XCR.WATCH_ONLY.URI.V1`
//!   checksum, or `XCRWCH01` `.watch` file byte format breaks existing cold-treasury watch-only
//!   audit setups.
//!
//! Pairs an `Account` address and 33-byte public key with the [`StealthViewKey`]
//! (`X25519` + `ML-KEM-768` scanning keys + spend-key commitment + outgoing viewing key). Contains
//! **zero** spending secret material: an auditor, accounting server, or online treasury dashboard
//! holding a [`WatchOnlyDescriptor`] can verify `Account` balances, scan incoming private stealth
//! outputs, and decrypt end-to-end encrypted payment memos, while remaining mathematically unable
//! to sign `Account` transfers or claim stealth outputs.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::hex::{hex_decode, hex_encode};
use xcr_crypto::wallet_derivation::stealth_view_key;
use xcr_crypto::{
    PublicKey, STEALTH_VIEW_KEY_BYTES, SignatureScheme, StealthMetaAddress, StealthOutput,
    StealthViewKey, ct_eq_slice, domain_hash, open_legacy_stealth_memo_v1, open_stealth_memo,
    zeroize_bytes, zeroize_vec,
};
use xcr_primitives::{Address, Amount, Hash32};

use crate::keys::account_keypair;

/// Canonical URI prefix for Credits watch-only & treasury audit descriptors (`xcrwatch1:<hex>`).
pub const WATCH_ONLY_URI_PREFIX: &str = "xcrwatch1:";

/// File magic header for persisted watch-only descriptor files (`8` bytes).
pub const WATCH_ONLY_FILE_MAGIC: [u8; 8] = *b"XCRWCH01";

/// Wire version of the canonical `xcrwatch1:` payload.
pub const WATCH_ONLY_URI_VERSION: u8 = 1;

/// Domain tag used to compute the 4-byte `xcrwatch1:` URI integrity checksum.
pub const WATCH_ONLY_CHECKSUM_TAG: &str = "XCR.WATCH_ONLY.URI.V1";

/// Maximum UTF-8 byte length of an optional handle hint carried in a [`WatchOnlyDescriptor`].
pub const MAX_WATCH_HANDLE_BYTES: usize = 40;

/// Maximum byte size accepted for a persisted `XCRWCH01` `.watch` file (`16 KiB`).
pub const MAX_WATCH_FILE_BYTES: usize = 16 * 1024;

const FIXED_HEADER_LEN: usize = 1 + 32 + 33 + STEALTH_VIEW_KEY_BYTES + 1;
const CHECKSUM_LEN: usize = 4;
const MIN_PAYLOAD_LEN: usize = FIXED_HEADER_LEN + CHECKSUM_LEN;
const MAX_PAYLOAD_LEN: usize = MIN_PAYLOAD_LEN + MAX_WATCH_HANDLE_BYTES;

/// Announced V3 stealth output tuple
/// `(one_time_address, amount, ephemeral_pub, view_tag, encrypted_memo, kem_ciphertext, janus_tag, out_ciphertext)`.
pub type AnnouncedStealthRecord = (
    Address,
    Amount,
    [u8; 32],
    u8,
    Vec<u8>,
    Vec<u8>,
    [u8; 16],
    Vec<u8>,
);

/// Incoming private payment discovered and decrypted by a [`WatchOnlyDescriptor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchedStealthReceipt {
    pub one_time_address: Address,
    pub amount: Amount,
    pub view_tag: u8,
    pub stealth_tweak: [u8; 32],
    pub memo: Option<String>,
}

/// Errors returned when encoding or decoding a watch-only URI or `.watch` file byte buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchUriError {
    MissingUriPrefix,
    InvalidPayloadLength,
    InvalidHex,
    ChecksumMismatch,
    UnsupportedVersion(u8),
    HandleTooLong,
    InvalidHandleFraming,
    InvalidPublicKey,
    AccountPubkeyMismatch,
    InvalidStealthViewKey,
    InvalidHandleUtf8,
    NonCanonicalHandle,
    FileTooLarge,
    InvalidFileMagic,
    InvalidFileUtf8,
    InvalidFileStructure,
}

impl fmt::Display for WatchUriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingUriPrefix => f.write_str("missing xcrwatch1: descriptor URI prefix"),
            Self::InvalidPayloadLength => f.write_str("invalid xcrwatch1: descriptor byte length"),
            Self::InvalidHex => f.write_str("invalid hexadecimal in xcrwatch1: URI"),
            Self::ChecksumMismatch => f.write_str("xcrwatch1: descriptor checksum mismatch"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported xcrwatch1: descriptor version {v}")
            }
            Self::HandleTooLong => f.write_str("xcrwatch1: handle_len exceeds 40-byte maximum"),
            Self::InvalidHandleFraming => {
                f.write_str("xcrwatch1: payload length does not match handle_len")
            }
            Self::InvalidPublicKey => {
                f.write_str("invalid 33-byte account PublicKey in xcrwatch1: URI")
            }
            Self::AccountPubkeyMismatch => {
                f.write_str("xcrwatch1: account_pubkey does not match account_address")
            }
            Self::InvalidStealthViewKey => f.write_str("invalid StealthViewKey in xcrwatch1: URI"),
            Self::InvalidHandleUtf8 => f.write_str("invalid UTF-8 handle hint in xcrwatch1: URI"),
            Self::NonCanonicalHandle => {
                f.write_str("xcrwatch1: handle hint must be trimmed lowercase safe UTF-8")
            }
            Self::FileTooLarge => {
                f.write_str("watch-only descriptor file exceeds 16 KiB size bound")
            }
            Self::InvalidFileMagic => {
                f.write_str("invalid watch-only file header (expected XCRWCH01)")
            }
            Self::InvalidFileUtf8 => f.write_str("watch-only file body is not valid UTF-8"),
            Self::InvalidFileStructure => {
                f.write_str("watch-only file must contain exactly one xcrwatch1: descriptor line")
            }
        }
    }
}

impl core::error::Error for WatchUriError {}

/// Non-spending watch-only & treasury audit descriptor for a Credits `Account` and its private
/// stealth receiving address.
#[derive(Clone)]
pub struct WatchOnlyDescriptor {
    pub account_address: Address,
    pub account_pubkey: PublicKey,
    pub stealth_view_key: StealthViewKey,
    pub handle_hint: Option<String>,
}

impl fmt::Debug for WatchOnlyDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WatchOnlyDescriptor")
            .field("account_address", &self.account_address)
            .field("account_pubkey", &self.account_pubkey)
            .field(
                "stealth_short_code",
                &self.stealth_view_key.meta_address().short_code(),
            )
            .field("handle_hint", &self.handle_hint)
            .finish()
    }
}

impl PartialEq for WatchOnlyDescriptor {
    fn eq(&self, other: &Self) -> bool {
        let mut lhs_vk = self.stealth_view_key.to_bytes();
        let mut rhs_vk = other.stealth_view_key.to_bytes();
        let vk_eq = ct_eq_slice(&lhs_vk, &rhs_vk);
        zeroize_bytes(&mut lhs_vk);
        zeroize_bytes(&mut rhs_vk);
        self.account_address == other.account_address
            && self.account_pubkey == other.account_pubkey
            && self.handle_hint == other.handle_hint
            && vk_eq
    }
}

impl Eq for WatchOnlyDescriptor {}

fn is_unsafe_handle_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

fn encode_public_key_33(pubkey: &PublicKey) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = pubkey.scheme as u8;
    out[1..33].copy_from_slice(pubkey.merkle_root.as_bytes());
    out
}

fn decode_public_key_33(bytes: &[u8]) -> Option<PublicKey> {
    if bytes.len() != 33 {
        return None;
    }
    let scheme = SignatureScheme::from_u8(bytes[0])?;
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes[1..33]);
    Some(PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(root),
    })
}

fn sanitize_handle_hint_lossy(hint: Option<&str>) -> Option<String> {
    let trimmed = hint?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| !is_unsafe_handle_char(*c))
        .collect::<String>()
        .to_lowercase();
    let trimmed_clean = cleaned.trim();
    if trimmed_clean.is_empty() {
        return None;
    }
    let mut end = trimmed_clean.len().min(MAX_WATCH_HANDLE_BYTES);
    while end > 0 && !trimmed_clean.is_char_boundary(end) {
        end -= 1;
    }
    (end > 0).then(|| trimmed_clean[..end].to_owned())
}

impl WatchOnlyDescriptor {
    /// Derives a watch-only descriptor from a 32-byte wallet seed (or network-scoped keys seed),
    /// matching [`crate::keys::account_keypair`] and [`xcr_crypto::wallet_derivation::stealth_view_key`]
    /// 100% while retaining zero spending keys.
    pub fn from_master_seed(master_seed: &[u8; 32], handle_hint: Option<&str>) -> Self {
        let account_kp = account_keypair(master_seed);
        let account_address = account_kp.address();
        let account_pubkey = account_kp.public_key();
        let vk = stealth_view_key(master_seed);
        Self {
            account_address,
            account_pubkey,
            stealth_view_key: vk,
            handle_hint: sanitize_handle_hint_lossy(handle_hint),
        }
    }

    /// Returns the public [`StealthMetaAddress`] scanned by this descriptor.
    #[inline]
    pub fn stealth_meta_address(&self) -> StealthMetaAddress {
        self.stealth_view_key.meta_address()
    }

    /// Returns the content-addressed `xcrsid1_...` short code for the watched stealth address.
    #[inline]
    pub fn stealth_short_code(&self) -> String {
        self.stealth_view_key.meta_address().short_code()
    }

    /// Returns the canonical 33-byte `[scheme || merkle_root]` encoding of `account_pubkey`.
    #[inline]
    pub fn account_pubkey_bytes(&self) -> [u8; 33] {
        encode_public_key_33(&self.account_pubkey)
    }

    /// Encodes this descriptor into the canonical `xcrwatch1:<hex>` URI wire format:
    /// `version(1) || account_address(32) || account_pubkey(33) || stealth_view_key(160) || handle_len(1) || handle_utf8(0..=40) || checksum(4)`.
    pub fn encode_uri(&self) -> String {
        let handle_norm = sanitize_handle_hint_lossy(self.handle_hint.as_deref());
        let handle_bytes = handle_norm.as_deref().map_or(&[][..], str::as_bytes);
        debug_assert!(handle_bytes.len() <= MAX_WATCH_HANDLE_BYTES);

        let mut payload = Vec::with_capacity(MIN_PAYLOAD_LEN + handle_bytes.len());
        payload.push(WATCH_ONLY_URI_VERSION);
        payload.extend_from_slice(self.account_address.as_bytes());
        payload.extend_from_slice(&encode_public_key_33(&self.account_pubkey));

        let mut vk_bytes = self.stealth_view_key.to_bytes();
        payload.extend_from_slice(&vk_bytes);
        zeroize_bytes(&mut vk_bytes);

        let handle_len = u8::try_from(handle_bytes.len()).unwrap_or(u8::MAX);
        payload.push(handle_len);
        payload.extend_from_slice(&handle_bytes[..usize::from(handle_len)]);

        let checksum = domain_hash(WATCH_ONLY_CHECKSUM_TAG, &[&payload]).0;
        payload.extend_from_slice(&checksum[..CHECKSUM_LEN]);

        let uri = format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&payload));
        zeroize_vec(&mut payload);
        uri
    }

    /// Strict encoding variant that verifies `account_pubkey.to_address() == account_address`
    /// and validates the handle hint without silently truncating or stripping unsafe characters.
    pub fn try_encode_uri(&self) -> Result<String, WatchUriError> {
        if self.account_pubkey.to_address() != self.account_address {
            return Err(WatchUriError::AccountPubkeyMismatch);
        }
        if let Some(raw) = self.handle_hint.as_deref() {
            if raw.chars().any(is_unsafe_handle_char) {
                return Err(WatchUriError::NonCanonicalHandle);
            }
            if raw.trim().to_lowercase().len() > MAX_WATCH_HANDLE_BYTES {
                return Err(WatchUriError::HandleTooLong);
            }
        }
        Ok(self.encode_uri())
    }

    /// Decodes and validates a canonical `xcrwatch1:<hex>` URI, verifying prefix, hex, version,
    /// `account_pubkey.to_address() == account_address`, [`StealthViewKey`], UTF-8 handle bounds,
    /// and constant-time 4-byte domain checksum.
    pub fn decode_uri(uri: &str) -> Result<Self, WatchUriError> {
        let trimmed = uri.trim();
        let hex_part = trimmed
            .strip_prefix(WATCH_ONLY_URI_PREFIX)
            .ok_or(WatchUriError::MissingUriPrefix)?;
        if hex_part.len() < MIN_PAYLOAD_LEN * 2 || hex_part.len() > MAX_PAYLOAD_LEN * 2 {
            return Err(WatchUriError::InvalidPayloadLength);
        }
        let mut raw = hex_decode(hex_part).ok_or(WatchUriError::InvalidHex)?;
        let res = Self::decode_raw_payload(&raw);
        zeroize_vec(&mut raw);
        res
    }

    fn decode_raw_payload(raw: &[u8]) -> Result<Self, WatchUriError> {
        if raw.len() < MIN_PAYLOAD_LEN || raw.len() > MAX_PAYLOAD_LEN {
            return Err(WatchUriError::InvalidPayloadLength);
        }
        let split_at = raw.len() - CHECKSUM_LEN;
        let expected_chk = domain_hash(WATCH_ONLY_CHECKSUM_TAG, &[&raw[..split_at]]).0;
        if !ct_eq_slice(&raw[split_at..], &expected_chk[..CHECKSUM_LEN]) {
            return Err(WatchUriError::ChecksumMismatch);
        }
        if raw[0] != WATCH_ONLY_URI_VERSION {
            return Err(WatchUriError::UnsupportedVersion(raw[0]));
        }

        let vk_end = 66 + STEALTH_VIEW_KEY_BYTES;
        let handle_len = raw[vk_end] as usize;
        if handle_len > MAX_WATCH_HANDLE_BYTES {
            return Err(WatchUriError::HandleTooLong);
        }
        if FIXED_HEADER_LEN + handle_len != split_at {
            return Err(WatchUriError::InvalidHandleFraming);
        }

        let mut addr_bytes = [0u8; 32];
        addr_bytes.copy_from_slice(&raw[1..33]);
        let account_address = Address::from_bytes(addr_bytes);

        let account_pubkey =
            decode_public_key_33(&raw[33..66]).ok_or(WatchUriError::InvalidPublicKey)?;
        if account_pubkey.to_address() != account_address {
            return Err(WatchUriError::AccountPubkeyMismatch);
        }

        let vk = StealthViewKey::from_bytes(&raw[66..vk_end])
            .ok_or(WatchUriError::InvalidStealthViewKey)?;

        let handle_hint = if handle_len == 0 {
            None
        } else {
            let handle_str =
                core::str::from_utf8(&raw[FIXED_HEADER_LEN..FIXED_HEADER_LEN + handle_len])
                    .map_err(|_| WatchUriError::InvalidHandleUtf8)?;
            if handle_str != handle_str.trim()
                || handle_str.chars().any(is_unsafe_handle_char)
                || handle_str != handle_str.to_lowercase()
            {
                return Err(WatchUriError::NonCanonicalHandle);
            }
            Some(handle_str.to_owned())
        };

        Ok(Self {
            account_address,
            account_pubkey,
            stealth_view_key: vk,
            handle_hint,
        })
    }

    /// Encodes this descriptor into the canonical `XCRWCH01` `.watch` file byte layout:
    /// `XCRWCH01\n<xcrwatch1:...>\n`.
    pub fn encode_watch_file_bytes(&self) -> Vec<u8> {
        let uri = self.encode_uri();
        let mut bytes = Vec::with_capacity(WATCH_ONLY_FILE_MAGIC.len() + 2 + uri.len());
        bytes.extend_from_slice(&WATCH_ONLY_FILE_MAGIC);
        bytes.push(b'\n');
        bytes.extend_from_slice(uri.as_bytes());
        bytes.push(b'\n');
        let mut uri_bytes = uri.into_bytes();
        zeroize_vec(&mut uri_bytes);
        bytes
    }

    /// Decodes and verifies a persisted `XCRWCH01` `.watch` file byte buffer, refusing oversize
    /// inputs, wrong magic headers, non-UTF-8 bodies, multi-line bodies, or invalid checksums.
    pub fn decode_watch_file_bytes(raw: &[u8]) -> Result<Self, WatchUriError> {
        if raw.len() > MAX_WATCH_FILE_BYTES {
            return Err(WatchUriError::FileTooLarge);
        }
        if raw.len() < WATCH_ONLY_FILE_MAGIC.len()
            || raw[..WATCH_ONLY_FILE_MAGIC.len()] != WATCH_ONLY_FILE_MAGIC
        {
            return Err(WatchUriError::InvalidFileMagic);
        }
        let rest = &raw[WATCH_ONLY_FILE_MAGIC.len()..];
        let text = core::str::from_utf8(rest).map_err(|_| WatchUriError::InvalidFileUtf8)?;
        if !text.starts_with(['\n', '\r']) {
            return Err(WatchUriError::InvalidFileMagic);
        }
        let uri_line = text.trim();
        if uri_line.is_empty() || uri_line.lines().count() != 1 {
            return Err(WatchUriError::InvalidFileStructure);
        }
        Self::decode_uri(uri_line)
    }

    /// Scans announced V3 stealth outputs using only [`StealthViewKey::scan_and_open_with_memo_key`]
    /// and decrypts any attached payment memo via [`xcr_crypto::open_stealth_memo`].
    pub fn scan_watched_outputs(
        &self,
        announced: &[AnnouncedStealthRecord],
    ) -> Vec<WatchedStealthReceipt> {
        let mut hits = Vec::new();
        for (
            one_time_address,
            amount,
            ephemeral_pub,
            view_tag,
            encrypted_memo,
            kem_ciphertext,
            janus_tag,
            out_ciphertext,
        ) in announced
        {
            let candidate = StealthOutput {
                ephemeral_pub: *ephemeral_pub,
                kem_ciphertext: kem_ciphertext.clone(),
                view_tag: *view_tag,
                janus_tag: *janus_tag,
                out_ciphertext: out_ciphertext.clone(),
                one_time_address: *one_time_address,
            };
            if let Some((stealth_tweak, mut memo_key)) = self
                .stealth_view_key
                .scan_and_open_with_memo_key(&candidate)
            {
                let memo = open_stealth_memo(&memo_key, encrypted_memo)
                    .or_else(|| open_legacy_stealth_memo_v1(&memo_key, encrypted_memo));
                zeroize_bytes(&mut memo_key);
                hits.push(WatchedStealthReceipt {
                    one_time_address: *one_time_address,
                    amount: *amount,
                    view_tag: *view_tag,
                    stealth_tweak,
                    memo,
                });
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use xcr_crypto::wallet_derivation::stealth_keypair;
    use xcr_crypto::{
        derive_stealth_output_with_memo_key, seal_stealth_memo, verify_stealth_claim,
    };

    #[test]
    fn uri_and_watch_file_bytes_match_exact_wire_layout() {
        let seed = [0x37u8; 32];
        let desc = WatchOnlyDescriptor::from_master_seed(&seed, Some("  @Treasury.XCR  "));
        assert_eq!(desc.handle_hint.as_deref(), Some("@treasury.xcr"));
        assert_eq!(desc.account_address, account_keypair(&seed).address());
        assert_eq!(
            desc.stealth_meta_address(),
            stealth_keypair(&seed).meta_address()
        );

        let uri = desc.try_encode_uri().unwrap();
        assert_eq!(uri, desc.encode_uri());
        assert!(uri.starts_with(WATCH_ONLY_URI_PREFIX));

        let hex_body = uri.strip_prefix(WATCH_ONLY_URI_PREFIX).unwrap();
        let raw = hex_decode(hex_body).unwrap();
        // 1 (ver) + 32 (addr) + 33 (pubkey) + 160 (view_key) + 1 (hlen) + 13 ("@treasury.xcr") + 4 (chk) = 244 bytes
        assert_eq!(raw.len(), 244);
        assert_eq!(raw[0], WATCH_ONLY_URI_VERSION);
        assert_eq!(&raw[1..33], desc.account_address.as_bytes());
        assert_eq!(raw[33], desc.account_pubkey.scheme as u8);
        assert_eq!(&raw[34..66], desc.account_pubkey.merkle_root.as_bytes());
        assert_eq!(&raw[66..226], &desc.stealth_view_key.to_bytes());
        assert_eq!(raw[226], 13);
        assert_eq!(&raw[227..240], b"@treasury.xcr");
        let expected_chk = domain_hash(WATCH_ONLY_CHECKSUM_TAG, &[&raw[..240]]).0;
        assert_eq!(&raw[240..244], &expected_chk[..4]);

        let decoded = WatchOnlyDescriptor::decode_uri(&uri).expect("valid URI decodes");
        assert_eq!(decoded, desc);

        // .watch file bytes round-trip:
        let file_bytes = desc.encode_watch_file_bytes();
        assert!(file_bytes.starts_with(b"XCRWCH01\n"));
        assert!(file_bytes.ends_with(b"\n"));
        let from_file = WatchOnlyDescriptor::decode_watch_file_bytes(&file_bytes).unwrap();
        assert_eq!(from_file, desc);

        // No handle round-trip:
        let no_handle = WatchOnlyDescriptor::from_master_seed(&seed, None);
        let decoded_no_handle = WatchOnlyDescriptor::decode_uri(&no_handle.encode_uri()).unwrap();
        assert_eq!(decoded_no_handle.handle_hint, None);
        assert_eq!(decoded_no_handle, no_handle);
    }

    #[test]
    fn tamper_forged_pubkey_version_and_watch_file_errors_are_rejected() {
        let seed = [0x51u8; 32];
        let desc = WatchOnlyDescriptor::from_master_seed(&seed, Some("@audit.xcr"));
        let uri = desc.encode_uri();
        let mut raw = hex_decode(uri.strip_prefix(WATCH_ONLY_URI_PREFIX).unwrap()).unwrap();

        // 1. Flip a bit in payload without updating checksum:
        let mut tampered = raw.clone();
        tampered[10] ^= 0x01;
        let bad_uri1 = format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&tampered));
        assert_eq!(
            WatchOnlyDescriptor::decode_uri(&bad_uri1),
            Err(WatchUriError::ChecksumMismatch)
        );

        // 2. Flip a bit in the 4-byte checksum itself:
        let last = raw.len() - 1;
        raw[last] ^= 0x80;
        let bad_uri2 = format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&raw));
        assert_eq!(
            WatchOnlyDescriptor::decode_uri(&bad_uri2),
            Err(WatchUriError::ChecksumMismatch)
        );

        // 3. Re-checksummed payload with mismatched account_address:
        let mut forged = hex_decode(uri.strip_prefix(WATCH_ONLY_URI_PREFIX).unwrap()).unwrap();
        let split = forged.len() - 4;
        forged[1] ^= 0xff;
        let chk = domain_hash(WATCH_ONLY_CHECKSUM_TAG, &[&forged[..split]]).0;
        forged[split..].copy_from_slice(&chk[..4]);
        let forged_uri = format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&forged));
        assert_eq!(
            WatchOnlyDescriptor::decode_uri(&forged_uri),
            Err(WatchUriError::AccountPubkeyMismatch)
        );

        // 4. Re-checksummed payload with unsupported version:
        let mut bad_ver = hex_decode(uri.strip_prefix(WATCH_ONLY_URI_PREFIX).unwrap()).unwrap();
        bad_ver[0] = 2;
        let chk_ver = domain_hash(WATCH_ONLY_CHECKSUM_TAG, &[&bad_ver[..split]]).0;
        bad_ver[split..].copy_from_slice(&chk_ver[..4]);
        let bad_ver_uri = format!("{WATCH_ONLY_URI_PREFIX}{}", hex_encode(&bad_ver));
        assert_eq!(
            WatchOnlyDescriptor::decode_uri(&bad_ver_uri),
            Err(WatchUriError::UnsupportedVersion(2))
        );

        // 5. Watch file rejection cases:
        assert_eq!(
            WatchOnlyDescriptor::decode_watch_file_bytes(format!("BADMAGIC\n{uri}\n").as_bytes()),
            Err(WatchUriError::InvalidFileMagic)
        );
        assert_eq!(
            WatchOnlyDescriptor::decode_watch_file_bytes(
                format!("XCRWCH01\n{uri}\nextra\n").as_bytes()
            ),
            Err(WatchUriError::InvalidFileStructure)
        );
        assert_eq!(
            WatchOnlyDescriptor::decode_watch_file_bytes(&vec![b'a'; MAX_WATCH_FILE_BYTES + 1]),
            Err(WatchUriError::FileTooLarge)
        );
    }

    #[test]
    fn zero_spend_capability_and_stealth_scan_with_memo_decryption() {
        let treasury_seed = [0x42u8; 32];
        let desc = WatchOnlyDescriptor::from_master_seed(&treasury_seed, Some("@foundation.xcr"));
        let full_stealth_kp = stealth_keypair(&treasury_seed);

        let (out1, tweak1, memo_key1) =
            derive_stealth_output_with_memo_key(&desc.stealth_meta_address(), &[0x11; 32]).unwrap();
        let enc_memo1 = seal_stealth_memo(&memo_key1, "Q4 Audit Grant #104");

        let announced = vec![(
            out1.one_time_address,
            Amount::from_credits(125).unwrap(),
            out1.ephemeral_pub,
            out1.view_tag,
            enc_memo1,
            out1.kem_ciphertext.clone(),
            out1.janus_tag,
            out1.out_ciphertext.clone(),
        )];

        let watched = desc.scan_watched_outputs(&announced);
        assert_eq!(watched.len(), 1);
        assert_eq!(watched[0].one_time_address, out1.one_time_address);
        assert_eq!(watched[0].stealth_tweak, tweak1);
        assert_eq!(watched[0].memo.as_deref(), Some("Q4 Audit Grant #104"));

        let real_claim = full_stealth_kp.sign_claim(
            &crate::TEST_CHAIN,
            &out1.one_time_address,
            &desc.account_address,
            &watched[0].stealth_tweak,
        );
        assert!(verify_stealth_claim(
            &crate::TEST_CHAIN,
            &out1.one_time_address,
            &desc.account_address,
            &real_claim,
        ));
    }
}
