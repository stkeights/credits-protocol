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

//! Pure, zero-I/O operator & custodian key-ceremony derivation, phrase canonicalization,
//! 40-byte `XCRSEED1` / `XCRNKEY1` byte codecs, and RFC 8032 OpenSSH Ed25519 public key formatting.
//!
//! Post-launch change impact: `[UPGRADE-ABI-FROZEN]` + `[CUSTODY-STORAGE-FROZEN]`
//! (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! Changing phrase normalization, SHA-512 pre-hashing, Argon2id parameters (`PHRASE_KDF`),
//! `OPERATOR_ROOT_SALT`, `XCR.KEYS.*` domain tags, `search_mark`, seed-file magics, or RFC 8032
//! OpenSSH formatting prevents custodians from regenerating pinned release, rotation, and
//! operator keys.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::argon2::{Argon2Params, argon2id};
use crate::domain_hash::domain_hash;
use crate::edwards25519::{EdwardsPoint, Scalar};
use crate::sha256::{sha256, sha512};
use crate::wallet_derivation::is_current_seed;
use crate::zeroize::{ZeroizingPassphrase, ZeroizingSeed, zeroize_bytes, zeroize_vec};

/// Argon2id cost for a real operator phrase (RFC 9106 second recommendation: 64 MiB, 3 passes, 1 lane).
pub const PHRASE_KDF: Argon2Params = Argon2Params {
    m_kib: 64 * 1024,
    t: 3,
    p: 1,
};

/// Frozen Argon2id root salt for operator key ceremonies.
pub const OPERATOR_ROOT_SALT: &[u8] = b"XCR.KEYS.V1";

/// Domain tag for the pinned classical launch/authentication key.
pub const OPERATOR_CLASSICAL_DOMAIN: &str = "XCR.KEYS.CLASSICAL.V1";
/// Domain tag for the keyholder enrollment key.
pub const OPERATOR_ENROLL_DOMAIN: &str = "XCR.KEYS.ENROLL.V1";
/// Domain tag for a keyholder's authentication key bound to an enrollment public key.
pub const OPERATOR_AUTHENTICATION_DOMAIN: &str = "XCR.KEYS.AUTHENTICATION.V1";
/// Domain tag for the release-signing member seed.
pub const OPERATOR_RELEASE_DOMAIN: &str = "XCR.KEYS.RELEASE.V1";
/// Domain tag for the node identity seed.
pub const OPERATOR_NODE_DOMAIN: &str = "XCR.KEYS.NODE.V1";
/// Domain tag for the node wallet seed (kept as `MINER` for permanent derivation compatibility).
pub const OPERATOR_MINER_DOMAIN: &str = "XCR.KEYS.MINER.V1";
/// Domain tag for the operator account wallet seed.
pub const OPERATOR_WALLET_DOMAIN: &str = "XCR.KEYS.WALLET.V1";
/// Domain tag for the OpenSSH Ed25519 seed.
pub const OPERATOR_SSH_SEED_DOMAIN: &str = "XCR.KEYS.SSH_SEED.V1";
/// Domain tag for searching version-marked operator seed candidates.
pub const OPERATOR_CANDIDATE_DOMAIN: &str = "XCR.KEYS.CANDIDATE.V1";

/// Plaintext wallet seed file magic (`XCRSEED1`, 40 bytes total).
pub const WALLET_SEED_FILE_MAGIC: [u8; 8] = *b"XCRSEED1";
/// Node identity seed file magic (`XCRNKEY1`, 40 bytes total).
pub const NODE_KEY_FILE_MAGIC: [u8; 8] = *b"XCRNKEY1";
/// Exact byte length of a plaintext `XCRSEED1` or `XCRNKEY1` seed record (`8B magic + 32B seed`).
pub const SEED_FILE_LEN: usize = 40;

/// A byte buffer wiped with volatile writes on drop, used to track distinct characters without
/// leaving phrase fragments in freed heap memory.
struct ZeroizingByteVec(Vec<u8>);

impl Drop for ZeroizingByteVec {
    fn drop(&mut self) {
        zeroize_vec(&mut self.0);
    }
}

/// A 64-byte stretched operator root wiped on drop even on early error returns.
struct ZeroizingRoot([u8; 64]);

impl Drop for ZeroizingRoot {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

fn is_combining_or_hidden(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x0300..=0x036F
            | 0x0483..=0x0489
            | 0x0591..=0x05BD
            | 0x05BF
            | 0x05C1..=0x05C2
            | 0x05C4..=0x05C5
            | 0x05C7
            | 0x0610..=0x061A
            | 0x061C
            | 0x064B..=0x065F
            | 0x0670
            | 0x06D6..=0x06DC
            | 0x06DF..=0x06E4
            | 0x06E7..=0x06E8
            | 0x06EA..=0x06ED
            | 0x0711
            | 0x0730..=0x074A
            | 0x07A6..=0x07B0
            | 0x07EB..=0x07F3
            | 0x07FD
            | 0x0900..=0x0903
            | 0x093A..=0x094F
            | 0x0951..=0x0957
            | 0x0962..=0x0963
            | 0x0981..=0x0983
            | 0x09BC
            | 0x09BE..=0x09CD
            | 0x09D7
            | 0x09E2..=0x09E3
            | 0x0A01..=0x0A03
            | 0x0A3C
            | 0x0A3E..=0x0A4D
            | 0x0A51
            | 0x0A70..=0x0A71
            | 0x0A75
            | 0x0A81..=0x0A83
            | 0x0ABC
            | 0x0ABE..=0x0ACD
            | 0x0AE2..=0x0AE3
            | 0x0B01..=0x0B03
            | 0x0B3C
            | 0x0B3E..=0x0B4D
            | 0x0B55..=0x0B57
            | 0x0B62..=0x0B63
            | 0x0B82
            | 0x0BBE..=0x0BCD
            | 0x0BD7
            | 0x0C00..=0x0C04
            | 0x0C3C
            | 0x0C3E..=0x0C56
            | 0x0C62..=0x0C63
            | 0x0C81..=0x0C83
            | 0x0CBC
            | 0x0CBE..=0x0CD6
            | 0x0CE2..=0x0CE3
            | 0x0D00..=0x0D03
            | 0x0D3B..=0x0D4D
            | 0x0D57
            | 0x0D62..=0x0D63
            | 0x0E31
            | 0x0E34..=0x0E3A
            | 0x0E47..=0x0E4E
            | 0x0EB1
            | 0x0EB4..=0x0EBC
            | 0x0EC8..=0x0ECE
            | 0x0F18..=0x0F19
            | 0x0F35
            | 0x0F37
            | 0x0F39
            | 0x0F3E..=0x0F3F
            | 0x0F71..=0x0F84
            | 0x0F86..=0x0F87
            | 0x0F8D..=0x0FBC
            | 0x1100..=0x11FF
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0x20D0..=0x20FF
            | 0x302A..=0x302F
            | 0x3099..=0x309A
            | 0xFE00..=0xFE0F
            | 0xFE20..=0xFE2F
            | 0xFEFF
            | 0xE0000..=0xE01EF
    )
}

/// Validates and canonicalizes an operator ceremony phrase.
///
/// Surrounding whitespace is trimmed, internal whitespace runs are collapsed to single ASCII
/// spaces, control / BiDi / combining marks are refused (avoiding NFD vs NFC platform drift),
/// and low-entropy degenerate inputs (repeated characters or words) are rejected.
pub fn accepted_phrase(raw: &str) -> Result<ZeroizingPassphrase, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("type the phrase you will remember");
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_combining_or_hidden(c))
    {
        return Err(
            "the phrase cannot contain control, hidden, or decomposed combining characters",
        );
    }
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    let normalized = ZeroizingPassphrase::new(words.join(" "));
    let char_count = normalized.as_str().chars().count();
    let made_up_word = words.len() == 1 && char_count >= 20;
    let several_words = words.len() >= 4 && char_count >= 16;
    if !made_up_word && !several_words {
        return Err(
            "one short word can be guessed. Remember a phrase of at least four words, or one made-up word of 20 characters or more",
        );
    }

    let mut distinct_chars = ZeroizingByteVec(Vec::new());
    for ch in normalized
        .as_str()
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
    {
        let encoded = (ch as u32).to_le_bytes();
        if !distinct_chars
            .0
            .as_chunks::<4>()
            .0
            .iter()
            .any(|c| c == &encoded)
        {
            distinct_chars.0.extend_from_slice(&encoded);
        }
    }
    let distinct_char_count = distinct_chars.0.len() / 4;
    drop(distinct_chars);
    if distinct_char_count < 6 {
        return Err("that phrase repeats the same few characters and is too easy to guess");
    }

    if words.len() > 1 {
        if words.len() < 4 || words.iter().filter(|w| w.chars().count() >= 3).count() < 4 {
            return Err(
                "one short word can be guessed. Remember a phrase of at least four words, or one made-up word of 20 characters or more",
            );
        }
        let mut distinct_words: Vec<ZeroizingPassphrase> = Vec::new();
        for w in &words {
            let lower = ZeroizingPassphrase::new(w.to_lowercase());
            if !distinct_words.iter().any(|seen| seen == &lower) {
                distinct_words.push(lower);
            }
        }
        let distinct_word_count = distinct_words.len();
        drop(distinct_words);
        if distinct_word_count < 4 {
            return Err("choose at least four distinct words rather than repeating words");
        }
    }

    Ok(normalized)
}

/// SHA-512 of the canonicalized phrase bytes. These 64 raw bytes are the Argon2id password.
#[inline]
pub fn phrase_digest(phrase: &str) -> [u8; 64] {
    sha512(phrase.as_bytes())
}

/// The public SSH key and version-marked master seeds derived from one operator phrase.
///
/// Intentionally omits `Debug` so secret seeds cannot be logged; all secret seeds are wiped on drop.
pub struct OperatorKeys {
    /// Raw 32-byte RFC 8032 Ed25519 public key.
    pub ssh_public: [u8; 32],
    /// OpenSSH `ssh-ed25519 AAAA...` line.
    pub ssh_line: String,
    /// OpenSSH `SHA256:...` fingerprint.
    pub ssh_fingerprint: String,
    release: ZeroizingSeed,
    classical: ZeroizingSeed,
    node: ZeroizingSeed,
    node_wallet: ZeroizingSeed,
    account: ZeroizingSeed,
}

impl OperatorKeys {
    #[inline]
    pub fn release(&self) -> &[u8; 32] {
        self.release.as_bytes()
    }

    #[inline]
    pub fn classical(&self) -> &[u8; 32] {
        self.classical.as_bytes()
    }

    #[inline]
    pub fn node(&self) -> &[u8; 32] {
        self.node.as_bytes()
    }

    #[inline]
    pub fn node_wallet(&self) -> &[u8; 32] {
        self.node_wallet.as_bytes()
    }

    #[inline]
    pub fn account(&self) -> &[u8; 32] {
        self.account.as_bytes()
    }
}

/// Derives all [`OperatorKeys`] for `phrase` at the production cost [`PHRASE_KDF`].
pub fn derive_operator_keys(phrase: &str) -> Result<OperatorKeys, &'static str> {
    derive_operator_keys_with(phrase, PHRASE_KDF)
}

/// Derives all [`OperatorKeys`] for `raw` at `cost` (`PHRASE_KDF` in production; smaller in tests).
pub fn derive_operator_keys_with(
    raw: &str,
    cost: Argon2Params,
) -> Result<OperatorKeys, &'static str> {
    let root = stretch_phrase(raw, cost)?;
    let mut ssh_seed = domain_hash(OPERATOR_SSH_SEED_DOMAIN, &[&root.0]).0;
    let ssh_public = ed25519_public_key_from_seed(&ssh_seed);
    zeroize_bytes(&mut ssh_seed);
    let keys = OperatorKeys {
        ssh_line: ssh_ed25519_public_line(&ssh_public),
        ssh_fingerprint: ssh_ed25519_fingerprint(&ssh_public),
        ssh_public,
        release: derive_marked(&root.0, OPERATOR_RELEASE_DOMAIN)?,
        classical: derive_marked(&root.0, OPERATOR_CLASSICAL_DOMAIN)?,
        node: derive_marked(&root.0, OPERATOR_NODE_DOMAIN)?,
        node_wallet: derive_marked(&root.0, OPERATOR_MINER_DOMAIN)?,
        account: derive_marked(&root.0, OPERATOR_WALLET_DOMAIN)?,
    };
    Ok(keys)
}

/// Derives the pinned classical launch/authentication key for `phrase` at [`PHRASE_KDF`].
pub fn derive_classical(phrase: &str) -> Result<ZeroizingSeed, &'static str> {
    derive_classical_with(phrase, PHRASE_KDF)
}

/// Derives the pinned classical launch/authentication key for `raw` at `cost`.
pub fn derive_classical_with(raw: &str, cost: Argon2Params) -> Result<ZeroizingSeed, &'static str> {
    let root = stretch_phrase(raw, cost)?;
    derive_marked(&root.0, OPERATOR_CLASSICAL_DOMAIN)
}

/// Derives the enrollment key seed for `phrase` at [`PHRASE_KDF`].
pub fn derive_enroll(phrase: &str) -> Result<ZeroizingSeed, &'static str> {
    derive_enroll_with(phrase, PHRASE_KDF)
}

/// Derives the enrollment key seed for `raw` at `cost`.
pub fn derive_enroll_with(raw: &str, cost: Argon2Params) -> Result<ZeroizingSeed, &'static str> {
    let root = stretch_phrase(raw, cost)?;
    derive_marked(&root.0, OPERATOR_ENROLL_DOMAIN)
}

/// Derives a keyholder's authentication seed bound to `public_key` at [`PHRASE_KDF`].
pub fn derive_authentication(
    phrase: &str,
    public_key: &[u8],
) -> Result<ZeroizingSeed, &'static str> {
    derive_authentication_with(phrase, public_key, PHRASE_KDF)
}

/// Derives a keyholder's authentication seed bound to `public_key` at `cost`.
pub fn derive_authentication_with(
    raw: &str,
    public_key: &[u8],
    cost: Argon2Params,
) -> Result<ZeroizingSeed, &'static str> {
    let root = stretch_phrase(raw, cost)?;
    derive_marked_with(&root.0, OPERATOR_AUTHENTICATION_DOMAIN, public_key)
}

fn stretch_phrase(raw: &str, cost: Argon2Params) -> Result<ZeroizingRoot, &'static str> {
    let phrase = accepted_phrase(raw)?;
    let mut password = phrase_digest(phrase.as_str());
    let mut raw_root = argon2id::<64>(cost, &password, OPERATOR_ROOT_SALT).map_err(|_| {
        zeroize_bytes(&mut password);
        "invalid Argon2id parameters for phrase KDF"
    })?;
    zeroize_bytes(&mut password);
    let root = ZeroizingRoot(raw_root);
    zeroize_bytes(&mut raw_root);
    Ok(root)
}

fn derive_marked(root: &[u8], domain: &str) -> Result<ZeroizingSeed, &'static str> {
    let mut base = domain_hash(domain, &[root]).0;
    let out = try_search_mark(base).ok_or("no version mark in 2^20 candidates");
    zeroize_bytes(&mut base);
    out
}

fn derive_marked_with(
    root: &[u8],
    domain: &str,
    extra: &[u8],
) -> Result<ZeroizingSeed, &'static str> {
    let mut base = domain_hash(domain, &[root, extra]).0;
    let out = try_search_mark(base).ok_or("no version mark in 2^20 candidates");
    zeroize_bytes(&mut base);
    out
}

/// Fallible version of [`search_mark`]: searches `counter = 0..2^20` under
/// [`OPERATOR_CANDIDATE_DOMAIN`] until a candidate carries the current seed version mark
/// ([`is_current_seed`]), returning `None` without panicking if none is found.
pub fn try_search_mark(mut base: [u8; 32]) -> Option<ZeroizingSeed> {
    for counter in 0u64..(1 << 20) {
        let mut candidate =
            domain_hash(OPERATOR_CANDIDATE_DOMAIN, &[&base, &counter.to_le_bytes()]).0;
        if is_current_seed(&candidate) {
            let seed = ZeroizingSeed::new(candidate);
            zeroize_bytes(&mut candidate);
            zeroize_bytes(&mut base);
            return Some(seed);
        }
        zeroize_bytes(&mut candidate);
    }
    zeroize_bytes(&mut base);
    None
}

/// Searches `counter = 0..2^20` under [`OPERATOR_CANDIDATE_DOMAIN`] until the candidate seed
/// carries the current Credits seed version mark ([`is_current_seed`]).
pub fn search_mark(base: [u8; 32]) -> ZeroizingSeed {
    #[allow(clippy::expect_used)]
    // FAIL-CLOSED: infallible-signature public API; fallible callers use try_search_mark.
    try_search_mark(base).expect("no version mark in 2^20 candidates")
}

/// Encodes a 32-byte seed with an 8-byte magic header into a 40-byte record.
#[inline]
pub fn encode_seed_file_bytes(magic: &[u8; 8], seed: &[u8; 32]) -> [u8; SEED_FILE_LEN] {
    let mut out = [0u8; SEED_FILE_LEN];
    out[..8].copy_from_slice(magic);
    out[8..].copy_from_slice(seed);
    out
}

/// Decodes a 40-byte seed record with the expected 8-byte `magic`, returning a [`ZeroizingSeed`].
pub fn decode_seed_file_bytes(magic: &[u8; 8], raw: &[u8]) -> Option<ZeroizingSeed> {
    if raw.len() != SEED_FILE_LEN || &raw[..8] != magic {
        return None;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw[8..]);
    let wrapped = ZeroizingSeed::new(seed);
    zeroize_bytes(&mut seed);
    Some(wrapped)
}

/// Encodes a 40-byte plaintext wallet seed record (`XCRSEED1 || seed`).
#[inline]
pub fn encode_wallet_seed_bytes(seed: &[u8; 32]) -> [u8; SEED_FILE_LEN] {
    encode_seed_file_bytes(&WALLET_SEED_FILE_MAGIC, seed)
}

/// Decodes a 40-byte plaintext wallet seed record (`XCRSEED1 || seed`).
#[inline]
pub fn decode_wallet_seed_bytes(raw: &[u8]) -> Option<ZeroizingSeed> {
    decode_seed_file_bytes(&WALLET_SEED_FILE_MAGIC, raw)
}

/// Encodes a 40-byte node identity seed record (`XCRNKEY1 || seed`).
#[inline]
pub fn encode_node_key_bytes(seed: &[u8; 32]) -> [u8; SEED_FILE_LEN] {
    encode_seed_file_bytes(&NODE_KEY_FILE_MAGIC, seed)
}

/// Decodes a 40-byte node identity seed record (`XCRNKEY1 || seed`).
#[inline]
pub fn decode_node_key_bytes(raw: &[u8]) -> Option<ZeroizingSeed> {
    decode_seed_file_bytes(&NODE_KEY_FILE_MAGIC, raw)
}

/// Derives the 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed.
pub fn ed25519_public_key_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let mut digest = sha512(seed);
    let mut scalar_bytes = [0u8; 32];
    scalar_bytes.copy_from_slice(&digest[..32]);
    zeroize_bytes(&mut digest);
    scalar_bytes[0] &= 248;
    scalar_bytes[31] &= 63;
    scalar_bytes[31] |= 64;
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&scalar_bytes);
    zeroize_bytes(&mut scalar_bytes);
    let mut scalar = Scalar::from_bytes_mod_order_wide(&wide);
    zeroize_bytes(&mut wide);
    let pk = EdwardsPoint::mul_basepoint_ct(&scalar).to_bytes();
    zeroize_bytes(&mut scalar.0);
    pk
}

/// OpenSSH RFC 8709 / RFC 4253 wire blob for an Ed25519 public key.
pub fn ssh_ed25519_wire_blob(public_key: &[u8; 32]) -> Vec<u8> {
    let kind = b"ssh-ed25519";
    let mut blob = Vec::with_capacity(4 + kind.len() + 4 + 32);
    blob.extend_from_slice(&(kind.len() as u32).to_be_bytes());
    blob.extend_from_slice(kind);
    blob.extend_from_slice(&32u32.to_be_bytes());
    blob.extend_from_slice(public_key);
    blob
}

/// Formats `ssh-ed25519 AAAA...` for `public_key`.
pub fn ssh_ed25519_public_line(public_key: &[u8; 32]) -> String {
    let blob = ssh_ed25519_wire_blob(public_key);
    format!("ssh-ed25519 {}", base64_encode(&blob))
}

/// Formats OpenSSH's `SHA256:...` fingerprint of `public_key`.
pub fn ssh_ed25519_fingerprint(public_key: &[u8; 32]) -> String {
    let digest = sha256(&ssh_ed25519_wire_blob(public_key));
    format!("SHA256:{}", base64_encode_unpadded(&digest))
}

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n =
            (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8) | u32::from(bytes[i + 2]);
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        out.push(ALPHA[((n >> 6) & 63) as usize] as char);
        out.push(ALPHA[(n & 63) as usize] as char);
        i += 3;
    }
    let rest = bytes.len() - i;
    if rest == 1 {
        let n = u32::from(bytes[i]) << 16;
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rest == 2 {
        let n = (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8);
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        out.push(ALPHA[((n >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

fn base64_encode_unpadded(bytes: &[u8]) -> String {
    let mut s = base64_encode(bytes);
    while s.ends_with('=') {
        s.pop();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: Argon2Params = Argon2Params {
        m_kib: 32,
        t: 1,
        p: 1,
    };

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn phrase_acceptance_and_canonicalization() {
        assert!(accepted_phrase("password").is_err());
        assert!(accepted_phrase("correct horse battery").is_err());
        assert_eq!(
            accepted_phrase("  correct horse battery staple  ")
                .unwrap()
                .as_str(),
            "correct horse battery staple"
        );
        assert_eq!(
            accepted_phrase("correct   horse\u{00a0}battery    staple")
                .unwrap()
                .as_str(),
            "correct horse battery staple"
        );
        assert!(accepted_phrase("correct\thorse battery staple").is_err());
        assert!(accepted_phrase("pseudowordofjust20ch").is_ok());
        assert!(accepted_phrase("shortmadeup").is_err());
        assert!(accepted_phrase("aaaaaaaaaaaaaaaaaaaa").is_err());
        assert!(accepted_phrase("abababababababababab").is_err());
        assert!(accepted_phrase("a a a aaaaaaaaaaaaa").is_err());
        assert!(accepted_phrase("same same same same").is_err());
        assert!(accepted_phrase("correct horse battery\u{202e} staple").is_err());
        assert!(accepted_phrase("cafe\u{0301} horse battery staple").is_err());
        // Non-Latin combining / decomposed marks and variation selectors rejected (`ID-11`):
        assert!(accepted_phrase("correct horse \u{304b}\u{3099} battery staple").is_err());
        assert!(accepted_phrase("correct horse \u{1100}\u{1161} battery staple").is_err());
        assert!(accepted_phrase("correct horse \u{05d0}\u{05b8} battery staple").is_err());
        assert!(accepted_phrase("correct horse \u{0627}\u{064e} battery staple").is_err());
        assert!(accepted_phrase("correct horse \u{0915}\u{093e} battery staple").is_err());
        assert!(accepted_phrase("correct horse battery\u{fe0f} staple").is_err());
        // Non-panicking `try_search_mark` finds valid marked seeds cleanly:
        assert!(is_current_seed(
            try_search_mark([0x77; 32]).unwrap().as_bytes()
        ));
    }

    #[test]
    fn rfc8032_test_1_public_key_and_openssh_format() {
        let seed: [u8; 32] =
            unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .unwrap();
        let expect: [u8; 32] =
            unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .try_into()
                .unwrap();
        assert_eq!(ed25519_public_key_from_seed(&seed), expect);
        let line = ssh_ed25519_public_line(&expect);
        assert_eq!(
            line,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea"
        );
        assert!(ssh_ed25519_fingerprint(&expect).starts_with("SHA256:"));
    }

    #[test]
    fn operator_keys_derivation_determinism_and_domain_separation() {
        let phrase = "correct horse battery staple";
        let a = derive_operator_keys_with(phrase, FAST).unwrap();
        let b = derive_operator_keys_with(phrase, FAST).unwrap();
        assert_eq!(a.ssh_line, b.ssh_line);
        assert_eq!(a.ssh_fingerprint, b.ssh_fingerprint);
        assert_eq!(a.release(), b.release());
        assert_eq!(a.classical(), b.classical());
        assert_eq!(a.node(), b.node());
        assert_eq!(a.node_wallet(), b.node_wallet());
        assert_eq!(a.account(), b.account());

        let launch = derive_classical_with(phrase, FAST).unwrap();
        assert_eq!(launch.as_bytes(), a.classical());
        assert_ne!(launch.as_bytes(), a.release());

        let enroll = derive_enroll_with(phrase, FAST).unwrap();
        assert_ne!(enroll.as_bytes(), launch.as_bytes());

        let auth_l = derive_authentication_with(phrase, &[0x04; 33], FAST).unwrap();
        let auth_r = derive_authentication_with(phrase, &[0x14; 33], FAST).unwrap();
        assert_ne!(auth_l.as_bytes(), auth_r.as_bytes());
        assert_ne!(auth_l.as_bytes(), launch.as_bytes());
        assert_ne!(auth_l.as_bytes(), enroll.as_bytes());

        let seeds = [
            a.release(),
            a.classical(),
            a.node(),
            a.node_wallet(),
            a.account(),
            enroll.as_bytes(),
            auth_l.as_bytes(),
        ];
        for s in seeds {
            assert!(is_current_seed(s));
        }
        for (i, left) in seeds.iter().enumerate() {
            for right in seeds.iter().skip(i + 1) {
                assert_ne!(left, right);
            }
        }

        // Whitespace normalization yields identical keys.
        let norm =
            derive_classical_with("  correct   horse\u{00a0}battery  staple  ", FAST).unwrap();
        assert_eq!(norm.as_bytes(), launch.as_bytes());

        // Production KDF cost is RFC 9106 second recommendation.
        assert_eq!(PHRASE_KDF.m_kib, 64 * 1024);
        assert_eq!(PHRASE_KDF.t, 3);
        assert_eq!(PHRASE_KDF.p, 1);
    }

    #[test]
    fn seed_file_codecs_round_trip_and_reject_wrong_magic_or_length() {
        let seed = [0x42u8; 32];
        let wallet = encode_wallet_seed_bytes(&seed);
        assert_eq!(&wallet[..8], b"XCRSEED1");
        assert_eq!(decode_wallet_seed_bytes(&wallet).unwrap().as_bytes(), &seed);
        assert!(decode_node_key_bytes(&wallet).is_none());

        let node = encode_node_key_bytes(&seed);
        assert_eq!(&node[..8], b"XCRNKEY1");
        assert_eq!(decode_node_key_bytes(&node).unwrap().as_bytes(), &seed);
        assert!(decode_wallet_seed_bytes(&node).is_none());
        assert!(decode_wallet_seed_bytes(&wallet[..39]).is_none());
    }
}
