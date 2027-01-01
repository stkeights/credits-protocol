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

//! Pure, zero-I/O, `#![no_std]` family-account, Silent SOS (`xcrsos1_`), and offline address
//! ownership proof (`xcrown1_`) codecs.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]` & `[CUSTODY-STORAGE-FROZEN]`: Changing derivation domains, AEAD AADs, or
//!   wire framing breaks off-chain family, SOS, and ownership-proof interoperability.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::base64url::{b64url_decode, b64url_encode};
use xcr_codec::hex::{hex_decode, hex_encode};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

use crate::chacha20poly1305::{
    open_in_place, seal_in_place, xchacha20_open_in_place, xchacha20_seal_in_place,
};
use crate::domain_hash::{chain_domain_hash, domain_hash};
use crate::signing_keys::{Keypair, MAX_AGILE_SIG_BYTES, PublicKey, Signature, SignatureScheme};
use crate::stealth::{
    MAX_STEALTH_OUT_CIPHERTEXT_BYTES, STEALTH_KEM_CT_BYTES, StealthKeypair, StealthMetaAddress,
    StealthOutput, derive_stealth_output_with_memo_key,
};
use crate::zeroize::{ZeroizingSeed, zeroize_bytes, zeroize_vec};

use super::{extract_self_contained_pubkey, is_zero_nonce, is_zero_nonce_24};

// ============================================================================================== //
// 5. Family Accounts (`xcrfamilyjoin1_`, `xcrfamilyask1_`, `XCR.FAMILY.*`)                       //
// ============================================================================================== //

pub const FAMILY_JOIN_PREFIX: &str = "xcrfamilyjoin1_";
pub const FAMILY_ASK_PREFIX: &str = "xcrfamilyask1_";
pub const FAMILY_CHILD_KEY_DOMAIN: &str = "XCR.FAMILY.CHILD_KEY.V1";
pub const FAMILY_FINGERPRINT_DOMAIN: &str = "XCR.FAMILY.FINGERPRINT.V1";
pub const FAMILY_GRANT_SALT_DOMAIN: &str = "XCR.FAMILY.GRANT_SALT.V1";
pub const FAMILY_ASK_DOMAIN: &str = "XCR.FAMILY.ASK.V1";

/// Derives a child's Family Account hybrid key seed from `(child_seed, entropy)`.
#[must_use]
pub fn derive_family_child_seed(child_seed: &[u8; 32], entropy: &[u8; 32]) -> ZeroizingSeed {
    let mut raw = domain_hash(FAMILY_CHILD_KEY_DOMAIN, &[child_seed, entropy]).0;
    let wrapped = ZeroizingSeed::new(raw);
    zeroize_bytes(&mut raw);
    wrapped
}

/// Formats the 16-hex-character `XXXX-XXXX-XXXX-XXXX` confirmation fingerprint for a family key.
#[must_use]
pub fn family_key_fingerprint(key: &PublicKey) -> String {
    let h = domain_hash(
        FAMILY_FINGERPRINT_DOMAIN,
        &[&[key.scheme as u8], key.merkle_root.as_bytes()],
    );
    let hex = hex_encode(&h.0).to_ascii_uppercase();
    format!(
        "{}-{}-{}-{}",
        &hex[0..4],
        &hex[4..8],
        &hex[8..12],
        &hex[12..16]
    )
}

/// Derives the 16-byte grant salt for a Family Account limited key grant.
#[must_use]
pub fn derive_family_grant_salt(entropy: &[u8; 32]) -> [u8; 16] {
    let h = domain_hash(FAMILY_GRANT_SALT_DOMAIN, &[entropy]).0;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&h[..16]);
    salt
}

/// Computes the canonical signing digest of a `FamilyAsk` payment request.
#[must_use]
pub fn family_ask_digest(
    session_id: &Hash32,
    recipient: &str,
    amount: Amount,
    note: &str,
    salt: &[u8; 16],
) -> Hash32 {
    domain_hash(
        FAMILY_ASK_DOMAIN,
        &[
            session_id.as_bytes(),
            &(recipient.len() as u16).to_le_bytes(),
            recipient.as_bytes(),
            &amount.bits().to_le_bytes(),
            &[note.len() as u8],
            note.as_bytes(),
            salt,
        ],
    )
}

// ============================================================================================== //
// 6. Silent SOS (`xcrsos1_`, `XCR.SOS.*`)                                                        //
// ============================================================================================== //

pub const SOS_PACK_PREFIX: &str = "xcrsos1_";
/// Prefix for V2 XChaCha20-Poly1305 (24-byte nonce) Silent SOS guardian packs (`xcrsos2_`).
pub const SOS_PACK_PREFIX_V2: &str = "xcrsos2_";
/// Magic header for V2 XChaCha20-Poly1305 (24-byte nonce) Silent SOS guardian books (`XCRSGB02`).
pub const SOS_GUARD_BOOK_MAGIC_V2: [u8; 8] = *b"XCRSGB02";
pub const SOS_KIT_FILE_LEN: usize = 8_192;
/// Hard ceiling on decoded raw `xcrsos1_` / `xcrsos2_` guardian pack bytes (`64 KiB`).
pub const MAX_SOS_PACK_RAW_BYTES: usize = 64 * 1024;
/// Hard ceiling on the base64url body length of `xcrsos1_<code>` / `xcrsos2_<code>` enforced
/// BEFORE calling `b64url_decode` to prevent OOM on untrusted inputs.
pub const MAX_SOS_PACK_TEXT_BODY_LEN: usize = MAX_SOS_PACK_RAW_BYTES.div_ceil(3) * 4 + 1_024;
pub const SOS_KIT_AAD: &[u8] = b"XCR.SOS.KIT.V1";
pub const SOS_KIT_AAD_V2: &[u8] = b"XCR.SOS.KIT.V2";
pub const SOS_PACK_AAD: &[u8] = b"XCR.SOS.PACK.V1";
pub const SOS_PACK_AAD_V2: &[u8] = b"XCR.SOS.PACK.V2";
pub const SOS_GUARD_BOOK_AAD: &[u8] = b"XCR.SOS.GUARD_BOOK.V1";
pub const SOS_GUARD_BOOK_AAD_V2: &[u8] = b"XCR.SOS.GUARD_BOOK.V2";
pub const SOS_KIT_KEY_DOMAIN: &str = "XCR.SOS.KIT_KEY.V1";
pub const SOS_KIT_KEY_DOMAIN_V2: &str = "XCR.SOS.KIT_KEY.V2";
pub const SOS_KIT_FILL_DOMAIN: &str = "XCR.SOS.KIT_FILL.V1";
pub const SOS_KIT_NONCE_DOMAIN: &str = "XCR.SOS.KIT_NONCE.V1";
pub const SOS_KIT_NONCE_DOMAIN_V2: &str = "XCR.SOS.KIT_NONCE.V2";
pub const SOS_PACK_EPHEMERAL_DOMAIN: &str = "XCR.SOS.PACK_EPHEMERAL.V1";
pub const SOS_PACK_KEY_DOMAIN: &str = "XCR.SOS.PACK_KEY.V1";
pub const SOS_PACK_KEY_DOMAIN_V2: &str = "XCR.SOS.PACK_KEY.V2";
pub const SOS_PACK_NONCE_DOMAIN: &str = "XCR.SOS.PACK_NONCE.V1";
pub const SOS_PACK_NONCE_DOMAIN_V2: &str = "XCR.SOS.PACK_NONCE.V2";
pub const SOS_GUARD_BOOK_KEY_DOMAIN: &str = "XCR.SOS.GUARD_BOOK_KEY.V1";
pub const SOS_GUARD_BOOK_KEY_DOMAIN_V2: &str = "XCR.SOS.GUARD_BOOK_KEY.V2";
pub const SOS_JUDGED_NOTE_DOMAIN: &str = "XCR.SOS.JUDGED_NOTE.V1";
pub const SOS_COURIER_SEED_DOMAIN: &str = "XCR.SOS.COURIER_SEED.V1";
pub const SOS_VAULT_TAG_DOMAIN: &str = "XCR.SOS.VAULT_TAG.V1";
pub const SOS_MESSAGE_MAC_DOMAIN: &str = "XCR.SOS.MESSAGE_MAC.V1";

/// Derives the decoy wallet's SOS courier account seed (`XCR.SOS.COURIER_SEED.V1`).
#[must_use]
pub fn derive_sos_courier_seed(decoy_seed: &[u8; 32]) -> ZeroizingSeed {
    let mut raw = domain_hash(SOS_COURIER_SEED_DOMAIN, &[decoy_seed]).0;
    let wrapped = ZeroizingSeed::new(raw);
    zeroize_bytes(&mut raw);
    wrapped
}

/// Computes the 6-byte SOS vault tag naming `owner` inside a 48-byte SOS memo.
#[must_use]
pub fn sos_vault_tag(owner: &Address) -> [u8; 6] {
    let h = domain_hash(SOS_VAULT_TAG_DOMAIN, &[owner.as_bytes()]).0;
    [h[0], h[1], h[2], h[3], h[4], h[5]]
}

/// Computes the 16-byte SOS message MAC authenticating a 32-byte SOS body under shared `key`.
#[must_use]
pub fn sos_message_mac(key: &[u8; 32], body: &[u8]) -> [u8; 16] {
    let h = domain_hash(SOS_MESSAGE_MAC_DOMAIN, &[key, body]).0;
    let mut out = [0u8; 16];
    out.copy_from_slice(&h[..16]);
    out
}

/// Computes the 16-byte fingerprint a guardian's book stores for refused SOS memos.
#[must_use]
pub fn sos_judged_note_fingerprint(memo: &str) -> [u8; 16] {
    let h = domain_hash(SOS_JUDGED_NOTE_DOMAIN, &[memo.as_bytes()]).0;
    let mut out = [0u8; 16];
    out.copy_from_slice(&h[..16]);
    out
}

/// Seals an SOS kit payload into a fixed-size [`SOS_KIT_FILE_LEN`]-byte deniable
/// XChaCha20-Poly1305 (24-byte nonce) AEAD blob indistinguishable from uniform random cover bytes
/// without `seed`.
pub fn try_seal_sos_kit_bytes_v2(
    seed: &[u8; 32],
    plain: &[u8],
    entropy: [u8; 32],
) -> Option<Vec<u8>> {
    const KIT_BODY_LEN_V2: usize = SOS_KIT_FILE_LEN - 40;
    if plain.len() + 4 > KIT_BODY_LEN_V2 {
        return None;
    }
    let mut nonce_src = domain_hash(SOS_KIT_NONCE_DOMAIN_V2, &[&entropy]).0;
    let nonce: [u8; 24] = nonce_src[..24].try_into().ok()?;
    zeroize_bytes(&mut nonce_src);
    if is_zero_nonce_24(&nonce) {
        return None;
    }
    let mut body = Vec::with_capacity(KIT_BODY_LEN_V2);
    body.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    body.extend_from_slice(plain);
    let mut block = 0u32;
    while body.len() < KIT_BODY_LEN_V2 {
        let mut fill = domain_hash(SOS_KIT_FILL_DOMAIN, &[&entropy, &block.to_le_bytes()]).0;
        let need = (KIT_BODY_LEN_V2 - body.len()).min(fill.len());
        body.extend_from_slice(&fill[..need]);
        zeroize_bytes(&mut fill);
        block += 1;
    }
    let mut key = domain_hash(SOS_KIT_KEY_DOMAIN_V2, &[seed]).0;
    let tag = xchacha20_seal_in_place(&key, &nonce, SOS_KIT_AAD_V2, &mut body);
    zeroize_bytes(&mut key);
    let mut out = Vec::with_capacity(SOS_KIT_FILE_LEN);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    out.extend_from_slice(&tag);
    zeroize_vec(&mut body);
    Some(out)
}

/// Seals an SOS kit payload into a fixed-size [`SOS_KIT_FILE_LEN`]-byte deniable AEAD blob
/// indistinguishable from uniform random cover bytes without `seed`.
pub fn try_seal_sos_kit_bytes(seed: &[u8; 32], plain: &[u8], entropy: [u8; 32]) -> Option<Vec<u8>> {
    const KIT_BODY_LEN: usize = SOS_KIT_FILE_LEN - 28;
    if plain.len() + 4 > KIT_BODY_LEN {
        return None;
    }
    let mut nonce_src = domain_hash(SOS_KIT_NONCE_DOMAIN, &[&entropy]).0;
    let nonce: [u8; 12] = nonce_src[..12].try_into().ok()?;
    zeroize_bytes(&mut nonce_src);
    if is_zero_nonce(&nonce) {
        return None;
    }
    let mut body = Vec::with_capacity(KIT_BODY_LEN);
    body.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    body.extend_from_slice(plain);
    let mut block = 0u32;
    while body.len() < KIT_BODY_LEN {
        let mut fill = domain_hash(SOS_KIT_FILL_DOMAIN, &[&entropy, &block.to_le_bytes()]).0;
        let need = (KIT_BODY_LEN - body.len()).min(fill.len());
        body.extend_from_slice(&fill[..need]);
        zeroize_bytes(&mut fill);
        block += 1;
    }
    let mut key = domain_hash(SOS_KIT_KEY_DOMAIN, &[seed]).0;
    let tag = seal_in_place(&key, &nonce, SOS_KIT_AAD, &mut body);
    zeroize_bytes(&mut key);
    let mut out = Vec::with_capacity(SOS_KIT_FILE_LEN);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    out.extend_from_slice(&tag);
    zeroize_vec(&mut body);
    Some(out)
}

/// Opens a fixed-size [`SOS_KIT_FILE_LEN`]-byte SOS kit blob (V2 XChaCha20-Poly1305 or V1
/// ChaCha20-Poly1305), returning the unpadded inner bytes. Rejects all-zero nonces and invalid lengths.
pub fn open_sos_kit_bytes(seed: &[u8; 32], raw: &[u8]) -> Option<Vec<u8>> {
    const KIT_BODY_LEN_V2: usize = SOS_KIT_FILE_LEN - 40;
    const KIT_BODY_LEN: usize = SOS_KIT_FILE_LEN - 28;
    if raw.len() != SOS_KIT_FILE_LEN {
        return None;
    }
    let tag: [u8; 16] = raw[SOS_KIT_FILE_LEN - 16..].try_into().ok()?;

    // Try V2 (24-byte XChaCha20-Poly1305) first while preserving full uniform-random deniability.
    let nonce_v2: [u8; 24] = raw[..24].try_into().ok()?;
    if !is_zero_nonce_24(&nonce_v2) {
        let mut body_v2 = raw[24..SOS_KIT_FILE_LEN - 16].to_vec();
        let mut key_v2 = domain_hash(SOS_KIT_KEY_DOMAIN_V2, &[seed]).0;
        let ok_v2 = xchacha20_open_in_place(&key_v2, &nonce_v2, SOS_KIT_AAD_V2, &mut body_v2, &tag);
        zeroize_bytes(&mut key_v2);
        if ok_v2 {
            let plain_len = u32::from_le_bytes(body_v2.get(..4)?.try_into().ok()?) as usize;
            if plain_len + 4 > KIT_BODY_LEN_V2 {
                zeroize_vec(&mut body_v2);
                return None;
            }
            let plain = body_v2[4..4 + plain_len].to_vec();
            zeroize_vec(&mut body_v2);
            return Some(plain);
        }
        zeroize_vec(&mut body_v2);
    }

    let nonce: [u8; 12] = raw[..12].try_into().ok()?;
    if is_zero_nonce(&nonce) {
        return None;
    }
    let mut body = raw[12..SOS_KIT_FILE_LEN - 16].to_vec();
    let mut key = domain_hash(SOS_KIT_KEY_DOMAIN, &[seed]).0;
    let ok = open_in_place(&key, &nonce, SOS_KIT_AAD, &mut body, &tag);
    zeroize_bytes(&mut key);
    if !ok {
        zeroize_vec(&mut body);
        return None;
    }
    let plain_len = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
    if plain_len + 4 > KIT_BODY_LEN {
        zeroize_vec(&mut body);
        return None;
    }
    let plain = body[4..4 + plain_len].to_vec();
    zeroize_vec(&mut body);
    Some(plain)
}

/// Seals a guardian book plaintext under V2 `XCRSGB02` XChaCha20-Poly1305 (24-byte nonce),
/// rejecting an all-zero nonce.
pub fn try_seal_sos_guardian_book_bytes_v2(
    seed: &[u8; 32],
    plain: &[u8],
    nonce: [u8; 24],
) -> Option<Vec<u8>> {
    if is_zero_nonce_24(&nonce) {
        return None;
    }
    let mut key = domain_hash(SOS_GUARD_BOOK_KEY_DOMAIN_V2, &[seed]).0;
    let mut body = plain.to_vec();
    let tag = xchacha20_seal_in_place(&key, &nonce, SOS_GUARD_BOOK_AAD_V2, &mut body);
    zeroize_bytes(&mut key);
    let mut out = Vec::with_capacity(8 + 24 + body.len() + 16);
    out.extend_from_slice(&SOS_GUARD_BOOK_MAGIC_V2);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    out.extend_from_slice(&tag);
    zeroize_vec(&mut body);
    Some(out)
}

/// Seals a guardian book plaintext under V2 `XCRSGB02` XChaCha20-Poly1305 using `entropy[..24]`
/// as the 24-byte nonce. Returns empty `Vec` on all-zero nonce prefix.
pub fn seal_sos_guardian_book_bytes_v2(
    seed: &[u8; 32],
    plain: &[u8],
    entropy: [u8; 32],
) -> Vec<u8> {
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&entropy[..24]);
    try_seal_sos_guardian_book_bytes_v2(seed, plain, nonce).unwrap_or_default()
}

/// Fallible, hardened variant of [`seal_sos_guardian_book_bytes`] rejecting an all-zero nonce.
pub fn try_seal_sos_guardian_book_bytes(
    seed: &[u8; 32],
    plain: &[u8],
    nonce: [u8; 12],
) -> Option<Vec<u8>> {
    if is_zero_nonce(&nonce) {
        return None;
    }
    let mut key = domain_hash(SOS_GUARD_BOOK_KEY_DOMAIN, &[seed]).0;
    let mut body = plain.to_vec();
    let tag = seal_in_place(&key, &nonce, SOS_GUARD_BOOK_AAD, &mut body);
    zeroize_bytes(&mut key);
    let mut out = Vec::with_capacity(28 + body.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    out.extend_from_slice(&tag);
    zeroize_vec(&mut body);
    Some(out)
}

/// Seals a guardian book plaintext under `XCR.SOS.GUARD_BOOK_KEY.V1` / `XCR.SOS.GUARD_BOOK.V1`.
///
/// Rejects an all-zero nonce prefix (returning an empty `Vec`, which
/// [`open_sos_guardian_book_bytes`] refuses); prefer [`try_seal_sos_guardian_book_bytes_v2`] or
/// [`try_seal_sos_guardian_book_bytes`].
pub fn seal_sos_guardian_book_bytes(seed: &[u8; 32], plain: &[u8], entropy: [u8; 32]) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&entropy[..12]);
    try_seal_sos_guardian_book_bytes(seed, plain, nonce).unwrap_or_default()
}

/// Opens a guardian book sealed by V2 [`try_seal_sos_guardian_book_bytes_v2`] (`XCRSGB02`, 24-byte
/// XChaCha20-Poly1305) or V1 [`seal_sos_guardian_book_bytes`] (12-byte ChaCha20-Poly1305),
/// rejecting all-zero nonces.
pub fn open_sos_guardian_book_bytes(seed: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() >= 8 + 24 + 16 && sealed[..8] == SOS_GUARD_BOOK_MAGIC_V2 {
        let nonce: [u8; 24] = sealed[8..32].try_into().ok()?;
        if !is_zero_nonce_24(&nonce) {
            let tag: [u8; 16] = sealed[sealed.len() - 16..].try_into().ok()?;
            let mut key = domain_hash(SOS_GUARD_BOOK_KEY_DOMAIN_V2, &[seed]).0;
            let mut body = sealed[32..sealed.len() - 16].to_vec();
            let ok = xchacha20_open_in_place(&key, &nonce, SOS_GUARD_BOOK_AAD_V2, &mut body, &tag);
            zeroize_bytes(&mut key);
            if ok {
                return Some(body);
            }
            zeroize_vec(&mut body);
        }
    }
    if sealed.len() < 28 {
        return None;
    }
    let nonce: [u8; 12] = sealed[..12].try_into().ok()?;
    if is_zero_nonce(&nonce) {
        return None;
    }
    let tag: [u8; 16] = sealed[sealed.len() - 16..].try_into().ok()?;
    let mut key = domain_hash(SOS_GUARD_BOOK_KEY_DOMAIN, &[seed]).0;
    let mut body = sealed[12..sealed.len() - 16].to_vec();
    let ok = open_in_place(&key, &nonce, SOS_GUARD_BOOK_AAD, &mut body, &tag);
    zeroize_bytes(&mut key);
    if !ok {
        zeroize_vec(&mut body);
        return None;
    }
    Some(body)
}

/// Seals a V2 XChaCha20-Poly1305 (24-byte nonce) SOS guardian pack plaintext to a guardian's
/// [`StealthMetaAddress`] (`xcrsos2_...`).
pub fn seal_sos_pack_text_v2(
    to: &StealthMetaAddress,
    plain_pack: &[u8],
    entropy: [u8; 32],
) -> Option<String> {
    let mut nonce_src = domain_hash(SOS_PACK_NONCE_DOMAIN_V2, &[&entropy]).0;
    let nonce: [u8; 24] = nonce_src[..24].try_into().ok()?;
    zeroize_bytes(&mut nonce_src);
    if is_zero_nonce_24(&nonce) {
        return None;
    }
    let mut eph = domain_hash(SOS_PACK_EPHEMERAL_DOMAIN, &[&entropy]).0;
    let derived = derive_stealth_output_with_memo_key(to, &eph);
    zeroize_bytes(&mut eph);
    let (output, mut shared, mut memo_key) = derived?;
    zeroize_bytes(&mut shared);
    let mut key = domain_hash(SOS_PACK_KEY_DOMAIN_V2, &[&memo_key]).0;
    zeroize_bytes(&mut memo_key);
    let mut body = plain_pack.to_vec();
    let tag = xchacha20_seal_in_place(&key, &nonce, SOS_PACK_AAD_V2, &mut body);
    zeroize_bytes(&mut key);

    let out_ct_len = u16::try_from(output.out_ciphertext.len()).ok()?;
    let raw_len =
        32 + 1 + 16 + 32 + STEALTH_KEM_CT_BYTES + 2 + output.out_ciphertext.len() + 40 + body.len();
    if raw_len > MAX_SOS_PACK_RAW_BYTES {
        zeroize_vec(&mut body);
        return None;
    }
    let mut raw = Vec::with_capacity(raw_len);
    raw.extend_from_slice(&output.ephemeral_pub);
    raw.push(output.view_tag);
    raw.extend_from_slice(&output.janus_tag);
    raw.extend_from_slice(output.one_time_address.as_bytes());
    raw.extend_from_slice(&output.kem_ciphertext);
    raw.extend_from_slice(&out_ct_len.to_le_bytes());
    raw.extend_from_slice(&output.out_ciphertext);
    raw.extend_from_slice(&nonce);
    raw.extend_from_slice(&body);
    raw.extend_from_slice(&tag);
    zeroize_vec(&mut body);
    Some(format!("{SOS_PACK_PREFIX_V2}{}", b64url_encode(&raw)))
}

/// Seals an SOS guardian pack plaintext to a guardian's [`StealthMetaAddress`] (`xcrsos1_...`).
pub fn seal_sos_pack_text(
    to: &StealthMetaAddress,
    plain_pack: &[u8],
    entropy: [u8; 32],
) -> Option<String> {
    let mut nonce_src = domain_hash(SOS_PACK_NONCE_DOMAIN, &[&entropy]).0;
    let nonce: [u8; 12] = nonce_src[..12].try_into().ok()?;
    zeroize_bytes(&mut nonce_src);
    if is_zero_nonce(&nonce) {
        return None;
    }
    let mut eph = domain_hash(SOS_PACK_EPHEMERAL_DOMAIN, &[&entropy]).0;
    let derived = derive_stealth_output_with_memo_key(to, &eph);
    zeroize_bytes(&mut eph);
    let (output, mut shared, mut memo_key) = derived?;
    zeroize_bytes(&mut shared);
    let mut key = domain_hash(SOS_PACK_KEY_DOMAIN, &[&memo_key]).0;
    zeroize_bytes(&mut memo_key);
    let mut body = plain_pack.to_vec();
    let tag = seal_in_place(&key, &nonce, SOS_PACK_AAD, &mut body);
    zeroize_bytes(&mut key);

    let out_ct_len = u16::try_from(output.out_ciphertext.len()).ok()?;
    let raw_len =
        32 + 1 + 16 + 32 + STEALTH_KEM_CT_BYTES + 2 + output.out_ciphertext.len() + 28 + body.len();
    if raw_len > MAX_SOS_PACK_RAW_BYTES {
        zeroize_vec(&mut body);
        return None;
    }
    let mut raw = Vec::with_capacity(raw_len);
    raw.extend_from_slice(&output.ephemeral_pub);
    raw.push(output.view_tag);
    raw.extend_from_slice(&output.janus_tag);
    raw.extend_from_slice(output.one_time_address.as_bytes());
    raw.extend_from_slice(&output.kem_ciphertext);
    raw.extend_from_slice(&out_ct_len.to_le_bytes());
    raw.extend_from_slice(&output.out_ciphertext);
    raw.extend_from_slice(&nonce);
    raw.extend_from_slice(&body);
    raw.extend_from_slice(&tag);
    zeroize_vec(&mut body);
    Some(format!("{SOS_PACK_PREFIX}{}", b64url_encode(&raw)))
}

/// Opens an `xcrsos2_...` (V2 XChaCha20-Poly1305) or `xcrsos1_...` (V1 ChaCha20-Poly1305) SOS
/// guardian pack.
///
/// Enforces [`MAX_SOS_PACK_TEXT_BODY_LEN`] BEFORE invoking `b64url_decode` and rejects all-zero
/// nonces.
pub fn open_sos_pack_text(guardian: &StealthKeypair, code: &str) -> Option<Vec<u8>> {
    let trimmed = code.trim();
    let (is_v2, text) = if let Some(t) = trimmed.strip_prefix(SOS_PACK_PREFIX_V2) {
        (true, t)
    } else {
        let t = trimmed.strip_prefix(SOS_PACK_PREFIX)?;
        (false, t)
    };
    if text.len() > MAX_SOS_PACK_TEXT_BODY_LEN {
        return None;
    }
    let raw = b64url_decode(text)?;
    if raw.len() > MAX_SOS_PACK_RAW_BYTES {
        return None;
    }
    let mut pos = 0usize;
    fn take<'a>(buf: &'a [u8], p: &mut usize, n: usize) -> Option<&'a [u8]> {
        let end = p.checked_add(n)?;
        let s = buf.get(*p..end)?;
        *p = end;
        Some(s)
    }
    let ephemeral_pub: [u8; 32] = take(&raw, &mut pos, 32)?.try_into().ok()?;
    let view_tag = take(&raw, &mut pos, 1)?[0];
    let janus_tag: [u8; 16] = take(&raw, &mut pos, 16)?.try_into().ok()?;
    let one_time_address = Address(take(&raw, &mut pos, 32)?.try_into().ok()?);
    let kem_ciphertext = take(&raw, &mut pos, STEALTH_KEM_CT_BYTES)?.to_vec();
    let out_ct_len = usize::from(u16::from_le_bytes(
        take(&raw, &mut pos, 2)?.try_into().ok()?,
    ));
    if out_ct_len > MAX_STEALTH_OUT_CIPHERTEXT_BYTES {
        return None;
    }
    let out_ciphertext = take(&raw, &mut pos, out_ct_len)?.to_vec();
    let head = StealthOutput {
        ephemeral_pub,
        view_tag,
        janus_tag,
        one_time_address,
        kem_ciphertext,
        out_ciphertext,
    };
    if is_v2 {
        let nonce: [u8; 24] = take(&raw, &mut pos, 24)?.try_into().ok()?;
        if is_zero_nonce_24(&nonce) {
            return None;
        }
        let rest = raw.get(pos..)?;
        if rest.len() < 16 {
            return None;
        }
        let (ct, tag_slice) = rest.split_at(rest.len() - 16);
        let tag: [u8; 16] = tag_slice.try_into().ok()?;
        let (mut shared, mut memo_key) = guardian.scan_and_open_with_memo_key(&head)?;
        zeroize_bytes(&mut shared);
        let mut key = domain_hash(SOS_PACK_KEY_DOMAIN_V2, &[&memo_key]).0;
        zeroize_bytes(&mut memo_key);
        let mut body = ct.to_vec();
        let ok = xchacha20_open_in_place(&key, &nonce, SOS_PACK_AAD_V2, &mut body, &tag);
        zeroize_bytes(&mut key);
        if !ok {
            zeroize_vec(&mut body);
            return None;
        }
        return Some(body);
    }
    let nonce: [u8; 12] = take(&raw, &mut pos, 12)?.try_into().ok()?;
    if is_zero_nonce(&nonce) {
        return None;
    }
    let rest = raw.get(pos..)?;
    if rest.len() < 16 {
        return None;
    }
    let (ct, tag_slice) = rest.split_at(rest.len() - 16);
    let tag: [u8; 16] = tag_slice.try_into().ok()?;
    let (mut shared, mut memo_key) = guardian.scan_and_open_with_memo_key(&head)?;
    zeroize_bytes(&mut shared);
    let mut key = domain_hash(SOS_PACK_KEY_DOMAIN, &[&memo_key]).0;
    zeroize_bytes(&mut memo_key);
    let mut body = ct.to_vec();
    let ok = open_in_place(&key, &nonce, SOS_PACK_AAD, &mut body, &tag);
    zeroize_bytes(&mut key);
    if !ok {
        zeroize_vec(&mut body);
        return None;
    }
    Some(body)
}

// ============================================================================================== //
// 7. Address Ownership Proofs (`xcrown1_`, `XCR.ADDRESS_OWNERSHIP.V2`)                           //
// ============================================================================================== //

pub const OWNERSHIP_PROOF_PREFIX: &str = "xcrown1_";
pub const OWNERSHIP_TAG: &str = "XCR.ADDRESS_OWNERSHIP.V2";
pub const MAX_OWNERSHIP_CHALLENGE_BYTES: usize = 512;
const OWNERSHIP_VERSION: u8 = 1;
/// Hard ceiling on decoded `xcrown1_` raw payload bytes (`37,411` bytes).
pub const MAX_OWNERSHIP_PROOF_RAW_BYTES: usize =
    1 + 32 + 2 + MAX_OWNERSHIP_CHALLENGE_BYTES + MAX_AGILE_SIG_BYTES;
/// Hard ceiling on the hex body length of `xcrown1_<hex>` enforced BEFORE `hex_decode`.
pub const MAX_OWNERSHIP_PROOF_HEX_LEN: usize = 2 * MAX_OWNERSHIP_PROOF_RAW_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnershipCodecError {
    EmptyChallenge,
    ChallengeTooLong,
    UnsupportedScheme,
    Malformed,
    WrongChallenge,
    BadSignature,
}

impl fmt::Display for OwnershipCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyChallenge => "ownership challenge must not be empty",
            Self::ChallengeTooLong => "ownership challenge exceeds 512 bytes",
            Self::UnsupportedScheme => "account scheme cannot sign self-contained ownership proofs",
            Self::Malformed => "malformed xcrown1_ ownership proof",
            Self::WrongChallenge => "ownership proof challenge mismatch",
            Self::BadSignature => "ownership proof signature does not match address",
        })
    }
}

impl core::error::Error for OwnershipCodecError {}

/// Verified offline address-ownership proof payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOwnershipProof {
    pub address: Address,
    pub challenge: String,
}

/// Computes the domain- and chain-bound digest signed by an `xcrown1_` ownership proof.
#[must_use]
pub fn ownership_proof_digest(chain: &ChainDomain, address: &Address, challenge: &str) -> Hash32 {
    chain_domain_hash(
        OWNERSHIP_TAG,
        chain,
        &[address.as_bytes(), challenge.trim().as_bytes()],
    )
}

/// Signs a self-contained offline `xcrown1_...` ownership proof (`Hybrid65`, `Hybrid87`, or
/// `SLH-DSA-256s`).
pub fn prove_ownership(
    chain: &ChainDomain,
    kp: &mut Keypair,
    challenge: &str,
) -> Result<String, OwnershipCodecError> {
    let c = challenge.trim();
    if c.is_empty() {
        return Err(OwnershipCodecError::EmptyChallenge);
    }
    if c.len() > MAX_OWNERSHIP_CHALLENGE_BYTES {
        return Err(OwnershipCodecError::ChallengeTooLong);
    }
    let address = kp.address();
    let scheme = kp.public_key().scheme;
    if !matches!(
        scheme,
        SignatureScheme::HybridSchnorr25519MlDsa65
            | SignatureScheme::HybridMlDsa87
            | SignatureScheme::SlhDsa256s
    ) {
        return Err(OwnershipCodecError::UnsupportedScheme);
    }
    let digest = ownership_proof_digest(chain, &address, c);
    let sig = kp
        .sign_self_contained(digest.as_bytes())
        .ok_or(OwnershipCodecError::UnsupportedScheme)?
        .to_bytes();
    let mut raw = Vec::with_capacity(1 + 32 + 2 + c.len() + sig.len());
    raw.push(OWNERSHIP_VERSION);
    raw.extend_from_slice(address.as_bytes());
    raw.extend_from_slice(&(c.len() as u16).to_le_bytes());
    raw.extend_from_slice(c.as_bytes());
    raw.extend_from_slice(&sig);
    Ok(format!("{OWNERSHIP_PROOF_PREFIX}{}", hex_encode(&raw)))
}

/// Reads and cryptographically verifies an `xcrown1_...` ownership proof offline.
///
/// Enforces [`MAX_OWNERSHIP_PROOF_HEX_LEN`] BEFORE invoking `hex_decode` to prevent OOM.
pub fn read_ownership_proof(
    chain: &ChainDomain,
    proof: &str,
) -> Result<VerifiedOwnershipProof, OwnershipCodecError> {
    let hex = proof
        .trim()
        .strip_prefix(OWNERSHIP_PROOF_PREFIX)
        .ok_or(OwnershipCodecError::Malformed)?;
    if hex.len() < 70 || hex.len() > MAX_OWNERSHIP_PROOF_HEX_LEN {
        return Err(OwnershipCodecError::Malformed);
    }
    let raw = hex_decode(hex).ok_or(OwnershipCodecError::Malformed)?;
    if raw.len() < 35 || raw[0] != OWNERSHIP_VERSION {
        return Err(OwnershipCodecError::Malformed);
    }
    let addr: [u8; 32] = raw[1..33]
        .try_into()
        .map_err(|_| OwnershipCodecError::Malformed)?;
    let address = Address(addr);
    let clen = u16::from_le_bytes([raw[33], raw[34]]) as usize;
    let rest = &raw[35..];
    if clen == 0 || clen > MAX_OWNERSHIP_CHALLENGE_BYTES || rest.len() < clen {
        return Err(OwnershipCodecError::Malformed);
    }
    let challenge = core::str::from_utf8(&rest[..clen])
        .map_err(|_| OwnershipCodecError::Malformed)?
        .to_string();
    if challenge.trim() != challenge {
        return Err(OwnershipCodecError::Malformed);
    }
    let sig_bytes = &rest[clen..];
    if sig_bytes.len() > MAX_AGILE_SIG_BYTES {
        return Err(OwnershipCodecError::Malformed);
    }
    let sig = Signature::from_bytes(sig_bytes).ok_or(OwnershipCodecError::Malformed)?;
    let key = extract_self_contained_pubkey(&sig).ok_or(OwnershipCodecError::Malformed)?;
    let digest = ownership_proof_digest(chain, &address, &challenge);
    if key.to_address() != address || !key.verify(digest.as_bytes(), &sig) {
        return Err(OwnershipCodecError::BadSignature);
    }
    Ok(VerifiedOwnershipProof { address, challenge })
}

/// Verifies an `xcrown1_...` ownership proof against an expected `challenge`.
pub fn verify_ownership(
    chain: &ChainDomain,
    proof: &str,
    challenge: &str,
) -> Result<Address, OwnershipCodecError> {
    let v = read_ownership_proof(chain, proof)?;
    if v.challenge != challenge.trim() {
        return Err(OwnershipCodecError::WrongChallenge);
    }
    Ok(v.address)
}
