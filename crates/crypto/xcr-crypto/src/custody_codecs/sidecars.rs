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

//! Pure, zero-I/O, `#![no_std]` wallet sidecar and segmented-store wire codecs.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Changing AEAD key/AAD domains, magic headers, or binary record
//!   layouts breaks existing local wallet sidecars and segmented stores (no L1 consensus fork).

use alloc::vec;
use alloc::vec::Vec;

use xcr_codec::hex::hex_decode;
use xcr_primitives::{Address, EpochId, Hash32};

use crate::chacha20poly1305::{
    open_in_place, seal_in_place, xchacha20_open_in_place, xchacha20_seal_in_place,
};
use crate::constant_time::ct_eq_slice;
use crate::domain_hash::domain_hash;
use crate::signing_keys::{MAX_AGILE_SIG_BYTES, PublicKey, SignatureScheme, is_agile_pq_scheme};
use crate::stealth::{STEALTH_KEM_CT_BYTES, is_valid_stealth_announcement};
use crate::zeroize::{zeroize_bytes, zeroize_vec};

use super::{is_zero_nonce, is_zero_nonce_24};

pub(super) fn seal_magic_aead(
    magic: &[u8; 8],
    key_domain: &str,
    master_seed: &[u8; 32],
    plaintext: &[u8],
    nonce: [u8; 12],
) -> Option<Vec<u8>> {
    if is_zero_nonce(&nonce) {
        return None;
    }
    let mut pt = plaintext.to_vec();
    let mut key = domain_hash(key_domain, &[master_seed]).0;
    let tag = seal_in_place(&key, &nonce, magic, &mut pt);
    zeroize_bytes(&mut key);

    let mut out = Vec::with_capacity(8 + 12 + pt.len() + 16);
    out.extend_from_slice(magic);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&pt);
    out.extend_from_slice(&tag);
    zeroize_vec(&mut pt);
    Some(out)
}

pub(super) fn open_magic_aead(
    magic: &[u8; 8],
    key_domain: &str,
    master_seed: &[u8; 32],
    raw: &[u8],
) -> Option<Vec<u8>> {
    if raw.len() < 8 + 12 + 16 || &raw[..8] != magic {
        return None;
    }
    let nonce: [u8; 12] = raw[8..20].try_into().ok()?;
    if is_zero_nonce(&nonce) {
        return None;
    }
    let ct_end = raw.len() - 16;
    let tag: [u8; 16] = raw[ct_end..].try_into().ok()?;
    let mut key = domain_hash(key_domain, &[master_seed]).0;
    let mut buf = raw[20..ct_end].to_vec();
    let ok = open_in_place(&key, &nonce, magic, &mut buf, &tag);
    zeroize_bytes(&mut key);
    if !ok {
        zeroize_vec(&mut buf);
        return None;
    }
    Some(buf)
}

pub(super) fn seal_magic_xchacha_aead(
    magic: &[u8; 8],
    key_domain: &str,
    master_seed: &[u8; 32],
    plaintext: &[u8],
    nonce: [u8; 24],
) -> Option<Vec<u8>> {
    if is_zero_nonce_24(&nonce) {
        return None;
    }
    let mut pt = plaintext.to_vec();
    let mut key = domain_hash(key_domain, &[master_seed]).0;
    let tag = xchacha20_seal_in_place(&key, &nonce, magic, &mut pt);
    zeroize_bytes(&mut key);

    let mut out = Vec::with_capacity(8 + 24 + pt.len() + 16);
    out.extend_from_slice(magic);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&pt);
    out.extend_from_slice(&tag);
    zeroize_vec(&mut pt);
    Some(out)
}

pub(super) fn open_magic_xchacha_aead(
    magic: &[u8; 8],
    key_domain: &str,
    master_seed: &[u8; 32],
    raw: &[u8],
) -> Option<Vec<u8>> {
    if raw.len() < 8 + 24 + 16 || &raw[..8] != magic {
        return None;
    }
    let nonce: [u8; 24] = raw[8..32].try_into().ok()?;
    if is_zero_nonce_24(&nonce) {
        return None;
    }
    let ct_end = raw.len() - 16;
    let tag: [u8; 16] = raw[ct_end..].try_into().ok()?;
    let mut key = domain_hash(key_domain, &[master_seed]).0;
    let mut buf = raw[32..ct_end].to_vec();
    let ok = xchacha20_open_in_place(&key, &nonce, magic, &mut buf, &tag);
    zeroize_bytes(&mut key);
    if !ok {
        zeroize_vec(&mut buf);
        return None;
    }
    Some(buf)
}

fn open_legacy_stream_envelope(
    magic: &[u8; 8],
    nonce_len: usize,
    key_domain: &str,
    stream_domain: &str,
    mac_domain: &str,
    master_seed: &[u8; 32],
    raw: &[u8],
) -> Option<Vec<u8>> {
    let min_len = 8 + nonce_len + 16;
    if raw.len() < min_len || &raw[..8] != magic {
        return None;
    }
    let nonce = &raw[8..8 + nonce_len];
    let ct_end = raw.len() - 16;
    let ct = &raw[8 + nonce_len..ct_end];
    let tag = &raw[ct_end..];

    let mut key = domain_hash(key_domain, &[master_seed]).0;
    let expected_mac = domain_hash(mac_domain, &[&key, magic, nonce, ct]).0;
    if !ct_eq_slice(tag, &expected_mac[..16]) {
        zeroize_bytes(&mut key);
        return None;
    }

    let mut pt = vec![0u8; ct.len()];
    for (blk_idx, chunk) in ct.chunks(32).enumerate() {
        let blk = (blk_idx as u64).to_le_bytes();
        let mut ks = domain_hash(stream_domain, &[&key, nonce, &blk]).0;
        let base = blk_idx * 32;
        for (i, &b) in chunk.iter().enumerate() {
            pt[base + i] = b ^ ks[i];
        }
        zeroize_bytes(&mut ks);
    }
    zeroize_bytes(&mut key);
    Some(pt)
}

// ============================================================================================== //
// 1. Generic Wallet-Private ChaCha20-Poly1305 Envelope (`XCR.WALLET_FILE.KEY.V1`)                //
// ============================================================================================== //

/// Domain tag for purpose-scoped wallet-private ChaCha20-Poly1305 file encryption (receipt books,
/// travel-rule profiles, group-tab books).
pub const WALLET_FILE_KEY_DOMAIN: &str = "XCR.WALLET_FILE.KEY.V1";
/// Magic header for V2 XChaCha20-Poly1305 (24-byte nonce) wallet-private files (`XCRWFL02`).
pub const WALLET_FILE_MAGIC_V2: [u8; 8] = *b"XCRWFL02";
/// Domain tag for V2 XChaCha20-Poly1305 wallet-private file encryption.
pub const WALLET_FILE_KEY_DOMAIN_V2: &str = "XCR.WALLET_FILE.KEY.V2";

/// Encrypts `plain` for `seed` under `purpose` using XChaCha20-Poly1305 with a 24-byte non-zero
/// `nonce` (`XCRWFL02 || nonce(24) || ct || tag(16)`, AAD = `XCRWFL02 || purpose`).
pub fn try_seal_wallet_file_v2(
    seed: &[u8; 32],
    purpose: &str,
    plain: &[u8],
    nonce: [u8; 24],
) -> Option<Vec<u8>> {
    if is_zero_nonce_24(&nonce) {
        return None;
    }
    let mut aad = Vec::with_capacity(8 + purpose.len());
    aad.extend_from_slice(&WALLET_FILE_MAGIC_V2);
    aad.extend_from_slice(purpose.as_bytes());
    let mut key = domain_hash(WALLET_FILE_KEY_DOMAIN_V2, &[seed, purpose.as_bytes()]).0;
    let mut body = plain.to_vec();
    let tag = xchacha20_seal_in_place(&key, &nonce, &aad, &mut body);
    zeroize_bytes(&mut key);
    let mut out = Vec::with_capacity(8 + 24 + body.len() + 16);
    out.extend_from_slice(&WALLET_FILE_MAGIC_V2);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    out.extend_from_slice(&tag);
    zeroize_vec(&mut body);
    Some(out)
}

/// Encrypts `plain` for `seed` under `purpose` using `nonce` (`12` non-zero CSPRNG bytes).
///
/// Output layout: `nonce (12) || ciphertext || tag (16)` (AAD = `purpose.as_bytes()`).
/// Returns `None` if `nonce` is all zeros.
pub fn try_seal_wallet_file(
    seed: &[u8; 32],
    purpose: &str,
    plain: &[u8],
    nonce: [u8; 12],
) -> Option<Vec<u8>> {
    if is_zero_nonce(&nonce) {
        return None;
    }
    let mut key = domain_hash(WALLET_FILE_KEY_DOMAIN, &[seed, purpose.as_bytes()]).0;
    let mut body = plain.to_vec();
    let tag = seal_in_place(&key, &nonce, purpose.as_bytes(), &mut body);
    zeroize_bytes(&mut key);
    let mut out = Vec::with_capacity(28 + body.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    out.extend_from_slice(&tag);
    zeroize_vec(&mut body);
    Some(out)
}

/// Compatibility helper taking 32 bytes of caller entropy (first 12 bytes used as ChaCha20 nonce),
/// matching `xcr_sdk::payment_receipts::seal_for_wallet` bit-for-bit.
///
/// Rejects an all-zero nonce prefix (returning an empty `Vec`, which [`open_wallet_file`] refuses);
/// prefer [`try_seal_wallet_file_v2`] or [`try_seal_wallet_file`] for explicit fallible handling.
pub fn seal_wallet_file_with_entropy(
    seed: &[u8; 32],
    purpose: &str,
    plain: &[u8],
    entropy: [u8; 32],
) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&entropy[..12]);
    try_seal_wallet_file(seed, purpose, plain, nonce).unwrap_or_default()
}

/// Opens a wallet-private file sealed with V2 [`try_seal_wallet_file_v2`] (`XCRWFL02`, 24-byte
/// XChaCha20-Poly1305) or V1 [`try_seal_wallet_file`] / [`seal_wallet_file_with_entropy`] (12-byte
/// ChaCha20-Poly1305), rejecting truncated inputs, tampered tags, and all-zero nonces.
pub fn open_wallet_file(seed: &[u8; 32], purpose: &str, sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() >= 8 + 24 + 16 && sealed[..8] == WALLET_FILE_MAGIC_V2 {
        let nonce: [u8; 24] = sealed[8..32].try_into().ok()?;
        if !is_zero_nonce_24(&nonce) {
            let tag: [u8; 16] = sealed[sealed.len() - 16..].try_into().ok()?;
            let mut aad = Vec::with_capacity(8 + purpose.len());
            aad.extend_from_slice(&WALLET_FILE_MAGIC_V2);
            aad.extend_from_slice(purpose.as_bytes());
            let mut key = domain_hash(WALLET_FILE_KEY_DOMAIN_V2, &[seed, purpose.as_bytes()]).0;
            let mut body = sealed[32..sealed.len() - 16].to_vec();
            let ok = xchacha20_open_in_place(&key, &nonce, &aad, &mut body, &tag);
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
    let mut key = domain_hash(WALLET_FILE_KEY_DOMAIN, &[seed, purpose.as_bytes()]).0;
    let mut body = sealed[12..sealed.len() - 16].to_vec();
    let ok = open_in_place(&key, &nonce, purpose.as_bytes(), &mut body, &tag);
    zeroize_bytes(&mut key);
    if !ok {
        zeroize_vec(&mut body);
        return None;
    }
    Some(body)
}

// ============================================================================================== //
// 2. Sealed Wallet Sidecars: Rootpin, History, Subscriptions, Copilot, Group Tabs, Cursors,      //
//    PQ Scan Cache, Heartbeats, Stealth Records, Account Binding, Pending Stealth, Segmented     //
// ============================================================================================== //

/// Magic header for `<wallet>.rootpin` monotonic root-pin sidecar (`XCRRPIN1`, ChaCha20-Poly1305).
pub const ROOT_PIN_MAGIC: [u8; 8] = *b"XCRRPIN1";
/// AEAD key domain for `<wallet>.rootpin` V1.
pub const ROOT_PIN_KEY_DOMAIN: &str = "XCR.WALLET.ROOTPIN_KEY.V1";
/// Magic header for `<wallet>.rootpin` V2 XChaCha20-Poly1305 sidecar (`XCRRPIN2`, 24-byte nonce).
pub const ROOT_PIN_MAGIC_V2: [u8; 8] = *b"XCRRPIN2";
/// AEAD key domain for `<wallet>.rootpin` V2 XChaCha20-Poly1305.
pub const ROOT_PIN_KEY_DOMAIN_V2: &str = "XCR.WALLET.ROOTPIN_KEY.V2";

/// Seals a `<wallet>.rootpin` payload under V2 XChaCha20-Poly1305 (`XCRRPIN2 || nonce(24) || ct || tag(16)`).
pub fn try_seal_root_pin_envelope_v2(
    master_seed: &[u8; 32],
    plaintext: &[u8],
    nonce: [u8; 24],
) -> Option<Vec<u8>> {
    seal_magic_xchacha_aead(
        &ROOT_PIN_MAGIC_V2,
        ROOT_PIN_KEY_DOMAIN_V2,
        master_seed,
        plaintext,
        nonce,
    )
}

/// Seals a `<wallet>.rootpin` payload (`XCRRPIN1 || nonce(12) || ct || tag(16)`).
pub fn try_seal_root_pin_envelope(
    master_seed: &[u8; 32],
    plaintext: &[u8],
    nonce: [u8; 12],
) -> Option<Vec<u8>> {
    seal_magic_aead(
        &ROOT_PIN_MAGIC,
        ROOT_PIN_KEY_DOMAIN,
        master_seed,
        plaintext,
        nonce,
    )
}

/// Opens a `<wallet>.rootpin` envelope sealed by [`try_seal_root_pin_envelope_v2`] (`XCRRPIN2`)
/// or [`try_seal_root_pin_envelope`] (`XCRRPIN1`).
pub fn open_root_pin_envelope(master_seed: &[u8; 32], raw: &[u8]) -> Option<Vec<u8>> {
    if raw.starts_with(&ROOT_PIN_MAGIC_V2) {
        open_magic_xchacha_aead(&ROOT_PIN_MAGIC_V2, ROOT_PIN_KEY_DOMAIN_V2, master_seed, raw)
    } else {
        open_magic_aead(&ROOT_PIN_MAGIC, ROOT_PIN_KEY_DOMAIN, master_seed, raw)
    }
}

/// Legacy stream-cipher activity log magic (`XCRHIST1`, read-only migration).
pub const HISTORY_MAGIC_V1: [u8; 8] = *b"XCRHIST1";
/// ChaCha20-Poly1305 AEAD activity log magic (`XCRHIST2`, 12-byte nonce).
pub const HISTORY_MAGIC_V2: [u8; 8] = *b"XCRHIST2";
/// XChaCha20-Poly1305 AEAD activity log magic (`XCRHIST3`, 24-byte nonce).
pub const HISTORY_MAGIC_V3: [u8; 8] = *b"XCRHIST3";
pub const HISTORY_KEY_DOMAIN_V1: &str = "XCR.WALLET.HISTORY_KEY.V1";
pub const HISTORY_KS_DOMAIN_V1: &str = "XCR.WALLET.HISTORY_KS.V1";
pub const HISTORY_MAC_DOMAIN_V1: &str = "XCR.WALLET.HISTORY_MAC.V1";
pub const HISTORY_KEY_DOMAIN_V2: &str = "XCR.WALLET.HISTORY_KEY.V2";
pub const HISTORY_KEY_DOMAIN_V3: &str = "XCR.WALLET.HISTORY_KEY.V3";

/// Seals a wallet activity log payload under `XCRHIST3` XChaCha20-Poly1305 AEAD (24-byte nonce).
pub fn try_seal_history_v3(
    master_seed: &[u8; 32],
    plaintext: &[u8],
    nonce: [u8; 24],
) -> Option<Vec<u8>> {
    seal_magic_xchacha_aead(
        &HISTORY_MAGIC_V3,
        HISTORY_KEY_DOMAIN_V3,
        master_seed,
        plaintext,
        nonce,
    )
}

/// Seals a wallet activity log payload under `XCRHIST2` ChaCha20-Poly1305 AEAD.
pub fn try_seal_history_v2(
    master_seed: &[u8; 32],
    plaintext: &[u8],
    nonce: [u8; 12],
) -> Option<Vec<u8>> {
    seal_magic_aead(
        &HISTORY_MAGIC_V2,
        HISTORY_KEY_DOMAIN_V2,
        master_seed,
        plaintext,
        nonce,
    )
}

/// Opens a wallet activity log payload (`XCRHIST3` XChaCha20-Poly1305, `XCRHIST2`
/// ChaCha20-Poly1305, or legacy read-only `XCRHIST1`).
pub fn open_history_envelope(master_seed: &[u8; 32], raw: &[u8]) -> Option<Vec<u8>> {
    if raw.starts_with(&HISTORY_MAGIC_V3) {
        open_magic_xchacha_aead(&HISTORY_MAGIC_V3, HISTORY_KEY_DOMAIN_V3, master_seed, raw)
    } else if raw.starts_with(&HISTORY_MAGIC_V2) {
        open_magic_aead(&HISTORY_MAGIC_V2, HISTORY_KEY_DOMAIN_V2, master_seed, raw)
    } else if raw.starts_with(&HISTORY_MAGIC_V1) {
        open_legacy_stream_envelope(
            &HISTORY_MAGIC_V1,
            8,
            HISTORY_KEY_DOMAIN_V1,
            HISTORY_KS_DOMAIN_V1,
            HISTORY_MAC_DOMAIN_V1,
            master_seed,
            raw,
        )
    } else {
        None
    }
}

/// Legacy timestamp-nonce XOR stream subscription magic (`XCRSUBS1`, read-only migration).
pub const SUBS_MAGIC_V1: [u8; 8] = *b"XCRSUBS1";
/// Hardened ChaCha20-Poly1305 AEAD subscription store magic (`XCRSUBS2`, fixes `H-11`).
pub const SUBS_MAGIC_V2: [u8; 8] = *b"XCRSUBS2";
/// Nonce-misuse-resistant XChaCha20-Poly1305 AEAD subscription store magic (`XCRSUBS3`, 24-byte nonce).
pub const SUBS_MAGIC_V3: [u8; 8] = *b"XCRSUBS3";
pub const SUBS_KEY_DOMAIN_V1: &str = "XCR.WALLET.SUBS_KEY.V1";
pub const SUBS_KS_DOMAIN_V1: &str = "XCR.WALLET.SUBS_KS.V1";
pub const SUBS_MAC_DOMAIN_V1: &str = "XCR.WALLET.SUBS_MAC.V1";
/// AEAD key domain for `XCRSUBS2` ChaCha20-Poly1305 subscription stores (`H-11`).
pub const SUBS_KEY_DOMAIN_V2: &str = "XCR.WALLET.SUBS_KEY.V2";
/// AEAD key domain for `XCRSUBS3` XChaCha20-Poly1305 subscription stores.
pub const SUBS_KEY_DOMAIN_V3: &str = "XCR.WALLET.SUBS_KEY.V3";

/// Seals a recurring-subscriptions store under `XCRSUBS3` XChaCha20-Poly1305 AEAD (24-byte nonce).
pub fn try_seal_subscriptions_v3(
    master_seed: &[u8; 32],
    plaintext: &[u8],
    nonce: [u8; 24],
) -> Option<Vec<u8>> {
    seal_magic_xchacha_aead(
        &SUBS_MAGIC_V3,
        SUBS_KEY_DOMAIN_V3,
        master_seed,
        plaintext,
        nonce,
    )
}

/// Seals a recurring-subscriptions store under `XCRSUBS2` ChaCha20-Poly1305 AEAD (`H-11` fix:
/// replaces legacy timestamp-nonce `XCRSUBS1` XOR stream cipher with authenticated ChaCha20-Poly1305
/// and rejects an all-zero nonce).
pub fn try_seal_subscriptions_v2(
    master_seed: &[u8; 32],
    plaintext: &[u8],
    nonce: [u8; 12],
) -> Option<Vec<u8>> {
    seal_magic_aead(
        &SUBS_MAGIC_V2,
        SUBS_KEY_DOMAIN_V2,
        master_seed,
        plaintext,
        nonce,
    )
}

/// Opens a recurring-subscriptions store (`XCRSUBS3` XChaCha20-Poly1305, `XCRSUBS2`
/// ChaCha20-Poly1305, or legacy read-only `XCRSUBS1`).
pub fn open_subscriptions_envelope(master_seed: &[u8; 32], raw: &[u8]) -> Option<Vec<u8>> {
    if raw.starts_with(&SUBS_MAGIC_V3) {
        open_magic_xchacha_aead(&SUBS_MAGIC_V3, SUBS_KEY_DOMAIN_V3, master_seed, raw)
    } else if raw.starts_with(&SUBS_MAGIC_V2) {
        open_magic_aead(&SUBS_MAGIC_V2, SUBS_KEY_DOMAIN_V2, master_seed, raw)
    } else if raw.starts_with(&SUBS_MAGIC_V1) {
        open_legacy_stream_envelope(
            &SUBS_MAGIC_V1,
            8,
            SUBS_KEY_DOMAIN_V1,
            SUBS_KS_DOMAIN_V1,
            SUBS_MAC_DOMAIN_V1,
            master_seed,
            raw,
        )
    } else {
        None
    }
}

/// Legacy recipient-shield/copilot book magic (`XCRCOPL1`, read-only migration).
pub const COPILOT_BOOK_MAGIC_V1: [u8; 8] = *b"XCRCOPL1";
/// Hardened ChaCha20-Poly1305 AEAD recipient-shield/copilot book magic (`XCRCOPL2`).
pub const COPILOT_BOOK_MAGIC_V2: [u8; 8] = *b"XCRCOPL2";
/// Nonce-misuse-resistant XChaCha20-Poly1305 AEAD recipient-shield/copilot book magic (`XCRCOPL3`).
pub const COPILOT_BOOK_MAGIC_V3: [u8; 8] = *b"XCRCOPL3";
pub const COPILOT_BOOK_KEY_DOMAIN_V1: &str = "XCR.COPILOT.BOOK_KEY.V1";
pub const COPILOT_BOOK_STREAM_DOMAIN_V1: &str = "XCR.COPILOT.BOOK_STREAM.V1";
pub const COPILOT_BOOK_MAC_DOMAIN_V1: &str = "XCR.COPILOT.BOOK_MAC.V1";
pub const COPILOT_BOOK_KEY_DOMAIN_V2: &str = "XCR.COPILOT.BOOK_KEY.V2";
pub const COPILOT_BOOK_KEY_DOMAIN_V3: &str = "XCR.COPILOT.BOOK_KEY.V3";
pub const COPILOT_UNDO_SECRET_DOMAIN: &str = "XCR.COPILOT.UNDO_SECRET.V1";
pub const COPILOT_UNDO_TOKEN_DOMAIN: &str = "XCR.COPILOT.UNDO_TOKEN.V1";

/// Seals a recipient-shield / copilot book under `XCRCOPL3` XChaCha20-Poly1305 AEAD (24-byte nonce).
pub fn try_seal_copilot_book_v3(
    master_seed: &[u8; 32],
    plaintext: &[u8],
    nonce: [u8; 24],
) -> Option<Vec<u8>> {
    seal_magic_xchacha_aead(
        &COPILOT_BOOK_MAGIC_V3,
        COPILOT_BOOK_KEY_DOMAIN_V3,
        master_seed,
        plaintext,
        nonce,
    )
}

/// Seals a recipient-shield / copilot book under `XCRCOPL2` ChaCha20-Poly1305 AEAD.
pub fn try_seal_copilot_book_v2(
    master_seed: &[u8; 32],
    plaintext: &[u8],
    nonce: [u8; 12],
) -> Option<Vec<u8>> {
    seal_magic_aead(
        &COPILOT_BOOK_MAGIC_V2,
        COPILOT_BOOK_KEY_DOMAIN_V2,
        master_seed,
        plaintext,
        nonce,
    )
}

/// Opens a recipient-shield / copilot book (`XCRCOPL3` XChaCha20-Poly1305, `XCRCOPL2`
/// ChaCha20-Poly1305, or legacy read-only `XCRCOPL1`).
pub fn open_copilot_book_envelope(master_seed: &[u8; 32], raw: &[u8]) -> Option<Vec<u8>> {
    if raw.starts_with(&COPILOT_BOOK_MAGIC_V3) {
        open_magic_xchacha_aead(
            &COPILOT_BOOK_MAGIC_V3,
            COPILOT_BOOK_KEY_DOMAIN_V3,
            master_seed,
            raw,
        )
    } else if raw.starts_with(&COPILOT_BOOK_MAGIC_V2) {
        open_magic_aead(
            &COPILOT_BOOK_MAGIC_V2,
            COPILOT_BOOK_KEY_DOMAIN_V2,
            master_seed,
            raw,
        )
    } else if raw.starts_with(&COPILOT_BOOK_MAGIC_V1) {
        open_legacy_stream_envelope(
            &COPILOT_BOOK_MAGIC_V1,
            16,
            COPILOT_BOOK_KEY_DOMAIN_V1,
            COPILOT_BOOK_STREAM_DOMAIN_V1,
            COPILOT_BOOK_MAC_DOMAIN_V1,
            master_seed,
            raw,
        )
    } else {
        None
    }
}

/// Derives the 16-byte recipient-shield undo token for `send_id` from `owner_seed`.
pub fn derive_copilot_undo_token(owner_seed: &[u8; 32], send_id: &Hash32) -> [u8; 16] {
    let mut secret = domain_hash(COPILOT_UNDO_SECRET_DOMAIN, &[owner_seed]).0;
    let h = domain_hash(COPILOT_UNDO_TOKEN_DOMAIN, &[&secret, send_id.as_bytes()]).0;
    zeroize_bytes(&mut secret);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h[..16]);
    out
}

/// Group-tab book inner plaintext magic (`XCRGTAB1`) and domain tags.
pub const GROUP_TAB_BOOK_MAGIC: [u8; 8] = *b"XCRGTAB1";
pub const GROUP_TAB_GROUP_DOMAIN: &str = "XCR.GROUP_TAB.GROUP.V1";
pub const GROUP_TAB_EXPENSE_DOMAIN: &str = "XCR.GROUP_TAB.EXPENSE.V1";
pub const GROUP_TAB_STATE_DOMAIN: &str = "XCR.GROUP_TAB.STATE.V1";
pub const GROUP_TAB_BUNDLE_SALT_DOMAIN: &str = "XCR.GROUP_TAB.BUNDLE_SALT.V1";

/// Stealth scan cursor sidecar magic (`XCRSCUR1`) and fixed byte length (`48` bytes).
pub const STEALTH_CURSOR_MAGIC: [u8; 8] = *b"XCRSCUR1";
pub const STEALTH_CURSOR_BYTES: usize = 8 + 32 + 8;

/// Encodes a 48-byte stealth cursor sidecar (`XCRSCUR1 || account_addr(32) || next_seq(u64 LE)`).
#[must_use]
pub fn encode_stealth_cursor(account_addr: &Address, next_seq: u64) -> [u8; STEALTH_CURSOR_BYTES] {
    let mut buf = [0u8; STEALTH_CURSOR_BYTES];
    buf[..8].copy_from_slice(&STEALTH_CURSOR_MAGIC);
    buf[8..40].copy_from_slice(account_addr.as_bytes());
    buf[40..48].copy_from_slice(&next_seq.to_le_bytes());
    buf
}

/// Decodes a 48-byte stealth cursor sidecar, returning `None` on wrong length, magic, or account.
#[must_use]
pub fn decode_stealth_cursor(raw: &[u8], expected_account: &Address) -> Option<u64> {
    if raw.len() != STEALTH_CURSOR_BYTES
        || raw[..8] != STEALTH_CURSOR_MAGIC
        || &raw[8..40] != expected_account.as_bytes()
    {
        return None;
    }
    Some(u64::from_le_bytes(raw[40..48].try_into().ok()?))
}

/// PQ shielded pool scan cache V2 magic header (`XCRSC02\0`).
pub const PQ_SCAN_CACHE_V2_MAGIC: [u8; 8] = *b"XCRSC02\0";

/// Encodes the V2 PQ scan cache prefix (`XCRSC02\0 || scanned_notes(u64 LE) || last_root_opt`).
#[must_use]
pub fn encode_pq_scan_cache_v2_prefix(scanned_notes: u64, last_root: Option<[u8; 32]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 8 + 1 + if last_root.is_some() { 32 } else { 0 });
    out.extend_from_slice(&PQ_SCAN_CACHE_V2_MAGIC);
    out.extend_from_slice(&scanned_notes.to_le_bytes());
    match last_root {
        Some(r) => {
            out.push(1);
            out.extend_from_slice(&r);
        }
        None => out.push(0),
    }
    out
}

/// Decoded prefix of a V2 PQ shielded pool scan cache (`XCRSC02\0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqScanCacheV2Prefix<'a> {
    pub scanned_notes: u64,
    pub last_root: Option<[u8; 32]>,
    pub remaining_body: &'a [u8],
}

/// Decodes the V2 PQ scan cache prefix (`XCRSC02\0`).
#[must_use]
pub fn decode_pq_scan_cache_v2_prefix(raw: &[u8]) -> Option<PqScanCacheV2Prefix<'_>> {
    let rest = raw.strip_prefix(&PQ_SCAN_CACHE_V2_MAGIC)?;
    let scanned_notes = u64::from_le_bytes(rest.get(0..8)?.try_into().ok()?);
    match *rest.get(8)? {
        0 => Some(PqScanCacheV2Prefix {
            scanned_notes,
            last_root: None,
            remaining_body: &rest[9..],
        }),
        1 => {
            let root: [u8; 32] = rest.get(9..41)?.try_into().ok()?;
            Some(PqScanCacheV2Prefix {
                scanned_notes,
                last_root: Some(root),
                remaining_body: &rest[41..],
            })
        }
        _ => None,
    }
}

/// Magic header for portable watch-only pre-signed `ProofOfLife` schedules (`XCRHBS01`).
pub const PRESIGNED_HEARTBEAT_SCHEDULE_MAGIC: [u8; 8] = *b"XCRHBS01";
/// Maximum pre-signed heartbeat entries accepted in one schedule file.
pub const MAX_PRESIGNED_HEARTBEAT_BATCH: usize = 4_096;
/// Hard cap on raw binary `XCRHBS01` schedule bytes (`16 MiB`), preventing pre-parse OOM on
/// untrusted binary or hex-armored inputs.
pub const MAX_PRESIGNED_HEARTBEAT_SCHEDULE_BYTES: usize = 16 * 1024 * 1024;
/// Hard cap on ASCII hex-armored `XCRHBS01` schedule input length (`2 * 16 MiB`) enforced BEFORE
/// calling `hex_decode`.
pub const MAX_PRESIGNED_HEARTBEAT_SCHEDULE_HEX_LEN: usize =
    2 * MAX_PRESIGNED_HEARTBEAT_SCHEDULE_BYTES;

/// Pure watch-only pre-signed heartbeat record stored inside an `XCRHBS01` schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresignedHeartbeatRecord {
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub target_epoch: EpochId,
    pub salt: [u8; 16],
    pub tx_id: Hash32,
    pub sig: Vec<u8>,
}

/// Serializes watch-only pre-signed heartbeat records into binary `XCRHBS01` framing.
#[must_use]
pub fn encode_presigned_heartbeat_schedule(batch: &[PresignedHeartbeatRecord]) -> Vec<u8> {
    const FIXED_RECORD_HEAD: usize = 32 + 1 + 32 + 8 + 16 + 32 + 4;
    let total_sig_bytes: usize = batch.iter().map(|h| h.sig.len()).sum();
    let mut out = Vec::with_capacity(8 + 4 + batch.len() * FIXED_RECORD_HEAD + total_sig_bytes);
    out.extend_from_slice(&PRESIGNED_HEARTBEAT_SCHEDULE_MAGIC);
    out.extend_from_slice(&(batch.len() as u32).to_le_bytes());
    for item in batch {
        out.extend_from_slice(item.owner.as_bytes());
        out.push(item.owner_pubkey.scheme as u8);
        out.extend_from_slice(item.owner_pubkey.merkle_root.as_bytes());
        out.extend_from_slice(&item.target_epoch.0.to_le_bytes());
        out.extend_from_slice(&item.salt);
        out.extend_from_slice(item.tx_id.as_bytes());
        out.extend_from_slice(&(item.sig.len() as u32).to_le_bytes());
        out.extend_from_slice(&item.sig);
    }
    out
}

/// Decodes a portable `XCRHBS01` pre-signed heartbeat schedule (raw binary or ASCII hex-armored).
///
/// Enforces [`MAX_PRESIGNED_HEARTBEAT_SCHEDULE_HEX_LEN`] BEFORE calling `hex_decode` and
/// [`MAX_PRESIGNED_HEARTBEAT_SCHEDULE_BYTES`] on raw binary inputs to prevent OOM DoS.
pub fn decode_presigned_heartbeat_schedule(
    bytes: &[u8],
) -> Result<Vec<PresignedHeartbeatRecord>, &'static str> {
    let hex_buf;
    let raw: &[u8] = if bytes.starts_with(&PRESIGNED_HEARTBEAT_SCHEDULE_MAGIC) {
        if bytes.len() > MAX_PRESIGNED_HEARTBEAT_SCHEDULE_BYTES {
            return Err("pre-signed heartbeat schedule exceeds maximum byte size");
        }
        bytes
    } else if let Ok(s) = core::str::from_utf8(bytes) {
        let trimmed = s.trim();
        if trimmed.len() > MAX_PRESIGNED_HEARTBEAT_SCHEDULE_HEX_LEN {
            return Err("hex-armored pre-signed heartbeat schedule exceeds maximum length");
        }
        if trimmed.len() >= 24
            && let Some(decoded) = hex_decode(trimmed)
        {
            hex_buf = decoded;
            &hex_buf
        } else {
            bytes
        }
    } else {
        bytes
    };

    if raw.len() > MAX_PRESIGNED_HEARTBEAT_SCHEDULE_BYTES {
        return Err("pre-signed heartbeat schedule exceeds maximum byte size");
    }
    if raw.len() < 12 || raw[..8] != PRESIGNED_HEARTBEAT_SCHEDULE_MAGIC {
        return Err("invalid pre-signed heartbeat schedule header (expected XCRHBS01)");
    }
    let count = u32::from_le_bytes(raw[8..12].try_into().map_err(|_| "truncated count")?) as usize;
    if count > MAX_PRESIGNED_HEARTBEAT_BATCH {
        return Err("pre-signed heartbeat schedule count exceeds maximum");
    }
    const MIN_RECORD_BYTES: usize = 32 + 1 + 32 + 8 + 16 + 32 + 4 + 1;
    let rem_total = raw.len() - 12;
    if count > rem_total / MIN_RECORD_BYTES {
        return Err("truncated pre-signed heartbeat schedule");
    }

    let mut pos = 12usize;
    let mut batch = Vec::with_capacity(count);
    for _ in 0..count {
        let owner_bytes: [u8; 32] = raw
            .get(pos..pos + 32)
            .ok_or("truncated heartbeat owner")?
            .try_into()
            .map_err(|_| "truncated heartbeat owner")?;
        pos += 32;
        let scheme_byte = *raw.get(pos).ok_or("truncated heartbeat scheme")?;
        pos += 1;
        let scheme = SignatureScheme::from_u8(scheme_byte).ok_or("unknown signature scheme")?;
        let root_bytes: [u8; 32] = raw
            .get(pos..pos + 32)
            .ok_or("truncated heartbeat pubkey root")?
            .try_into()
            .map_err(|_| "truncated heartbeat pubkey root")?;
        pos += 32;
        let target_epoch = EpochId(u64::from_le_bytes(
            raw.get(pos..pos + 8)
                .ok_or("truncated heartbeat epoch")?
                .try_into()
                .map_err(|_| "truncated heartbeat epoch")?,
        ));
        pos += 8;
        let salt: [u8; 16] = raw
            .get(pos..pos + 16)
            .ok_or("truncated heartbeat salt")?
            .try_into()
            .map_err(|_| "truncated heartbeat salt")?;
        pos += 16;
        let tx_id_bytes: [u8; 32] = raw
            .get(pos..pos + 32)
            .ok_or("truncated heartbeat tx_id")?
            .try_into()
            .map_err(|_| "truncated heartbeat tx_id")?;
        pos += 32;
        let sig_len = u32::from_le_bytes(
            raw.get(pos..pos + 4)
                .ok_or("truncated heartbeat sig_len")?
                .try_into()
                .map_err(|_| "truncated heartbeat sig_len")?,
        ) as usize;
        pos += 4;
        if sig_len == 0 || sig_len > MAX_AGILE_SIG_BYTES {
            return Err("invalid heartbeat signature length");
        }
        let sig = raw
            .get(pos..pos + sig_len)
            .ok_or("truncated heartbeat signature")?
            .to_vec();
        pos += sig_len;
        batch.push(PresignedHeartbeatRecord {
            owner: Address::from_bytes(owner_bytes),
            owner_pubkey: PublicKey {
                scheme,
                merkle_root: Hash32::from_bytes(root_bytes),
            },
            target_epoch,
            salt,
            tx_id: Hash32::from_bytes(tx_id_bytes),
            sig,
        });
    }
    if pos != raw.len() {
        return Err("trailing bytes in pre-signed heartbeat schedule");
    }
    Ok(batch)
}

/// Fixed on-disk binary record size for `stealth_outputs_v2` announcements:
/// `one_time_address (32) || ephemeral_pub (32) || view_tag (1) || ml_kem_768_ct (1088) = 1,153 B`.
pub const STEALTH_OUTPUT_V2_RECORD_BYTES: usize = 65 + STEALTH_KEM_CT_BYTES;

/// Appends one validated `1,153`-byte `stealth_outputs_v2` binary announcement record to `out`.
///
/// Returns `false` (leaving `out` untouched) if `ephemeral_pub` is non-canonical/low-order or
/// `kem_ciphertext.len() != STEALTH_KEM_CT_BYTES`.
pub fn encode_stealth_output_v2_record_into(
    one_time_address: &Address,
    ephemeral_pub: &[u8; 32],
    view_tag: u8,
    kem_ciphertext: &[u8],
    out: &mut Vec<u8>,
) -> bool {
    if !is_valid_stealth_announcement(ephemeral_pub, kem_ciphertext) {
        return false;
    }
    out.extend_from_slice(one_time_address.as_bytes());
    out.extend_from_slice(ephemeral_pub);
    out.push(view_tag);
    out.extend_from_slice(kem_ciphertext);
    true
}

/// Decodes and validates one `1,153`-byte `stealth_outputs_v2` binary announcement record.
#[must_use]
pub fn decode_stealth_output_v2_record(rec: &[u8]) -> Option<(Address, [u8; 32], u8, Vec<u8>)> {
    if rec.len() != STEALTH_OUTPUT_V2_RECORD_BYTES {
        return None;
    }
    let addr_bytes: [u8; 32] = rec[..32].try_into().ok()?;
    let eph: [u8; 32] = rec[32..64].try_into().ok()?;
    let vt = rec[64];
    let ct = &rec[65..];
    if !is_valid_stealth_announcement(&eph, ct) {
        return None;
    }
    Some((Address::from_bytes(addr_bytes), eph, vt, ct.to_vec()))
}

// ============================================================================================== //
// 2a. Rotated Account Binding Sidecar (`XCRABND1`)                                               //
// ============================================================================================== //

/// Magic header for `<wallet>.accountbinding` rotated-account sidecars (`XCRABND1`).
pub const ACCOUNT_BINDING_MAGIC: [u8; 8] = *b"XCRABND1";
/// Fixed wire length of an `XCRABND1` sidecar: `magic(8) || account(32) || scheme(1) || gen(4)`.
pub const ACCOUNT_BINDING_BYTES: usize = 8 + 32 + 1 + 4;

/// Pure rotated-account binding record stored inside `<wallet>.accountbinding` (`XCRABND1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountBindingRecord {
    pub account_address: Address,
    pub active_scheme: SignatureScheme,
    pub generation: u32,
}

/// Encodes a 45-byte `XCRABND1` rotated-account binding sidecar.
///
/// Returns `None` if `record.active_scheme` is not a stateless agile post-quantum scheme
/// (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`, or `SlhDsa256s`).
#[must_use]
pub fn encode_account_binding(
    record: &AccountBindingRecord,
) -> Option<[u8; ACCOUNT_BINDING_BYTES]> {
    if !is_agile_pq_scheme(record.active_scheme) {
        return None;
    }
    let mut buf = [0u8; ACCOUNT_BINDING_BYTES];
    buf[..8].copy_from_slice(&ACCOUNT_BINDING_MAGIC);
    buf[8..40].copy_from_slice(record.account_address.as_bytes());
    buf[40] = record.active_scheme as u8;
    buf[41..45].copy_from_slice(&record.generation.to_le_bytes());
    Some(buf)
}

/// Decodes a 45-byte `XCRABND1` rotated-account binding sidecar, rejecting unknown or non-agile
/// schemes.
#[must_use]
pub fn decode_account_binding(raw: &[u8]) -> Option<AccountBindingRecord> {
    if raw.len() != ACCOUNT_BINDING_BYTES || raw[..8] != ACCOUNT_BINDING_MAGIC {
        return None;
    }
    let account_address = Address::from_bytes(raw[8..40].try_into().ok()?);
    let active_scheme = SignatureScheme::from_u8(raw[40])?;
    if !is_agile_pq_scheme(active_scheme) {
        return None;
    }
    let generation = u32::from_le_bytes(raw[41..45].try_into().ok()?);
    Some(AccountBindingRecord {
        account_address,
        active_scheme,
        generation,
    })
}

// ============================================================================================== //
// 2b. Pending Unclaimed Stealth Announcements Sidecar (`XCRSPND1`)                               //
// ============================================================================================== //

/// Magic header for `<wallet>.stealthpending` unclaimed stealth sequence sidecars (`XCRSPND1`).
pub const STEALTH_PENDING_MAGIC: [u8; 8] = *b"XCRSPND1";
/// Maximum unclaimed stealth announcement sequence numbers stored in one `XCRSPND1` sidecar.
pub const MAX_PENDING_UNCLAIMED_SEQS: usize = 65_536;

/// Encodes an `XCRSPND1` pending unclaimed stealth sequence list (`XCRSPND1 || account(32) ||
/// count(u32 LE) || seq[0..count](u64 LE)`), capped at [`MAX_PENDING_UNCLAIMED_SEQS`].
#[must_use]
pub fn encode_stealth_pending_seqs(account_addr: &Address, seqs: &[u64]) -> Vec<u8> {
    let take_count = seqs.len().min(MAX_PENDING_UNCLAIMED_SEQS);
    let mut buf = Vec::with_capacity(44 + take_count * 8);
    buf.extend_from_slice(&STEALTH_PENDING_MAGIC);
    buf.extend_from_slice(account_addr.as_bytes());
    buf.extend_from_slice(&(take_count as u32).to_le_bytes());
    for &seq in &seqs[..take_count] {
        buf.extend_from_slice(&seq.to_le_bytes());
    }
    buf
}

/// Decodes an `XCRSPND1` pending unclaimed stealth sequence list bound to `expected_account`.
#[must_use]
pub fn decode_stealth_pending_seqs(raw: &[u8], expected_account: &Address) -> Option<Vec<u64>> {
    if raw.len() < 44
        || raw[..8] != STEALTH_PENDING_MAGIC
        || &raw[8..40] != expected_account.as_bytes()
    {
        return None;
    }
    let count = u32::from_le_bytes(raw[40..44].try_into().ok()?) as usize;
    if count > MAX_PENDING_UNCLAIMED_SEQS {
        return None;
    }
    let expected_len = 44usize.checked_add(count.checked_mul(8)?)?;
    if raw.len() != expected_len {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let s = 44 + i * 8;
        out.push(u64::from_le_bytes(raw[s..s + 8].try_into().ok()?));
    }
    Some(out)
}

// ============================================================================================== //
// 2c. Segmented Encrypted Store Framing & Index Codecs (`XCRSEG01` / `XCRSIX01`)                 //
// ============================================================================================== //

/// Magic header for rolling segmented store files (`XCRSEG01`).
pub const SEGMENT_HEADER_MAGIC: [u8; 8] = *b"XCRSEG01";
/// Magic header for rebuildable segmented store index sidecars (`XCRSIX01`).
pub const SEGMENT_INDEX_MAGIC: [u8; 8] = *b"XCRSIX01";
/// Default store domain tag for unconfigured segmented stores.
pub const DEFAULT_SEGMENTED_STORE_DOMAIN: &str = "XCR.SEGMENTED_STORE.V1";
/// Domain tag authenticating 44-byte `XCRSEG01` segment headers.
pub const SEGMENT_HEADER_TAG_DOMAIN: &str = "XCR.SEGSTORE.HDR.V1";
/// AAD prefix authenticating ChaCha20-Poly1305 `XCRSEG01` record frames.
pub const SEGMENT_FRAME_AAD_PREFIX: &[u8] = b"XCR.SEGSTORE.REC.V1";
/// Domain tag authenticating unencrypted (`SEGMENT_FLAG_PLAIN`) `XCRSEG01` record frames.
pub const SEGMENT_PLAIN_TAG_DOMAIN: &str = "XCR.SEGSTORE.PLAIN.V1";
/// Domain tag authenticating `XCRSIX01` segment index sidecars.
pub const SEGMENT_INDEX_TAG_DOMAIN: &str = "XCR.SEGSTORE.IDX.V1";

/// Domain tag deriving hedged 24-byte XChaCha20-Poly1305 nonces for V2 `XCRSEG01` record frames.
pub const SEGMENT_RECORD_NONCE_V2_DOMAIN: &str = "XCR.ENC_SEG_LOG.NONCE.V2";

/// Fixed byte length of an `XCRSEG01` segment header (`44` bytes).
pub const SEGMENT_HEADER_LEN: usize = 8 + 8 + 8 + 1 + 3 + 16;
/// Fixed byte length of a V1 `XCRSEG01` record frame header (`28` bytes: 12B ChaCha20 nonce).
pub const SEGMENT_FRAME_HEADER_LEN: usize = 4 + 8 + 1 + 3 + 12;
/// Fixed byte length of a V2 `XCRSEG01` record frame header (`40` bytes: 24B XChaCha20 nonce).
pub const SEGMENT_FRAME_V2_HEADER_LEN: usize = 4 + 8 + 1 + 3 + 24;
/// Fixed byte length of an `XCRSEG01` record frame trailer (`20` bytes: 16B tag + 4B frame_len).
pub const SEGMENT_FRAME_TRAILER_LEN: usize = 16 + 4;
/// Total per-record framing overhead for V1 frames (`48` bytes).
pub const SEGMENT_FRAME_OVERHEAD: usize = SEGMENT_FRAME_HEADER_LEN + SEGMENT_FRAME_TRAILER_LEN;
/// Total per-record framing overhead for V2 frames (`60` bytes).
pub const SEGMENT_FRAME_V2_OVERHEAD: usize =
    SEGMENT_FRAME_V2_HEADER_LEN + SEGMENT_FRAME_TRAILER_LEN;
/// Frame/header flag for unencrypted authenticated records.
pub const SEGMENT_FLAG_PLAIN: u8 = 0x00;
/// Frame/header flag for V1 ChaCha20-Poly1305 AEAD-encrypted records (12B nonce).
pub const SEGMENT_FLAG_AEAD: u8 = 0x01;
/// Frame flag for V2 XChaCha20-Poly1305 AEAD-encrypted records (24B hedged nonce).
pub const RECORD_FRAME_V2: u8 = 0x02;
/// Hard ceiling on segment metadata entries inside one `XCRSIX01` index (`256 Ki` entries = 8 MiB).
pub const MAX_SEGMENT_INDEX_ENTRIES: usize = 262_144;

/// Parsed header of an `XCRSEG01` segment file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentHeaderRecord {
    pub segment_id: u64,
    pub first_seq: u64,
    pub flags: u8,
}

/// Decoded authenticated record from an `XCRSEG01` segment frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentFrameRecord {
    pub seq: u64,
    pub segment_id: u64,
    pub payload: Vec<u8>,
}

/// Per-segment metadata summary stored inside an `XCRSIX01` index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentMetaRecord {
    pub segment_id: u64,
    pub first_seq: u64,
    pub record_count: u64,
    pub valid_bytes: u64,
}

/// Decoded `XCRSIX01` segment index sidecar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentIndexRecord {
    pub next_seq: u64,
    pub segments: Vec<SegmentMetaRecord>,
}

fn segment_header_tag(
    key: Option<&[u8; 32]>,
    domain: &str,
    segment_id: u64,
    first_seq: u64,
    flags: u8,
) -> [u8; 16] {
    let key_bytes: &[u8] = match key {
        Some(k) => k.as_slice(),
        None => &[],
    };
    let digest = domain_hash(
        SEGMENT_HEADER_TAG_DOMAIN,
        &[
            key_bytes,
            domain.as_bytes(),
            &segment_id.to_le_bytes(),
            &first_seq.to_le_bytes(),
            &[flags],
        ],
    )
    .0;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest[..16]);
    tag
}

/// Encodes an authenticated 44-byte `XCRSEG01` segment header bit-identical to `xcr-secrets`.
#[must_use]
pub fn encode_segment_header(
    key: Option<&[u8; 32]>,
    domain: &str,
    segment_id: u64,
    first_seq: u64,
) -> [u8; SEGMENT_HEADER_LEN] {
    let flags = if key.is_some() {
        SEGMENT_FLAG_AEAD
    } else {
        SEGMENT_FLAG_PLAIN
    };
    let tag = segment_header_tag(key, domain, segment_id, first_seq, flags);
    let mut out = [0u8; SEGMENT_HEADER_LEN];
    out[0..8].copy_from_slice(&SEGMENT_HEADER_MAGIC);
    out[8..16].copy_from_slice(&segment_id.to_le_bytes());
    out[16..24].copy_from_slice(&first_seq.to_le_bytes());
    out[24] = flags;
    out[28..44].copy_from_slice(&tag);
    out
}

/// Decodes and authenticates a 44-byte `XCRSEG01` segment header.
#[must_use]
pub fn decode_segment_header(
    raw: &[u8; SEGMENT_HEADER_LEN],
    expected_segment_id: u64,
    key: Option<&[u8; 32]>,
    domain: &str,
) -> Option<SegmentHeaderRecord> {
    if raw[0..8] != SEGMENT_HEADER_MAGIC || raw[25..28] != [0, 0, 0] {
        return None;
    }
    let segment_id = u64::from_le_bytes(raw[8..16].try_into().ok()?);
    let first_seq = u64::from_le_bytes(raw[16..24].try_into().ok()?);
    let flags = raw[24];
    let expected_flags = if key.is_some() {
        SEGMENT_FLAG_AEAD
    } else {
        SEGMENT_FLAG_PLAIN
    };
    if segment_id != expected_segment_id || flags != expected_flags {
        return None;
    }
    let expected_tag = segment_header_tag(key, domain, segment_id, first_seq, flags);
    if !ct_eq_slice(&raw[28..44], &expected_tag) {
        return None;
    }
    Some(SegmentHeaderRecord {
        segment_id,
        first_seq,
        flags,
    })
}

fn build_segment_frame_aad(
    domain: &str,
    segment_id: u64,
    record_seq: u64,
    flags: u8,
    payload_len: u32,
) -> Vec<u8> {
    let db = domain.as_bytes();
    let mut aad = Vec::with_capacity(SEGMENT_FRAME_AAD_PREFIX.len() + 4 + db.len() + 8 + 8 + 1 + 4);
    aad.extend_from_slice(SEGMENT_FRAME_AAD_PREFIX);
    aad.extend_from_slice(&(db.len() as u32).to_le_bytes());
    aad.extend_from_slice(db);
    aad.extend_from_slice(&segment_id.to_le_bytes());
    aad.extend_from_slice(&record_seq.to_le_bytes());
    aad.push(flags);
    aad.extend_from_slice(&payload_len.to_le_bytes());
    aad
}

fn segment_plain_frame_tag(
    domain: &str,
    segment_id: u64,
    record_seq: u64,
    payload_len: u32,
    payload: &[u8],
) -> [u8; 16] {
    let digest = domain_hash(
        SEGMENT_PLAIN_TAG_DOMAIN,
        &[
            domain.as_bytes(),
            &segment_id.to_le_bytes(),
            &record_seq.to_le_bytes(),
            &payload_len.to_le_bytes(),
            payload,
        ],
    )
    .0;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest[..16]);
    tag
}

/// Encodes one `XCRSEG01` record frame (`SEGMENT_FLAG_AEAD` when `key.is_some()`, requiring a
/// non-zero 12-byte `aead_nonce`; `SEGMENT_FLAG_PLAIN` when `key.is_none()`).
#[must_use]
pub fn try_encode_segment_frame(
    key: Option<&[u8; 32]>,
    domain: &str,
    segment_id: u64,
    record_seq: u64,
    payload: &[u8],
    aead_nonce: Option<[u8; 12]>,
) -> Option<Vec<u8>> {
    let payload_len = u32::try_from(payload.len()).ok()?;
    let frame_len_usize = SEGMENT_FRAME_OVERHEAD.checked_add(payload.len())?;
    let frame_len = u32::try_from(frame_len_usize).ok()?;
    let flags = if key.is_some() {
        SEGMENT_FLAG_AEAD
    } else {
        SEGMENT_FLAG_PLAIN
    };

    let (nonce, mut body, auth_tag) = match key {
        Some(k) => {
            let nonce = aead_nonce?;
            if is_zero_nonce(&nonce) {
                return None;
            }
            let mut body = payload.to_vec();
            let aad = build_segment_frame_aad(domain, segment_id, record_seq, flags, payload_len);
            let tag = seal_in_place(k, &nonce, &aad, &mut body);
            (nonce, body, tag)
        }
        None => {
            let body = payload.to_vec();
            let tag = segment_plain_frame_tag(domain, segment_id, record_seq, payload_len, &body);
            ([0u8; 12], body, tag)
        }
    };

    let mut frame = Vec::with_capacity(frame_len_usize);
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(&record_seq.to_le_bytes());
    frame.push(flags);
    frame.extend_from_slice(&[0u8; 3]);
    frame.extend_from_slice(&nonce);
    frame.extend_from_slice(&body);
    frame.extend_from_slice(&auth_tag);
    frame.extend_from_slice(&frame_len.to_le_bytes());
    if key.is_some() {
        zeroize_vec(&mut body);
    }
    Some(frame)
}

/// Derives a hedged 24-byte XChaCha20-Poly1305 nonce for a V2 `XCRSEG01` record frame from
/// fresh OS entropy plus `(key, domain, segment_id, record_seq)` under
/// [`SEGMENT_RECORD_NONCE_V2_DOMAIN`] (`"XCR.ENC_SEG_LOG.NONCE.V2"`, `AUD-02`).
#[must_use]
pub fn derive_segment_record_nonce_v2(
    key: &[u8; 32],
    domain: &str,
    segment_id: u64,
    record_seq: u64,
    os_entropy: &[u8; 32],
) -> [u8; 24] {
    let mut digest = domain_hash(
        SEGMENT_RECORD_NONCE_V2_DOMAIN,
        &[
            os_entropy,
            key,
            domain.as_bytes(),
            &segment_id.to_le_bytes(),
            &record_seq.to_le_bytes(),
        ],
    )
    .0;
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&digest[..24]);
    zeroize_bytes(&mut digest);
    if is_zero_nonce_24(&nonce) {
        nonce[0] = 1;
    }
    nonce
}

/// Encodes one V2 `XCRSEG01` record frame (`RECORD_FRAME_V2` with 24-byte XChaCha20-Poly1305
/// nonce when `key.is_some()`, requiring a non-zero 24-byte `aead_nonce`; `SEGMENT_FLAG_PLAIN`
/// when `key.is_none()`).
#[must_use]
pub fn try_encode_segment_frame_v2(
    key: Option<&[u8; 32]>,
    domain: &str,
    segment_id: u64,
    record_seq: u64,
    payload: &[u8],
    aead_nonce: Option<[u8; 24]>,
) -> Option<Vec<u8>> {
    let Some(k) = key else {
        return try_encode_segment_frame(None, domain, segment_id, record_seq, payload, None);
    };
    let nonce = aead_nonce?;
    if is_zero_nonce_24(&nonce) {
        return None;
    }
    let payload_len = u32::try_from(payload.len()).ok()?;
    let frame_len_usize = SEGMENT_FRAME_V2_OVERHEAD.checked_add(payload.len())?;
    let frame_len = u32::try_from(frame_len_usize).ok()?;
    let flags = RECORD_FRAME_V2;

    let mut body = payload.to_vec();
    let aad = build_segment_frame_aad(domain, segment_id, record_seq, flags, payload_len);
    let auth_tag = xchacha20_seal_in_place(k, &nonce, &aad, &mut body);

    let mut frame = Vec::with_capacity(frame_len_usize);
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(&record_seq.to_le_bytes());
    frame.push(flags);
    frame.extend_from_slice(&[0u8; 3]);
    frame.extend_from_slice(&nonce);
    frame.extend_from_slice(&body);
    frame.extend_from_slice(&auth_tag);
    frame.extend_from_slice(&frame_len.to_le_bytes());
    zeroize_vec(&mut body);
    Some(frame)
}

/// Decodes and verifies one V1 (`SEGMENT_FLAG_PLAIN` / `SEGMENT_FLAG_AEAD`) or V2
/// (`RECORD_FRAME_V2`) `XCRSEG01` record frame, rejecting tampered MACs/tags, oversized payloads,
/// mismatched flags, and all-zero AEAD nonces.
#[must_use]
pub fn decode_segment_frame(
    frame_bytes: &[u8],
    key: Option<&[u8; 32]>,
    domain: &str,
    segment_id: u64,
    max_record_bytes: usize,
) -> Option<SegmentFrameRecord> {
    if frame_bytes.len() < SEGMENT_FRAME_OVERHEAD {
        return None;
    }
    let payload_len = u32::from_le_bytes(frame_bytes[0..4].try_into().ok()?) as usize;
    if payload_len > max_record_bytes {
        return None;
    }
    let record_seq = u64::from_le_bytes(frame_bytes[4..12].try_into().ok()?);
    let flags = frame_bytes[12];
    if frame_bytes[13..16] != [0, 0, 0] {
        return None;
    }

    match (key, flags) {
        (Some(k), RECORD_FRAME_V2) => {
            let expected_frame_len = SEGMENT_FRAME_V2_OVERHEAD.checked_add(payload_len)?;
            if frame_bytes.len() != expected_frame_len {
                return None;
            }
            let nonce: [u8; 24] = frame_bytes[16..40].try_into().ok()?;
            if is_zero_nonce_24(&nonce) {
                return None;
            }
            let body_end = SEGMENT_FRAME_V2_HEADER_LEN + payload_len;
            let tag_end = body_end + 16;
            let tag: [u8; 16] = frame_bytes[body_end..tag_end].try_into().ok()?;
            let trailer_len =
                u32::from_le_bytes(frame_bytes[tag_end..tag_end + 4].try_into().ok()?) as usize;
            if trailer_len != expected_frame_len {
                return None;
            }
            let mut payload = frame_bytes[SEGMENT_FRAME_V2_HEADER_LEN..body_end].to_vec();
            let aad =
                build_segment_frame_aad(domain, segment_id, record_seq, flags, payload_len as u32);
            if !xchacha20_open_in_place(k, &nonce, &aad, &mut payload, &tag) {
                zeroize_vec(&mut payload);
                return None;
            }
            Some(SegmentFrameRecord {
                seq: record_seq,
                segment_id,
                payload,
            })
        }
        (Some(k), SEGMENT_FLAG_AEAD) => {
            let expected_frame_len = SEGMENT_FRAME_OVERHEAD.checked_add(payload_len)?;
            if frame_bytes.len() != expected_frame_len {
                return None;
            }
            let nonce: [u8; 12] = frame_bytes[16..28].try_into().ok()?;
            if is_zero_nonce(&nonce) {
                return None;
            }
            let body_end = SEGMENT_FRAME_HEADER_LEN + payload_len;
            let tag_end = body_end + 16;
            let tag: [u8; 16] = frame_bytes[body_end..tag_end].try_into().ok()?;
            let trailer_len =
                u32::from_le_bytes(frame_bytes[tag_end..tag_end + 4].try_into().ok()?) as usize;
            if trailer_len != expected_frame_len {
                return None;
            }
            let mut payload = frame_bytes[SEGMENT_FRAME_HEADER_LEN..body_end].to_vec();
            let aad =
                build_segment_frame_aad(domain, segment_id, record_seq, flags, payload_len as u32);
            if !open_in_place(k, &nonce, &aad, &mut payload, &tag) {
                zeroize_vec(&mut payload);
                return None;
            }
            Some(SegmentFrameRecord {
                seq: record_seq,
                segment_id,
                payload,
            })
        }
        (None, SEGMENT_FLAG_PLAIN) => {
            let expected_frame_len = SEGMENT_FRAME_OVERHEAD.checked_add(payload_len)?;
            if frame_bytes.len() != expected_frame_len {
                return None;
            }
            let body_end = SEGMENT_FRAME_HEADER_LEN + payload_len;
            let tag_end = body_end + 16;
            let tag: [u8; 16] = frame_bytes[body_end..tag_end].try_into().ok()?;
            let trailer_len =
                u32::from_le_bytes(frame_bytes[tag_end..tag_end + 4].try_into().ok()?) as usize;
            if trailer_len != expected_frame_len {
                return None;
            }
            let payload = frame_bytes[SEGMENT_FRAME_HEADER_LEN..body_end].to_vec();
            let expected_tag = segment_plain_frame_tag(
                domain,
                segment_id,
                record_seq,
                payload_len as u32,
                &payload,
            );
            if !ct_eq_slice(&tag, &expected_tag) {
                return None;
            }
            Some(SegmentFrameRecord {
                seq: record_seq,
                segment_id,
                payload,
            })
        }
        _ => None,
    }
}

fn segment_index_tag(key: Option<&[u8; 32]>, domain: &str, body: &[u8]) -> [u8; 16] {
    let key_bytes: &[u8] = match key {
        Some(k) => k.as_slice(),
        None => &[],
    };
    let digest = domain_hash(
        SEGMENT_INDEX_TAG_DOMAIN,
        &[key_bytes, domain.as_bytes(), body],
    )
    .0;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest[..16]);
    tag
}

/// Encodes an authenticated `XCRSIX01` segment index sidecar bit-identical to `xcr-secrets`.
#[must_use]
pub fn encode_segment_index(
    key: Option<&[u8; 32]>,
    domain: &str,
    index: &SegmentIndexRecord,
) -> Option<Vec<u8>> {
    if index.segments.len() > MAX_SEGMENT_INDEX_ENTRIES {
        return None;
    }
    let count = u32::try_from(index.segments.len()).ok()?;
    let flags = if key.is_some() {
        SEGMENT_FLAG_AEAD
    } else {
        SEGMENT_FLAG_PLAIN
    };
    let mut body = Vec::with_capacity(24 + index.segments.len() * 32 + 16);
    body.extend_from_slice(&SEGMENT_INDEX_MAGIC);
    body.push(flags);
    body.extend_from_slice(&[0u8; 3]);
    body.extend_from_slice(&count.to_le_bytes());
    body.extend_from_slice(&index.next_seq.to_le_bytes());
    for seg in &index.segments {
        body.extend_from_slice(&seg.segment_id.to_le_bytes());
        body.extend_from_slice(&seg.first_seq.to_le_bytes());
        body.extend_from_slice(&seg.record_count.to_le_bytes());
        body.extend_from_slice(&seg.valid_bytes.to_le_bytes());
    }
    let tag = segment_index_tag(key, domain, &body);
    body.extend_from_slice(&tag);
    Some(body)
}

/// Decodes and authenticates an `XCRSIX01` segment index sidecar.
#[must_use]
pub fn decode_segment_index(
    raw: &[u8],
    key: Option<&[u8; 32]>,
    domain: &str,
) -> Option<SegmentIndexRecord> {
    if raw.len() < 24 + 16 || raw[0..8] != SEGMENT_INDEX_MAGIC {
        return None;
    }
    let split = raw.len() - 16;
    let body = &raw[..split];
    let tag = &raw[split..];
    let expected_flags = if key.is_some() {
        SEGMENT_FLAG_AEAD
    } else {
        SEGMENT_FLAG_PLAIN
    };
    if body[8] != expected_flags || body[9..12] != [0, 0, 0] {
        return None;
    }
    let count = u32::from_le_bytes(body[12..16].try_into().ok()?) as usize;
    if count > MAX_SEGMENT_INDEX_ENTRIES {
        return None;
    }
    let expected_len = 24usize.checked_add(count.checked_mul(32)?)?;
    if body.len() != expected_len {
        return None;
    }
    let expected_tag = segment_index_tag(key, domain, body);
    if !ct_eq_slice(tag, &expected_tag) {
        return None;
    }
    let next_seq = u64::from_le_bytes(body[16..24].try_into().ok()?);
    let mut segments = Vec::with_capacity(count);
    let mut pos = 24;
    for _ in 0..count {
        let segment_id = u64::from_le_bytes(body[pos..pos + 8].try_into().ok()?);
        let first_seq = u64::from_le_bytes(body[pos + 8..pos + 16].try_into().ok()?);
        let record_count = u64::from_le_bytes(body[pos + 16..pos + 24].try_into().ok()?);
        let valid_bytes = u64::from_le_bytes(body[pos + 24..pos + 32].try_into().ok()?);
        segments.push(SegmentMetaRecord {
            segment_id,
            first_seq,
            record_count,
            valid_bytes,
        });
        pos += 32;
    }
    Some(SegmentIndexRecord { next_seq, segments })
}

// ============================================================================================== //
// 2d. Stealth Payment Blinding & Encrypted Receipt View-Key Derivations                          //
// ============================================================================================== //

/// Domain tag for deriving per-output stealth payment blinding factors from `memo_key` (`XCR-07`).
pub const WALLET_PAYMENT_BLIND_DOMAIN: &str = "XCR.WALLET.BLIND.V2";
/// Domain tag for deriving per-output encrypted ISO-20022 receipt view keys from `memo_key` (`BI-L02`).
pub const WALLET_RECEIPT_VIEW_KEY_DOMAIN: &str = "XCR.WALLET.VIEW_KEY.V2";

/// Derives the 32-byte confidential commitment blinding factor for stealth payment sequence `seq`
/// from the decoupled KEM `memo_key` (never from `stealth_tweak`).
#[must_use]
pub fn derive_wallet_payment_blinding(memo_key: &[u8; 32], seq: u64) -> [u8; 32] {
    domain_hash(WALLET_PAYMENT_BLIND_DOMAIN, &[memo_key, &seq.to_le_bytes()]).0
}

/// Derives the 32-byte symmetric view key for an encrypted ISO-20022 payment receipt from the
/// decoupled KEM `memo_key` (`BI-L02`).
#[must_use]
pub fn derive_wallet_receipt_view_key(memo_key: &[u8; 32]) -> [u8; 32] {
    domain_hash(WALLET_RECEIPT_VIEW_KEY_DOMAIN, &[memo_key]).0
}

// ============================================================================================== //
// 2e. Stateless Guardian, Wallet PQ KDF, Fiat Escrow & Handle Salt Helpers                       //
// ============================================================================================== //

pub use crate::wallet_derivation::STATELESS_GUARDIAN_KEY_MAGIC;
use crate::zeroize::ZeroizingSeed;

/// Prefix of an off-chain P2P 2-of-3 fiat escrow ticket (`xcrfiat1_<fields>`).
pub const FIAT_ESCROW_TICKET_PREFIX: &str = "xcrfiat1_";
/// Domain tag deriving an offer correlation tag for P2P fiat swap board listings.
pub const FIAT_ESCROW_OFFER_TAG_DOMAIN: &str = "XCR.SWAPS.FIAT_OFFER_TAG.V1";
/// Domain tag deriving the Devnet/Testnet demo P2P fiat community mediator seed (disabled on Mainnet).
pub const DEVNET_FIAT_COMMUNITY_MEDIATOR_DOMAIN: &str = "XCR.P2P_FIAT.COMMUNITY_MEDIATOR.V1";
/// Fixed label input for [`devnet_fiat_community_mediator_seed`].
pub const DEVNET_FIAT_COMMUNITY_MEDIATOR_LABEL: &[u8] = b"xcr-mainnet-2027-bisq-mediator-council";
/// Domain tag deriving 16-byte on-chain `@name.xcr` handle registration salts.
pub const HANDLE_REGISTER_SALT_DOMAIN: &str = "XCR.HANDLE.REGISTER.SALT.V1";

/// Derives the 32-byte secret seed for a stateless NIST Level-5 `SLH-DSA-256s` (`0x07`) vault
/// guardian key (`XCR.GUARDIAN.STATELESS_SLH_DSA_256S.V1`), wiped on drop.
#[must_use]
pub fn derive_stateless_guardian_slh_dsa_256s_seed(
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> ZeroizingSeed {
    crate::wallet_derivation::stateless_guardian_slh_dsa_256s_seed_zeroizing(
        guardian_seed,
        owner,
        generation,
    )
}

/// Derives the 32-byte secret seed for a stateless `HybridMlDsa87` (`0x02`) vault guardian key
/// (`XCR.GUARDIAN.STATELESS_HYBRID87.V1`), wiped on drop.
#[must_use]
pub fn derive_stateless_guardian_hybrid87_seed(
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> ZeroizingSeed {
    crate::wallet_derivation::stateless_guardian_hybrid87_seed_zeroizing(
        guardian_seed,
        owner,
        generation,
    )
}

/// Derives the 32-byte secret seed for a stateless `SLH-DSA-128s` (`0x03`) vault guardian key
/// (`XCR.GUARDIAN.STATELESS_SLH_DSA.V1`), wiped on drop.
#[must_use]
pub fn derive_stateless_guardian_slh_dsa_128s_seed(
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> ZeroizingSeed {
    crate::wallet_derivation::stateless_guardian_slh_dsa_seed_zeroizing(
        guardian_seed,
        owner,
        generation,
    )
}

/// Derives the 32-byte wallet account seed for NIST Level-5 `SLH-DSA-256s` (`0x07`), wiped on drop.
#[must_use]
pub fn derive_wallet_slh_dsa_256s_seed(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    crate::wallet_derivation::slh_dsa_256s_account_secret(wallet_seed)
}

/// Derives the 32-byte wallet account seed for NIST Level-5 `HybridMlDsa87` (`0x02`), wiped on drop.
#[must_use]
pub fn derive_wallet_hybrid87_seed(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    crate::wallet_derivation::hybrid87_account_secret(wallet_seed)
}

/// Derives the 32-byte wallet account seed for `SLH-DSA-128s` (`0x03`), wiped on drop.
#[must_use]
pub fn derive_wallet_slh_dsa_128s_seed(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    crate::wallet_derivation::slh_dsa_account_secret(wallet_seed)
}

/// Derives the 32-byte wallet Year-80/150 V4 stealth seed (`XCR.WALLET.STEALTH_V4_KEY.V1`),
/// wiped on drop.
#[must_use]
pub fn derive_wallet_stealth_v4_seed(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    crate::wallet_derivation::stealth_v4_seed(wallet_seed)
}

/// Derives the deterministic P2P fiat swap offer tag (`XCR.SWAPS.FIAT_OFFER_TAG.V1`).
#[must_use]
pub fn fiat_escrow_offer_tag(seed: &[u8; 32], now_unix: u64, rail: &str) -> Hash32 {
    domain_hash(
        FIAT_ESCROW_OFFER_TAG_DOMAIN,
        &[seed, &now_unix.to_le_bytes(), rail.as_bytes()],
    )
}

/// Derives the 32-byte Devnet/Testnet demo P2P fiat community mediator seed
/// (`XCR.P2P_FIAT.COMMUNITY_MEDIATOR.V1`). Mainnet rejects this demo mediator key unconditionally.
#[must_use]
pub fn devnet_fiat_community_mediator_seed() -> [u8; 32] {
    domain_hash(
        DEVNET_FIAT_COMMUNITY_MEDIATOR_DOMAIN,
        &[DEVNET_FIAT_COMMUNITY_MEDIATOR_LABEL],
    )
    .0
}

/// Deterministically derives a 16-byte `@name.xcr` handle registration salt from 32 bytes of
/// caller entropy under [`HANDLE_REGISTER_SALT_DOMAIN`].
#[must_use]
pub fn derive_handle_register_salt(entropy: &[u8; 32]) -> [u8; 16] {
    let h = domain_hash(HANDLE_REGISTER_SALT_DOMAIN, &[entropy]).0;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&h[..16]);
    salt
}

// ============================================================================================== //
// 2f. Outbound Stealth Announcement Outbox Sidecar (`XCRSOUT1`) & Node Deterministic KDF Helpers //
// ============================================================================================== //

/// Magic header for `<wallet>.stealthoutbox` outbound stealth announcement journals (`XCRSOUT1`),
/// distinct from [`STEALTH_PENDING_MAGIC`] (`XCRSPND1`, inbound unclaimed sequence numbers).
pub const STEALTH_OUTBOX_MAGIC: [u8; 8] = *b"XCRSOUT1";

/// AEAD purpose string binding `<wallet>.stealthoutbox` to [`try_seal_wallet_file`] /
/// [`open_wallet_file`].
pub const STEALTH_OUTBOX_PURPOSE: &str = "XCR.WALLET.STEALTH_OUTBOX.V1";

/// Maximum pending outbound stealth announcement records permitted in one `XCRSOUT1` journal.
pub const MAX_STEALTH_OUTBOX_RECORDS: usize = 1_024;

/// Maximum byte length of `output_bytes` or `encrypted_memo` inside one [`StealthOutboxRecord`].
pub const MAX_STEALTH_OUTBOX_FIELD_BYTES: usize = 8 * 1024;

/// One outbound `AnnounceStealthOutputV3` payload journaled durably BEFORE submitting
/// `SubmitBulletproofFastPay` so a crash or transient RPC drop never strands stealth funds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthOutboxRecord {
    pub tx_id: Hash32,
    pub one_time_address: Address,
    pub output_bytes: Vec<u8>,
    pub encrypted_memo: Vec<u8>,
}

/// Encodes `entries` into canonical `XCRSOUT1` plaintext framing:
/// `XCRSOUT1 (8) || count (u32 LE) || [tx_id (32) || one_time_address (32) ||
///  out_len (u32 LE) || output_bytes || memo_len (u32 LE) || encrypted_memo]*`.
///
/// Fails closed if `entries.len() > MAX_STEALTH_OUTBOX_RECORDS`, any `output_bytes` is empty or
/// exceeds `MAX_STEALTH_OUTBOX_FIELD_BYTES`, or any `encrypted_memo` exceeds
/// `MAX_STEALTH_OUTBOX_FIELD_BYTES`.
pub fn encode_stealth_outbox_records(
    entries: &[StealthOutboxRecord],
) -> Result<Vec<u8>, &'static str> {
    if entries.len() > MAX_STEALTH_OUTBOX_RECORDS {
        return Err("stealth outbox record count exceeds maximum");
    }
    let mut total_bytes = 12usize;
    for entry in entries {
        if entry.output_bytes.is_empty()
            || entry.output_bytes.len() > MAX_STEALTH_OUTBOX_FIELD_BYTES
        {
            return Err("stealth outbox output_bytes length out of range");
        }
        if entry.encrypted_memo.len() > MAX_STEALTH_OUTBOX_FIELD_BYTES {
            return Err("stealth outbox encrypted_memo length exceeds maximum");
        }
        let rec_bytes = 32usize
            .checked_add(32)
            .and_then(|v| v.checked_add(4))
            .and_then(|v| v.checked_add(entry.output_bytes.len()))
            .and_then(|v| v.checked_add(4))
            .and_then(|v| v.checked_add(entry.encrypted_memo.len()))
            .ok_or("stealth outbox encoded length overflow")?;
        total_bytes = total_bytes
            .checked_add(rec_bytes)
            .ok_or("stealth outbox encoded length overflow")?;
    }
    let count = u32::try_from(entries.len()).map_err(|_| "stealth outbox count overflow")?;
    let mut out = Vec::with_capacity(total_bytes);
    out.extend_from_slice(&STEALTH_OUTBOX_MAGIC);
    out.extend_from_slice(&count.to_le_bytes());
    for entry in entries {
        let out_len =
            u32::try_from(entry.output_bytes.len()).map_err(|_| "output_bytes length overflow")?;
        let memo_len = u32::try_from(entry.encrypted_memo.len())
            .map_err(|_| "encrypted_memo length overflow")?;
        out.extend_from_slice(entry.tx_id.as_bytes());
        out.extend_from_slice(entry.one_time_address.as_bytes());
        out.extend_from_slice(&out_len.to_le_bytes());
        out.extend_from_slice(&entry.output_bytes);
        out.extend_from_slice(&memo_len.to_le_bytes());
        out.extend_from_slice(&entry.encrypted_memo);
    }
    Ok(out)
}

/// Decodes canonical `XCRSOUT1` plaintext framing, enforcing strict length/count bounds and
/// rejecting truncated inputs, wrong magic headers, empty `output_bytes`, or trailing bytes.
pub fn decode_stealth_outbox_records(raw: &[u8]) -> Result<Vec<StealthOutboxRecord>, &'static str> {
    if raw.len() < 12 || raw[..8] != STEALTH_OUTBOX_MAGIC {
        return Err("invalid XCRSOUT1 stealth outbox header");
    }
    let count = u32::from_le_bytes(
        raw[8..12]
            .try_into()
            .map_err(|_| "truncated stealth outbox count")?,
    ) as usize;
    if count > MAX_STEALTH_OUTBOX_RECORDS {
        return Err("stealth outbox record count exceeds maximum");
    }
    // Minimum encoded size per record: tx_id(32) + addr(32) + out_len(4) + out(>=1) + memo_len(4).
    const MIN_RECORD_BYTES: usize = 32 + 32 + 4 + 1 + 4;
    if count > (raw.len() - 12) / MIN_RECORD_BYTES {
        return Err("truncated stealth outbox records");
    }
    let mut pos = 12usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tx_id_bytes: [u8; 32] = raw
            .get(pos..pos + 32)
            .ok_or("truncated stealth outbox tx_id")?
            .try_into()
            .map_err(|_| "truncated stealth outbox tx_id")?;
        pos += 32;
        let addr_bytes: [u8; 32] = raw
            .get(pos..pos + 32)
            .ok_or("truncated stealth outbox one_time_address")?
            .try_into()
            .map_err(|_| "truncated stealth outbox one_time_address")?;
        pos += 32;
        let out_len = u32::from_le_bytes(
            raw.get(pos..pos + 4)
                .ok_or("truncated stealth outbox output_bytes length")?
                .try_into()
                .map_err(|_| "truncated stealth outbox output_bytes length")?,
        ) as usize;
        pos += 4;
        if out_len == 0 || out_len > MAX_STEALTH_OUTBOX_FIELD_BYTES {
            return Err("stealth outbox output_bytes length out of range");
        }
        let end_out = pos
            .checked_add(out_len)
            .ok_or("stealth outbox offset overflow")?;
        let output_bytes = raw
            .get(pos..end_out)
            .ok_or("truncated stealth outbox output_bytes")?
            .to_vec();
        pos = end_out;
        let memo_len = u32::from_le_bytes(
            raw.get(pos..pos + 4)
                .ok_or("truncated stealth outbox encrypted_memo length")?
                .try_into()
                .map_err(|_| "truncated stealth outbox encrypted_memo length")?,
        ) as usize;
        pos += 4;
        if memo_len > MAX_STEALTH_OUTBOX_FIELD_BYTES {
            return Err("stealth outbox encrypted_memo length exceeds maximum");
        }
        let end_memo = pos
            .checked_add(memo_len)
            .ok_or("stealth outbox offset overflow")?;
        let encrypted_memo = raw
            .get(pos..end_memo)
            .ok_or("truncated stealth outbox encrypted_memo")?
            .to_vec();
        pos = end_memo;
        out.push(StealthOutboxRecord {
            tx_id: Hash32::from_bytes(tx_id_bytes),
            one_time_address: Address::from_bytes(addr_bytes),
            output_bytes,
            encrypted_memo,
        });
    }
    if pos != raw.len() {
        return Err("trailing bytes in XCRSOUT1 stealth outbox");
    }
    Ok(out)
}

/// Domain tag deriving a node's deterministic RPO-checkpoint XMSS signing seed.
pub const NODE_RPO_CHECKPOINT_XMSS_DOMAIN: &str = "XCR.NODE.RPO_CHECKPOINT_XMSS.V1";

/// Domain tag deriving a deterministic proof-generation seed for an RPO checkpoint transition.
pub const NODE_RPO_CHECKPOINT_PROOF_DOMAIN: &str = "XCR.NODE.RPO_CHECKPOINT_PROOF.V1";

/// Domain tag deriving a node's deterministic OMR digest compression seed.
pub const NODE_OMR_DIGEST_SEED_DOMAIN: &str = "XCR.NODE.OMR_DIGEST_SEED.V1";

/// Deterministically derives a node's 32-byte RPO-checkpoint XMSS key seed from `node_seed`
/// under [`NODE_RPO_CHECKPOINT_XMSS_DOMAIN`].
#[must_use]
pub fn derive_node_rpo_checkpoint_xmss_seed(node_seed: &[u8; 32]) -> [u8; 32] {
    domain_hash(NODE_RPO_CHECKPOINT_XMSS_DOMAIN, &[node_seed]).0
}

/// Deterministically derives a 32-byte RPO-checkpoint proof seed binding `(rpo_seed, prev_epoch,
/// next_epoch, next_state_root)` under [`NODE_RPO_CHECKPOINT_PROOF_DOMAIN`].
#[must_use]
pub fn derive_node_rpo_checkpoint_proof_seed(
    rpo_seed: &[u8; 32],
    prev_epoch: u64,
    next_epoch: u64,
    next_state_root: &Hash32,
) -> [u8; 32] {
    domain_hash(
        NODE_RPO_CHECKPOINT_PROOF_DOMAIN,
        &[
            rpo_seed,
            &prev_epoch.to_le_bytes(),
            &next_epoch.to_le_bytes(),
            next_state_root.as_bytes(),
        ],
    )
    .0
}

/// Deterministically derives a 32-byte OMR digest seed binding `(node_seed, epoch, count,
/// hint_tag)` under [`NODE_OMR_DIGEST_SEED_DOMAIN`].
#[must_use]
pub fn derive_node_omr_digest_seed(
    node_seed: &[u8; 32],
    epoch: u64,
    count: u64,
    hint_tag: &[u8; 32],
) -> [u8; 32] {
    domain_hash(
        NODE_OMR_DIGEST_SEED_DOMAIN,
        &[
            node_seed,
            &epoch.to_le_bytes(),
            &count.to_le_bytes(),
            hint_tag,
        ],
    )
    .0
}

// ============================================================================================== //
// 3. Canonical Off-Chain Custody / Interop URI Prefixes & Protocol Domain Constants              //
// ============================================================================================== //

/// Canonical URI prefix for encrypted payment receipts (`xcrreceipt1_`).
pub const PAYMENT_RECEIPT_PREFIX: &str = "xcrreceipt1_";
/// Canonical URI prefix for group-tab invitations (`xcrgroup1_`).
pub const GROUP_INVITE_PREFIX: &str = "xcrgroup1_";
/// Canonical URI prefix for signed group-tab expenses (`xcrgroupiou1_`).
pub const GROUP_EXPENSE_PREFIX: &str = "xcrgroupiou1_";
/// Canonical URI prefix for group-tab countersignatures (`xcrgroupsig1_`).
pub const GROUP_SIGNATURE_PREFIX: &str = "xcrgroupsig1_";
/// Canonical URI prefix for merchant covered-fee checkout requests (`xcrfeecover1_`).
pub const FEE_COVER_REQUEST_PREFIX: &str = "xcrfeecover1_";
/// Canonical URI prefix for hybrid multisig policies (`xcrmsig1_`).
pub const MULTISIG_POLICY_PREFIX: &str = "xcrmsig1_";
/// Canonical URI prefix for V1 pre-signed offline transactions (`xcrpresigned1_`).
pub const PRESIGNED_TX_V1_PREFIX: &str = "xcrpresigned1_";
/// Canonical URI prefix for V2 pre-signed offline lane transactions (`xcrpresigned2_`).
pub const PRESIGNED_TX_V2_PREFIX: &str = "xcrpresigned2_";
/// Canonical URI prefix for copilot undo authorization codes (`xcrundo1_`).
pub const COPILOT_UNDO_PREFIX: &str = "xcrundo1_";

/// Domain tag for payment-receipt ephemeral stealth derivation.
pub const RECEIPT_EPHEMERAL_DOMAIN: &str = "XCR.RECEIPT.EPHEMERAL.V1";
/// Domain tag for payment-receipt AEAD key derivation.
pub const RECEIPT_KEY_DOMAIN: &str = "XCR.RECEIPT.KEY.V1";
/// Domain tag for payment-receipt AEAD nonce derivation.
pub const RECEIPT_NONCE_DOMAIN: &str = "XCR.RECEIPT.NONCE.V1";

/// Domain tag for empty disk-state range Merkle proofs.
pub const DISK_STATE_RANGE_EMPTY_DOMAIN: &str = "XCR.DISK_STATE.RANGE_EMPTY.V1";
/// Domain tag for disk-state range Merkle leaf hashes.
pub const DISK_STATE_RANGE_LEAF_DOMAIN: &str = "XCR.DISK_STATE.RANGE_LEAF.V1";
/// Domain tag for disk-state range Merkle interior nodes.
pub const DISK_STATE_RANGE_NODE_DOMAIN: &str = "XCR.DISK_STATE.RANGE_NODE.V1";
/// Domain tag for page-0 snapshot sync match commitments.
pub const SYNC_PAGE0_MATCH_DOMAIN: &str = "XCR.SYNC.PAGE0_MATCH.V1";

/// Domain tag binding a PoNC share release digest.
pub const PONC_RELEASE_DIGEST_DOMAIN: &str = "XCR.PONC.RELEASE_DIGEST.V1";
/// Domain tag binding a ZK-Fold batch STARK proof to a worker identity.
pub const ZKFOLD_WORKER_DOMAIN: &str = "XCR.ZKFOLD.WORKER.V1";
/// Domain tag for ledger state root commitment of live PQ pool roots.
pub const STATE_PQ_POOL_LIVE_ROOT_DOMAIN: &str = "XCR.STATE.PQ_POOL_LIVE_ROOT.V1";
/// Domain tag for ledger state root commitment of frozen PQ pool era roots.
pub const STATE_PQ_POOL_FROZEN_ERA_ROOT_DOMAIN: &str = "XCR.STATE.PQ_POOL_FROZEN_ERA_ROOT.V1";
/// Domain tag for ledger state root commitment of the PQ pool clean-set frontier.
pub const STATE_PQ_POOL_CLEAN_FRONTIER_DOMAIN: &str = "XCR.STATE.PQ_POOL_CLEAN_FRONTIER.V1";
/// Domain tag for node reward policy envelopes.
pub const NODE_REWARD_POLICY_DOMAIN: &str = "XCR.NODE.REWARD_POLICY.V1";
/// Domain tag for deterministic DEX batch auction clearing commitments.
pub const DEX_BATCH_AUCTION_CLEAR_DOMAIN: &str = "XCR.DEX.BATCH_AUCTION_CLEAR.V1";
/// Domain tag for shielded-pool era-migration revival transaction digests.
pub const POOL_ERA_REVIVAL_TX_DOMAIN: &str = "XCR.POOL.ERA_REVIVAL_TX.V1";
/// Domain tag for shielded-pool emergency exit transaction digests.
pub const POOL_EMERGENCY_EXIT_TX_DOMAIN: &str = "XCR.POOL.EMERGENCY_EXIT_TX.V1";
