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

//! Pure, zero-I/O, `#![no_std]` custody, wallet-sidecar, and off-chain interop codecs consolidated
//! into `xcr-crypto` so `xcr-core` and `xcr-console` remain thin I/O wrappers over one canonical
//! cryptographic specification.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]` & `[INTEROP-FROZEN]`: Changing AEAD key/AAD domains, magic headers,
//!   Argon2id parameters, or binary record layouts breaks off-chain wallet storage or wallet-to-wallet
//!   interoperability (no L1 consensus fork).
//!
//! Covers:
//! 1. Generic wallet-private ChaCha20-Poly1305 file envelopes (`XCR.WALLET_FILE.KEY.V1`).
//! 2. Sealed wallet sidecar envelopes & segmented store codecs ([`sidecars`]): `XCRRPIN1`
//!    (rootpin), `XCRHIST2` (+ read-only `XCRHIST1`), `XCRSUBS2` (+ read-only `XCRSUBS1`),
//!    `XCRCOPL2` (+ read-only `XCRCOPL1` + undo token), `XCRGTAB1` (group tabs), `XCRSCUR1`
//!    (stealth cursor), `XCRSC02\0` (PQ scan cache v2 header), `XCRHBS01` (pre-signed heartbeat
//!    schedule), `stealth_outputs_v2` (`1,153 B` binary record framing), `XCRABND1` (rotated
//!    account binding), `XCRSPND1` (pending unclaimed stealth announcements), and `XCRSEG01` /
//!    `XCRSIX01` (rolling segmented store headers, frames, and index records).
//! 3. Cash links (`xcrcash1_`, Argon2id `XCR.CASH_LINK.*`) and estate seal (`xcrestate1_`,
//!    ChaCha20-Poly1305 AEAD + `XCR.ESTATE.SEAL.*`).
//! 4. Family accounts (`xcrfamilyjoin1_`, `xcrfamilyask1_`), Silent SOS (`xcrsos1_`), and
//!    self-contained address ownership proofs (`xcrown1_`, `XCR.ADDRESS_OWNERSHIP.V2`).
//! 5. Mutually-authenticated post-quantum device pairing (`xcrpair2:` / `xcrpaired2:`, fixing
//!    `C-29a` with sender PQ signature + PAKE/KEM confirmation SAS + scoped device-grant payload).

#![forbid(unsafe_code)]

use alloc::vec::Vec;

use crate::constant_time::ct_eq_slice;
use crate::hash_sig_reserve::SLH_DSA_256S_SIG_WITH_PK_BYTES;
use crate::os_random::os_random_fill;
use crate::signing_keys::{Keypair, PublicKey, Signature, SignatureScheme};
use crate::slh_dsa::{SLH_DSA_256S_PK_BYTES, SlhDsa256sPublicKey};

mod cash_and_estate;
mod pairing;
pub mod sidecars;
mod social_recovery;

pub use cash_and_estate::*;
pub use pairing::*;
pub use sidecars::*;
pub use social_recovery::*;

#[inline]
fn is_zero_nonce(nonce: &[u8; 12]) -> bool {
    ct_eq_slice(nonce, &[0u8; 12])
}

#[inline]
fn is_zero_nonce_24(nonce: &[u8; 24]) -> bool {
    ct_eq_slice(nonce, &[0u8; 24])
}

fn extract_self_contained_pubkey(sig: &Signature) -> Option<PublicKey> {
    match sig {
        Signature::Hybrid {
            key_bundle: Some(bundle),
            ..
        } => Some(PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: bundle.commitment(),
        }),
        Signature::Hybrid87 {
            key_bundle: Some(bundle),
            ..
        } => Some(PublicKey {
            scheme: SignatureScheme::HybridMlDsa87,
            merkle_root: bundle.commitment(),
        }),
        Signature::SlhDsa(body) if body.len() == SLH_DSA_256S_SIG_WITH_PK_BYTES => {
            let pk_bytes: [u8; SLH_DSA_256S_PK_BYTES] =
                body[..SLH_DSA_256S_PK_BYTES].try_into().ok()?;
            let pk = SlhDsa256sPublicKey::from_bytes(pk_bytes);
            Some(PublicKey::from_slh_dsa_256s(&pk))
        }
        Signature::Hybrid {
            key_bundle: None, ..
        }
        | Signature::Hybrid87 {
            key_bundle: None, ..
        }
        | Signature::SlhDsa(_)
        | Signature::FastSchnorr { .. }
        | Signature::PqWots { .. }
        | Signature::Multisig { .. } => None,
    }
}

/// Seals a generic wallet-private file under `XCRWFL02` XChaCha20-Poly1305 using a fresh 24-byte
/// OS CSPRNG nonce.
pub fn seal_wallet_file_v2(seed: &[u8; 32], purpose: &str, plain: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 24];
    loop {
        os_random_fill(&mut nonce);
        if let Some(out) = try_seal_wallet_file_v2(seed, purpose, plain, nonce) {
            return out;
        }
    }
}

/// Seals a `<wallet>.rootpin` payload under `XCRRPIN2` XChaCha20-Poly1305 using a fresh 24-byte
/// OS CSPRNG nonce.
pub fn seal_root_pin_envelope_v2(master_seed: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 24];
    loop {
        os_random_fill(&mut nonce);
        if let Some(out) = try_seal_root_pin_envelope_v2(master_seed, plaintext, nonce) {
            return out;
        }
    }
}

/// Seals a wallet activity log payload under `XCRHIST3` XChaCha20-Poly1305 using a fresh 24-byte
/// OS CSPRNG nonce.
pub fn seal_history_v3(master_seed: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 24];
    loop {
        os_random_fill(&mut nonce);
        if let Some(out) = try_seal_history_v3(master_seed, plaintext, nonce) {
            return out;
        }
    }
}

/// Seals a recurring-subscriptions store under `XCRSUBS3` XChaCha20-Poly1305 using a fresh
/// 24-byte OS CSPRNG nonce.
pub fn seal_subscriptions_v3(master_seed: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 24];
    loop {
        os_random_fill(&mut nonce);
        if let Some(out) = try_seal_subscriptions_v3(master_seed, plaintext, nonce) {
            return out;
        }
    }
}

/// Seals a recipient-shield / copilot book under `XCRCOPL3` XChaCha20-Poly1305 using a fresh
/// 24-byte OS CSPRNG nonce.
pub fn seal_copilot_book_v3(master_seed: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 24];
    loop {
        os_random_fill(&mut nonce);
        if let Some(out) = try_seal_copilot_book_v3(master_seed, plaintext, nonce) {
            return out;
        }
    }
}

/// Seals a recurring-subscriptions store under `XCRSUBS2` using fresh OS CSPRNG nonce bytes (`H-11`).
pub fn seal_subscriptions_v2(master_seed: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    loop {
        os_random_fill(&mut nonce);
        if let Some(out) = try_seal_subscriptions_v2(master_seed, plaintext, nonce) {
            return out;
        }
    }
}

/// Seals a recipient-shield / copilot book under `XCRCOPL2` using fresh OS CSPRNG nonce bytes.
pub fn seal_copilot_book_v2(master_seed: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    loop {
        os_random_fill(&mut nonce);
        if let Some(out) = try_seal_copilot_book_v2(master_seed, plaintext, nonce) {
            return out;
        }
    }
}

/// Draws fresh OS CSPRNG entropy and derives a 16-byte `@name.xcr` handle registration salt
/// under [`HANDLE_REGISTER_SALT_DOMAIN`].
#[must_use]
pub fn random_handle_register_salt() -> [u8; 16] {
    let mut entropy = [0u8; 32];
    os_random_fill(&mut entropy);
    let salt = derive_handle_register_salt(&entropy);
    crate::zeroize::zeroize_bytes(&mut entropy);
    salt
}

/// Approves a V2 `xcrpair2:...` request on the existing logged-in device (`C-29a`):
///
/// 1. Validates the `ML-KEM-768` encapsulation key and verifies `expected_request_words` in
///    constant time against `XCR.PAIRING.WORDS.V2` (blocks active MITM key substitution).
/// 2. Encapsulates a fresh `ML-KEM-768` shared secret and derives a mutual 6-word PAKE/KEM
///    confirmation SAS (`XCR.PAIRING.CONFIRM_SAS.V2`).
/// 3. Signs the pairing transcript + confirmation SAS with `sender_keypair` (`Hybrid65`,
///    `Hybrid87`, or `SLH-DSA-256s`), authenticating the approving device to the new device.
/// 4. AEAD-seals `payload` ([`PairingPayload::ScopedDeviceGrant`] recommended, or explicit
///    [`PairingPayload::FullMasterSeed`]) + optional `handle_hint` + `sender_sig`, returning
///    `xcrpaired2:<hex>` and the mutual confirmation SAS words to display on screen.
pub fn approve_device_pairing_v2(
    request_uri: &str,
    expected_request_words: &[u16; PAIRING_WORD_COUNT],
    sender_keypair: &mut Keypair,
    payload: &PairingPayload,
    handle_hint: Option<&str>,
) -> Result<ApprovedPairingBundleV2, DevicePairingError> {
    let mut nonce = [0u8; 12];
    loop {
        os_random_fill(&mut nonce);
        if !is_zero_nonce(&nonce) {
            break;
        }
    }
    approve_device_pairing_v2_with_nonce(
        request_uri,
        expected_request_words,
        sender_keypair,
        payload,
        handle_hint,
        nonce,
    )
}

// ============================================================================================== //
// Tests                                                                                          //
// ============================================================================================== //

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TEST_CHAIN;
    use crate::domain_hash::domain_hash;
    use crate::stealth::{STEALTH_KEM_CT_BYTES, StealthKeypair};
    use crate::zeroize::ZeroizingSeed;
    use alloc::{format, vec};
    use xcr_codec::hex::hex_encode;
    use xcr_primitives::{Address, Amount, EpochId, Hash32};

    #[test]
    fn sidecar_aead_envelopes_h11_subscriptions_v2_and_legacy_v1_migration() {
        let seed = [0x42u8; 32];
        let other = [0x43u8; 32];
        let pt = b"recurring-mandate-payload-12345";

        // 1. `H-11`: `XCRSUBS2` uses ChaCha20-Poly1305 AEAD, rejects zero nonce, rejects tampering.
        assert!(try_seal_subscriptions_v2(&seed, pt, [0u8; 12]).is_none());
        let s1 = seal_subscriptions_v2(&seed, pt);
        let s2 = seal_subscriptions_v2(&seed, pt);
        assert_eq!(&s1[..8], &SUBS_MAGIC_V2);
        assert_ne!(
            s1, s2,
            "distinct random CSPRNG nonces must randomize ciphertexts"
        );
        assert_eq!(
            open_subscriptions_envelope(&seed, &s1).as_deref(),
            Some(&pt[..])
        );
        assert!(open_subscriptions_envelope(&other, &s1).is_none());
        let mut tampered = s1.clone();
        tampered[20] ^= 0x01;
        assert!(open_subscriptions_envelope(&seed, &tampered).is_none());

        // 2. Read-only migration of legacy `XCRSUBS1` format still decodes cleanly.
        let nb = 1_700_000_000u64.to_le_bytes();
        let legacy_key = domain_hash(SUBS_KEY_DOMAIN_V1, &[&seed]).0;
        let mut legacy_ct = vec![0u8; pt.len()];
        for (blk_idx, chunk) in pt.chunks(32).enumerate() {
            let blk = (blk_idx as u64).to_le_bytes();
            let ks = domain_hash(SUBS_KS_DOMAIN_V1, &[&legacy_key, &nb, &blk]).0;
            for (i, &b) in chunk.iter().enumerate() {
                legacy_ct[blk_idx * 32 + i] = b ^ ks[i];
            }
        }
        let legacy_mac = domain_hash(
            SUBS_MAC_DOMAIN_V1,
            &[&legacy_key, &SUBS_MAGIC_V1, &nb, &legacy_ct],
        )
        .0;
        let mut legacy_blob = Vec::new();
        legacy_blob.extend_from_slice(&SUBS_MAGIC_V1);
        legacy_blob.extend_from_slice(&nb);
        legacy_blob.extend_from_slice(&legacy_ct);
        legacy_blob.extend_from_slice(&legacy_mac[..16]);
        assert_eq!(
            open_subscriptions_envelope(&seed, &legacy_blob).as_deref(),
            Some(&pt[..])
        );

        // 3. Rootpin (`XCRRPIN1`), History (`XCRHIST2`), Copilot (`XCRCOPL2`), WalletFile.
        let rpin = try_seal_root_pin_envelope(&seed, b"pin-body", [0x11; 12]).unwrap();
        assert_eq!(&rpin[..8], &ROOT_PIN_MAGIC);
        assert_eq!(
            open_root_pin_envelope(&seed, &rpin).as_deref(),
            Some(&b"pin-body"[..])
        );
        assert!(try_seal_root_pin_envelope(&seed, b"pin-body", [0u8; 12]).is_none());

        let hist = try_seal_history_v2(&seed, b"hist-body", [0x22; 12]).unwrap();
        assert_eq!(
            open_history_envelope(&seed, &hist).as_deref(),
            Some(&b"hist-body"[..])
        );

        let cop = seal_copilot_book_v2(&seed, b"copilot-body");
        assert_eq!(&cop[..8], &COPILOT_BOOK_MAGIC_V2);
        assert_eq!(
            open_copilot_book_envelope(&seed, &cop).as_deref(),
            Some(&b"copilot-body"[..])
        );
        assert_ne!(
            derive_copilot_undo_token(&seed, &Hash32::from_bytes([1; 32])),
            derive_copilot_undo_token(&other, &Hash32::from_bytes([1; 32]))
        );

        let wf = try_seal_wallet_file(&seed, "xcr.receipts.v1", b"receipt", [0x33; 12]).unwrap();
        assert_eq!(
            open_wallet_file(&seed, "xcr.receipts.v1", &wf).as_deref(),
            Some(&b"receipt"[..])
        );
        assert!(open_wallet_file(&seed, "xcr.other.v1", &wf).is_none());

        // 4. Nonce-misuse-resistant XChaCha20-Poly1305 24-byte-nonce V2/V3 envelopes open
        //    seamlessly through the same backward-compatible `open_*` decoders and reject zero nonces.
        assert!(try_seal_wallet_file_v2(&seed, "xcr.receipts.v1", b"r2", [0u8; 24]).is_none());
        let wf2 = seal_wallet_file_v2(&seed, "xcr.receipts.v1", b"receipt-v2");
        assert_eq!(&wf2[..8], &WALLET_FILE_MAGIC_V2);
        assert_eq!(
            open_wallet_file(&seed, "xcr.receipts.v1", &wf2).as_deref(),
            Some(&b"receipt-v2"[..])
        );
        assert!(open_wallet_file(&seed, "xcr.other.v1", &wf2).is_none());

        assert!(try_seal_root_pin_envelope_v2(&seed, b"pin-v2", [0u8; 24]).is_none());
        let rpin2 = seal_root_pin_envelope_v2(&seed, b"pin-v2");
        assert_eq!(&rpin2[..8], &ROOT_PIN_MAGIC_V2);
        assert_eq!(
            open_root_pin_envelope(&seed, &rpin2).as_deref(),
            Some(&b"pin-v2"[..])
        );

        assert!(try_seal_history_v3(&seed, b"hist-v3", [0u8; 24]).is_none());
        let hist3 = seal_history_v3(&seed, b"hist-v3");
        assert_eq!(&hist3[..8], &HISTORY_MAGIC_V3);
        assert_eq!(
            open_history_envelope(&seed, &hist3).as_deref(),
            Some(&b"hist-v3"[..])
        );

        assert!(try_seal_subscriptions_v3(&seed, pt, [0u8; 24]).is_none());
        let s3 = seal_subscriptions_v3(&seed, pt);
        assert_eq!(&s3[..8], &SUBS_MAGIC_V3);
        assert_eq!(
            open_subscriptions_envelope(&seed, &s3).as_deref(),
            Some(&pt[..])
        );

        assert!(try_seal_copilot_book_v3(&seed, b"cop-v3", [0u8; 24]).is_none());
        let cop3 = seal_copilot_book_v3(&seed, b"cop-v3");
        assert_eq!(&cop3[..8], &COPILOT_BOOK_MAGIC_V3);
        assert_eq!(
            open_copilot_book_envelope(&seed, &cop3).as_deref(),
            Some(&b"cop-v3"[..])
        );
    }

    #[test]
    fn binary_sidecars_cursor_pq_cache_heartbeats_and_stealth_records_roundtrip() {
        let addr = Address::from_bytes([0x55; 32]);
        let cursor = encode_stealth_cursor(&addr, 98_765);
        assert_eq!(decode_stealth_cursor(&cursor, &addr), Some(98_765));
        assert_eq!(
            decode_stealth_cursor(&cursor, &Address::from_bytes([0x56; 32])),
            None
        );

        let prefix = encode_pq_scan_cache_v2_prefix(42, Some([0x77; 32]));
        let decoded = decode_pq_scan_cache_v2_prefix(&prefix).unwrap();
        assert_eq!(
            decoded,
            PqScanCacheV2Prefix {
                scanned_notes: 42,
                last_root: Some([0x77; 32]),
                remaining_body: &[],
            }
        );

        let rec = PresignedHeartbeatRecord {
            owner: addr,
            owner_pubkey: PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32::from_bytes([0x88; 32]),
            },
            target_epoch: EpochId(12),
            salt: [0x99; 16],
            tx_id: Hash32::from_bytes([0xaa; 32]),
            sig: vec![0xbb; 65],
        };
        let bin = encode_presigned_heartbeat_schedule(core::slice::from_ref(&rec));
        assert_eq!(
            decode_presigned_heartbeat_schedule(&bin).unwrap(),
            vec![rec.clone()]
        );
        let hex_armored = hex_encode(&bin);
        assert_eq!(
            decode_presigned_heartbeat_schedule(hex_armored.as_bytes()).unwrap(),
            vec![rec]
        );

        // `stealth_outputs_v2` 1,153 B record framing rejects low-order X25519 ephemeral key.
        let mut eph = [0u8; 32];
        eph[0] = 9; // canonical Curve25519 basepoint
        let ct = vec![0x11u8; STEALTH_KEM_CT_BYTES];
        let mut buf = Vec::new();
        assert!(encode_stealth_output_v2_record_into(
            &addr, &eph, 7, &ct, &mut buf
        ));
        assert_eq!(buf.len(), STEALTH_OUTPUT_V2_RECORD_BYTES);
        assert_eq!(
            decode_stealth_output_v2_record(&buf),
            Some((addr, eph, 7, ct.clone()))
        );
        let mut bad_buf = Vec::new();
        assert!(!encode_stealth_output_v2_record_into(
            &addr,
            &[0u8; 32],
            7,
            &ct,
            &mut bad_buf
        ));
    }

    #[test]
    fn account_binding_stealth_pending_and_segmented_store_sidecars_roundtrip() {
        // 1. `XCRABND1` account binding sidecar
        let addr = Address::from_bytes([0x41; 32]);
        let binding = AccountBindingRecord {
            account_address: addr,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 7,
        };
        let encoded = encode_account_binding(&binding).unwrap();
        assert_eq!(&encoded[..8], b"XCRABND1");
        assert_eq!(encoded.len(), ACCOUNT_BINDING_BYTES);
        assert_eq!(decode_account_binding(&encoded), Some(binding));
        assert!(
            encode_account_binding(&AccountBindingRecord {
                account_address: addr,
                active_scheme: SignatureScheme::Ed25519,
                generation: 1,
            })
            .is_none()
        );
        let mut bad_scheme = encoded;
        bad_scheme[40] = SignatureScheme::Ed25519 as u8;
        assert!(decode_account_binding(&bad_scheme).is_none());

        // 2. `XCRSPND1` pending unclaimed stealth sequence list
        let seqs = [3u64, 19, 1024, u64::MAX];
        let spnd = encode_stealth_pending_seqs(&addr, &seqs);
        assert_eq!(&spnd[..8], b"XCRSPND1");
        assert_eq!(
            decode_stealth_pending_seqs(&spnd, &addr),
            Some(seqs.to_vec())
        );
        assert!(decode_stealth_pending_seqs(&spnd, &Address::from_bytes([0x42; 32])).is_none());
        assert!(decode_stealth_pending_seqs(&spnd[..spnd.len() - 1], &addr).is_none());

        // 3. `XCRSEG01` / `XCRSIX01` segmented store header, AEAD & plain frames, and index
        let key = [0x9au8; 32];
        let domain = DEFAULT_SEGMENTED_STORE_DOMAIN;
        let hdr_aead = encode_segment_header(Some(&key), domain, 4, 100);
        assert_eq!(&hdr_aead[..8], b"XCRSEG01");
        assert_eq!(
            decode_segment_header(&hdr_aead, 4, Some(&key), domain),
            Some(SegmentHeaderRecord {
                segment_id: 4,
                first_seq: 100,
                flags: SEGMENT_FLAG_AEAD,
            })
        );
        assert!(decode_segment_header(&hdr_aead, 5, Some(&key), domain).is_none());
        assert!(decode_segment_header(&hdr_aead, 4, Some(&[0x9bu8; 32]), domain).is_none());
        assert!(decode_segment_header(&hdr_aead, 4, None, domain).is_none());

        // AEAD frame rejects zero nonce on both encode and decode
        assert!(
            try_encode_segment_frame(Some(&key), domain, 4, 100, b"secret-rec", Some([0u8; 12]))
                .is_none()
        );
        let frame_aead = try_encode_segment_frame(
            Some(&key),
            domain,
            4,
            100,
            b"secret-rec",
            Some([0x12u8; 12]),
        )
        .unwrap();
        assert_eq!(
            decode_segment_frame(&frame_aead, Some(&key), domain, 4, 4096),
            Some(SegmentFrameRecord {
                seq: 100,
                segment_id: 4,
                payload: b"secret-rec".to_vec(),
            })
        );
        assert!(decode_segment_frame(&frame_aead, Some(&key), domain, 5, 4096).is_none());

        // V2 XChaCha20-Poly1305 record frame rejects zero nonce and round-trips cleanly.
        assert!(
            try_encode_segment_frame_v2(Some(&key), domain, 4, 100, b"secret-v2", Some([0u8; 24]))
                .is_none()
        );
        let nonce_v2 = derive_segment_record_nonce_v2(&key, domain, 4, 100, &[0x5au8; 32]);
        let frame_v2 =
            try_encode_segment_frame_v2(Some(&key), domain, 4, 100, b"secret-v2", Some(nonce_v2))
                .unwrap();
        assert_eq!(frame_v2[12], RECORD_FRAME_V2);
        assert_eq!(
            decode_segment_frame(&frame_v2, Some(&key), domain, 4, 4096),
            Some(SegmentFrameRecord {
                seq: 100,
                segment_id: 4,
                payload: b"secret-v2".to_vec(),
            })
        );
        assert!(decode_segment_frame(&frame_v2, Some(&key), domain, 5, 4096).is_none());
        assert!(decode_segment_frame(&frame_v2, None, domain, 4, 4096).is_none());

        let frame_plain =
            try_encode_segment_frame(None, domain, 4, 101, b"plain-rec", None).unwrap();
        assert_eq!(
            decode_segment_frame(&frame_plain, None, domain, 4, 4096),
            Some(SegmentFrameRecord {
                seq: 101,
                segment_id: 4,
                payload: b"plain-rec".to_vec(),
            })
        );

        let idx = SegmentIndexRecord {
            next_seq: 102,
            segments: vec![SegmentMetaRecord {
                segment_id: 4,
                first_seq: 100,
                record_count: 2,
                valid_bytes: 512,
            }],
        };
        let enc_idx = encode_segment_index(Some(&key), domain, &idx).unwrap();
        assert_eq!(&enc_idx[..8], b"XCRSIX01");
        assert_eq!(
            decode_segment_index(&enc_idx, Some(&key), domain),
            Some(idx)
        );
        let mut tampered_idx = enc_idx.clone();
        tampered_idx[20] ^= 0x01;
        assert!(decode_segment_index(&tampered_idx, Some(&key), domain).is_none());
    }

    #[test]
    fn zero_nonces_and_oversized_hex_b64_inputs_are_consistently_rejected() {
        let seed = [0x51u8; 32];
        let zero_nonce = [0u8; 12];
        let zero_entropy = [0u8; 32];

        // 1. Consistent zero-nonce rejection across all encrypted custody envelopes:
        assert!(try_seal_wallet_file(&seed, "xcr.test", b"hi", zero_nonce).is_none());
        assert!(seal_wallet_file_with_entropy(&seed, "xcr.test", b"hi", zero_entropy).is_empty());
        // Synthesize a valid ChaCha20-Poly1305 wallet file with an all-zero nonce -> open must reject!
        let key = domain_hash(WALLET_FILE_KEY_DOMAIN, &[&seed, b"xcr.test"]).0;
        let mut ct = b"hi".to_vec();
        let tag = crate::chacha20poly1305::seal_in_place(&key, &zero_nonce, b"xcr.test", &mut ct);
        let mut zero_wf = Vec::new();
        zero_wf.extend_from_slice(&zero_nonce);
        zero_wf.extend_from_slice(&ct);
        zero_wf.extend_from_slice(&tag);
        assert!(open_wallet_file(&seed, "xcr.test", &zero_wf).is_none());

        assert!(try_seal_sos_guardian_book_bytes(&seed, b"wards", zero_nonce).is_none());
        assert!(seal_sos_guardian_book_bytes(&seed, b"wards", zero_entropy).is_empty());
        let gb_key = domain_hash(SOS_GUARD_BOOK_KEY_DOMAIN, &[&seed]).0;
        let mut gb_ct = b"wards".to_vec();
        let gb_tag = crate::chacha20poly1305::seal_in_place(
            &gb_key,
            &zero_nonce,
            SOS_GUARD_BOOK_AAD,
            &mut gb_ct,
        );
        let mut zero_gb = Vec::new();
        zero_gb.extend_from_slice(&zero_nonce);
        zero_gb.extend_from_slice(&gb_ct);
        zero_gb.extend_from_slice(&gb_tag);
        assert!(open_sos_guardian_book_bytes(&seed, &zero_gb).is_none());

        // Zero-nonce SOS kit must be rejected on open.
        let kit_key = domain_hash(SOS_KIT_KEY_DOMAIN, &[&seed]).0;
        let mut kit_body = vec![0u8; SOS_KIT_FILE_LEN - 28];
        let kit_tag = crate::chacha20poly1305::seal_in_place(
            &kit_key,
            &zero_nonce,
            SOS_KIT_AAD,
            &mut kit_body,
        );
        let mut zero_kit = Vec::with_capacity(SOS_KIT_FILE_LEN);
        zero_kit.extend_from_slice(&zero_nonce);
        zero_kit.extend_from_slice(&kit_body);
        zero_kit.extend_from_slice(&kit_tag);
        assert!(open_sos_kit_bytes(&seed, &zero_kit).is_none());

        // Zero-nonce pairing approval rejected cleanly.
        let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x77; 32]);
        let sess = DevicePairingSessionV2::from_keygen_seeds(&[1; 32], &[2; 32]);
        let payload = PairingPayload::FullMasterSeed(ZeroizingSeed::new([3; 32]));
        assert_eq!(
            approve_device_pairing_v2_with_nonce(
                &sess.request_uri(),
                sess.request_word_indices(),
                &mut kp,
                &payload,
                None,
                zero_nonce,
            ),
            Err(DevicePairingError::AuthenticationFailed)
        );

        // 2. All 5+ hex/b64url decoders reject oversized inputs BEFORE allocating decode buffers:
        let huge_cash = format!(
            "{CASH_LINK_PREFIX}{}",
            "A".repeat(MAX_CASH_LINK_TEXT_BODY_LEN + 2)
        );
        assert_eq!(
            CashLinkRecord::from_text(&huge_cash),
            Err(CashLinkCodecError::Malformed)
        );

        let guardian = StealthKeypair::from_seed(&[0x64; 32]);
        let huge_sos = format!(
            "{SOS_PACK_PREFIX}{}",
            "A".repeat(MAX_SOS_PACK_TEXT_BODY_LEN + 4)
        );
        assert!(open_sos_pack_text(&guardian, &huge_sos).is_none());

        let huge_own = format!(
            "{OWNERSHIP_PROOF_PREFIX}{}",
            "aa".repeat(MAX_OWNERSHIP_PROOF_RAW_BYTES + 1)
        );
        assert_eq!(
            read_ownership_proof(&TEST_CHAIN, &huge_own),
            Err(OwnershipCodecError::Malformed)
        );

        let huge_pair_req = format!(
            "{PAIRING_REQUEST_PREFIX_V2}{}",
            "aa".repeat(crate::ml_kem::ML_KEM_768.encapsulation_key_bytes + 1)
        );
        assert_eq!(
            approve_device_pairing_v2(
                &huge_pair_req,
                sess.request_word_indices(),
                &mut kp,
                &payload,
                None
            ),
            Err(DevicePairingError::InvalidEncapsulationKey)
        );

        let huge_pair_bundle = format!(
            "{PAIRING_BUNDLE_PREFIX_V2}{}",
            "aa".repeat(MAX_PAIRING_BUNDLE_WIRE_BYTES + 1)
        );
        assert_eq!(
            sess.complete(&huge_pair_bundle, &[0; PAIRING_WORD_COUNT], None)
                .err(),
            Some(DevicePairingError::InvalidBundleLength)
        );
    }

    #[test]
    fn cash_link_estate_family_sos_and_ownership_codecs_roundtrip() {
        // Cash link:
        let cl = CashLinkRecord {
            secret: [0x12; 32],
            claim_id: Hash32::from_bytes([0x34; 32]),
            sender: Address::from_bytes([0x56; 32]),
            amount: Amount::from_bits(1_000_000_000_000),
            expiry_unix: 1_800_000_000,
            pin_required: true,
            kdf_rounds: 2,
        };
        let text = cl.to_text();
        assert_eq!(CashLinkRecord::from_text(&text).unwrap(), cl);
        let s_with_pin = derive_cash_link_seed_with_mem(&cl.secret, Some("1234"), 1, 64).unwrap();
        let s_no_pin = derive_cash_link_seed_with_mem(&cl.secret, None, 1, 64).unwrap();
        assert_ne!(s_with_pin.as_bytes(), s_no_pin.as_bytes());
        assert_eq!(
            normalize_cash_link_pin("12"),
            Err(CashLinkCodecError::PinTooShort)
        );

        // Estate seal:
        let key = [0x77; 32];
        let nonce = [0x88; 12];
        let (ct, tag) = try_seal_estate_kit_bytes(&key, &nonce, 1, 2, 3, b"estate-kit").unwrap();
        assert_eq!(
            open_estate_kit_bytes(&key, &nonce, 1, 2, 3, &ct, &tag).as_deref(),
            Some(&b"estate-kit"[..])
        );
        assert!(open_estate_kit_bytes(&key, &nonce, 1, 3, 3, &ct, &tag).is_none());
        let id = estate_id_of(1, 2, 3, &nonce, &ct, &tag);
        assert_ne!(id, [0u8; 8]);
        assert_ne!(estate_card_checksum(&ct), [0u8; 4]);

        // Family accounts:
        let child_seed = derive_family_child_seed(&[0x11; 32], &[0x22; 32]);
        let kp = Keypair::from_seed(
            SignatureScheme::HybridSchnorr25519MlDsa65,
            *child_seed.as_bytes(),
        );
        let fp = family_key_fingerprint(&kp.public_key());
        assert_eq!(fp.len(), 19);
        assert_ne!(derive_family_grant_salt(&[0x33; 32]), [0u8; 16]);
        let _ = family_ask_digest(
            &Hash32::from_bytes([1; 32]),
            "@shop.xcr",
            Amount::from_bits(500),
            "book",
            &[2; 16],
        );

        // Silent SOS:
        let sos_seed = [0x61; 32];
        let kit_blob = try_seal_sos_kit_bytes(&sos_seed, b"sos-guardians", [0x62; 32]).unwrap();
        assert_eq!(kit_blob.len(), SOS_KIT_FILE_LEN);
        assert_eq!(
            open_sos_kit_bytes(&sos_seed, &kit_blob).as_deref(),
            Some(&b"sos-guardians"[..])
        );
        let gb_blob = seal_sos_guardian_book_bytes(&sos_seed, b"wards", [0x63; 32]);
        assert_eq!(
            open_sos_guardian_book_bytes(&sos_seed, &gb_blob).as_deref(),
            Some(&b"wards"[..])
        );
        let guardian = StealthKeypair::from_seed(&[0x64; 32]);
        let pack_txt =
            seal_sos_pack_text(&guardian.meta_address(), b"cancel-tickets", [0x65; 32]).unwrap();
        assert_eq!(
            open_sos_pack_text(&guardian, &pack_txt).as_deref(),
            Some(&b"cancel-tickets"[..])
        );
        // XChaCha20-Poly1305 24-byte-nonce V2 Silent SOS envelopes open through the same decoders:
        let kit_v2 = try_seal_sos_kit_bytes_v2(&sos_seed, b"sos-guardians-v2", [0x66; 32]).unwrap();
        assert_eq!(kit_v2.len(), SOS_KIT_FILE_LEN);
        assert_eq!(
            open_sos_kit_bytes(&sos_seed, &kit_v2).as_deref(),
            Some(&b"sos-guardians-v2"[..])
        );
        assert!(try_seal_sos_guardian_book_bytes_v2(&sos_seed, b"wards-v2", [0u8; 24]).is_none());
        let gb_v2 = seal_sos_guardian_book_bytes_v2(&sos_seed, b"wards-v2", [0x67; 32]);
        assert_eq!(&gb_v2[..8], &SOS_GUARD_BOOK_MAGIC_V2);
        assert_eq!(
            open_sos_guardian_book_bytes(&sos_seed, &gb_v2).as_deref(),
            Some(&b"wards-v2"[..])
        );
        let pack_v2 =
            seal_sos_pack_text_v2(&guardian.meta_address(), b"cancel-tickets-v2", [0x68; 32])
                .unwrap();
        assert!(pack_v2.starts_with(SOS_PACK_PREFIX_V2));
        assert_eq!(
            open_sos_pack_text(&guardian, &pack_v2).as_deref(),
            Some(&b"cancel-tickets-v2"[..])
        );
        assert_ne!(derive_sos_courier_seed(&sos_seed).as_bytes(), &sos_seed);
        assert_ne!(sos_vault_tag(&Address::from_bytes([1; 32])), [0u8; 6]);
        assert_ne!(sos_message_mac(&sos_seed, b"body"), [0u8; 16]);
        assert_ne!(sos_judged_note_fingerprint("memo"), [0u8; 16]);

        // Ownership proof (`xcrown1_`):
        let mut owner_kp =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x71; 32]);
        let proof = prove_ownership(&TEST_CHAIN, &mut owner_kp, "exchange-nonce-42").unwrap();
        assert_eq!(
            verify_ownership(&TEST_CHAIN, &proof, "exchange-nonce-42").unwrap(),
            owner_kp.address()
        );
        assert_eq!(
            verify_ownership(&TEST_CHAIN, &proof, "wrong-nonce"),
            Err(OwnershipCodecError::WrongChallenge)
        );
    }

    #[test]
    fn c29a_mutually_authenticated_pq_device_pairing_enforces_sas_sender_sig_and_scoped_grants() {
        let mut alice_kp =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xA1; 32]);
        let mut attacker_kp =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xEE; 32]);

        // 1. Scoped device grant pairing (default C-29a posture: root master_seed never leaves!).
        let session = DevicePairingSessionV2::from_keygen_seeds(&[0x11; 32], &[0x22; 32]);
        let req_uri = session.request_uri();
        let req_words = *session.request_word_indices();
        let scoped = PairingPayload::ScopedDeviceGrant {
            device_subkey_seed: ZeroizingSeed::new([0x5A; 32]),
            grant_bytes: b"limited-key-grant-cap-100xcr".to_vec(),
        };

        // MITM substituting another ML-KEM-768 key fails request-word check in constant time.
        let mitm = DevicePairingSessionV2::from_keygen_seeds(&[0x91; 32], &[0x92; 32]);
        assert_eq!(
            approve_device_pairing_v2(
                &mitm.request_uri(),
                &req_words,
                &mut alice_kp,
                &scoped,
                None
            ),
            Err(DevicePairingError::RequestWordsMismatch)
        );

        let approved = approve_device_pairing_v2(
            &req_uri,
            &req_words,
            &mut alice_kp,
            &scoped,
            Some("@alice.xcr"),
        )
        .unwrap();

        // 2. Rogue attacker who merely observed `req_uri` pushes a forged `xcrpaired2:` bundle
        //    signed by `attacker_kp`: the new device checks Alice's confirmation SAS -> REJECTED!
        let attacker_payload = PairingPayload::FullMasterSeed(ZeroizingSeed::new([0xFF; 32]));
        let rogue_bundle = approve_device_pairing_v2(
            &req_uri,
            &req_words,
            &mut attacker_kp,
            &attacker_payload,
            None,
        )
        .unwrap();
        assert_ne!(rogue_bundle.confirmation_sas, approved.confirmation_sas);
        let session_for_rogue = DevicePairingSessionV2::from_keygen_seeds(&[0x11; 32], &[0x22; 32]);
        assert_eq!(
            session_for_rogue
                .complete(
                    &rogue_bundle.bundle_uri,
                    &approved.confirmation_sas,
                    Some(&alice_kp.address()),
                )
                .err(),
            Some(DevicePairingError::UnexpectedSender)
        );
        // Even WITHOUT expected_sender_address, the PAKE/KEM confirmation SAS blocks the rogue bundle!
        let session_for_rogue2 =
            DevicePairingSessionV2::from_keygen_seeds(&[0x11; 32], &[0x22; 32]);
        assert_eq!(
            session_for_rogue2
                .complete(&rogue_bundle.bundle_uri, &approved.confirmation_sas, None)
                .err(),
            Some(DevicePairingError::ConfirmationSasMismatch)
        );

        // 3. Honest completion succeeds and preserves exact scoped sub-key + grant + sender identity.
        let completed = session
            .complete(
                &approved.bundle_uri,
                &approved.confirmation_sas,
                Some(&alice_kp.address()),
            )
            .unwrap();
        assert_eq!(completed.sender_address, alice_kp.address());
        assert_eq!(completed.handle_hint.as_deref(), Some("@alice.xcr"));
        assert_eq!(completed.confirmation_sas, approved.confirmation_sas);
        match &completed.payload {
            PairingPayload::ScopedDeviceGrant {
                device_subkey_seed,
                grant_bytes,
            } => {
                assert_eq!(device_subkey_seed.as_bytes(), &[0x5A; 32]);
                assert_eq!(grant_bytes, b"limited-key-grant-cap-100xcr");
            }
            PairingPayload::FullMasterSeed(_) => panic!("expected scoped grant payload"),
        }

        // 4. Explicit FullMasterSeed migration also works when mutually confirmed.
        let session_full = DevicePairingSessionV2::new();
        let req_full = session_full.request_uri();
        let words_full = *session_full.request_word_indices();
        let full_payload = PairingPayload::FullMasterSeed(ZeroizingSeed::new([0xC3; 32]));
        let approved_full =
            approve_device_pairing_v2(&req_full, &words_full, &mut alice_kp, &full_payload, None)
                .unwrap();
        let completed_full = session_full
            .complete(
                &approved_full.bundle_uri,
                &approved_full.confirmation_sas,
                Some(&alice_kp.address()),
            )
            .unwrap();
        match &completed_full.payload {
            PairingPayload::FullMasterSeed(seed) => assert_eq!(seed.as_bytes(), &[0xC3; 32]),
            _ => panic!("expected full master seed payload"),
        }
    }

    #[test]
    fn device_pairing_v2_roundtrips_slh_dsa_256s_and_60kib_scoped_grant() {
        let mut slh_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x75; 32]);
        let session = DevicePairingSessionV2::new();
        let req_uri = session.request_uri();
        let words = *session.request_word_indices();

        // ~60 KiB scoped grant payload (matching SLH-DSA-256s LimitedKeyGrant::to_uri() ~59.9 KiB).
        let large_grant = vec![0x61u8; 61_338];
        let payload = PairingPayload::ScopedDeviceGrant {
            device_subkey_seed: ZeroizingSeed::new([0x4B; 32]),
            grant_bytes: large_grant.clone(),
        };
        let approved = approve_device_pairing_v2(
            &req_uri,
            &words,
            &mut slh_kp,
            &payload,
            Some("@pq-owner.xcr"),
        )
        .expect("SLH-DSA-256s + 60 KiB scoped grant must approve cleanly");
        let completed = session
            .complete(
                &approved.bundle_uri,
                &approved.confirmation_sas,
                Some(&slh_kp.address()),
            )
            .expect("SLH-DSA-256s + 60 KiB scoped grant must verify and complete");
        assert_eq!(completed.sender_address, slh_kp.address());
        assert_eq!(completed.sender_pubkey, slh_kp.public_key());
        assert_eq!(completed.handle_hint.as_deref(), Some("@pq-owner.xcr"));
        match &completed.payload {
            PairingPayload::ScopedDeviceGrant {
                device_subkey_seed,
                grant_bytes,
            } => {
                assert_eq!(device_subkey_seed.as_bytes(), &[0x4B; 32]);
                assert_eq!(grant_bytes, &large_grant);
            }
            PairingPayload::FullMasterSeed(_) => panic!("expected scoped grant payload"),
        }

        // Oversized grant (> MAX_PAIRING_GRANT_BYTES = 65,535) is cleanly rejected.
        let session_oversized = DevicePairingSessionV2::new();
        let oversized = PairingPayload::ScopedDeviceGrant {
            device_subkey_seed: ZeroizingSeed::new([0x4C; 32]),
            grant_bytes: vec![0x62u8; MAX_PAIRING_GRANT_BYTES + 1],
        };
        assert_eq!(
            approve_device_pairing_v2(
                &session_oversized.request_uri(),
                session_oversized.request_word_indices(),
                &mut slh_kp,
                &oversized,
                None,
            ),
            Err(DevicePairingError::GrantTooLong)
        );
    }

    #[test]
    fn guardian_wallet_kdf_fiat_escrow_and_handle_salt_helpers_are_deterministic_and_distinct() {
        let seed = [0x42u8; 32];
        let owner = Address::from_bytes([0x19; 32]);

        assert_eq!(STATELESS_GUARDIAN_KEY_MAGIC, "XCR_STATELESS_GUARDIAN_V1");
        assert_eq!(FIAT_ESCROW_TICKET_PREFIX, "xcrfiat1_");
        assert_eq!(ACCOUNT_BINDING_MAGIC, *b"XCRABND1");
        assert_eq!(STEALTH_PENDING_MAGIC, *b"XCRSPND1");

        let g256 = derive_stateless_guardian_slh_dsa_256s_seed(&seed, &owner, 1);
        let g87 = derive_stateless_guardian_hybrid87_seed(&seed, &owner, 1);
        let g128 = derive_stateless_guardian_slh_dsa_128s_seed(&seed, &owner, 1);
        assert_ne!(g256.as_bytes(), g87.as_bytes());
        assert_ne!(g256.as_bytes(), g128.as_bytes());
        assert_ne!(g87.as_bytes(), g128.as_bytes());
        assert_eq!(
            g256.as_bytes(),
            crate::stateless_guardian_slh_dsa_256s_seed_zeroizing(&seed, &owner, 1).as_bytes()
        );

        let w256 = derive_wallet_slh_dsa_256s_seed(&seed);
        let w87 = derive_wallet_hybrid87_seed(&seed);
        let w128 = derive_wallet_slh_dsa_128s_seed(&seed);
        let wv4 = derive_wallet_stealth_v4_seed(&seed);
        assert_ne!(w256.as_bytes(), w87.as_bytes());
        assert_ne!(w256.as_bytes(), w128.as_bytes());
        assert_ne!(w256.as_bytes(), wv4.as_bytes());
        assert_eq!(
            w256.as_bytes(),
            crate::slh_dsa_256s_account_secret(&seed).as_bytes()
        );

        let memo_key = [0x77u8; 32];
        assert_ne!(
            derive_wallet_payment_blinding(&memo_key, 0),
            derive_wallet_payment_blinding(&memo_key, 1)
        );
        assert_ne!(
            derive_wallet_payment_blinding(&memo_key, 0),
            derive_wallet_receipt_view_key(&memo_key)
        );

        let tag_a = fiat_escrow_offer_tag(&seed, 1_900_000_000, "USD:Zelle");
        let tag_b = fiat_escrow_offer_tag(&seed, 1_900_000_000, "EUR:SEPA");
        assert_ne!(tag_a, tag_b);
        assert_ne!(devnet_fiat_community_mediator_seed(), [0u8; 32]);

        let s1 = derive_handle_register_salt(&[0xAA; 32]);
        let s2 = derive_handle_register_salt(&[0xBB; 32]);
        assert_ne!(s1, s2);
        let r1 = random_handle_register_salt();
        let r2 = random_handle_register_salt();
        assert_ne!(r1, r2);
    }

    #[test]
    fn stealth_outbox_codec_uses_xcrsout1_and_enforces_bounds_plus_node_kdfs() {
        assert_eq!(STEALTH_OUTBOX_MAGIC, *b"XCRSOUT1");
        assert_ne!(STEALTH_OUTBOX_MAGIC, STEALTH_PENDING_MAGIC);
        assert_eq!(STEALTH_OUTBOX_PURPOSE, "XCR.WALLET.STEALTH_OUTBOX.V1");

        let recs = vec![
            StealthOutboxRecord {
                tx_id: Hash32([0x11; 32]),
                one_time_address: Address([0x22; 32]),
                output_bytes: vec![0x33; 120],
                encrypted_memo: vec![0x44; 48],
            },
            StealthOutboxRecord {
                tx_id: Hash32([0x55; 32]),
                one_time_address: Address([0x66; 32]),
                output_bytes: vec![0x77; 1],
                encrypted_memo: Vec::new(),
            },
        ];
        let encoded = encode_stealth_outbox_records(&recs).unwrap();
        assert_eq!(&encoded[..8], b"XCRSOUT1");
        assert_eq!(decode_stealth_outbox_records(&encoded).unwrap(), recs);

        // Wrong magic (legacy collision with XCRSPND1), truncated, trailing bytes rejected.
        let mut wrong_magic = encoded.clone();
        wrong_magic[..8].copy_from_slice(&STEALTH_PENDING_MAGIC);
        assert!(decode_stealth_outbox_records(&wrong_magic).is_err());
        assert!(decode_stealth_outbox_records(&encoded[..encoded.len() - 1]).is_err());
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(decode_stealth_outbox_records(&trailing).is_err());

        // Empty output_bytes and oversized fields rejected fail-closed on both encode & decode.
        let bad_empty = vec![StealthOutboxRecord {
            tx_id: Hash32([1; 32]),
            one_time_address: Address([2; 32]),
            output_bytes: Vec::new(),
            encrypted_memo: Vec::new(),
        }];
        assert!(encode_stealth_outbox_records(&bad_empty).is_err());
        let bad_memo = vec![StealthOutboxRecord {
            tx_id: Hash32([1; 32]),
            one_time_address: Address([2; 32]),
            output_bytes: vec![1],
            encrypted_memo: vec![0; MAX_STEALTH_OUTBOX_FIELD_BYTES + 1],
        }];
        assert!(encode_stealth_outbox_records(&bad_memo).is_err());

        // Sealed via wallet-private AEAD with STEALTH_OUTBOX_PURPOSE roundtrips cleanly.
        let seed = [0x91; 32];
        let sealed = try_seal_wallet_file(&seed, STEALTH_OUTBOX_PURPOSE, &encoded, [0x12; 12])
            .expect("seal stealth outbox");
        let opened =
            open_wallet_file(&seed, STEALTH_OUTBOX_PURPOSE, &sealed).expect("open stealth outbox");
        assert_eq!(decode_stealth_outbox_records(&opened).unwrap(), recs);

        // Deterministic node KDF helpers: domain-separated and sensitive to every parameter.
        let node_seed = [0x3a; 32];
        let xmss_seed = derive_node_rpo_checkpoint_xmss_seed(&node_seed);
        assert_ne!(xmss_seed, node_seed);
        assert_eq!(
            xmss_seed,
            crate::derive_node_rpo_checkpoint_xmss_seed(&node_seed)
        );

        let root_a = Hash32([0xa1; 32]);
        let root_b = Hash32([0xa2; 32]);
        let pf_a = derive_node_rpo_checkpoint_proof_seed(&xmss_seed, 10, 20, &root_a);
        let pf_b = derive_node_rpo_checkpoint_proof_seed(&xmss_seed, 10, 20, &root_b);
        let pf_c = derive_node_rpo_checkpoint_proof_seed(&xmss_seed, 10, 21, &root_a);
        assert_ne!(pf_a, pf_b);
        assert_ne!(pf_a, pf_c);
        assert_ne!(pf_a, xmss_seed);

        let hint = [0x7b; 32];
        let omr_a = derive_node_omr_digest_seed(&node_seed, 100, 5, &hint);
        let omr_b = derive_node_omr_digest_seed(&node_seed, 100, 6, &hint);
        assert_ne!(omr_a, omr_b);
        assert_ne!(omr_a, xmss_seed);
        assert_eq!(
            omr_a,
            crate::derive_node_omr_digest_seed(&node_seed, 100, 5, &hint)
        );
    }

    #[test]
    fn ownership_proof_rejects_empty_and_untrimmed_wire_challenges_lo02() {
        let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x6b; 32]);
        let address = kp.address();

        // Honest trimmed challenge round-trips cleanly.
        let ok_proof = prove_ownership(&TEST_CHAIN, &mut kp, "  verify-me-2027  ").unwrap();
        let verified = read_ownership_proof(&TEST_CHAIN, &ok_proof).unwrap();
        assert_eq!(verified.address, address);
        assert_eq!(verified.challenge, "verify-me-2027");
        assert_eq!(
            verify_ownership(&TEST_CHAIN, &ok_proof, "verify-me-2027"),
            Ok(address)
        );

        // Helper crafting raw `xcrown1_` wire bytes with a valid signature over arbitrary challenge.
        let craft_raw_proof = |kp: &mut Keypair, raw_challenge: &str| -> String {
            let digest = ownership_proof_digest(&TEST_CHAIN, &address, raw_challenge);
            let sig = kp
                .sign_self_contained(digest.as_bytes())
                .expect("hybrid self-contained sig")
                .to_bytes();
            let mut raw = Vec::new();
            raw.push(1u8); // OWNERSHIP_VERSION
            raw.extend_from_slice(address.as_bytes());
            raw.extend_from_slice(&(raw_challenge.len() as u16).to_le_bytes());
            raw.extend_from_slice(raw_challenge.as_bytes());
            raw.extend_from_slice(&sig);
            format!("{OWNERSHIP_PROOF_PREFIX}{}", hex_encode(&raw))
        };

        // 1. Empty challenge (`clen == 0`) with valid signature MUST be rejected as Malformed.
        let empty_wire = craft_raw_proof(&mut kp, "");
        assert_eq!(
            read_ownership_proof(&TEST_CHAIN, &empty_wire),
            Err(OwnershipCodecError::Malformed)
        );

        // 2. Leading/trailing whitespace in wire challenge (`challenge.trim() != challenge`)
        //    MUST be rejected as Malformed even when the signature verifies the trimmed digest.
        for untrimmed in [
            " verify-me-2027",
            "verify-me-2027 ",
            " verify-me-2027 ",
            "\tverify-me-2027",
            "verify-me-2027\n",
            "   ",
        ] {
            let malleable = craft_raw_proof(&mut kp, untrimmed);
            assert_eq!(
                read_ownership_proof(&TEST_CHAIN, &malleable),
                Err(OwnershipCodecError::Malformed),
                "untrimmed wire challenge {untrimmed:?} must be rejected"
            );
        }
    }
}
