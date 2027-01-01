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

//! Incoming and full viewing keys for shielded notes.

use alloc::vec::Vec;
use xcr_crypto::{ML_KEM_768, MlKemDecapsulationKey, PreparedMlKemDecapsKey};

use xcr_stark::field::Fp;
use xcr_stark::rpo::Digest;

use super::keys::{
    DIVERSIFIER_BYTES, derive_diversified_kem_keypair, derive_scan_keypair, diversify_owner,
};
use super::note_tree::MAX_NOTE_ERA;
use super::notes::{
    CompactNoteHeader, DEFAULT_SCRIPT_ROOT, EncryptedNote, MAX_ASSET_MEMO_BYTES, MAX_NOTE_VALUE,
    MEMO_PADDED_BYTES, NATIVE_ASSET_ID, NOTE_PLAIN_FLAG_ASSET, NOTE_PLAINTEXT_BYTES, Note,
    cheap_kex_view_tag, compact_view_tag, derive_note_shared_secret_v3, digest_bytes,
    digest_from_bytes, mac_for_note_ext, note_view_tag, nullifier_in_era, pq_view_tag_v3,
    xor_keystream,
};
use super::{ct_eq_slice, zeroize_bytes, zeroize_fp4};

/// Finds and decrypts incoming notes; cannot see spends or spend.
#[derive(Clone)]
pub struct IncomingViewingKey {
    pub owner: Digest,
    pub(super) kem_dk: MlKemDecapsulationKey,
    scan_sk: [u8; 32],
    prepared_kem_dk: PreparedMlKemDecapsKey,
}

impl Drop for IncomingViewingKey {
    fn drop(&mut self) {
        xcr_crypto::zeroize_bytes(&mut self.scan_sk);
    }
}

impl core::fmt::Debug for IncomingViewingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IncomingViewingKey")
            .field("owner", &self.owner)
            .field("kem_dk", &self.kem_dk)
            .field("scan_sk", &"<redacted>")
            .field("prepared_kem_dk", &self.prepared_kem_dk)
            .finish()
    }
}

impl PartialEq for IncomingViewingKey {
    fn eq(&self, other: &Self) -> bool {
        let owner_eq = ct_eq_slice(&digest_bytes(&self.owner), &digest_bytes(&other.owner));
        let dk_eq = ct_eq_slice(self.kem_dk.as_bytes(), other.kem_dk.as_bytes());
        let scan_eq = ct_eq_slice(&self.scan_sk, &other.scan_sk);
        owner_eq & dk_eq & scan_eq
    }
}

impl Eq for IncomingViewingKey {}

/// Incoming notes and the wallet's own spends; cannot spend.
pub struct FullViewingKey {
    pub incoming: IncomingViewingKey,
    pub nk: [Fp; 4],
}

impl Drop for FullViewingKey {
    fn drop(&mut self) {
        zeroize_fp4(&mut self.nk);
    }
}

impl IncomingViewingKey {
    pub(super) fn from_parts(owner: Digest, kem_dk: MlKemDecapsulationKey) -> Option<Self> {
        let prepared_kem_dk = ML_KEM_768.prepare_decapsulation_key(&kem_dk).ok()?;
        let (scan_sk, _) = derive_scan_keypair(&kem_dk);
        Some(Self {
            owner,
            kem_dk,
            scan_sk,
            prepared_kem_dk,
        })
    }

    /// Deterministic X25519 public key corresponding to this viewing key's view-tag scan secret.
    pub fn scan_pub(&self) -> [u8; 32] {
        xcr_crypto::x25519_basepoint(&self.scan_sk)
    }

    /// Evaluates a 35-byte [`CompactNoteHeader`] against this incoming viewing key using a single
    /// X25519 scalar multiplication, skipping ~255/256 non-owner headers before downloading the
    /// full ~1.75 KB [`EncryptedNote`] and running ML-KEM-768 decapsulation.
    ///
    /// Rejects all-zero and RFC 7748 low-order X25519 ephemeral public keys and zeroizes the
    /// intermediate shared secret before returning.
    pub fn matches_compact_header(&self, header: &CompactNoteHeader) -> bool {
        if !xcr_crypto::is_canonical_high_order_x25519_point(&header.eph_pk) {
            return false;
        }
        let mut x_ss = xcr_crypto::x25519(&self.scan_sk, &header.eph_pk);
        let is_zero = ct_eq_slice(&x_ss, &[0u8; 32]);
        let tag_matches = compact_view_tag(&x_ss, &header.eph_pk) == header.view_tag;
        zeroize_bytes(&mut x_ss);
        !is_zero && tag_matches
    }

    /// Shard-scoped wrapper around [`Self::matches_compact_header`]: rejects headers outside
    /// `expected_shard` before performing X25519 scalar multiplication.
    pub fn matches_compact_header_for_shard(
        &self,
        header: &CompactNoteHeader,
        expected_shard: u16,
    ) -> bool {
        header.shard_hint == expected_shard && self.matches_compact_header(header)
    }

    /// `xcrivk1_<hex: owner (32) ‖ ML-KEM decapsulation key>`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = digest_bytes(&self.owner).to_vec();
        out.extend_from_slice(self.kem_dk.as_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 32 + ML_KEM_768.decapsulation_key_bytes {
            return None;
        }
        let owner = digest_from_bytes(&bytes[..32])?;
        let dk = &bytes[32..];
        if !ML_KEM_768.check_decapsulation_key(dk) {
            return None;
        }
        Self::from_parts(owner, MlKemDecapsulationKey::from_bytes(dk))
    }

    /// Derives the unlinkable [`IncomingViewingKey`] scoped to `diversifier` (matching
    /// [`crate::pool::SpendingKey::diversified_address`]). An all-zero diversifier returns a
    /// clone of `self`.
    pub fn diversified_viewing_key(&self, diversifier: &[u8; DIVERSIFIER_BYTES]) -> Self {
        if diversifier == &[0u8; DIVERSIFIER_BYTES] {
            return self.clone();
        }
        let owner_d = diversify_owner(&self.owner, diversifier);
        let (_, kem_dk_d) = derive_diversified_kem_keypair(&self.kem_dk, diversifier);
        #[allow(clippy::expect_used)]
        // INVARIANT: derive_diversified_kem_keypair always produces a valid ML-KEM-768 dk.
        Self::from_parts(owner_d, kem_dk_d)
            .expect("derived diversified ML-KEM-768 decapsulation key is always valid")
    }

    /// Evaluates a 35-byte [`CompactNoteHeader`] against the diversified address `diversifier`.
    pub fn matches_compact_header_diversified(
        &self,
        header: &CompactNoteHeader,
        diversifier: &[u8; DIVERSIFIER_BYTES],
    ) -> bool {
        if diversifier == &[0u8; DIVERSIFIER_BYTES] {
            return self.matches_compact_header(header);
        }
        self.diversified_viewing_key(diversifier)
            .matches_compact_header(header)
    }

    /// Decrypts `out` if it was sent to this key's canonical base address (and its commitment
    /// matches the contents), returning `(note, ran_ml_kem)`.
    pub fn decrypt_with_stats(&self, out: &EncryptedNote) -> (Option<Note>, bool) {
        self.decrypt_for_owner_with_stats(out, &self.owner, [0u8; DIVERSIFIER_BYTES])
    }

    /// Decrypts `out` addressed to a diversified address derived from `diversifier`, returning
    /// `(note, ran_ml_kem)`.
    pub fn decrypt_diversified_with_stats(
        &self,
        out: &EncryptedNote,
        diversifier: &[u8; DIVERSIFIER_BYTES],
    ) -> (Option<Note>, bool) {
        if diversifier == &[0u8; DIVERSIFIER_BYTES] {
            return self.decrypt_with_stats(out);
        }
        let div_ivk = self.diversified_viewing_key(diversifier);
        div_ivk.decrypt_for_owner_with_stats(out, &div_ivk.owner, *diversifier)
    }

    /// Decrypts `out` addressed to a diversified address derived from `diversifier`.
    pub fn decrypt_diversified(
        &self,
        out: &EncryptedNote,
        diversifier: &[u8; DIVERSIFIER_BYTES],
    ) -> Option<Note> {
        self.decrypt_diversified_with_stats(out, diversifier).0
    }

    fn decrypt_for_owner_with_stats(
        &self,
        out: &EncryptedNote,
        expected_owner: &Digest,
        diversifier: [u8; DIVERSIFIER_BYTES],
    ) -> (Option<Note>, bool) {
        if let Some(eph_pub) = &out.ephemeral_x25519
            && !xcr_crypto::is_canonical_high_order_x25519_point(eph_pub)
        {
            return (None, false);
        }
        if !out.pq_view_tag
            && let Some(eph_pub) = &out.ephemeral_x25519
        {
            let mut x_ss = xcr_crypto::x25519(&self.scan_sk, eph_pub);
            let is_zero = ct_eq_slice(&x_ss, &[0u8; 32]);
            let tag_matches = cheap_kex_view_tag(&x_ss, eph_pub, &out.cm) == out.view_tag;
            zeroize_bytes(&mut x_ss);
            if is_zero || !tag_matches {
                return (None, false);
            }
        }
        let Ok(mut kem_ss) = self.prepared_kem_dk.decapsulate(&out.kem_ciphertext) else {
            return (None, true);
        };
        let mut enc_ss = if out.pq_view_tag {
            match &out.ephemeral_x25519 {
                Some(eph_pub) => {
                    if !xcr_crypto::is_canonical_high_order_x25519_point(eph_pub) {
                        zeroize_bytes(&mut kem_ss);
                        return (None, true);
                    }
                    let mut x_ss = xcr_crypto::x25519(&self.scan_sk, eph_pub);
                    let is_zero = ct_eq_slice(&x_ss, &[0u8; 32]);
                    let ok = !is_zero
                        && pq_view_tag_v3(&x_ss, &kem_ss, eph_pub, &out.cm) == out.view_tag;
                    if !ok {
                        zeroize_bytes(&mut x_ss);
                        zeroize_bytes(&mut kem_ss);
                        return (None, true);
                    }
                    let combined = derive_note_shared_secret_v3(
                        &x_ss,
                        &kem_ss,
                        eph_pub,
                        &out.kem_ciphertext,
                        &out.cm,
                    );
                    zeroize_bytes(&mut x_ss);
                    zeroize_bytes(&mut kem_ss);
                    combined
                }
                None => {
                    if note_view_tag(&kem_ss) != out.view_tag {
                        zeroize_bytes(&mut kem_ss);
                        return (None, true);
                    }
                    kem_ss
                }
            }
        } else {
            kem_ss
        };
        let expected_mac = mac_for_note_ext(
            &enc_ss,
            &out.cm,
            out.view_tag,
            out.ephemeral_x25519.as_ref(),
            &out.payload,
            out.pq_view_tag,
            &out.scan_hint,
            &out.out_ciphertext,
        );
        if !ct_eq_slice(&expected_mac, &out.mac) {
            zeroize_bytes(&mut enc_ss);
            return (None, true);
        }
        let mut plain = xor_keystream(&enc_ss, &out.payload);
        zeroize_bytes(&mut enc_ss);
        let parsed = (|| -> Option<Note> {
            if plain.len() != NOTE_PLAINTEXT_BYTES {
                return None;
            }
            let value = u64::from_le_bytes(plain[..8].try_into().ok()?);
            let r = [
                Fp::from_canonical(u64::from_le_bytes(plain[8..16].try_into().ok()?))?,
                Fp::from_canonical(u64::from_le_bytes(plain[16..24].try_into().ok()?))?,
                Fp::from_canonical(u64::from_le_bytes(plain[24..32].try_into().ok()?))?,
            ];
            let raw_meta = u16::from_le_bytes([plain[32], plain[33]]);
            let has_asset = (raw_meta & NOTE_PLAIN_FLAG_ASSET) != 0;
            let memo_len = (raw_meta & !NOTE_PLAIN_FLAG_ASSET) as usize;
            let (asset_id, memo) = if has_asset {
                if memo_len > MAX_ASSET_MEMO_BYTES || plain[66 + memo_len..].iter().any(|&b| b != 0)
                {
                    return None;
                }
                let asset_id: [u8; 32] = plain[34..66].try_into().ok()?;
                if asset_id == NATIVE_ASSET_ID {
                    return None;
                }
                (asset_id, plain[66..66 + memo_len].to_vec())
            } else {
                if memo_len > MEMO_PADDED_BYTES || plain[34 + memo_len..].iter().any(|&b| b != 0) {
                    return None;
                }
                (NATIVE_ASSET_ID, plain[34..34 + memo_len].to_vec())
            };
            let note = Note {
                owner: *expected_owner,
                value,
                r,
                memo,
                asset_id,
                script_root: DEFAULT_SCRIPT_ROOT,
                diversifier,
            };
            let cm_ok = ct_eq_slice(&digest_bytes(&note.commitment()), &digest_bytes(&out.cm));
            (value <= MAX_NOTE_VALUE && cm_ok).then_some(note)
        })();
        xcr_crypto::zeroize_vec(&mut plain);
        (parsed, true)
    }

    /// Decrypts `out` if it was sent to this key (and its commitment matches the contents).
    pub fn decrypt(&self, out: &EncryptedNote) -> Option<Note> {
        self.decrypt_with_stats(out).0
    }
}

impl FullViewingKey {
    /// `true` if `nf` spends this wallet's note `note` at `position` (in era 0).
    pub fn is_own_spend(&self, note: &Note, position: u32, nf: &Digest) -> bool {
        self.is_own_spend_in_era(note, 0, position, nf)
    }

    /// `true` if `nf` spends this wallet's note `note` at `index` of note-tree era `era`.
    /// Supports both canonical base notes (`note.diversifier == [0; 16]`) and diversified notes
    /// (`note.owner == diversify_owner(&self.incoming.owner, &note.diversifier)`).
    pub fn is_own_spend_in_era(&self, note: &Note, era: u32, index: u32, nf: &Digest) -> bool {
        self.is_own_spend_diversified_in_era(note, &note.diversifier, era, index, nf)
    }

    /// Explicit-diversifier companion to [`Self::is_own_spend_in_era`].
    pub fn is_own_spend_diversified_in_era(
        &self,
        note: &Note,
        diversifier: &[u8; DIVERSIFIER_BYTES],
        era: u32,
        index: u32,
        nf: &Digest,
    ) -> bool {
        if era > MAX_NOTE_ERA {
            return false;
        }
        let expected_owner = diversify_owner(&self.incoming.owner, diversifier);
        let owner_ok = ct_eq_slice(&digest_bytes(&note.owner), &digest_bytes(&expected_owner));
        let expected_nf = nullifier_in_era(&note.commitment(), &self.nk, era, index);
        let nf_ok = ct_eq_slice(&digest_bytes(&expected_nf), &digest_bytes(nf));
        owner_ok && nf_ok
    }

    /// `true` if `nf` spends this wallet's note `note` at 64-bit `global_position` (supports
    /// Era 1+ note positions `> u32::MAX` with zero truncation).
    pub fn is_own_spend_global(&self, note: &Note, global_position: u64, nf: &Digest) -> bool {
        let Some((era, local_idx)) = super::notes::split_global_position(global_position) else {
            return false;
        };
        self.is_own_spend_in_era(note, era, local_idx, nf)
    }

    /// `xcrfvk1_`: the incoming viewing key followed by `nk` (32 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.incoming.to_bytes();
        out.extend_from_slice(&digest_bytes(&self.nk));
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let split = bytes.len().checked_sub(32)?;
        let incoming = IncomingViewingKey::from_bytes(&bytes[..split])?;
        let nk = digest_from_bytes(&bytes[split..])?;
        Some(Self { incoming, nk })
    }
}
