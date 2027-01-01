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

//! Note commitments, nullifiers, and note encryption.

use alloc::vec;
use alloc::vec::Vec;
use xcr_crypto::{ML_KEM_768, Shake256, domain_hash};
use xcr_primitives::Hash32;

use xcr_stark::field::Fp;
use xcr_stark::rpo::{self, Digest};

use super::keys::{DIVERSIFIER_BYTES, ShieldedAddress};
use super::note_tree::MAX_NOTE_ERA;
use super::{ct_eq_slice, fp4_from, zeroize_bytes};

pub const CM_DOMAIN: u64 = 4;
/// RPO domain separating [`asset_digest`] (8 canonical `u32` limbs of a 32-byte L1 `asset_id`).
pub const ASSET_ID_DOMAIN: u64 = 6;
/// RPO domain binding a non-native note commitment `H(base_cm, asset_digest; ASSET_CM_DOMAIN)`.
pub const ASSET_CM_DOMAIN: u64 = 7;

/// Nullifiers use `NF_DOMAIN + position`, where `position` is the note's global position
/// ([`global_position`]). Every other domain tag is below `2^32`, so none can equal a nullifier's.
pub const NF_DOMAIN: u64 = 1 << 32;

/// Note values must be below `2^VALUE_BITS` (checked in every output).
///
/// With 12-decimal `Amount` (`BITS_PER_CREDIT = 10^12`), `VALUE_BITS = 60` gives
/// `2^60 ≈ 1.15 × 10^18` bits (`≈ 1.15M XCR`) maximum per single shielded note, fitting in one
/// Goldilocks field element (`p = 2^64 - 2^32 + 1`). Larger shielded balances split cleanly
/// across multiple notes.
pub const VALUE_BITS: usize = 60;
pub const MAX_NOTE_VALUE: u64 = (1 << VALUE_BITS) - 1;
/// Longest memo carried in an encrypted native XCR note.
pub const MAX_MEMO_BYTES: usize = 512;
/// Fixed padded memo field size in bytes (`2`-byte LE length prefix + memo + zero pad) so
/// `EncryptedNote::payload.len()` is constant and never leaks memo length.
pub const MEMO_PADDED_BYTES: usize = 512;
/// Longest memo carried in an encrypted non-native L1 asset note (`512 - 32 = 480` bytes,
/// reserving 32 bytes inside the constant-size plaintext for `asset_id` with zero size leak).
pub const MAX_ASSET_MEMO_BYTES: usize = MEMO_PADDED_BYTES - 32;
/// High bit of the encrypted plaintext's 16-bit memo-length word marking a 32-byte non-native
/// `asset_id` prefix immediately before the memo bytes.
pub(super) const NOTE_PLAIN_FLAG_ASSET: u16 = 0x8000;
/// Constant decrypted/encrypted note payload length: `value (8) || r (24) || memo_len (2 LE) ||
/// memo_padded (512) = 546` bytes.
pub const NOTE_PLAINTEXT_BYTES: usize = 32 + 2 + MEMO_PADDED_BYTES;
/// Byte length of a [`CompactNoteHeader`] (`view_tag (1) || eph_pk (32) || shard_hint (2 LE)`).
pub const COMPACT_NOTE_HEADER_BYTES: usize = 35;
/// Maximum allowed byte length of an optional Outgoing Viewing Key (`P-03`) receipt or native
/// `OmrParams::PRODUCTION` / `PRODUCTION_LOW_FP` `b"XOMI"` clue payload (`<= 2,352` bytes so a
/// full V3 encrypted note stays `<= 4,094 <= 4,096 = MAX_PQ_NOTE_BYTES`).
pub const MAX_OUT_CIPHERTEXT_BYTES: usize = 2352;
/// Domain tag for the V3 post-quantum combined X25519 + ML-KEM-768 view tag.
pub const PQ_VIEW_TAG_V3_DOMAIN: &str = "XCR.POOL.NOTE.VIEWTAG.V3";
/// Domain tag for the V3 hybrid X25519 + ML-KEM-768 note encryption & MAC shared secret.
pub const NOTE_HYBRID_SHARED_V3_DOMAIN: &str = "XCR.POOL.NOTE.SHARED.V3";
/// Default native asset identifier (`[0; 32]` = `XCR`). Non-zero values identify native L1 tokens
/// in the Post-Quantum Multi-Asset Shielded Pool (PQ-MASP).
pub const NATIVE_ASSET_ID: [u8; 32] = [0u8; 32];
/// Default standard owner-spend script root (`[0; 32]`). Non-zero scripts are reserved for Phase 2.
pub const DEFAULT_SCRIPT_ROOT: [u8; 32] = [0u8; 32];

/// `cm = H(owner, [v, r0, r1, r2])` for native `XCR` notes (`asset_id == NATIVE_ASSET_ID`).
pub fn note_commitment(owner: &Digest, value: u64, r: &[Fp; 3]) -> Digest {
    rpo::merge_in_domain(
        owner,
        &[Fp::new(value), r[0], r[1], r[2]],
        Fp::new(CM_DOMAIN),
    )
}

/// Maps an arbitrary 32-byte L1 `asset_id` bijectively to 8 canonical `u32` Goldilocks limbs and
/// hashes them under [`ASSET_ID_DOMAIN`] into a 256-bit RPO [`Digest`].
pub fn asset_digest(asset_id: &Hash32) -> Digest {
    let mut limbs = [Fp::ZERO; 8];
    for (dst, chunk) in limbs.iter_mut().zip(asset_id.0.as_chunks::<4>().0) {
        *dst = Fp::new(u64::from(u32::from_le_bytes(*chunk)));
    }
    rpo::merge_in_domain(
        &[limbs[0], limbs[1], limbs[2], limbs[3]],
        &[limbs[4], limbs[5], limbs[6], limbs[7]],
        Fp::new(ASSET_ID_DOMAIN),
    )
}

/// Asset-bound note commitment:
/// - For native `XCR` (`asset_id == Hash32::ZERO`), returns [`note_commitment`] unchanged.
/// - For non-native L1 assets (`asset_id != Hash32::ZERO`), folds [`asset_digest`] into the base
///   commitment under [`ASSET_CM_DOMAIN`], mathematically preventing cross-asset confusion or
///   inflation inside [`crate::pool_air::SpendAir`].
pub fn note_commitment_with_asset(
    owner: &Digest,
    value: u64,
    r: &[Fp; 3],
    asset_id: &Hash32,
) -> Digest {
    let base = note_commitment(owner, value, r);
    if asset_id.0 == NATIVE_ASSET_ID {
        base
    } else {
        rpo::merge_in_domain(&base, &asset_digest(asset_id), Fp::new(ASSET_CM_DOMAIN))
    }
}

/// A note's position across all note-tree eras: `era * 2^32 + index`. Each era holds exactly
/// `2^32` notes before the next begins, so this is also the note's index in the pool's
/// append-only note list. Era 0 positions equal their in-tree index, so nothing from before
/// eras existed changes (`docs/LONG_TERM_SUSTAINABILITY.md` #17).
pub const fn global_position(era: u32, index: u32) -> u64 {
    ((era as u64) << 32) | index as u64
}

/// Splits a 64-bit global note position into `(era, local_index)` (`era = global >> 32`,
/// `local_index = global as u32`), returning `None` if `era > MAX_NOTE_ERA`.
#[inline]
pub const fn split_global_position(global: u64) -> Option<(u32, u32)> {
    let era = (global >> 32) as u32;
    if era > MAX_NOTE_ERA {
        return None;
    }
    Some((era, (global & 0xffff_ffff) as u32))
}

/// The nullifier domain of the note at `global` position: `NF_DOMAIN + global`. Distinct for
/// every position up to era [`MAX_NOTE_ERA`]; `None` beyond it.
pub fn nullifier_domain(global: u64) -> Option<Fp> {
    let (era, _) = split_global_position(global)?;
    let _ = era;
    Some(Fp::new(NF_DOMAIN + global))
}

/// `nf = H(cm, nk)` in the domain of the note's tree position (in era 0), so equal commitments
/// at two positions are two separately spendable notes. See [`nullifier_in_era`] and
/// [`nullifier_global`].
pub fn nullifier(cm: &Digest, nk: &[Fp; 4], position: u32) -> Digest {
    nullifier_in_era(cm, nk, 0, position)
}

/// `nf = H(cm, nk; NF_DOMAIN + global_position(era, index))`: equal commitments at the same
/// index of two eras are two separately spendable notes with different nullifiers.
///
/// # Panics
/// If `era > MAX_NOTE_ERA` (the pool never creates such an era).
pub fn nullifier_in_era(cm: &Digest, nk: &[Fp; 4], era: u32, index: u32) -> Digest {
    #[allow(clippy::expect_used)]
    // FAIL-CLOSED: infallible-signature public API; fallible callers use nullifier_global.
    let domain = nullifier_domain(global_position(era, index)).expect("note era out of range");
    rpo::merge_in_domain(cm, nk, domain)
}

/// Computes `nf = H(cm, nk; NF_DOMAIN + global_position)` directly from a 64-bit global note
/// position (`u64`, supporting Era 1+ positions `> u32::MAX` cleanly with zero truncation).
/// Returns `None` if `global_position` exceeds [`MAX_NOTE_ERA`].
pub fn nullifier_global(cm: &Digest, nk: &[Fp; 4], global_position: u64) -> Option<Digest> {
    let domain = nullifier_domain(global_position)?;
    Some(rpo::merge_in_domain(cm, nk, domain))
}

/// A note's contents.
///
/// `asset_id` identifies the native L1 asset (`[0; 32]` = native `XCR`; non-zero values identify
/// native L1 tokens in the PQ-MASP multi-asset shielded pool). `script_root` is reserved for
/// Phase-2 scripted spends (`[0; 32]` = standard owner-spend). `diversifier` records the 16-byte
/// receiving address diversifier (`[0; 16]` for canonical base addresses) so spend, sweep,
/// clean-origin, holder-signal, and viewing-key paths handle diversified notes seamlessly.
///
/// Implements redacted [`core::fmt::Debug`] (hiding blinding trapdoor `r` and plaintext `memo`)
/// and [`Drop`] volatile zeroization of `r` and `memo`.
///
/// # Examples
///
/// ```
/// use xcr_stark_circuits::pool::{SpendingKey, create_note};
///
/// let sk = SpendingKey::from_seed(&[0x07; 32]);
/// let (note, enc) = create_note(&sk.address(), 500, b"invoice-9", &[0x08; 32]).unwrap();
/// assert_eq!(sk.incoming_viewing_key().decrypt(&enc), Some(note));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Note {
    pub owner: Digest,
    pub value: u64,
    pub r: [Fp; 3],
    pub memo: Vec<u8>,
    pub asset_id: [u8; 32],
    pub script_root: [u8; 32],
    pub diversifier: [u8; DIVERSIFIER_BYTES],
}

impl core::fmt::Debug for Note {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Note")
            .field("owner", &self.owner)
            .field("value", &self.value)
            .field("r", &"[REDACTED]")
            .field("memo", &"[REDACTED]")
            .field("asset_id", &self.asset_id)
            .field("script_root", &self.script_root)
            .field("diversifier", &self.diversifier)
            .finish()
    }
}

impl Drop for Note {
    fn drop(&mut self) {
        xcr_crypto::zeroize_slice(&mut self.r);
        xcr_crypto::zeroize_vec(&mut self.memo);
    }
}

impl Note {
    /// Constructs a shielded note carrying an arbitrary L1 `asset_id` (`Hash32::ZERO` = native
    /// `XCR`) under the standard owner-spend script root and canonical base diversifier (`[0; 16]`).
    pub fn new_asset(
        value: u64,
        owner_pk_d: Digest,
        rcm: [Fp; 3],
        asset_id: Hash32,
        memo: Vec<u8>,
    ) -> Self {
        Self {
            owner: owner_pk_d,
            value,
            r: rcm,
            memo,
            asset_id: asset_id.0,
            script_root: DEFAULT_SCRIPT_ROOT,
            diversifier: [0u8; DIVERSIFIER_BYTES],
        }
    }

    /// Attaches the 16-byte receiving address `diversifier` used to derive `self.owner`.
    #[must_use]
    pub fn with_diversifier(mut self, diversifier: [u8; DIVERSIFIER_BYTES]) -> Self {
        self.diversifier = diversifier;
        self
    }

    /// Returns this note's asset identifier as a [`Hash32`].
    #[inline]
    pub fn asset_hash(&self) -> Hash32 {
        Hash32(self.asset_id)
    }

    pub fn commitment(&self) -> Digest {
        note_commitment_with_asset(&self.owner, self.value, &self.r, &Hash32(self.asset_id))
    }

    /// `true` iff this note uses the Phase-1 native `XCR` asset and standard owner spend script.
    #[inline]
    pub fn is_native_standard(&self) -> bool {
        self.asset_id == NATIVE_ASSET_ID && self.script_root == DEFAULT_SCRIPT_ROOT
    }

    /// `true` iff this note uses the standard owner spend script (`script_root == [0; 32]`).
    #[inline]
    pub fn is_standard_script(&self) -> bool {
        self.script_root == DEFAULT_SCRIPT_ROOT
    }
}

/// Shard-scoped 35-byte mobile shielded scan header (`view_tag (1) || eph_pk (32) || shard_hint (2)`).
///
/// Lets light/mobile wallets scan 35 bytes per note scoped to their shard (~50x bandwidth reduction
/// at 1M users; ~50,000x across 1,024 shards at 1B users) and only download the full ~1.75 KB
/// [`EncryptedNote`] (including its 1,088-byte ML-KEM-768 ciphertext) on the ~0.4% (`1/256`)
/// view-tag hits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactNoteHeader {
    pub view_tag: u8,
    pub eph_pk: [u8; 32],
    pub shard_hint: u16,
}

impl CompactNoteHeader {
    /// Serializes this compact scan header into its canonical 35-byte wire form:
    /// `view_tag (1) || eph_pk (32) || shard_hint (2 LE)`.
    pub fn to_bytes(&self) -> [u8; COMPACT_NOTE_HEADER_BYTES] {
        let mut out = [0u8; COMPACT_NOTE_HEADER_BYTES];
        out[0] = self.view_tag;
        out[1..33].copy_from_slice(&self.eph_pk);
        out[33..35].copy_from_slice(&self.shard_hint.to_le_bytes());
        out
    }

    /// Decodes a canonical 35-byte compact scan header, rejecting wrong lengths, RFC 7748
    /// low-order points, and non-canonical X25519 ephemeral public keys.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != COMPACT_NOTE_HEADER_BYTES {
            return None;
        }
        let view_tag = bytes[0];
        let eph_pk: [u8; 32] = bytes[1..33].try_into().ok()?;
        if !xcr_crypto::is_canonical_high_order_x25519_point(&eph_pk) {
            return None;
        }
        let shard_hint = u16::from_le_bytes([bytes[33], bytes[34]]);
        Some(Self {
            view_tag,
            eph_pk,
            shard_hint,
        })
    }
}

/// A note as published on chain: its commitment and its contents encrypted to the recipient.
///
/// - Legacy V1 notes (`ephemeral_x25519: None`, `pq_view_tag: false`) write `view_tag = 0`.
/// - Tagged V2 notes (`ephemeral_x25519: Some(eph_pub)`, `pq_view_tag: false`) populate `view_tag`
///   via [`cheap_kex_view_tag`] so wallets can bypass ~255/256 ML-KEM-768 decapsulations.
/// - PQ-hardened V3 notes (`pq_view_tag: true`) derive `view_tag` from the combined
///   X25519 + ML-KEM-768 shared secret via [`pq_view_tag_v3`] (closing the 8-bit quantum leak of
///   an X25519-only view tag), and may carry `scan_hint` (`P-05` FMD/NMT prefix) and
///   `out_ciphertext` (`P-03` Outgoing Viewing Key receipt).
/// - `payload` is always [`NOTE_PLAINTEXT_BYTES`] (`546`) bytes (fixed-size memo padding).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedNote {
    pub cm: Digest,
    /// 1-byte scan tag (`0` for V1; X25519 cheap-KEX for V2; combined PQ+X25519 for V3).
    pub view_tag: u8,
    /// Ephemeral X25519 public key paired with `view_tag` (`None` for legacy V1 notes).
    pub ephemeral_x25519: Option<[u8; 32]>,
    pub kem_ciphertext: Vec<u8>,
    pub payload: Vec<u8>,
    pub mac: [u8; 32],
    /// When `true`, `view_tag` was derived using the combined PQ ML-KEM-768 + X25519 secret
    /// ([`pq_view_tag_v3`]) instead of X25519 alone.
    pub pq_view_tag: bool,
    /// Extensible 4-byte scan hint (`P-05` bucketed fuzzy message detection / NMT prefix).
    pub scan_hint: [u8; 4],
    /// Extensible Outgoing Viewing Key receipt ciphertext (`P-03`), empty when unused.
    pub out_ciphertext: Vec<u8>,
}

impl EncryptedNote {
    /// `true` iff any V3 extension field (`pq_view_tag`, `scan_hint`, `out_ciphertext`) is set.
    #[inline]
    pub fn has_v3_extensions(&self) -> bool {
        self.pq_view_tag || self.scan_hint != [0u8; 4] || !self.out_ciphertext.is_empty()
    }

    /// Extracts the 35-byte shard-scoped [`CompactNoteHeader`] for mobile light-client scanning.
    ///
    /// Returns `Some` for V2 cheap-KEX tagged notes (`!pq_view_tag` with a non-zero
    /// `ephemeral_x25519` public key), and `None` for legacy V1 untagged notes (no ephemeral key)
    /// or V3 PQ-tag notes (`pq_view_tag == true`, whose tag intentionally requires ML-KEM-768
    /// decapsulation).
    pub fn compact_header(&self, shard_hint: u16) -> Option<CompactNoteHeader> {
        if self.pq_view_tag {
            return None;
        }
        let eph_pk = self.ephemeral_x25519?;
        if !xcr_crypto::is_canonical_high_order_x25519_point(&eph_pk) {
            return None;
        }
        Some(CompactNoteHeader {
            view_tag: self.view_tag,
            eph_pk,
            shard_hint,
        })
    }
}

/// Derives the 1-byte cheap-KEX scan view tag from `(x25519_ss, eph_pub)` under
/// `"XCR.POOL.NOTE.CHEAPKEX.V1"`, allowing 35-byte [`CompactNoteHeader`] mobile pre-filtering
/// without downloading the 32-byte commitment or 1,088-byte ML-KEM-768 ciphertext.
#[inline]
pub fn compact_view_tag(x25519_ss: &[u8; 32], eph_pub: &[u8; 32]) -> u8 {
    domain_hash(
        "XCR.POOL.NOTE.CHEAPKEX.V1",
        &[b"view_tag", x25519_ss, eph_pub],
    )
    .0[0]
}

/// Derives a 1-byte cheap-KEX view tag from an ephemeral X25519 shared secret and ephemeral
/// public key under `"XCR.POOL.NOTE.CHEAPKEX.V1"`.
///
/// `_cm` is retained for API compatibility; full note authenticity (`cm`, `view_tag`, `eph_pub`,
/// `payload`) is enforced by the 256-bit note MAC upon decryption.
#[inline]
pub fn cheap_kex_view_tag(x25519_ss: &[u8; 32], eph_pub: &[u8; 32], _cm: &Digest) -> u8 {
    compact_view_tag(x25519_ss, eph_pub)
}

/// Derives a post-quantum V3 1-byte view tag from the **combined** X25519 and ML-KEM-768 shared
/// secrets, closing the 8-bit quantum leak of an X25519-only view tag.
#[inline]
pub fn pq_view_tag_v3(
    x25519_ss: &[u8; 32],
    kem_ss: &[u8; 32],
    eph_pub: &[u8; 32],
    cm: &Digest,
) -> u8 {
    domain_hash(
        PQ_VIEW_TAG_V3_DOMAIN,
        &[x25519_ss, kem_ss, eph_pub, &digest_bytes(cm)],
    )
    .0[0]
}

/// Derives the V3 hybrid note encryption/MAC shared secret from **both** `x25519_ss` and `kem_ss`
/// bound to `(eph_pub, kem_ciphertext, cm)` (matching `xcr-crypto/src/stealth.rs`), so breaking
/// ML-KEM-768 alone (or X25519 alone) cannot decrypt a V3 shielded note.
#[inline]
pub fn derive_note_shared_secret_v3(
    x25519_ss: &[u8; 32],
    kem_ss: &[u8; 32],
    eph_pub: &[u8; 32],
    kem_ciphertext: &[u8],
    cm: &Digest,
) -> [u8; 32] {
    domain_hash(
        NOTE_HYBRID_SHARED_V3_DOMAIN,
        &[
            x25519_ss,
            kem_ss,
            eph_pub,
            kem_ciphertext,
            &digest_bytes(cm),
        ],
    )
    .0
}

/// Creates a native `XCR` note of `value` for `to` and encrypts it. `entropy` must be fresh secret
/// randomness (it picks the note randomness, the ML-KEM encapsulation, and when `to.scan_pub` is
/// `Some`, the ephemeral X25519 key for the 1-byte view tag).
pub fn create_note(
    to: &ShieldedAddress,
    value: u64,
    memo: &[u8],
    entropy: &[u8; 32],
) -> Option<(Note, EncryptedNote)> {
    create_note_with_asset(to, value, Hash32(NATIVE_ASSET_ID), memo, entropy)
}

/// Creates a note of `value` carrying `asset_id` (`Hash32::ZERO` = native `XCR`) for `to` and
/// encrypts it using **V3 PQ-hardened view tags** (`pq_view_tag = true`, deriving the view tag
/// from hybrid `x25519_ss || kem_ss` or ML-KEM-768 alone so a quantum X25519 break cannot cluster
/// a wallet's notes, `B-02`).
pub fn create_note_with_asset(
    to: &ShieldedAddress,
    value: u64,
    asset_id: Hash32,
    memo: &[u8],
    entropy: &[u8; 32],
) -> Option<(Note, EncryptedNote)> {
    create_note_v3_with_asset(to, value, asset_id, memo, entropy, [0u8; 4], Vec::new())
}

/// Legacy V2 classical-X25519 view-tag note creator retained strictly for backward-compatibility
/// decode tests (`B-02`). Production wallets MUST use [`create_note`] / [`create_note_v3`].
#[cfg(test)]
pub(crate) fn create_note_v2_legacy_for_test(
    to: &ShieldedAddress,
    value: u64,
    asset_id: Hash32,
    memo: &[u8],
    entropy: &[u8; 32],
) -> Option<(Note, EncryptedNote)> {
    let max_memo = if asset_id.0 == NATIVE_ASSET_ID {
        MAX_MEMO_BYTES
    } else {
        MAX_ASSET_MEMO_BYTES
    };
    if value > MAX_NOTE_VALUE || memo.len() > max_memo {
        return None;
    }
    let rs = fp4_from("XCR.POOL.NOTE.R.V1", entropy);
    let note = Note::new_asset(
        value,
        to.owner,
        [rs[0], rs[1], rs[2]],
        asset_id,
        memo.to_vec(),
    )
    .with_diversifier(to.diversifier);
    let cm = note.commitment();
    let (view_tag, ephemeral_x25519) = match to.scan_pub {
        Some(scan_pub) => {
            let (eph_pub, mut x_ss) = derive_x25519_ephemeral(entropy, &scan_pub)?;
            let tag = cheap_kex_view_tag(&x_ss, &eph_pub, &cm);
            zeroize_bytes(&mut x_ss);
            (tag, Some(eph_pub))
        }
        None => (0, None),
    };
    encrypt_note_inner(
        to,
        note,
        cm,
        entropy,
        view_tag,
        ephemeral_x25519,
        false,
        [0u8; 4],
        Vec::new(),
    )
}

/// Creates a V3 PQ-hardened encrypted native `XCR` note whose `view_tag`, payload keystream, and
/// MAC are all derived from the **hybrid** `x25519_ss || kem_ss` shared secret (or ML-KEM-768
/// alone when `to.scan_pub` is `None`), attaching optional `scan_hint` (`P-05`) and
/// `out_ciphertext` (`P-03`).
pub fn create_note_v3(
    to: &ShieldedAddress,
    value: u64,
    memo: &[u8],
    entropy: &[u8; 32],
    scan_hint: [u8; 4],
    out_ciphertext: Vec<u8>,
) -> Option<(Note, EncryptedNote)> {
    create_note_v3_with_asset(
        to,
        value,
        Hash32(NATIVE_ASSET_ID),
        memo,
        entropy,
        scan_hint,
        out_ciphertext,
    )
}

/// Creates a V3 PQ-hardened encrypted note carrying an arbitrary L1 `asset_id` (`Hash32::ZERO` =
/// native `XCR`) for the Post-Quantum Multi-Asset Shielded Pool (PQ-MASP).
#[allow(clippy::too_many_arguments)]
pub fn create_note_v3_with_asset(
    to: &ShieldedAddress,
    value: u64,
    asset_id: Hash32,
    memo: &[u8],
    entropy: &[u8; 32],
    scan_hint: [u8; 4],
    out_ciphertext: Vec<u8>,
) -> Option<(Note, EncryptedNote)> {
    let max_memo = if asset_id.0 == NATIVE_ASSET_ID {
        MAX_MEMO_BYTES
    } else {
        MAX_ASSET_MEMO_BYTES
    };
    if value > MAX_NOTE_VALUE
        || memo.len() > max_memo
        || out_ciphertext.len() > MAX_OUT_CIPHERTEXT_BYTES
    {
        return None;
    }
    let rs = fp4_from("XCR.POOL.NOTE.R.V1", entropy);
    let note = Note::new_asset(
        value,
        to.owner,
        [rs[0], rs[1], rs[2]],
        asset_id,
        memo.to_vec(),
    )
    .with_diversifier(to.diversifier);
    let cm = note.commitment();
    let mut m = domain_hash("XCR.POOL.NOTE.KEM.V1", &[entropy]).0;
    let res = ML_KEM_768.encapsulate_internal(&to.kem_ek, &m);
    zeroize_bytes(&mut m);
    let (mut kem_ss, kem_ciphertext) = res.ok()?;
    let (view_tag, ephemeral_x25519, mut enc_ss) = match to.scan_pub {
        Some(scan_pub) => {
            let Some((eph_pub, mut x_ss)) = derive_x25519_ephemeral(entropy, &scan_pub) else {
                zeroize_bytes(&mut kem_ss);
                return None;
            };
            let tag = pq_view_tag_v3(&x_ss, &kem_ss, &eph_pub, &cm);
            let combined =
                derive_note_shared_secret_v3(&x_ss, &kem_ss, &eph_pub, &kem_ciphertext, &cm);
            zeroize_bytes(&mut x_ss);
            zeroize_bytes(&mut kem_ss);
            (tag, Some(eph_pub), combined)
        }
        None => {
            let tag = note_view_tag(&kem_ss);
            (tag, None, kem_ss)
        }
    };
    let mut plain = encode_note_plaintext(&note);
    let payload = xor_keystream(&enc_ss, &plain);
    xcr_crypto::zeroize_vec(&mut plain);
    let mac = mac_for_note_ext(
        &enc_ss,
        &cm,
        view_tag,
        ephemeral_x25519.as_ref(),
        &payload,
        true,
        &scan_hint,
        &out_ciphertext,
    );
    zeroize_bytes(&mut enc_ss);
    Some((
        note,
        EncryptedNote {
            cm,
            view_tag,
            ephemeral_x25519,
            kem_ciphertext,
            payload,
            mac,
            pq_view_tag: true,
            scan_hint,
            out_ciphertext,
        },
    ))
}

fn derive_x25519_ephemeral(
    entropy: &[u8; 32],
    scan_pub: &[u8; 32],
) -> Option<([u8; 32], [u8; 32])> {
    if !xcr_crypto::is_canonical_high_order_x25519_point(scan_pub) {
        return None;
    }
    let mut eph_hash = domain_hash("XCR.POOL.NOTE.CHEAPKEX.V1", &[b"eph_sk", entropy]);
    let mut eph_sk = eph_hash.0;
    zeroize_bytes(&mut eph_hash.0);
    let eph_pub = xcr_crypto::x25519_basepoint(&eph_sk);
    let mut x_ss = xcr_crypto::x25519(&eph_sk, scan_pub);
    zeroize_bytes(&mut eph_sk);
    if ct_eq_slice(&x_ss, &[0u8; 32]) || !xcr_crypto::is_canonical_high_order_x25519_point(&eph_pub)
    {
        zeroize_bytes(&mut x_ss);
        return None;
    }
    Some((eph_pub, x_ss))
}

pub(super) fn encode_note_plaintext(note: &Note) -> Vec<u8> {
    let mut plain = vec![0u8; NOTE_PLAINTEXT_BYTES];
    plain[..8].copy_from_slice(&note.value.to_le_bytes());
    for (i, x) in note.r.iter().enumerate() {
        plain[8 + i * 8..16 + i * 8].copy_from_slice(&x.value().to_le_bytes());
    }
    if note.asset_id == NATIVE_ASSET_ID {
        let memo_len = note.memo.len().min(MAX_MEMO_BYTES);
        let len_u16 = u16::try_from(memo_len).unwrap_or(MAX_MEMO_BYTES as u16);
        plain[32..34].copy_from_slice(&len_u16.to_le_bytes());
        plain[34..34 + memo_len].copy_from_slice(&note.memo[..memo_len]);
    } else {
        let memo_len = note.memo.len().min(MAX_ASSET_MEMO_BYTES);
        let meta =
            u16::try_from(memo_len).unwrap_or(MAX_ASSET_MEMO_BYTES as u16) | NOTE_PLAIN_FLAG_ASSET;
        plain[32..34].copy_from_slice(&meta.to_le_bytes());
        plain[34..66].copy_from_slice(&note.asset_id);
        plain[66..66 + memo_len].copy_from_slice(&note.memo[..memo_len]);
    }
    plain
}

#[cfg(test)]
fn create_note_with_view_tag(
    to: &ShieldedAddress,
    value: u64,
    memo: &[u8],
    entropy: &[u8; 32],
    view_tag: u8,
) -> Option<(Note, EncryptedNote)> {
    if value > MAX_NOTE_VALUE || memo.len() > MAX_MEMO_BYTES {
        return None;
    }
    let rs = fp4_from("XCR.POOL.NOTE.R.V1", entropy);
    let note = Note {
        owner: to.owner,
        value,
        r: [rs[0], rs[1], rs[2]],
        memo: memo.to_vec(),
        asset_id: NATIVE_ASSET_ID,
        script_root: DEFAULT_SCRIPT_ROOT,
        diversifier: to.diversifier,
    };
    let cm = note.commitment();
    encrypt_note_inner(
        to,
        note,
        cm,
        entropy,
        view_tag,
        None,
        false,
        [0u8; 4],
        Vec::new(),
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn encrypt_note_inner(
    to: &ShieldedAddress,
    note: Note,
    cm: Digest,
    entropy: &[u8; 32],
    view_tag: u8,
    ephemeral_x25519: Option<[u8; 32]>,
    pq_view_tag: bool,
    scan_hint: [u8; 4],
    out_ciphertext: Vec<u8>,
) -> Option<(Note, EncryptedNote)> {
    let mut m = domain_hash("XCR.POOL.NOTE.KEM.V1", &[entropy]).0;
    let res = ML_KEM_768.encapsulate_internal(&to.kem_ek, &m);
    zeroize_bytes(&mut m);
    let (mut ss, kem_ciphertext) = res.ok()?;
    let mut plain = encode_note_plaintext(&note);
    let payload = xor_keystream(&ss, &plain);
    xcr_crypto::zeroize_vec(&mut plain);
    let mac = mac_for_note_ext(
        &ss,
        &cm,
        view_tag,
        ephemeral_x25519.as_ref(),
        &payload,
        pq_view_tag,
        &scan_hint,
        &out_ciphertext,
    );
    zeroize_bytes(&mut ss);
    Some((
        note,
        EncryptedNote {
            cm,
            view_tag,
            ephemeral_x25519,
            kem_ciphertext,
            payload,
            mac,
            pq_view_tag,
            scan_hint,
            out_ciphertext,
        },
    ))
}

/// Domain of the cheap-scan view-tag KEX (`XCR.POOL.NOTE.CHEAPKEX.V1`).
/// Distinct from [`note_view_tag`], which hashes the ML-KEM shared secret.
pub const RECIPIENT_VIEW_TAG_DOMAIN: &str = "XCR.POOL.NOTE.CHEAPKEX.V1";

pub(super) fn xor_keystream(ss: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let mut x = Shake256::new();
    x.update(b"XCR.POOL.NOTE.ENC.V1").update(ss);
    let mut ks = vec![0u8; data.len()];
    x.finalize_xof().squeeze(&mut ks);
    let out: Vec<u8> = data.iter().zip(&ks).map(|(&a, &b)| a ^ b).collect();
    xcr_crypto::zeroize_vec(&mut ks);
    out
}

#[allow(clippy::too_many_arguments)]
pub(super) fn mac_for_note_ext(
    ss: &[u8; 32],
    cm: &Digest,
    view_tag: u8,
    ephemeral_x25519: Option<&[u8; 32]>,
    payload: &[u8],
    pq_view_tag: bool,
    scan_hint: &[u8; 4],
    out_ciphertext: &[u8],
) -> [u8; 32] {
    if !pq_view_tag && scan_hint == &[0u8; 4] && out_ciphertext.is_empty() {
        return mac_for_note(ss, cm, view_tag, ephemeral_x25519, payload);
    }
    let cm_bytes = digest_bytes(cm);
    let tag = [view_tag];
    let flags = [u8::from(pq_view_tag)];
    match ephemeral_x25519 {
        Some(eph_pub) => {
            domain_hash(
                "XCR.POOL.NOTE.MAC.V3",
                &[
                    ss,
                    &cm_bytes,
                    &tag,
                    eph_pub,
                    payload,
                    &flags,
                    scan_hint,
                    out_ciphertext,
                ],
            )
            .0
        }
        None => {
            domain_hash(
                "XCR.POOL.NOTE.MAC.V3",
                &[
                    ss,
                    &cm_bytes,
                    &tag,
                    payload,
                    &flags,
                    scan_hint,
                    out_ciphertext,
                ],
            )
            .0
        }
    }
}

pub(super) fn mac_for_note(
    ss: &[u8; 32],
    cm: &Digest,
    view_tag: u8,
    ephemeral_x25519: Option<&[u8; 32]>,
    payload: &[u8],
) -> [u8; 32] {
    let cm_bytes = digest_bytes(cm);
    let tag = [view_tag];
    match ephemeral_x25519 {
        Some(eph_pub) => {
            domain_hash(
                "XCR.POOL.NOTE.MAC.V1",
                &[ss, &cm_bytes, &tag, eph_pub, payload],
            )
            .0
        }
        None => domain_hash("XCR.POOL.NOTE.MAC.V1", &[ss, &cm_bytes, &tag, payload]).0,
    }
}

pub fn digest_bytes(d: &[Fp; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (c, x) in out.as_chunks_mut::<8>().0.iter_mut().zip(d) {
        c.copy_from_slice(&x.value().to_le_bytes());
    }
    out
}

pub fn digest_from_bytes(b: &[u8]) -> Option<[Fp; 4]> {
    if b.len() != 32 {
        return None;
    }
    let mut out = [Fp::ZERO; 4];
    for (o, c) in out.iter_mut().zip(b.as_chunks::<8>().0) {
        *o = Fp::from_canonical(u64::from_le_bytes(*c))?;
    }
    Some(out)
}

/// Derives a 1-byte encrypted view tag (`0..=255`) from the `ML-KEM-768` shared secret `ss`
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #17), letting scanning wallets skip `99.6%` (`255/256`) of
/// non-matching note AEAD decryptions and MAC checks across multi-decade histories.
#[inline]
pub fn note_view_tag(ss: &[u8; 32]) -> u8 {
    domain_hash("XCR.POOL.NOTE.VIEWTAG.V1", &[ss]).0[0]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::keys::SpendingKey;

    #[test]
    fn note_mac_authenticates_view_tag_and_rejects_tampering() {
        let bob = SpendingKey::from_seed(&[0x17; 32]);
        let address = bob.address();
        let entropy = [0x44; 32];
        let custom_tag = 0x5Au8;
        let (plain, genesis) =
            create_note_with_view_tag(&address, 9, b"scan", &entropy, 0).unwrap();
        let (plain_tagged, tagged) =
            create_note_with_view_tag(&address, 9, b"scan", &entropy, custom_tag).unwrap();
        assert_eq!(plain, plain_tagged);
        assert_eq!(genesis.view_tag, 0);
        assert_eq!(genesis.cm, tagged.cm);
        assert_eq!(genesis.payload, tagged.payload);
        assert_eq!(genesis.kem_ciphertext, tagged.kem_ciphertext);
        assert_eq!(tagged.view_tag, custom_tag);
        // MAC covers `view_tag`, so both decrypt cleanly and tampering with `view_tag` is rejected.
        let ivk = bob.incoming_viewing_key();
        assert_eq!(ivk.decrypt(&genesis), Some(plain));
        assert_eq!(ivk.decrypt(&tagged), Some(plain_tagged));

        let mut mismatched = tagged.clone();
        mismatched.view_tag = tagged.view_tag.wrapping_add(1);
        assert_eq!(ivk.decrypt(&mismatched), None);

        let mut genesis_tampered = genesis.clone();
        genesis_tampered.view_tag = 1;
        assert_eq!(ivk.decrypt(&genesis_tampered), None);
    }

    #[test]
    fn v3_note_uses_hybrid_x25519_and_kem_kdf_so_kem_alone_cannot_decrypt() {
        let bob = SpendingKey::from_seed(&[0x51; 32]);
        let alice = SpendingKey::from_seed(&[0x52; 32]);
        let bob_tagged = bob.tagged_address();
        let bob_untagged = bob.address();
        let entropy = [0x66; 32];

        let (v2_note, v2_enc) = create_note_v2_legacy_for_test(
            &bob_tagged,
            12_345,
            Hash32(NATIVE_ASSET_ID),
            b"hybrid-secret",
            &entropy,
        )
        .expect("v2 tagged note");
        let (v3_note, v3_enc) = create_note_v3(
            &bob_tagged,
            12_345,
            b"hybrid-secret",
            &entropy,
            [1, 2, 3, 4],
            vec![0xAA, 0xBB],
        )
        .expect("v3 hybrid note");

        assert_eq!(v2_note, v3_note);
        assert_eq!(v2_enc.kem_ciphertext, v3_enc.kem_ciphertext);
        assert_eq!(v2_enc.ephemeral_x25519, v3_enc.ephemeral_x25519);
        // Unlike V2 (ML-KEM-only payload keystream), V3 mixes X25519 + ML-KEM so the encrypted
        // payload and MAC differ completely from the ML-KEM-only encryption.
        assert_ne!(v3_enc.payload, v2_enc.payload);
        assert_ne!(v3_enc.mac, v2_enc.mac);

        // Recipient decrypts cleanly; unrelated recipient fails.
        let bob_ivk = bob.incoming_viewing_key();
        assert_eq!(
            bob_ivk.decrypt_with_stats(&v3_enc),
            (Some(v3_note.clone()), true)
        );
        assert_eq!(alice.incoming_viewing_key().decrypt(&v3_enc), None);

        // An attacker who breaks ML-KEM-768 and recovers `kem_ss` (without X25519 `x_ss`) CANNOT
        // decrypt `v3_enc.payload` or match `v3_enc.mac`!
        let kem_ss = ML_KEM_768
            .decapsulate(&bob_ivk.kem_dk, &v3_enc.kem_ciphertext)
            .expect("kem decaps");
        let wrong_plain = xor_keystream(&kem_ss, &v3_enc.payload);
        assert_ne!(wrong_plain, encode_note_plaintext(&v3_note));
        let wrong_mac = mac_for_note_ext(
            &kem_ss,
            &v3_enc.cm,
            v3_enc.view_tag,
            v3_enc.ephemeral_x25519.as_ref(),
            &v3_enc.payload,
            true,
            &v3_enc.scan_hint,
            &v3_enc.out_ciphertext,
        );
        assert_ne!(wrong_mac, v3_enc.mac);

        // Changing recipient's X25519 scan_pub changes the derived keystream & MAC even when the
        // ML-KEM key and entropy are identical.
        let mut alt_scan_addr = bob_tagged.clone();
        alt_scan_addr.scan_pub = Some(alice.scan_pub());
        let (_, v3_alt) = create_note_v3(
            &alt_scan_addr,
            12_345,
            b"hybrid-secret",
            &entropy,
            [1, 2, 3, 4],
            vec![0xAA, 0xBB],
        )
        .expect("v3 alt scan note");
        assert_ne!(v3_alt.payload, v3_enc.payload);
        assert_eq!(bob_ivk.decrypt(&v3_alt), None);

        // Untagged V3 address (scan_pub: None) still round-trips via ML-KEM fallback.
        let (u_note, u_enc) = create_note_v3(
            &bob_untagged,
            777,
            b"untagged-v3",
            &[0x77; 32],
            [9, 8, 7, 6],
            Vec::new(),
        )
        .expect("untagged v3");
        assert_eq!(u_enc.ephemeral_x25519, None);
        assert_eq!(bob_ivk.decrypt(&u_enc), Some(u_note));
    }

    #[test]
    fn compact_note_header_roundtrips_35_bytes_matches_owner_and_rejects_non_owners() {
        let bob = SpendingKey::from_seed(&[0xC1; 32]);
        let alice = SpendingKey::from_seed(&[0xC2; 32]);
        let bob_ivk = bob.incoming_viewing_key();
        let alice_ivk = alice.incoming_viewing_key();

        // V1 untagged and V3 PQ-tag notes do not produce X25519-only compact headers.
        let (_, v1_enc) = create_note(&bob.address(), 100, b"v1", &[0x01; 32]).unwrap();
        assert_eq!(v1_enc.compact_header(7), None);
        let (_, v3_enc) = create_note_v3(
            &bob.tagged_address(),
            100,
            b"v3",
            &[0x02; 32],
            [0; 4],
            Vec::new(),
        )
        .unwrap();
        assert_eq!(v3_enc.compact_header(7), None);

        // V2 tagged note (both base and diversified addresses) produces an exact 35-byte header.
        let shard_hint = 0x03A7u16;
        let (bob_note, bob_enc) = create_note_v2_legacy_for_test(
            &bob.tagged_address(),
            42_000,
            Hash32(NATIVE_ASSET_ID),
            b"mobile",
            &[0x03; 32],
        )
        .unwrap();
        let hdr = bob_enc
            .compact_header(shard_hint)
            .expect("v2 tagged note has compact header");
        assert_eq!(hdr.view_tag, bob_enc.view_tag);
        assert_eq!(hdr.eph_pk, bob_enc.ephemeral_x25519.unwrap());
        assert_eq!(hdr.shard_hint, shard_hint);

        let raw = hdr.to_bytes();
        assert_eq!(raw.len(), COMPACT_NOTE_HEADER_BYTES);
        assert_eq!(COMPACT_NOTE_HEADER_BYTES, 35);
        let decoded = CompactNoteHeader::from_bytes(&raw).expect("35-byte roundtrip");
        assert_eq!(decoded, hdr);
        assert!(CompactNoteHeader::from_bytes(&raw[..34]).is_none());
        let mut too_long = raw.to_vec();
        too_long.push(0);
        assert!(CompactNoteHeader::from_bytes(&too_long).is_none());

        // Zero eph_pk is rejected on wire and by matcher.
        let mut zero_pk = raw;
        zero_pk[1..33].fill(0);
        assert!(CompactNoteHeader::from_bytes(&zero_pk).is_none());
        let zero_hdr = CompactNoteHeader {
            view_tag: 0,
            eph_pk: [0u8; 32],
            shard_hint,
        };
        assert!(!bob_ivk.matches_compact_header(&zero_hdr));

        // Owner matches both base and diversified headers, and shard-scoped filter enforces shard.
        assert!(bob_ivk.matches_compact_header(&decoded));
        assert!(bob_ivk.matches_compact_header_for_shard(&decoded, shard_hint));
        assert!(!bob_ivk.matches_compact_header_for_shard(&decoded, shard_hint + 1));
        assert_eq!(bob_ivk.decrypt(&bob_enc), Some(bob_note));

        let div = [0x5Au8; 16];
        let (div_note, div_enc) = create_note_v2_legacy_for_test(
            &bob.diversified_address(div),
            999,
            Hash32(NATIVE_ASSET_ID),
            b"div",
            &[0x04; 32],
        )
        .unwrap();
        let div_hdr = div_enc.compact_header(42).expect("diversified compact hdr");
        assert!(bob_ivk.matches_compact_header_diversified(&div_hdr, &div));
        assert!(!bob_ivk.matches_compact_header(&div_hdr));
        assert_eq!(bob_ivk.decrypt_diversified(&div_enc, &div), Some(div_note));

        // Statistical check: 100% true positive for Bob and ~255/256 rejection for Alice over 1,024 notes.
        let mut bob_hits = 0usize;
        let mut alice_hits = 0usize;
        for i in 0u32..1_024 {
            let entropy = domain_hash("XCR.TEST.COMPACT_HDR.ENTROPY", &[&i.to_le_bytes()]).0;
            let (_, enc) = create_note_v2_legacy_for_test(
                &bob.tagged_address(),
                u64::from(i + 1),
                Hash32(NATIVE_ASSET_ID),
                b"",
                &entropy,
            )
            .unwrap();
            let h = enc.compact_header((i % 1024) as u16).unwrap();
            let round = CompactNoteHeader::from_bytes(&h.to_bytes()).unwrap();
            if bob_ivk.matches_compact_header(&round) {
                bob_hits += 1;
            }
            if alice_ivk.matches_compact_header(&round) {
                alice_hits += 1;
            }
        }
        assert_eq!(bob_hits, 1_024, "every owner header must match");
        // Expected false-positive hits for Alice: 1024 / 256 = 4 (~99.6% rejected).
        assert!(
            alice_hits <= 20,
            "expected ~4/1024 non-owner false positives (~255/256 rejection), got {alice_hits}"
        );
    }

    #[test]
    fn multi_asset_note_constructor_and_v3_encryption_roundtrip() {
        let bob = SpendingKey::from_seed(&[0xD1; 32]);
        let alice = SpendingKey::from_seed(&[0xD2; 32]);
        let asset_a = Hash32([0xAA; 32]);
        let asset_b = Hash32([0xBB; 32]);

        // Note::new_asset binds distinct commitments for native XCR, Asset A, and Asset B.
        let rcm = [Fp::new(11), Fp::new(22), Fp::new(33)];
        let n_xcr = Note::new_asset(500, bob.owner(), rcm, Hash32::ZERO, b"xcr".to_vec());
        let n_a = Note::new_asset(500, bob.owner(), rcm, asset_a, b"a".to_vec());
        let n_b = Note::new_asset(500, bob.owner(), rcm, asset_b, b"b".to_vec());
        assert_eq!(n_xcr.commitment(), note_commitment(&bob.owner(), 500, &rcm));
        assert_ne!(n_a.commitment(), n_xcr.commitment());
        assert_ne!(n_b.commitment(), n_xcr.commitment());
        assert_ne!(n_a.commitment(), n_b.commitment());
        assert_eq!(n_a.asset_hash(), asset_a);

        // V3 encrypted multi-asset note maintains constant 546-byte payload and decrypts cleanly.
        let (note_v3, enc_v3) = create_note_v3_with_asset(
            &bob.tagged_address(),
            12_345,
            asset_a,
            b"usdc-shielded",
            &[0xD3; 32],
            [1, 2, 3, 4],
            vec![0xEF],
        )
        .expect("v3 multi-asset note");
        assert_eq!(enc_v3.payload.len(), NOTE_PLAINTEXT_BYTES);
        assert_eq!(note_v3.asset_id, asset_a.0);
        assert_eq!(bob.incoming_viewing_key().decrypt(&enc_v3), Some(note_v3));
        assert_eq!(alice.incoming_viewing_key().decrypt(&enc_v3), None);

        // Non-native memo cap is MAX_ASSET_MEMO_BYTES (480) to keep plaintext constant-size.
        assert!(
            create_note_v3_with_asset(
                &bob.tagged_address(),
                10,
                asset_a,
                &[0x11; MAX_ASSET_MEMO_BYTES],
                &[0xD4; 32],
                [0; 4],
                Vec::new(),
            )
            .is_some()
        );
        assert!(
            create_note_v3_with_asset(
                &bob.tagged_address(),
                10,
                asset_a,
                &[0x11; MAX_ASSET_MEMO_BYTES + 1],
                &[0xD4; 32],
                [0; 4],
                Vec::new(),
            )
            .is_none()
        );
    }

    #[test]
    fn note_debug_redacts_blinding_trapdoor_and_memo() {
        let note = Note::new_asset(
            777,
            [Fp::new(1); 4],
            [Fp::new(987_654_321), Fp::new(123_456_789), Fp::new(555_666)],
            Hash32::ZERO,
            b"super-secret-payroll-memo".to_vec(),
        );
        let dbg = alloc::format!("{note:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("987654321"));
        assert!(!dbg.contains("123456789"));
        assert!(!dbg.contains("555666"));
        assert!(!dbg.contains("super-secret-payroll-memo"));
        drop(note);
    }
}
