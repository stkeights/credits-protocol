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

//! Pure, zero-I/O local sealed blob codecs (`XCRNOTE1`, `XCRHTLC1`, `XCRVCH01`, `XCRMPAS1`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Changing the magic headers, key derivation domains, AEAD/MAC
//!   framing, or record layouts strands locally persisted wallet notebooks, open atomic swap
//!   preimages, pending bearer voucher recovery secrets, and micropass site-budget books.
//! - `[INTEROP-FROZEN]`: Micropass site envelope names (`XCR.GW.MICROPASS.SITE.V1`), paid
//!   challenge keys (`XCR.GW.MICROPASS.PAID.V1`), and voucher commitment references
//!   (`XCR.GW.VOUCHER_REF.V1`) are shared across wallet notebooks and gateway services.
//!
//! All functions in this module are strictly deterministic and accept explicit nonce bytes so
//! Layer-1 crates require zero OS randomness and zero filesystem access.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::hex::{hex_decode_array, hex_encode};
use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::{ct_eq_slice, domain_hash, zeroize_bytes, zeroize_vec};
use xcr_primitives::{Address, Amount, Hash32};

// ---- Magic headers ----------------------------------------------------------------------------

/// Magic header for encrypted wallet notebook blobs (`XCRNOTE1`).
pub const NOTEBOOK_MAGIC: [u8; 8] = *b"XCRNOTE1";
/// Magic header (and ChaCha20-Poly1305 AAD) for sealed HTLC preimage stores (`XCRHTLC1`).
pub const HTLC_STORE_MAGIC: [u8; 8] = *b"XCRHTLC1";
/// Magic header (and ChaCha20-Poly1305 AAD) for sealed bearer voucher stores (`XCRVCH01`).
pub const VOUCHER_STORE_MAGIC: [u8; 8] = *b"XCRVCH01";
/// Magic header (and ChaCha20-Poly1305 AAD) for sealed HTTP-402 micropass books (`XCRMPAS1`).
pub const MICROPASS_BOOK_MAGIC: [u8; 8] = *b"XCRMPAS1";

// ---- Domain-separation tags (each hashed strictly once via its constant) ----------------------

/// Domain tag deriving the 32-byte `XCRNOTE1` encryption/MAC key from the wallet seed.
pub const NOTEBOOK_KEY_DOMAIN: &str = "XCR.NOTEBOOK.KEY.V1";
/// Domain tag generating 32-byte keystream blocks for `XCRNOTE1`.
pub const NOTEBOOK_STREAM_DOMAIN: &str = "XCR.NOTEBOOK.STREAM.V1";
/// Domain tag authenticating `XCRNOTE1` ciphertext (`magic || nonce || ct`).
pub const NOTEBOOK_MAC_DOMAIN: &str = "XCR.NOTEBOOK.MAC.V1";

/// Domain tag deriving the 32-byte ChaCha20-Poly1305 key for `XCRHTLC1`.
pub const HTLC_STORE_KEY_DOMAIN: &str = "XCR.GW.HTLC_STORE_KEY.V1";

/// Domain tag deriving the 32-byte ChaCha20-Poly1305 key for `XCRVCH01`.
pub const VOUCHER_STORE_KEY_DOMAIN: &str = "XCR.GW.VOUCHER_STORE_KEY.V1";
/// Domain tag deriving the redacted activity-log reference `voucher:<16-hex>` from a voucher secret.
pub const VOUCHER_REF_DOMAIN: &str = "XCR.GW.VOUCHER_REF.V1";

/// Domain tag deriving the 32-byte ChaCha20-Poly1305 key for `XCRMPAS1`.
pub const MICROPASS_KEY_DOMAIN: &str = "XCR.GW.MICROPASS.KEY.V1";
/// Domain tag deriving the wallet notebook envelope name `web:<26-hex>` from a site origin.
pub const MICROPASS_SITE_DOMAIN: &str = "XCR.GW.MICROPASS.SITE.V1";
/// Domain tag deriving the 16-byte deduplication key of a paid HTTP-402 micropass challenge.
pub const MICROPASS_PAID_DOMAIN: &str = "XCR.GW.MICROPASS.PAID.V1";

// ===============================================================================================
// 1. Wallet Notebook (`XCRNOTE1`)
// ===============================================================================================

/// Derives the 32-byte symmetric key for `XCRNOTE1` from `seed`.
pub fn derive_notebook_key(seed: &[u8; 32]) -> [u8; 32] {
    domain_hash(NOTEBOOK_KEY_DOMAIN, &[seed]).0
}

fn notebook_xor_stream(key: &[u8; 32], nonce: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (i, chunk) in data.chunks(32).enumerate() {
        let mut ks = domain_hash(
            NOTEBOOK_STREAM_DOMAIN,
            &[key, nonce, &(i as u64).to_le_bytes()],
        )
        .0;
        out.extend(chunk.iter().zip(ks).map(|(b, k)| b ^ k));
        zeroize_bytes(&mut ks);
    }
    out
}

/// Seals `plaintext` into an `XCRNOTE1` blob using explicit 16-byte `nonce`:
/// `XCRNOTE1 (8B) || nonce (16B) || ciphertext (N) || mac[..16] (16B)`.
pub fn seal_notebook_bytes(seed: &[u8; 32], nonce: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let mut key = derive_notebook_key(seed);
    let ct = notebook_xor_stream(&key, nonce, plaintext);
    let mac = domain_hash(NOTEBOOK_MAC_DOMAIN, &[&key, &NOTEBOOK_MAGIC, nonce, &ct]).0;
    zeroize_bytes(&mut key);

    let mut out = Vec::with_capacity(8 + 16 + ct.len() + 16);
    out.extend_from_slice(&NOTEBOOK_MAGIC);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mac[..16]);
    out
}

/// Opens and authenticates an `XCRNOTE1` blob. Returns `None` on wrong magic, truncated input,
/// tampered ciphertext/nonce/tag, or wrong `seed`.
pub fn open_notebook_bytes(seed: &[u8; 32], raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 40 || raw[..8] != NOTEBOOK_MAGIC {
        return None;
    }
    let mut key = derive_notebook_key(seed);
    let nonce = &raw[8..24];
    let ct = &raw[24..raw.len() - 16];
    let tag = &raw[raw.len() - 16..];
    let mac = domain_hash(NOTEBOOK_MAC_DOMAIN, &[&key, &NOTEBOOK_MAGIC, nonce, ct]).0;
    if !ct_eq_slice(tag, &mac[..16]) {
        zeroize_bytes(&mut key);
        return None;
    }
    let pt = notebook_xor_stream(&key, nonce, ct);
    zeroize_bytes(&mut key);
    Some(pt)
}

// ===============================================================================================
// Shared ChaCha20-Poly1305 blob envelope (`magic(8) || nonce(12) || ct(N) || tag(16)`)
// ===============================================================================================

fn seal_chacha_blob(
    magic: &[u8; 8],
    key: &mut [u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut data = plaintext.to_vec();
    let tag = seal_in_place(key, nonce, magic, &mut data);
    zeroize_bytes(key);

    let mut sealed = Vec::with_capacity(8 + 12 + data.len() + 16);
    sealed.extend_from_slice(magic);
    sealed.extend_from_slice(nonce);
    sealed.extend_from_slice(&data);
    sealed.extend_from_slice(&tag);
    zeroize_vec(&mut data);
    sealed
}

fn open_chacha_blob(magic: &[u8; 8], key: &mut [u8; 32], raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 8 + 12 + 16 || raw[..8] != *magic {
        zeroize_bytes(key);
        return None;
    }
    let nonce: [u8; 12] = raw[8..20].try_into().ok()?;
    let tag: [u8; 16] = raw[raw.len() - 16..].try_into().ok()?;
    let mut data = raw[20..raw.len() - 16].to_vec();
    let ok = open_in_place(key, &nonce, magic, &mut data, &tag);
    zeroize_bytes(key);
    if !ok {
        zeroize_vec(&mut data);
        return None;
    }
    Some(data)
}

// ===============================================================================================
// 2. Sealed HTLC Preimage Store (`XCRHTLC1`)
// ===============================================================================================

/// One persisted HTLC atomic swap recovery record stored inside an `XCRHTLC1` blob.
#[derive(Clone, PartialEq, Eq)]
pub struct PersistedHtlcRecord {
    pub escrow_id: Hash32,
    pub preimage: [u8; 32],
    pub hashlock: Hash32,
    pub recipient: Address,
    pub amount_bits: u128,
    pub salt: [u8; 16],
    pub own_lock_expiry_unix: u64,
    pub counter_lock_must_expire_by_unix: u64,
    pub asset: String,
    pub created_unix: u64,
}

impl fmt::Debug for PersistedHtlcRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersistedHtlcRecord")
            .field("escrow_id", &self.escrow_id)
            .field("preimage", &"[redacted]")
            .field("hashlock", &self.hashlock)
            .field("recipient", &self.recipient)
            .field("amount_bits", &self.amount_bits)
            .field("salt", &self.salt)
            .field("own_lock_expiry_unix", &self.own_lock_expiry_unix)
            .field(
                "counter_lock_must_expire_by_unix",
                &self.counter_lock_must_expire_by_unix,
            )
            .field("asset", &self.asset)
            .field("created_unix", &self.created_unix)
            .finish()
    }
}

impl Drop for PersistedHtlcRecord {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.preimage);
    }
}

/// Derives the 32-byte ChaCha20-Poly1305 key for `XCRHTLC1` from `seed`.
pub fn derive_htlc_store_key(seed: &[u8; 32]) -> [u8; 32] {
    domain_hash(HTLC_STORE_KEY_DOMAIN, &[seed]).0
}

/// Seals raw `XCRHTLC1` plaintext bytes using explicit 12-byte `nonce`.
pub fn seal_htlc_store_bytes(seed: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    let mut key = derive_htlc_store_key(seed);
    seal_chacha_blob(&HTLC_STORE_MAGIC, &mut key, nonce, plaintext)
}

/// Opens and authenticates raw `XCRHTLC1` bytes.
pub fn open_htlc_store_bytes(seed: &[u8; 32], raw: &[u8]) -> Option<Vec<u8>> {
    let mut key = derive_htlc_store_key(seed);
    open_chacha_blob(&HTLC_STORE_MAGIC, &mut key, raw)
}

/// Encodes HTLC recovery records into the canonical tab-separated plaintext format.
pub fn encode_htlc_records_tsv(records: &[PersistedHtlcRecord]) -> String {
    let mut plain = String::new();
    for r in records {
        let clean_asset: String = r
            .asset
            .chars()
            .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
            .collect();
        plain.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            r.escrow_id.to_hex(),
            hex_encode(&r.preimage),
            r.hashlock.to_hex(),
            Hash32(r.recipient.0).to_hex(),
            r.amount_bits,
            hex_encode(&r.salt),
            r.own_lock_expiry_unix,
            r.counter_lock_must_expire_by_unix,
            r.created_unix,
            clean_asset,
        ));
    }
    plain
}

/// Decodes HTLC recovery records from the canonical tab-separated plaintext format.
pub fn decode_htlc_records_tsv(text: &str) -> Vec<PersistedHtlcRecord> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.splitn(10, '\t');
            let escrow_id = Hash32::from_bytes(hex_decode_array::<32>(f.next()?)?);
            let preimage = hex_decode_array::<32>(f.next()?)?;
            let hashlock = Hash32::from_bytes(hex_decode_array::<32>(f.next()?)?);
            let recipient = Address::from_bytes(hex_decode_array::<32>(f.next()?)?);
            let amount_bits = f.next()?.parse().ok()?;
            let salt = hex_decode_array::<16>(f.next()?)?;
            let own_lock_expiry_unix = f.next()?.parse().ok()?;
            let counter_lock_must_expire_by_unix = f.next()?.parse().ok()?;
            let created_unix = f.next()?.parse().ok()?;
            let asset = f.next()?.to_owned();
            Some(PersistedHtlcRecord {
                escrow_id,
                preimage,
                hashlock,
                recipient,
                amount_bits,
                salt,
                own_lock_expiry_unix,
                counter_lock_must_expire_by_unix,
                asset,
                created_unix,
            })
        })
        .collect()
}

/// Encodes and seals `records` into an `XCRHTLC1` blob using explicit 12-byte `nonce`.
pub fn seal_htlc_records(
    seed: &[u8; 32],
    nonce: &[u8; 12],
    records: &[PersistedHtlcRecord],
) -> Vec<u8> {
    let mut plain = encode_htlc_records_tsv(records).into_bytes();
    let sealed = seal_htlc_store_bytes(seed, nonce, &plain);
    zeroize_vec(&mut plain);
    sealed
}

/// Opens and parses an `XCRHTLC1` blob into its [`PersistedHtlcRecord`] list.
pub fn open_htlc_records(seed: &[u8; 32], raw: &[u8]) -> Option<Vec<PersistedHtlcRecord>> {
    let mut plain = open_htlc_store_bytes(seed, raw)?;
    let out = core::str::from_utf8(&plain)
        .ok()
        .map(decode_htlc_records_tsv);
    zeroize_vec(&mut plain);
    out
}

// ===============================================================================================
// 3. Sealed Bearer Voucher Store (`XCRVCH01`)
// ===============================================================================================

/// One persisted pending bearer voucher recovery record stored inside an `XCRVCH01` blob.
#[derive(Clone, PartialEq, Eq)]
pub struct PersistedVoucherRecord {
    pub one_time_address: Address,
    pub secret: [u8; 32],
    pub amount_bits: u128,
    pub created_unix: u64,
    pub status: String,
    pub memo: String,
}

impl fmt::Debug for PersistedVoucherRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersistedVoucherRecord")
            .field("one_time_address", &self.one_time_address)
            .field("secret", &"[redacted]")
            .field("amount_bits", &self.amount_bits)
            .field("created_unix", &self.created_unix)
            .field("status", &self.status)
            .field("memo", &self.memo)
            .finish()
    }
}

impl Drop for PersistedVoucherRecord {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret);
    }
}

/// Derives the 32-byte ChaCha20-Poly1305 key for `XCRVCH01` from `seed`.
pub fn derive_voucher_store_key(seed: &[u8; 32]) -> [u8; 32] {
    domain_hash(VOUCHER_STORE_KEY_DOMAIN, &[seed]).0
}

/// Computes the non-secret activity-log commitment reference `voucher:<16-hex>` for a voucher secret.
pub fn voucher_commitment_ref(secret: &[u8; 32]) -> String {
    format!(
        "voucher:{}",
        &domain_hash(VOUCHER_REF_DOMAIN, &[secret]).to_hex()[..16]
    )
}

/// Seals raw `XCRVCH01` plaintext bytes using explicit 12-byte `nonce`.
pub fn seal_voucher_store_bytes(seed: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    let mut key = derive_voucher_store_key(seed);
    seal_chacha_blob(&VOUCHER_STORE_MAGIC, &mut key, nonce, plaintext)
}

/// Opens and authenticates raw `XCRVCH01` bytes.
pub fn open_voucher_store_bytes(seed: &[u8; 32], raw: &[u8]) -> Option<Vec<u8>> {
    let mut key = derive_voucher_store_key(seed);
    open_chacha_blob(&VOUCHER_STORE_MAGIC, &mut key, raw)
}

/// Encodes pending bearer voucher records into the canonical tab-separated plaintext format.
pub fn encode_voucher_records_tsv(records: &[PersistedVoucherRecord]) -> String {
    let mut plain = String::new();
    for r in records {
        let clean_status: String = r
            .status
            .chars()
            .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
            .collect();
        let clean_memo: String = r
            .memo
            .chars()
            .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
            .collect();
        plain.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            Hash32(r.one_time_address.0).to_hex(),
            hex_encode(&r.secret),
            r.amount_bits,
            r.created_unix,
            clean_status,
            clean_memo,
        ));
    }
    plain
}

/// Decodes pending bearer voucher records from the canonical tab-separated plaintext format.
pub fn decode_voucher_records_tsv(text: &str) -> Vec<PersistedVoucherRecord> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.splitn(6, '\t');
            let one_time_address = Address::from_bytes(hex_decode_array::<32>(f.next()?)?);
            let secret = hex_decode_array::<32>(f.next()?)?;
            let amount_bits = f.next()?.parse().ok()?;
            let created_unix = f.next()?.parse().ok()?;
            let status = f.next()?.to_owned();
            let memo = f.next().unwrap_or("").to_owned();
            Some(PersistedVoucherRecord {
                one_time_address,
                secret,
                amount_bits,
                created_unix,
                status,
                memo,
            })
        })
        .collect()
}

/// Encodes and seals `records` into an `XCRVCH01` blob using explicit 12-byte `nonce`.
pub fn seal_voucher_records(
    seed: &[u8; 32],
    nonce: &[u8; 12],
    records: &[PersistedVoucherRecord],
) -> Vec<u8> {
    let mut plain = encode_voucher_records_tsv(records).into_bytes();
    let sealed = seal_voucher_store_bytes(seed, nonce, &plain);
    zeroize_vec(&mut plain);
    sealed
}

/// Opens and parses an `XCRVCH01` blob into its [`PersistedVoucherRecord`] list.
pub fn open_voucher_records(seed: &[u8; 32], raw: &[u8]) -> Option<Vec<PersistedVoucherRecord>> {
    let mut plain = open_voucher_store_bytes(seed, raw)?;
    let out = core::str::from_utf8(&plain)
        .ok()
        .map(decode_voucher_records_tsv);
    zeroize_vec(&mut plain);
    out
}

// ===============================================================================================
// 4. Sealed HTTP-402 Micropass Book (`XCRMPAS1`)
// ===============================================================================================

/// One site budget rule recorded in an `XCRMPAS1` micropass book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MicropassSiteRule {
    pub origin: String,
    pub ceiling: Amount,
}

/// Decoded contents of an `XCRMPAS1` micropass book (sites + paid challenge deduplication set).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MicropassBookData {
    pub sites: Vec<MicropassSiteRule>,
    /// `(16-byte paid challenge key, expiry unix timestamp)`.
    pub used: Vec<([u8; 16], u64)>,
}

/// Derives the 32-byte ChaCha20-Poly1305 key for `XCRMPAS1` from `seed`.
pub fn derive_micropass_key(seed: &[u8; 32]) -> [u8; 32] {
    domain_hash(MICROPASS_KEY_DOMAIN, &[seed]).0
}

/// Normalizes a website origin (`https://news.example` or `http://localhost:3000`, lowercase,
/// no path or invalid host characters).
pub fn normalize_micropass_origin(origin: &str) -> Option<String> {
    let o = origin.trim().to_ascii_lowercase();
    let host = o
        .strip_prefix("https://")
        .or_else(|| o.strip_prefix("http://"))?;
    (!host.is_empty()
        && o.len() <= 255
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b)))
    .then_some(o)
}

/// Derives the wallet notebook envelope name `web:<26-hex>` for a normalized site origin.
pub fn micropass_site_envelope_name(origin: &str) -> String {
    let h = domain_hash(MICROPASS_SITE_DOMAIN, &[origin.as_bytes()]);
    format!("web:{}", &h.to_hex()[..26])
}

/// Derives the 16-byte deduplication key for a paid HTTP-402 challenge `(recipient, challenge_id)`.
pub fn micropass_paid_challenge_key(recipient: &str, challenge_id: &str) -> [u8; 16] {
    let h = domain_hash(
        MICROPASS_PAID_DOMAIN,
        &[
            &(recipient.len() as u64).to_le_bytes(),
            recipient.as_bytes(),
            challenge_id.as_bytes(),
        ],
    );
    let mut key = [0u8; 16];
    key.copy_from_slice(&h.0[..16]);
    key
}

/// Seals raw `XCRMPAS1` plaintext bytes using explicit 12-byte `nonce`.
pub fn seal_micropass_book_bytes(seed: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    let mut key = derive_micropass_key(seed);
    seal_chacha_blob(&MICROPASS_BOOK_MAGIC, &mut key, nonce, plaintext)
}

/// Opens and authenticates raw `XCRMPAS1` bytes.
pub fn open_micropass_book_bytes(seed: &[u8; 32], raw: &[u8]) -> Option<Vec<u8>> {
    let mut key = derive_micropass_key(seed);
    open_chacha_blob(&MICROPASS_BOOK_MAGIC, &mut key, raw)
}

/// Encodes a [`MicropassBookData`] into its canonical tab-separated plaintext representation.
pub fn encode_micropass_book_tsv(book: &MicropassBookData) -> String {
    let mut out = String::new();
    for s in &book.sites {
        out.push_str(&format!("s\t{}\t{}\n", s.origin, s.ceiling.bits()));
    }
    for (key, exp) in &book.used {
        out.push_str(&format!("u\t{}\t{exp}\n", hex_encode(key)));
    }
    out
}

/// Decodes a [`MicropassBookData`] from its canonical tab-separated plaintext representation.
pub fn decode_micropass_book_tsv(text: &str) -> MicropassBookData {
    let mut book = MicropassBookData::default();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            ["s", origin, ceiling] => {
                if let (Some(origin), Ok(bits)) =
                    (normalize_micropass_origin(origin), ceiling.parse::<u128>())
                {
                    book.sites.push(MicropassSiteRule {
                        origin,
                        ceiling: Amount::from_bits(bits),
                    });
                }
            }
            ["u", key, exp] => {
                if let (Some(key), Ok(exp)) = (hex_decode_array::<16>(key), exp.parse::<u64>()) {
                    book.used.push((key, exp));
                }
            }
            _ => {}
        }
    }
    book
}

/// Encodes and seals `book` into an `XCRMPAS1` blob using explicit 12-byte `nonce`.
pub fn seal_micropass_book(seed: &[u8; 32], nonce: &[u8; 12], book: &MicropassBookData) -> Vec<u8> {
    let mut plain = encode_micropass_book_tsv(book).into_bytes();
    let sealed = seal_micropass_book_bytes(seed, nonce, &plain);
    zeroize_vec(&mut plain);
    sealed
}

/// Opens and decodes an `XCRMPAS1` blob into [`MicropassBookData`].
pub fn open_micropass_book(seed: &[u8; 32], raw: &[u8]) -> Option<MicropassBookData> {
    let mut plain = open_micropass_book_bytes(seed, raw)?;
    let out = core::str::from_utf8(&plain)
        .ok()
        .map(decode_micropass_book_tsv);
    zeroize_vec(&mut plain);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn notebook_blob_roundtrip_wire_layout_and_tamper_rejection() {
        let seed = [0x09u8; 32];
        let nonce = [0x12u8; 16];
        let pt = b"a\t0\t1\t1\nc\tMaya\taddress:9f2c41aa0b7e\t1\t1797336000\n";
        let sealed = seal_notebook_bytes(&seed, &nonce, pt);
        assert_eq!(&sealed[..8], &NOTEBOOK_MAGIC);
        assert_eq!(&sealed[8..24], &nonce);
        assert_eq!(sealed.len(), 8 + 16 + pt.len() + 16);
        assert!(!sealed.windows(4).any(|w| w == b"Maya"));

        assert_eq!(open_notebook_bytes(&seed, &sealed).unwrap(), pt);
        assert!(open_notebook_bytes(&[0x08u8; 32], &sealed).is_none());

        let mut flipped = sealed.clone();
        flipped[25] ^= 0x01;
        assert!(open_notebook_bytes(&seed, &flipped).is_none());

        let mut bad_magic = sealed.clone();
        bad_magic[0] ^= 0x01;
        assert!(open_notebook_bytes(&seed, &bad_magic).is_none());
        assert!(open_notebook_bytes(&seed, &sealed[..39]).is_none());
    }

    #[test]
    fn htlc_store_roundtrip_and_tamper_rejection() {
        let seed = [0x33u8; 32];
        let nonce = [0x44u8; 12];
        let rec = PersistedHtlcRecord {
            escrow_id: Hash32([0x11; 32]),
            preimage: [0x22; 32],
            hashlock: Hash32([0x33; 32]),
            recipient: Address::from_bytes([0x44; 32]),
            amount_bits: 5_000_000_000_000,
            salt: [0x55; 16],
            own_lock_expiry_unix: 1_800_014_400,
            counter_lock_must_expire_by_unix: 1_800_010_800,
            asset: "BTC-LN".to_owned(),
            created_unix: 1_800_000_000,
        };
        let sealed = seal_htlc_records(&seed, &nonce, core::slice::from_ref(&rec));
        assert_eq!(&sealed[..8], &HTLC_STORE_MAGIC);
        assert_eq!(&sealed[8..20], &nonce);
        assert!(!sealed.windows(6).any(|w| w == b"BTC-LN"));

        let opened = open_htlc_records(&seed, &sealed).unwrap();
        assert_eq!(opened, vec![rec]);
        assert!(open_htlc_records(&[0x99; 32], &sealed).is_none());

        let mut tampered = sealed.clone();
        tampered[22] ^= 0x80;
        assert!(open_htlc_records(&seed, &tampered).is_none());
    }

    #[test]
    fn voucher_store_roundtrip_and_commitment_ref() {
        let seed = [0x44u8; 32];
        let nonce = [0x55u8; 12];
        let secret = [0x99u8; 32];
        let rec = PersistedVoucherRecord {
            one_time_address: Address::from_bytes([0x22; 32]),
            secret,
            amount_bits: 5_000_000,
            created_unix: 1_800_000_000,
            status: "pending".to_owned(),
            memo: "gift".to_owned(),
        };
        let sealed = seal_voucher_records(&seed, &nonce, core::slice::from_ref(&rec));
        assert_eq!(&sealed[..8], &VOUCHER_STORE_MAGIC);
        assert!(!sealed.windows(8).any(|w| w == b"99999999"));

        let opened = open_voucher_records(&seed, &sealed).unwrap();
        assert_eq!(opened, vec![rec]);
        assert!(open_voucher_records(&[0x55; 32], &sealed).is_none());

        // Cross-blob domain separation: an XCRVCH01 blob cannot open as XCRHTLC1 or XCRMPAS1:
        assert!(open_htlc_store_bytes(&seed, &sealed).is_none());
        assert!(open_micropass_book_bytes(&seed, &sealed).is_none());

        let commit = voucher_commitment_ref(&secret);
        assert!(commit.starts_with("voucher:"));
        assert_eq!(commit.len(), "voucher:".len() + 16);
        assert!(!commit.contains(&hex_encode(&secret)));
    }

    #[test]
    fn micropass_book_and_key_derivations_roundtrip() {
        let seed = [0x07u8; 32];
        let nonce = [0x77u8; 12];

        assert_eq!(
            normalize_micropass_origin("HTTPS://News.Example").as_deref(),
            Some("https://news.example")
        );
        assert_eq!(
            normalize_micropass_origin("https://news.example/path"),
            None
        );
        assert_eq!(normalize_micropass_origin("javascript:alert(1)"), None);

        let env = micropass_site_envelope_name("https://news.example");
        assert_eq!(env.len(), 30);
        assert!(env.starts_with("web:"));
        assert_ne!(env, micropass_site_envelope_name("http://news.example"));

        let paid_key = micropass_paid_challenge_key("address/private:shop", "X402-1");
        assert_ne!(
            paid_key,
            micropass_paid_challenge_key("address/private:other", "X402-1")
        );
        assert_ne!(
            paid_key,
            micropass_paid_challenge_key("address/private:shop", "X402-2")
        );

        let book = MicropassBookData {
            sites: vec![MicropassSiteRule {
                origin: "https://news.example".to_owned(),
                ceiling: Amount::from_bits(20_000),
            }],
            used: vec![(paid_key, 2_000)],
        };
        let sealed = seal_micropass_book(&seed, &nonce, &book);
        assert_eq!(&sealed[..8], &MICROPASS_BOOK_MAGIC);
        assert!(!sealed.windows(12).any(|w| w == b"news.example"));
        assert_eq!(open_micropass_book(&seed, &sealed).unwrap(), book);
        assert!(open_micropass_book(&[0x08; 32], &sealed).is_none());

        let mut flipped = sealed.clone();
        flipped[25] ^= 1;
        assert!(open_micropass_book(&seed, &flipped).is_none());
    }
}
