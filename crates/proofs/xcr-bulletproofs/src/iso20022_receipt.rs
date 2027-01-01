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

//! Encrypted `ISO-20022` commercial invoice and travel-rule receipt envelopes (`Iso20022Memo`,
//! `EncryptedIso20022Receipt`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Off-chain compliance receipt envelope (no L1 consensus fork), but
//!   changing `ISO20022_AEAD_DOMAIN`, padding buckets, or framing breaks wallet/auditor decryption.

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use xcr_crypto::{chacha20poly1305, domain_hash};
use xcr_primitives::Amount;

/// Domain tag for deriving the RFC 8439 ChaCha20-Poly1305 key and 96-bit nonce from
/// `(view_key, receipt_nonce)`.
pub const ISO20022_AEAD_DOMAIN: &str = "XCR.ISO20022.AEAD.V2";

/// Fixed-bucket padding granularity (and minimum padded ciphertext length) in bytes.
/// Plaintexts are framed with a 2-byte little-endian length prefix and zero-padded to the
/// next multiple of `256` bytes so exact commercial metadata lengths never leak.
pub const ISO20022_PADDING_BUCKET_BYTES: usize = 256;

/// Maximum serialized plaintext length representable in the 2-byte length prefix.
pub const ISO20022_MAX_PLAINTEXT_BYTES: usize = u16::MAX as usize;

/// Maximum padded ciphertext length accepted by [`EncryptedIso20022Receipt::decrypt`] (`65,792` B).
pub const ISO20022_MAX_CIPHERTEXT_BYTES: usize = padded_bucket_len(ISO20022_MAX_PLAINTEXT_BYTES);

/// Structured commercial / point-of-sale invoice metadata aligned with ISO 20022 (`remt` / `pacs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Iso20022Memo {
    pub message_id: String,
    pub purpose_code: [u8; 4], // e.g., *b"GDDS" (Goods), *b"SALA" (Salary)
    pub jurisdiction: String,
    pub invoice_ref: String,
    pub tax_amount: Amount,
}

impl Iso20022Memo {
    pub fn serialize(&self) -> Vec<u8> {
        let cap = 32 + self.message_id.len() + self.jurisdiction.len() + self.invoice_ref.len();
        let mut out = Vec::with_capacity(cap);
        push_lp_str(&mut out, &self.message_id);
        out.extend_from_slice(&self.purpose_code);
        push_lp_str(&mut out, &self.jurisdiction);
        push_lp_str(&mut out, &self.invoice_ref);
        out.extend_from_slice(&self.tax_amount.bits().to_le_bytes());
        out
    }

    pub fn deserialize(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let message_id = read_lp_str(bytes, &mut pos)?;
        let purpose_end = pos.checked_add(4)?;
        let purpose_code: [u8; 4] = bytes.get(pos..purpose_end)?.try_into().ok()?;
        pos = purpose_end;
        let jurisdiction = read_lp_str(bytes, &mut pos)?;
        let invoice_ref = read_lp_str(bytes, &mut pos)?;
        let tax_end = pos.checked_add(16)?;
        if tax_end != bytes.len() {
            return None;
        }
        let tax_bits = u128::from_le_bytes(bytes.get(pos..tax_end)?.try_into().ok()?);
        Some(Self {
            message_id,
            purpose_code,
            jurisdiction,
            invoice_ref,
            tax_amount: Amount::from_bits(tax_bits),
        })
    }
}

/// End-to-end encrypted ISO-20022 commercial receipt authenticated with RFC 8439
/// ChaCha20-Poly1305, fixed-256-byte bucket padding, and caller-supplied AAD binding
/// (e.g. `tx_id || epoch || commitment`).
///
/// # Examples
///
/// ```
/// use xcr_bulletproofs::{EncryptedIso20022Receipt, Iso20022Memo};
/// use xcr_primitives::Amount;
///
/// let memo = Iso20022Memo {
///     message_id: "PACS-2027-0001".to_owned(),
///     purpose_code: *b"GDDS",
///     jurisdiction: "AU".to_owned(),
///     invoice_ref: "INV-42".to_owned(),
///     tax_amount: Amount::from_bits(100),
/// };
/// let key = [0x55u8; 32];
/// let receipt = EncryptedIso20022Receipt::encrypt(&memo, &key, [0x11; 16], b"tx:1").unwrap();
/// assert_eq!(receipt.decrypt(&key, b"tx:1"), Some(memo));
/// assert!(receipt.decrypt(&[0x66; 32], b"tx:1").is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedIso20022Receipt {
    pub nonce: [u8; 16],
    pub ciphertext: Vec<u8>,
    pub auth_tag: [u8; 16],
}

const fn padded_bucket_len(plain_len: usize) -> usize {
    let framed = plain_len + 2;
    framed.div_ceil(ISO20022_PADDING_BUCKET_BYTES) * ISO20022_PADDING_BUCKET_BYTES
}

fn derive_aead_key_nonce(view_key: &[u8; 32], nonce: &[u8; 16]) -> ([u8; 32], [u8; 12]) {
    let key = domain_hash(ISO20022_AEAD_DOMAIN, &[view_key, nonce, b"key"]).0;
    let mut nonce_full = domain_hash(ISO20022_AEAD_DOMAIN, &[view_key, nonce, b"nonce"]).0;
    let mut aead_nonce = [0u8; 12];
    aead_nonce.copy_from_slice(&nonce_full[..12]);
    xcr_crypto::zeroize_bytes(&mut nonce_full);
    (key, aead_nonce)
}

impl EncryptedIso20022Receipt {
    /// Encrypts `memo` using ChaCha20-Poly1305 with fixed-bucket padding and binds `aad`
    /// (such as `tx_id || epoch || commitment`) so the receipt cannot be replayed across
    /// transactions. Returns `None` if the serialized memo exceeds [`ISO20022_MAX_PLAINTEXT_BYTES`].
    pub fn encrypt(
        memo: &Iso20022Memo,
        view_key: &[u8; 32],
        nonce: [u8; 16],
        aad: &[u8],
    ) -> Option<Self> {
        let mut plain = memo.serialize();
        if plain.len() > ISO20022_MAX_PLAINTEXT_BYTES {
            xcr_crypto::zeroize_vec(&mut plain);
            return None;
        }
        let Ok(plain_len_u16) = u16::try_from(plain.len()) else {
            xcr_crypto::zeroize_vec(&mut plain);
            return None;
        };
        let bucket = padded_bucket_len(plain.len());
        let mut buf = vec![0u8; bucket];
        buf[..2].copy_from_slice(&plain_len_u16.to_le_bytes());
        buf[2..2 + plain.len()].copy_from_slice(&plain);
        xcr_crypto::zeroize_vec(&mut plain);

        let (mut aead_key, mut aead_nonce) = derive_aead_key_nonce(view_key, &nonce);
        let auth_tag = chacha20poly1305::seal_in_place(&aead_key, &aead_nonce, aad, &mut buf);
        xcr_crypto::zeroize_bytes(&mut aead_key);
        xcr_crypto::zeroize_bytes(&mut aead_nonce);
        Some(Self {
            nonce,
            ciphertext: buf,
            auth_tag,
        })
    }

    /// Encrypts `memo` using a fresh non-zero 16-byte nonce from the operating-system CSPRNG
    /// (`xcr_crypto::os_random_16`).
    pub fn encrypt_with_os_rng(
        memo: &Iso20022Memo,
        view_key: &[u8; 32],
        aad: &[u8],
    ) -> Option<Self> {
        let mut nonce = xcr_crypto::os_random_16();
        while nonce == [0u8; 16] {
            nonce = xcr_crypto::os_random_16();
        }
        Self::encrypt(memo, view_key, nonce, aad)
    }

    /// Verifies `auth_tag` against `aad`, decrypts, validates canonical 256-byte bucket
    /// padding, and decodes the inner [`Iso20022Memo`].
    pub fn decrypt(&self, view_key: &[u8; 32], aad: &[u8]) -> Option<Iso20022Memo> {
        if self.ciphertext.len() < ISO20022_PADDING_BUCKET_BYTES
            || self.ciphertext.len() > ISO20022_MAX_CIPHERTEXT_BYTES
            || !self
                .ciphertext
                .len()
                .is_multiple_of(ISO20022_PADDING_BUCKET_BYTES)
        {
            return None;
        }
        let (mut aead_key, mut aead_nonce) = derive_aead_key_nonce(view_key, &self.nonce);
        let mut buf = self.ciphertext.clone();
        let ok =
            chacha20poly1305::open_in_place(&aead_key, &aead_nonce, aad, &mut buf, &self.auth_tag);
        xcr_crypto::zeroize_bytes(&mut aead_key);
        xcr_crypto::zeroize_bytes(&mut aead_nonce);
        if !ok {
            xcr_crypto::zeroize_vec(&mut buf);
            return None;
        }
        let plain_len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
        let expected = padded_bucket_len(plain_len);
        if buf.len() != expected || 2 + plain_len > buf.len() {
            xcr_crypto::zeroize_vec(&mut buf);
            return None;
        }
        if buf[2 + plain_len..].iter().any(|&b| b != 0) {
            xcr_crypto::zeroize_vec(&mut buf);
            return None;
        }
        let memo = Iso20022Memo::deserialize(&buf[2..2 + plain_len]);
        xcr_crypto::zeroize_vec(&mut buf);
        memo
    }
}

fn push_lp_str(buf: &mut Vec<u8>, s: &str) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn read_lp_str(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let len_end = pos.checked_add(4)?;
    let len = u32::from_le_bytes(bytes.get(*pos..len_end)?.try_into().ok()?) as usize;
    let str_end = len_end.checked_add(len)?;
    let s = core::str::from_utf8(bytes.get(len_end..str_end)?)
        .ok()?
        .to_owned();
    *pos = str_end;
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserialize_rejects_overflowing_string_length_without_wrapping() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 32]);
        assert!(Iso20022Memo::deserialize(&bytes).is_none());
    }

    #[test]
    fn receipt_uses_fixed_bucket_padding_and_binds_aad() {
        let key = [0x44u8; 32];
        let nonce = [0x11u8; 16];
        let aad = b"tx_id=abc|epoch=99|commit=xyz";

        let short = Iso20022Memo {
            message_id: "A".to_owned(),
            purpose_code: *b"GDDS",
            jurisdiction: "US".to_owned(),
            invoice_ref: "1".to_owned(),
            tax_amount: Amount::ZERO,
        };
        let medium = Iso20022Memo {
            message_id: "PACS-2026-0000000001".to_owned(),
            purpose_code: *b"SALA",
            jurisdiction: "DE".to_owned(),
            invoice_ref: "INVOICE-2026-99999999".to_owned(),
            tax_amount: Amount::from_bits(u128::MAX),
        };
        let r_short = EncryptedIso20022Receipt::encrypt(&short, &key, nonce, aad).unwrap();
        let r_med = EncryptedIso20022Receipt::encrypt(&medium, &key, nonce, aad).unwrap();
        assert_eq!(r_short.ciphertext.len(), ISO20022_PADDING_BUCKET_BYTES);
        assert_eq!(r_med.ciphertext.len(), ISO20022_PADDING_BUCKET_BYTES);
        assert_eq!(r_short.decrypt(&key, aad), Some(short.clone()));
        assert_eq!(r_med.decrypt(&key, aad), Some(medium.clone()));
        assert!(
            r_med
                .decrypt(&key, b"tx_id=other|epoch=99|commit=xyz")
                .is_none()
        );

        // > 254 bytes moves cleanly to the 512-byte bucket:
        let large = Iso20022Memo {
            invoice_ref: "X".repeat(300),
            ..medium
        };
        let r_large = EncryptedIso20022Receipt::encrypt(&large, &key, nonce, aad).unwrap();
        assert_eq!(r_large.ciphertext.len(), 2 * ISO20022_PADDING_BUCKET_BYTES);
        assert_eq!(r_large.decrypt(&key, aad), Some(large));

        // Oversized plaintext (> 65535 bytes) returns None:
        let huge = Iso20022Memo {
            message_id: "M".repeat(70_000),
            purpose_code: *b"GDDS",
            jurisdiction: String::new(),
            invoice_ref: String::new(),
            tax_amount: Amount::ZERO,
        };
        assert!(EncryptedIso20022Receipt::encrypt(&huge, &key, nonce, aad).is_none());
        assert_eq!(ISO20022_MAX_CIPHERTEXT_BYTES, 65_792);

        // Oversized ciphertext (> 65,792 bytes) is rejected before decryption:
        let oversized = EncryptedIso20022Receipt {
            nonce,
            ciphertext: vec![0u8; ISO20022_MAX_CIPHERTEXT_BYTES + ISO20022_PADDING_BUCKET_BYTES],
            auth_tag: [0u8; 16],
        };
        assert!(oversized.decrypt(&key, aad).is_none());

        // OS-RNG wrapper produces distinct non-zero nonces and round-trips:
        let r1 = EncryptedIso20022Receipt::encrypt_with_os_rng(&short, &key, aad).unwrap();
        let r2 = EncryptedIso20022Receipt::encrypt_with_os_rng(&short, &key, aad).unwrap();
        assert_ne!(r1.nonce, [0u8; 16]);
        assert_ne!(r1.nonce, r2.nonce);
        assert_eq!(r1.decrypt(&key, aad), Some(short));
    }
}
