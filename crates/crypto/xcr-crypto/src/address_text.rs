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

//! Wallet/UI address text: a word, a value, and a checksum that binds the two.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Off-chain wallet/UI address text format (never on L1 wire or consensus),
//!   but changing prefixes or `XCR.ADDRESS.TEXT.V1` checksums breaks wallets, QR codes, and parsers.
//!
//! Printed forms (never on the wire):
//! - public payable: `address:` + 64 hex + 8-hex checksum
//! - private stealth: `address/private:` + stealth bytes as hex + checksum
//! - shielded pool: `address/shielded:` + pool bytes as hex + checksum
//! - node identity: `node:` + 64 hex + checksum
//!
//! Handles stay `@maya`. The checksum is the first four bytes of
//! [`domain_hash()`] over `XCR.ADDRESS.TEXT.V1` with parts
//! `[word_ascii, value_bytes]`, shown as eight lowercase hex characters. Changing the word
//! (for example `node` → `address`) fails the check. Protocol messages still carry only the
//! raw value bytes.

use alloc::string::String;
use alloc::vec::Vec;
use xcr_primitives::{Address, decode_hex_array, decode_hex_vec, hex_encode_into};

use crate::constant_time::ct_eq_slice;
use crate::domain_hash;

/// Word for a public payable Account address.
pub const WORD_ADDRESS: &str = "address";
/// Word for a private stealth meta-address.
pub const WORD_PRIVATE: &str = "address/private";
/// Word for a shielded-pool receiving address.
pub const WORD_SHIELDED: &str = "address/shielded";
/// Word for a node identity (not payable).
pub const WORD_NODE: &str = "node";

const DOMAIN: &str = "XCR.ADDRESS.TEXT.V1";
const CHECKSUM_HEX_LEN: usize = 8;
/// Hard ceiling on the hex+checksum payload portion of any `<word>:<hex><checksum>` string,
/// preventing unbounded heap allocation in `decode_hex_vec` on untrusted inputs while
/// accommodating both Stealth V3 (`2,568` chars) and Stealth V4 (`2,640` chars for ML-KEM-768,
/// `3,408` chars for ML-KEM-1024) meta-addresses.
pub const MAX_ADDRESS_TEXT_REST_LEN: usize = 4_096;

/// First four bytes of `domain_hash("XCR.ADDRESS.TEXT.V1", [word, value])`.
pub fn address_text_checksum(word: &str, value: &[u8]) -> [u8; 4] {
    let h = domain_hash(DOMAIN, &[word.as_bytes(), value]).0;
    [h[0], h[1], h[2], h[3]]
}

/// `<word>:` + lowercase hex(value) + 8 lowercase hex checksum characters.
pub fn format_address_text(word: &str, value: &[u8]) -> String {
    let mut out = String::with_capacity(word.len() + 1 + value.len() * 2 + CHECKSUM_HEX_LEN);
    out.push_str(word);
    out.push(':');
    hex_encode_into(&mut out, value);
    hex_encode_into(&mut out, &address_text_checksum(word, value));
    out
}

/// Public payable form: `address:` + 64 hex + checksum.
pub fn format_payable_address(address: &Address) -> String {
    format_address_text(WORD_ADDRESS, address.as_bytes())
}

/// Node identity form: `node:` + 64 hex + checksum. Not payable.
pub fn format_node_address(address: &Address) -> String {
    format_address_text(WORD_NODE, address.as_bytes())
}

/// Private stealth form: `address/private:` + hex(meta bytes) + checksum.
pub fn format_private_address(meta_bytes: &[u8]) -> String {
    format_address_text(WORD_PRIVATE, meta_bytes)
}

/// Shielded pool form: `address/shielded:` + hex(pool bytes) + checksum.
pub fn format_shielded_address(pool_bytes: &[u8]) -> String {
    format_address_text(WORD_SHIELDED, pool_bytes)
}

/// Parses `<word>:` + hex(value) + 8-hex checksum. Returns the raw value bytes.
pub fn parse_address_text(word: &str, text: &str) -> Option<Vec<u8>> {
    let t = text.trim();
    let rest = strip_word_prefix(word, t)?;
    if !rest.is_ascii()
        || rest.len() < CHECKSUM_HEX_LEN + 2
        || rest.len() > MAX_ADDRESS_TEXT_REST_LEN
        || (rest.len() % 2) != 0
    {
        return None;
    }
    let value_hex_len = rest.len() - CHECKSUM_HEX_LEN;
    let (value_hex, sum_hex) = rest.split_at(value_hex_len);
    let value = decode_hex_vec(value_hex)?;
    let got = decode_hex_array::<4>(sum_hex)?;
    let expect = address_text_checksum(word, &value);
    ct_eq_slice(&got, &expect).then_some(value)
}

/// `true` if `text` is a `node:` string (checksummed or at least the word), case-insensitive word.
pub fn is_node_address_text(text: &str) -> bool {
    let t = text.trim();
    strip_word_prefix(WORD_NODE, t).is_some()
        || t.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("node_"))
}

/// Parses a public payable address (`address:<64-hex><8-hex checksum>`).
///
/// Rejects raw unchecksummed 64-hex strings (`U-04` strict checksum enforcement) and `node:`
/// identity strings. Use [`parse_raw_hex_unchecksummed`] only for legacy/internal migration code.
pub fn parse_payable_address(text: &str) -> Option<Address> {
    let t = text.trim();
    if is_node_address_text(t) {
        return None;
    }
    let bytes = parse_address_text(WORD_ADDRESS, t)?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(Address::from_bytes(arr))
}

/// Parses a raw, **unchecksummed** 64-hex-character address.
///
/// Prefer [`parse_payable_address`] for all user-facing payment inputs; a single-character typo
/// in raw hex is undetectable and permanently burns funds.
pub fn parse_raw_hex_unchecksummed(text: &str) -> Option<Address> {
    let t = text.trim();
    if t.len() == 64 {
        decode_hex_array::<32>(t).map(Address::from_bytes)
    } else {
        None
    }
}

/// Parses a node identity string. Payments must not call this for recipients.
pub fn parse_node_address(text: &str) -> Option<Address> {
    let bytes = parse_address_text(WORD_NODE, text.trim())?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(Address::from_bytes(arr))
}

fn strip_word_prefix<'a>(word: &str, text: &'a str) -> Option<&'a str> {
    let colon = text.find(':')?;
    let (got, rest) = text.split_at(colon);
    if !got.eq_ignore_ascii_case(word) {
        return None;
    }
    Some(&rest[1..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::Sha256;

    /// Documents the exact checksum bytes: length-prefixed domain + word + value via domain_hash.
    #[test]
    fn checksum_bytes_are_domain_hash_of_word_and_value() {
        let word = WORD_ADDRESS;
        let value = [0x11u8; 32];
        let mut hasher = Sha256::new();
        hasher.update(&(DOMAIN.len() as u32).to_le_bytes());
        hasher.update(DOMAIN.as_bytes());
        hasher.update(&2u32.to_le_bytes());
        hasher.update(&(word.len() as u64).to_le_bytes());
        hasher.update(word.as_bytes());
        hasher.update(&(value.len() as u64).to_le_bytes());
        hasher.update(&value);
        let digest = hasher.finalize();
        assert_eq!(
            address_text_checksum(word, &value),
            [digest[0], digest[1], digest[2], digest[3]]
        );
    }

    #[test]
    fn payable_and_node_round_trip_and_cross_word_fails() {
        let addr = Address::from_bytes([0xab; 32]);
        let pay = format_payable_address(&addr);
        assert!(pay.starts_with("address:"));
        assert_eq!(pay.len(), "address:".len() + 64 + 8);
        assert_eq!(parse_payable_address(&pay), Some(addr));
        assert_eq!(parse_payable_address(&pay.to_ascii_uppercase()), Some(addr));

        let node = format_node_address(&addr);
        assert!(node.starts_with("node:"));
        assert_eq!(parse_node_address(&node), Some(addr));
        // Same value under the other word fails the checksum.
        assert!(parse_payable_address(&node).is_none());
        assert!(parse_node_address(&pay).is_none());
        let swapped = format!("address:{}", &node["node:".len()..]);
        assert!(parse_payable_address(&swapped).is_none());
    }

    #[test]
    fn raw_64_hex_is_rejected_by_parse_payable_address() {
        let addr = Address::from_bytes([0xcd; 32]);
        let hex = xcr_primitives::hex_encode(addr.as_bytes());
        assert!(parse_payable_address(&hex).is_none());
        assert!(parse_payable_address(&hex.to_ascii_uppercase()).is_none());
        assert_eq!(parse_raw_hex_unchecksummed(&hex), Some(addr));
        assert_eq!(
            parse_raw_hex_unchecksummed(&hex.to_ascii_uppercase()),
            Some(addr)
        );
        assert!(parse_raw_hex_unchecksummed(&hex[..63]).is_none());
    }

    #[test]
    fn node_strings_are_detected_for_payment_refusal() {
        let addr = Address::from_bytes([0xef; 32]);
        assert!(is_node_address_text(&format_node_address(&addr)));
        assert!(is_node_address_text(&format!(
            "node_{}",
            xcr_primitives::hex_encode(addr.as_bytes())
        )));
        assert!(!is_node_address_text(&format_payable_address(&addr)));
    }

    #[test]
    fn private_and_shielded_round_trip() {
        let stealth = vec![0x42u8; 48];
        let text = format_private_address(&stealth);
        assert!(text.starts_with("address/private:"));
        assert_eq!(parse_address_text(WORD_PRIVATE, &text), Some(stealth));

        let pool = vec![0x7eu8; 40];
        let text = format_shielded_address(&pool);
        assert!(text.starts_with("address/shielded:"));
        assert_eq!(parse_address_text(WORD_SHIELDED, &text), Some(pool));
    }

    #[test]
    fn a_flipped_checksum_bit_is_refused() {
        let addr = Address::from_bytes([1u8; 32]);
        let mut text = format_payable_address(&addr);
        let last = text.pop().unwrap();
        let flipped = if last == '0' { '1' } else { '0' };
        text.push(flipped);
        assert!(parse_payable_address(&text).is_none());
    }

    #[test]
    fn non_ascii_untrusted_inputs_return_none_or_false_without_panicking() {
        for input in [
            "@may\u{200b}a.xcr",
            "node\u{200b}_deadbeef",
            "address:0011223344\u{200b}556677",
            "address:001122\u{1f600}3344",
        ] {
            assert!(!is_node_address_text(input));
            assert!(parse_payable_address(input).is_none());
            assert!(parse_node_address(input).is_none());
            assert!(parse_address_text(WORD_PRIVATE, input).is_none());
            assert!(parse_address_text(WORD_SHIELDED, input).is_none());
        }
    }

    #[test]
    fn oversized_address_text_is_rejected_before_allocation() {
        let huge = format!("address/private:{}", "aa".repeat(4096));
        assert!(parse_address_text(WORD_PRIVATE, &huge).is_none());
        // Just over the 4,096-char ceiling (4,098 rest chars = 2,045 payload bytes + 4-byte checksum).
        let just_over = format_private_address(&vec![0x5bu8; 2_045]);
        assert_eq!(just_over.len() - "address/private:".len(), 4_098);
        assert!(parse_address_text(WORD_PRIVATE, &just_over).is_none());
        // Exact 4,096-char ceiling (2,044 payload bytes + 4-byte checksum) parses cleanly.
        let at_cap = vec![0x5cu8; 2_044];
        let at_cap_uri = format_private_address(&at_cap);
        assert_eq!(at_cap_uri.len() - "address/private:".len(), 4_096);
        assert_eq!(parse_address_text(WORD_PRIVATE, &at_cap_uri), Some(at_cap));
        // Maximum legitimate Stealth V3 meta-address (1,280 bytes) still parses cleanly.
        let max_stealth = vec![0x5au8; crate::stealth::STEALTH_META_ADDRESS_BYTES];
        let encoded = format_private_address(&max_stealth);
        assert_eq!(
            parse_address_text(WORD_PRIVATE, &encoded),
            Some(max_stealth)
        );
    }

    #[test]
    fn stealth_v4_ml_kem_768_and_1024_uris_round_trip_cleanly() {
        use crate::hybrid_handshake::KemSuiteId;
        use crate::stealth::{StealthKeypairV4, StealthMetaAddressV4};

        // ML-KEM-768 V4 meta-address: 1,316 bytes -> 2,632 hex + 8 checksum = 2,640 rest chars.
        let kp768 =
            StealthKeypairV4::from_seed_with_kem_suite(&[0x31; 32], KemSuiteId::X25519MlKem768)
                .expect("ML-KEM-768 V4 keypair");
        let meta768 = kp768.meta_address();
        let raw768 = meta768.to_bytes();
        assert_eq!(raw768.len(), 1_316);
        let uri768 = format_private_address(&raw768);
        assert_eq!(uri768.len() - "address/private:".len(), 2_640);
        let decoded768 = parse_address_text(WORD_PRIVATE, &uri768)
            .expect("ML-KEM-768 StealthMetaAddressV4 URI must parse");
        assert_eq!(StealthMetaAddressV4::from_bytes(&decoded768), Some(meta768));

        // ML-KEM-1024 V4 meta-address: 1,700 bytes -> 3,400 hex + 8 checksum = 3,408 rest chars.
        let kp1024 = StealthKeypairV4::from_seed(&[0x32; 32]);
        let meta1024 = kp1024.meta_address();
        let raw1024 = meta1024.to_bytes();
        assert_eq!(raw1024.len(), 1_700);
        let uri1024 = format_private_address(&raw1024);
        assert_eq!(uri1024.len() - "address/private:".len(), 3_408);
        let decoded1024 = parse_address_text(WORD_PRIVATE, &uri1024)
            .expect("ML-KEM-1024 StealthMetaAddressV4 URI must parse");
        assert_eq!(
            StealthMetaAddressV4::from_bytes(&decoded1024),
            Some(meta1024)
        );
    }
}
