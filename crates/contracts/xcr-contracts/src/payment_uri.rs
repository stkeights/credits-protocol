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

//! Standardized **`xcr:` Payment Request URIs** & **`xcr://claim#` Bearer Cash Voucher URIs**.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: `xcr:` payment request URIs and `xcr://claim#` bearer voucher URIs
//!   are printed on QR codes and deep-linked across wallets and POS terminals; keep parsing
//!   backwards-compatible.
//!
//! Enables instant interoperable QR code scanning and deep-linking across mobile/browser wallets,
//! merchant Point-of-Sale (`POS`) registers, and `xcr-cli`:
//! - **Payment Request URI:** `xcr:<recipient>?chips=495&inv=POS-108&memo=Flat%20White`
//! - **Bearer Cash Voucher URI:** `xcr://claim#<64-hex-secret>?chips=500&memo=Gift`

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::hex::{hex_decode_array, hex_encode_into, hex_encode_percent_upper, hex_nibble};
use xcr_crypto::{
    StealthKeypair, StealthMetaAddress, StealthOutput, derive_stealth_output,
    derive_stealth_output_with_memo_key, domain_hash, zeroize_bytes,
};
use xcr_primitives::{
    AMOUNT_DECIMALS, Address, Amount, BITS_PER_CHIP, BITS_PER_CREDIT, ChainDomain,
};

/// Canonical URI scheme for payment requests (`xcr:<recipient>?...`).
pub const PAYMENT_URI_SCHEME: &str = "xcr:";

/// Canonical URI prefix for bearer cash vouchers (`xcr://claim#<64-hex-secret>?...`).
pub const VOUCHER_URI_PREFIX: &str = "xcr://claim#";

/// Domain-separation tag deriving the deterministic ephemeral seed for a bearer voucher.
pub const VOUCHER_EPH_DOMAIN: &str = "XCR.VOUCHER.EPH.V1";

/// Parsed `xcr:` merchant or peer-to-peer payment request URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentRequestUri {
    /// Recipient `address/private:<hex>` URI, `@handle`, or merchant tag.
    pub recipient: String,
    /// Optional requested amount in `Amount` (`bits` / `chips` / `XCR`).
    pub amount: Option<Amount>,
    /// Optional merchant invoice reference (`POS-104`).
    pub invoice: Option<String>,
    /// Optional human-readable memo encrypted end-to-end via `XCR.STEALTH.MEMO_ENC.V1`.
    pub memo: Option<String>,
}

impl PaymentRequestUri {
    pub const SCHEME: &'static str = PAYMENT_URI_SCHEME;

    pub fn new(recipient: impl Into<String>) -> Self {
        Self {
            recipient: recipient.into(),
            amount: None,
            invoice: None,
            memo: None,
        }
    }

    pub fn with_amount(mut self, amount: Amount) -> Self {
        self.amount = Some(amount);
        self
    }

    pub fn with_invoice(mut self, invoice: impl Into<String>) -> Self {
        let s = invoice.into();
        if !s.trim().is_empty() {
            self.invoice = Some(s);
        }
        self
    }

    pub fn with_memo(mut self, memo: impl Into<String>) -> Self {
        let s = memo.into();
        if !s.trim().is_empty() {
            self.memo = Some(s);
        }
        self
    }

    /// Formats a canonical `xcr:<recipient>?chips=...&inv=...&memo=...` string.
    pub fn to_uri(&self) -> String {
        let mut out = format!("{}{}", Self::SCHEME, self.recipient);
        let mut params = Vec::new();
        if let Some(amt) = self.amount
            && !amt.is_zero()
        {
            if amt.bits().is_multiple_of(BITS_PER_CHIP) {
                params.push(format!("chips={}", amt.bits() / BITS_PER_CHIP));
            } else {
                params.push(format!("bits={}", amt.bits()));
            }
        }
        if let Some(ref inv) = self.invoice {
            params.push(format!("inv={}", url_encode(inv)));
        }
        if let Some(ref memo) = self.memo {
            params.push(format!("memo={}", url_encode(memo)));
        }
        if !params.is_empty() {
            out.push('?');
            out.push_str(&params.join("&"));
        }
        out
    }

    /// Parses either a full `xcr:<recipient>?...` URI or a bare `address/private:...` URI.
    pub fn parse(input: &str) -> Option<Self> {
        let trimmed = input.trim();
        if trimmed.starts_with(VOUCHER_URI_PREFIX) {
            return None;
        }
        let rest = if let Some(stripped) = trimmed.strip_prefix(Self::SCHEME) {
            stripped
        } else if trimmed.starts_with(StealthMetaAddress::URI_PREFIX) && trimmed.contains('?') {
            trimmed
        } else {
            return None;
        };

        let (target, query) = rest.split_once('?').unwrap_or((rest, ""));
        if target.is_empty() {
            return None;
        }
        let mut amount = None;
        let mut invoice = None;
        let mut memo = None;
        let mut seen_keys: BTreeSet<&str> = BTreeSet::new();
        let mut seen_amount = false;
        let mut seen_invoice = false;
        let mut seen_memo = false;

        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=')?;
            // Reject duplicate query keys / HTTP Parameter Pollution (08 MED-13).
            if k.is_empty() || !seen_keys.insert(k) {
                return None;
            }
            match k {
                "chips" => {
                    if seen_amount || v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    seen_amount = true;
                    let c = v.parse::<u128>().ok()?;
                    amount = Some(Amount::from_chips(c)?);
                }
                "bits" => {
                    if seen_amount || v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    seen_amount = true;
                    let b = v.parse::<u128>().ok()?;
                    amount = Some(Amount::from_bits(b));
                }
                "amount" => {
                    if seen_amount {
                        return None;
                    }
                    seen_amount = true;
                    amount = Some(parse_decimal_xcr(v)?);
                }
                "inv" | "invoice" => {
                    if seen_invoice {
                        return None;
                    }
                    seen_invoice = true;
                    let dec = url_decode(v);
                    if !dec.is_empty() {
                        invoice = Some(dec);
                    }
                }
                "memo" | "note" => {
                    if seen_memo {
                        return None;
                    }
                    seen_memo = true;
                    let dec = url_decode(v);
                    if !dec.is_empty() {
                        memo = Some(dec);
                    }
                }
                _ => {}
            }
        }

        Some(Self {
            recipient: url_decode(target),
            amount,
            invoice,
            memo,
        })
    }
}

/// Bearer "Cash Link" / Printable QR Gift Voucher (`xcr://claim#<64-hex-secret>?chips=...&memo=...`).
///
/// Locks funds into a deterministic one-time Curve25519 Schnorr stealth UTXO derived from
/// `secret`. Anyone who scans the QR code or opens the link can sweep the funds into their
/// own sovereign `Account` without prior wallet registration (and the creator can reclaim
/// unclaimed funds using the same link).
#[derive(Clone, PartialEq, Eq)]
pub struct BearerVoucher {
    pub secret: [u8; 32],
    pub amount: Option<Amount>,
    pub memo: Option<String>,
}

impl fmt::Debug for BearerVoucher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BearerVoucher")
            .field("secret", &"[redacted]")
            .field("amount", &self.amount)
            .field("memo", &self.memo)
            .finish()
    }
}

impl Drop for BearerVoucher {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret);
    }
}

impl BearerVoucher {
    pub const PREFIX: &'static str = VOUCHER_URI_PREFIX;

    pub fn new(secret: [u8; 32], amount: Option<Amount>, memo: Option<String>) -> Self {
        Self {
            secret,
            amount,
            memo,
        }
    }

    fn ephemeral_seed(&self) -> [u8; 32] {
        domain_hash(VOUCHER_EPH_DOMAIN, &[&self.secret]).0
    }

    /// Derives the deterministic `(StealthOutput, stealth_tweak, spend_pub, StealthKeypair)` locked
    /// by this voucher's secret so the redeemer can claim in `O(1)` without scanning all network
    /// stealth outputs.
    pub fn derive_claim_material(&self) -> (StealthOutput, [u8; 32], [u8; 32], StealthKeypair) {
        let kp = StealthKeypair::from_seed(&self.secret);
        let mut eph_seed = self.ephemeral_seed();
        #[allow(clippy::expect_used)]
        // INVARIANT: seed-derived StealthMetaAddress always has a valid ML-KEM-768 encapsulation key.
        let (out, stealth_tweak) = derive_stealth_output(&kp.meta_address(), &eph_seed)
            .expect("a meta-address derived from a seed has a valid ML-KEM key");
        zeroize_bytes(&mut eph_seed);
        let spend_pub = kp.meta_address().spend_pub;
        (out, stealth_tweak, spend_pub, kp)
    }

    /// The memo key of this voucher's output: the funding payment's Pedersen blinding, its
    /// Bulletproof seed and its sealed memo all derive from it, never from the `stealth_tweak`
    /// that the claim publishes (XCR-07).
    pub fn claim_memo_key(&self) -> [u8; 32] {
        let kp = StealthKeypair::from_seed(&self.secret);
        let mut eph_seed = self.ephemeral_seed();
        #[allow(clippy::expect_used)]
        // INVARIANT: seed-derived StealthMetaAddress always has a valid ML-KEM-768 encapsulation key.
        let memo_key = derive_stealth_output_with_memo_key(&kp.meta_address(), &eph_seed)
            .expect("a meta-address derived from a seed has a valid ML-KEM key")
            .2;
        zeroize_bytes(&mut eph_seed);
        memo_key
    }

    /// Signs the hybrid claim sweeping this voucher into `claimant_account`:
    /// `(one_time_address, spend_pub, stealth_tweak, claim_signature)`.
    pub fn sign_claim_for(
        &self,
        chain: &ChainDomain,
        claimant_account: &Address,
    ) -> (Address, [u8; 32], [u8; 32], Vec<u8>) {
        let (out, stealth_tweak, spend_pub, kp) = self.derive_claim_material();
        let claim_signature = kp
            .sign_claim(
                chain,
                &out.one_time_address,
                claimant_account,
                &stealth_tweak,
            )
            .to_bytes();
        (
            out.one_time_address,
            spend_pub,
            stealth_tweak,
            claim_signature,
        )
    }

    /// Formats a canonical `xcr://claim#<64-hex-secret>?chips=...&memo=...` URI.
    pub fn to_uri(&self) -> String {
        let mut out = String::with_capacity(Self::PREFIX.len() + 96);
        out.push_str(Self::PREFIX);
        hex_encode_into(&mut out, &self.secret);
        let mut params = Vec::new();
        if let Some(amt) = self.amount
            && !amt.is_zero()
        {
            if amt.bits().is_multiple_of(BITS_PER_CHIP) {
                params.push(format!("chips={}", amt.bits() / BITS_PER_CHIP));
            } else {
                params.push(format!("bits={}", amt.bits()));
            }
        }
        if let Some(ref m) = self.memo
            && !m.trim().is_empty()
        {
            params.push(format!("memo={}", url_encode(m)));
        }
        if !params.is_empty() {
            out.push('?');
            out.push_str(&params.join("&"));
        }
        out
    }

    /// Parses an `xcr://claim#<64-hex-secret>?...` bearer voucher URI.
    pub fn parse(uri: &str) -> Option<Self> {
        let rest = uri.trim().strip_prefix(Self::PREFIX)?;
        let (hex_part, query) = rest.split_once('?').unwrap_or((rest, ""));
        let secret = hex_decode_array::<32>(hex_part)?;
        let mut amount = None;
        let mut memo = None;
        let mut seen_keys: BTreeSet<&str> = BTreeSet::new();
        let mut seen_amount = false;
        let mut seen_memo = false;
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=')?;
            if k.is_empty() || !seen_keys.insert(k) {
                return None;
            }
            match k {
                "chips" => {
                    if seen_amount || v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    seen_amount = true;
                    amount = Some(Amount::from_chips(v.parse::<u128>().ok()?)?);
                }
                "bits" => {
                    if seen_amount || v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    seen_amount = true;
                    amount = Some(Amount::from_bits(v.parse::<u128>().ok()?));
                }
                "memo" => {
                    if seen_memo {
                        return None;
                    }
                    seen_memo = true;
                    let dec = url_decode(v);
                    if !dec.is_empty() {
                        memo = Some(dec);
                    }
                }
                _ => {}
            }
        }
        Some(Self {
            secret,
            amount,
            memo,
        })
    }
}

/// Parses a human-friendly decimal `XCR` string (e.g. `"4.95"`, `"0.000500"`, `"25"`) into `Amount`.
///
/// Requires at least one ASCII digit and rejects leading `'+'` / `'-'` signs or bare `"."`
/// (`08 MED-13`).
pub fn parse_decimal_xcr(s: &str) -> Option<Amount> {
    let clean = s.trim().trim_start_matches('∀').trim();
    let clean = clean.strip_suffix("XCR").unwrap_or(clean).trim();
    if clean.is_empty() {
        return None;
    }
    let (whole_s, frac_s) = clean.split_once('.').unwrap_or((clean, ""));
    if (whole_s.is_empty() && frac_s.is_empty())
        || !whole_s.bytes().all(|b| b.is_ascii_digit())
        || !frac_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let whole: u128 = if whole_s.is_empty() {
        0
    } else {
        whole_s.parse().ok()?
    };
    let decimals = AMOUNT_DECIMALS as usize;
    if frac_s.len() > decimals {
        return None;
    }
    let mut padded = frac_s.to_owned();
    while padded.len() < decimals {
        padded.push('0');
    }
    let frac: u128 = padded.parse().ok()?;
    whole
        .checked_mul(BITS_PER_CREDIT)?
        .checked_add(frac)
        .map(Amount::from_bits)
}

/// Percent-encodes a URI query value (` ` -> `+`, safe ASCII kept verbatim, others `%XX`).
pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'@' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => hex_encode_percent_upper(&mut out, b),
        }
    }
    out
}

/// Percent-decodes a URI query value (`+` -> ` `, `%XX` -> byte).
pub fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::verify_stealth_claim;

    #[test]
    fn payment_uri_and_bearer_voucher_roundtrip_and_claim_verify() {
        let kp = StealthKeypair::from_seed(&[0x55; 32]);
        let req = PaymentRequestUri::new(kp.meta_address().to_uri())
            .with_amount(Amount::from_chips(495).unwrap())
            .with_invoice("POS-900")
            .with_memo("2x Espresso & Croissant");
        let uri_str = req.to_uri();
        assert!(uri_str.starts_with("xcr:address/private:"));
        assert!(uri_str.contains("chips=495"));
        let parsed = PaymentRequestUri::parse(&uri_str).unwrap();
        assert_eq!(parsed, req);

        // Bare `address/private:...?` without `xcr:` prefix also parses:
        let bare = uri_str.strip_prefix("xcr:").unwrap();
        assert_eq!(PaymentRequestUri::parse(bare).unwrap(), req);

        // Sub-chip amount uses `bits=`:
        let sub_chip = PaymentRequestUri::new("@cafe.xcr").with_amount(Amount::from_bits(12345));
        assert_eq!(sub_chip.to_uri(), "xcr:@cafe.xcr?bits=12345");
        assert_eq!(
            PaymentRequestUri::parse("xcr:@cafe.xcr?amount=4.95&invoice=INV-1&note=Tea").unwrap(),
            PaymentRequestUri {
                recipient: "@cafe.xcr".to_owned(),
                amount: Amount::from_chips(495),
                invoice: Some("INV-1".to_owned()),
                memo: Some("Tea".to_owned()),
            }
        );

        let voucher = BearerVoucher::new(
            [0xAB; 32],
            Amount::from_credits(10),
            Some("Welcome to Credits!".to_owned()),
        );
        let v_uri = voucher.to_uri();
        assert!(v_uri.starts_with(VOUCHER_URI_PREFIX));
        // PaymentRequestUri must refuse voucher URIs:
        assert!(PaymentRequestUri::parse(&v_uri).is_none());
        let v_parsed = BearerVoucher::parse(&v_uri).unwrap();
        assert_eq!(v_parsed, voucher);

        let claimant = Address::from_bytes([0x77; 32]);
        let (ot_addr, _spend_pub, _stealth_tweak, claim_bytes) =
            v_parsed.sign_claim_for(&crate::TEST_CHAIN, &claimant);
        let claim = xcr_crypto::StealthClaim::from_bytes(&claim_bytes).unwrap();
        assert!(verify_stealth_claim(
            &crate::TEST_CHAIN,
            &ot_addr,
            &claimant,
            &claim,
        ));
        assert_ne!(v_parsed.claim_memo_key(), [0u8; 32]);
    }

    #[test]
    fn parse_decimal_xcr_and_url_codecs_handle_edge_cases() {
        assert_eq!(parse_decimal_xcr("4.95"), Amount::from_chips(495));
        assert_eq!(parse_decimal_xcr("∀ 25 XCR"), Amount::from_credits(25));
        assert_eq!(parse_decimal_xcr(".5"), Amount::from_chips(50));
        assert_eq!(
            parse_decimal_xcr("0.000000000001"),
            Some(Amount::from_bits(1))
        );
        assert_eq!(parse_decimal_xcr("0.0000000000001"), None); // 13 decimals
        assert_eq!(parse_decimal_xcr(""), None);
        assert_eq!(parse_decimal_xcr("-1"), None);
        // 08 MED-13 regressions: bare "." and leading "+" must be rejected.
        assert_eq!(parse_decimal_xcr("."), None);
        assert_eq!(parse_decimal_xcr("+5"), None);
        assert_eq!(parse_decimal_xcr("+0.5"), None);

        let raw = "Flat White & 50% off @cafe!";
        let enc = url_encode(raw);
        assert_eq!(url_decode(&enc), raw);
        assert_eq!(BearerVoucher::parse("xcr://claim#deadbeef"), None);
    }

    #[test]
    fn payment_uri_and_voucher_reject_duplicate_params_and_invalid_amounts() {
        // 08 MED-13: duplicate keys & aliased amount/invoice/memo smuggling rejected.
        assert!(PaymentRequestUri::parse("xcr:@cafe.xcr?chips=10&chips=999").is_none());
        assert!(PaymentRequestUri::parse("xcr:@cafe.xcr?chips=10&bits=999").is_none());
        assert!(PaymentRequestUri::parse("xcr:@cafe.xcr?chips=10&amount=5").is_none());
        assert!(PaymentRequestUri::parse("xcr:@cafe.xcr?inv=A&invoice=B").is_none());
        assert!(PaymentRequestUri::parse("xcr:@cafe.xcr?memo=A&note=B").is_none());
        assert!(PaymentRequestUri::parse("xcr:@cafe.xcr?foo=1&foo=2").is_none());
        // Malformed or overflowing amounts fail closed (never silently turn into `amount: None`).
        assert!(PaymentRequestUri::parse("xcr:@cafe.xcr?chips=abc").is_none());
        assert!(PaymentRequestUri::parse("xcr:@cafe.xcr?chips=+10").is_none());
        assert!(PaymentRequestUri::parse("xcr:@cafe.xcr?bits=+10").is_none());
        assert!(PaymentRequestUri::parse("xcr:@cafe.xcr?amount=.").is_none());
        assert!(
            PaymentRequestUri::parse("xcr:@cafe.xcr?chips=999999999999999999999999999999999999999")
                .is_none()
        );
        assert!(PaymentRequestUri::parse("xcr:@cafe.xcr?badpair").is_none());

        // BearerVoucher::parse also rejects duplicate keys and malformed amounts.
        let secret_hex = "ab".repeat(32);
        assert!(
            BearerVoucher::parse(&format!("xcr://claim#{secret_hex}?chips=5&chips=50")).is_none()
        );
        assert!(
            BearerVoucher::parse(&format!("xcr://claim#{secret_hex}?chips=5&bits=1")).is_none()
        );
        assert!(BearerVoucher::parse(&format!("xcr://claim#{secret_hex}?chips=bad")).is_none());
    }
}
