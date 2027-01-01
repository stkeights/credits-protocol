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

//! Pure gateway interoperability wire codecs:
//! - **`XCR-402` HTTP 402** `WWW-Authenticate` / `Authorization` headers and stateless MAC
//!   (`XCR.GATEWAY.HTTP402.CHALLENGE.V1`)
//! - **Merchant POS HMAC-SHA256 Webhooks** (`X-XCR-Signature: t=<ts>,v1=<hex>`)
//! - **Merchant POS Signed Checkout Intents** (`xcr-checkout-intent.v1.<bits>.<exp>.<invoice>`)
//! - **Keyless Relay / Offline Wire Envelopes** (`xcrrelay1_` / `xcroffline1_`)
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Changing `XCR-402` header syntax or MAC framing, `X-XCR-Signature`
//!   HMAC-SHA256 formatting, `xcr-checkout-intent.v1.*` signing inputs, or `xcrrelay1_` /
//!   `xcroffline1_` wire envelopes breaks deployed HTTP 402 clients, merchant webhooks, checkout
//!   buttons, and offline relay desks.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::base64url::{b64url_decode, b64url_encode};
use xcr_codec::hex::hex_encode;
use xcr_crypto::{Sha256, ct_eq_slice, domain_hash, sha256, zeroize_bytes};
use xcr_primitives::{Amount, BITS_PER_CHIP};

use crate::payment_uri::{url_decode, url_encode};

// ===============================================================================================
// 1. RFC 2104 HMAC-SHA256
// ===============================================================================================

const HMAC_SHA256_BLOCK: usize = 64;

/// HMAC-SHA256 of the concatenation of `parts` under `key` (RFC 2104, FIPS 198-1).
pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; HMAC_SHA256_BLOCK];
    if key.len() > HMAC_SHA256_BLOCK {
        let mut hashed = sha256(key);
        block[..32].copy_from_slice(&hashed);
        zeroize_bytes(&mut hashed);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut pad = [0u8; HMAC_SHA256_BLOCK];

    for (p, k) in pad.iter_mut().zip(block.iter()) {
        *p = k ^ 0x36;
    }
    let mut inner = Sha256::new();
    inner.update(&pad);
    for part in parts {
        inner.update(part);
    }
    let mut inner_hash = inner.finalize();

    for (p, k) in pad.iter_mut().zip(block.iter()) {
        *p = k ^ 0x5c;
    }
    let mut outer = Sha256::new();
    outer.update(&pad);
    outer.update(&inner_hash);
    let tag = outer.finalize();

    zeroize_bytes(&mut block);
    zeroize_bytes(&mut pad);
    zeroize_bytes(&mut inner_hash);
    tag
}

/// HMAC-SHA256 of `message` under `key` (RFC 2104, FIPS 198-1).
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    hmac_sha256_parts(key, &[message])
}

// ===============================================================================================
// 2. HTTP 402 (`XCR-402`) Challenge & Credential Headers + Stateless MAC
// ===============================================================================================

/// Authentication scheme token used in `WWW-Authenticate` and `Authorization` headers.
pub const HTTP402_SCHEME: &str = "XCR-402";
/// Domain-separation tag authenticating stateless HTTP-402 challenges.
pub const HTTP402_CHALLENGE_DOMAIN: &str = "XCR.GATEWAY.HTTP402.CHALLENGE.V1";
/// Default validity window (`300s` = 5 minutes) for an `HTTP 402` payment challenge.
pub const DEFAULT_402_TTL_SECS: u64 = 300;

/// Formats a deterministic `X402-<32-hex>` challenge ID from 16 bytes of caller-supplied nonce.
pub fn format_http402_challenge_id(nonce: &[u8; 16]) -> String {
    format!("X402-{}", hex_encode(nonce))
}

/// Computes the 64-character lowercase hex stateless MAC for an `XCR-402` challenge under `secret`.
pub fn http402_challenge_mac(
    secret: &[u8; 32],
    challenge_id: &str,
    resource: &str,
    recipient: &str,
    amount_bits: u128,
    network: &str,
    expires_unix: u64,
) -> String {
    domain_hash(
        HTTP402_CHALLENGE_DOMAIN,
        &[
            secret,
            challenge_id.as_bytes(),
            resource.as_bytes(),
            recipient.as_bytes(),
            &amount_bits.to_le_bytes(),
            network.as_bytes(),
            &expires_unix.to_le_bytes(),
        ],
    )
    .to_hex()
}

/// Verifies an `XCR-402` challenge MAC in constant time.
#[allow(clippy::too_many_arguments)]
pub fn verify_http402_challenge_mac(
    secret: &[u8; 32],
    challenge_id: &str,
    resource: &str,
    recipient: &str,
    amount_bits: u128,
    network: &str,
    expires_unix: u64,
    mac_hex: &str,
) -> bool {
    let expected = http402_challenge_mac(
        secret,
        challenge_id,
        resource,
        recipient,
        amount_bits,
        network,
        expires_unix,
    );
    ct_eq_slice(mac_hex.as_bytes(), expected.as_bytes())
}

/// Parsed `WWW-Authenticate: XCR-402 ...` challenge parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Http402Challenge {
    pub challenge_id: String,
    pub resource: String,
    pub recipient: String,
    pub amount: Amount,
    pub network: String,
    pub expires_unix: u64,
    pub mac_hex: String,
}

impl Http402Challenge {
    /// Formats the standards-style `WWW-Authenticate` response header value.
    pub fn to_www_authenticate_header(&self) -> String {
        format!(
            r#"{HTTP402_SCHEME} challenge_id="{}", resource="{}", recipient="{}", amount_bits="{}", network="{}", expires_unix="{}", mac="{}""#,
            escape_attr(&self.challenge_id),
            escape_attr(&self.resource),
            escape_attr(&self.recipient),
            self.amount.bits(),
            escape_attr(&self.network),
            self.expires_unix,
            escape_attr(&self.mac_hex),
        )
    }

    /// Formats the machine-readable `402 Payment Required` JSON body alongside an `xcr:` URI.
    ///
    /// Preserves exact `Amount` precision (`08 MED-10`): uses `chips={}` only when `amount` is an
    /// exact non-zero multiple of `BITS_PER_CHIP`, and emits exact `bits={}` for sub-chip or
    /// fractional-chip amounts so micropayments never truncate to `chips=0`.
    pub fn to_json_body(&self) -> String {
        let amount_param = if self.amount.bits() >= BITS_PER_CHIP
            && self.amount.bits().is_multiple_of(BITS_PER_CHIP)
        {
            format!("chips={}", self.amount.bits() / BITS_PER_CHIP)
        } else {
            format!("bits={}", self.amount.bits())
        };
        let uri = format!(
            "xcr:{}?{amount_param}&invoice={}",
            self.recipient,
            url_encode(&self.challenge_id)
        );
        format!(
            r#"{{"status":402,"scheme":"{HTTP402_SCHEME}","challenge_id":"{}","resource":"{}","recipient":"{}","amount":"{}","amount_bits":{},"network":"{}","expires_unix":{},"mac":"{}","payment_uri":"{}"}}"#,
            json_escape_minimal(&self.challenge_id),
            json_escape_minimal(&self.resource),
            json_escape_minimal(&self.recipient),
            self.amount.format_symbolic(),
            self.amount.bits(),
            json_escape_minimal(&self.network),
            self.expires_unix,
            json_escape_minimal(&self.mac_hex),
            json_escape_minimal(&uri),
        )
    }

    /// Parses a `WWW-Authenticate: XCR-402 ...` header value.
    pub fn parse_header(header_val: &str) -> Option<Self> {
        let rest = header_val.trim().strip_prefix(HTTP402_SCHEME)?;
        if !rest.starts_with(char::is_whitespace) {
            return None;
        }
        let rest = rest.trim();
        let attrs = parse_kv_attributes(rest);
        let challenge_id = attrs.get("challenge_id")?.clone();
        let resource = attrs.get("resource")?.clone();
        let recipient = attrs.get("recipient")?.clone();
        let amount_bits: u128 = attrs.get("amount_bits")?.parse().ok()?;
        let network = attrs.get("network")?.clone();
        let expires_unix: u64 = attrs.get("expires_unix")?.parse().ok()?;
        let mac_hex = attrs.get("mac")?.clone();
        if challenge_id.is_empty()
            || recipient.is_empty()
            || amount_bits == 0
            || mac_hex.len() != 64
        {
            return None;
        }
        Some(Self {
            challenge_id,
            resource,
            recipient,
            amount: Amount::from_bits(amount_bits),
            network,
            expires_unix,
            mac_hex,
        })
    }
}

/// Client `Authorization: XCR-402 ...` (or `X-XCR-Payment`) proof header presented after paying.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Http402Credential {
    pub challenge_id: String,
    pub tx_id: String,
    pub paid_bits: u128,
    pub resource: String,
    pub expires_unix: u64,
    pub mac_hex: String,
}

impl Http402Credential {
    /// Formats the `Authorization` / `X-XCR-Payment` request header value.
    pub fn to_authorization_header(&self) -> String {
        format!(
            r#"{HTTP402_SCHEME} challenge_id="{}", tx_id="{}", paid_bits="{}", resource="{}", expires_unix="{}", mac="{}""#,
            escape_attr(&self.challenge_id),
            escape_attr(&self.tx_id),
            self.paid_bits,
            escape_attr(&self.resource),
            self.expires_unix,
            escape_attr(&self.mac_hex),
        )
    }

    /// Parses an `Authorization: XCR-402 ...` header value.
    pub fn parse_header(header_val: &str) -> Option<Self> {
        let rest = header_val.trim().strip_prefix(HTTP402_SCHEME)?.trim();
        let attrs = parse_kv_attributes(rest);
        Some(Self {
            challenge_id: attrs.get("challenge_id")?.clone(),
            tx_id: attrs.get("tx_id")?.clone(),
            paid_bits: attrs.get("paid_bits")?.parse().ok()?,
            resource: attrs.get("resource")?.clone(),
            expires_unix: attrs.get("expires_unix")?.parse().ok()?,
            mac_hex: attrs.get("mac")?.clone(),
        })
    }
}

/// Parses comma-separated `key="value"` / `key=value` HTTP auth attributes into a `BTreeMap`.
pub fn parse_kv_attributes(s: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        let k_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        if i == k_start {
            break;
        }
        let key = s[k_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            break;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut raw_val = Vec::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                raw_val.push(bytes[i]);
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            out.insert(key, String::from_utf8_lossy(&raw_val).into_owned());
        } else {
            let v_start = i;
            while i < bytes.len() && bytes[i] != b',' && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.insert(key, s[v_start..i].to_owned());
        }
    }
    out
}

/// Escapes an HTTP auth quoted-string attribute value, stripping CR/LF/NUL.
pub fn escape_attr(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .flat_map(|c| match c {
            '"' => vec!['\\', '"'],
            '\\' => vec!['\\', '\\'],
            other => vec![other],
        })
        .collect()
}

fn json_escape_minimal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            other => out.push(other),
        }
    }
    out
}

// ===============================================================================================
// 3. Merchant POS Webhook Signatures (`X-XCR-Signature`)
// ===============================================================================================

/// The HTTP header carrying a merchant webhook's HMAC-SHA256 signature.
pub const WEBHOOK_SIGNATURE_HEADER: &str = "X-XCR-Signature";
/// Default timestamp tolerance window (`300s` = 5 minutes).
pub const DEFAULT_WEBHOOK_TOLERANCE_SECS: u64 = 300;
/// Retired public default webhook secret (always refused).
pub const RETIRED_DEFAULT_WEBHOOK_SECRET: &str = "whsec_xcr_default";
/// Minimum webhook secret length in Unicode scalar values.
pub const MIN_WEBHOOK_SECRET_LEN: usize = 16;

const MAX_EVENT_ID_LEN: usize = 64;

/// Formats the `X-XCR-Signature` value for a webhook `body` sent at `timestamp` (unix seconds):
/// `t=<timestamp>,v1=<hex HMAC-SHA256(secret, "{timestamp}.{body}")>`.
pub fn webhook_signature(secret: &str, timestamp: u64, body: &str) -> String {
    let t = timestamp.to_string();
    let mac = hmac_sha256_parts(secret.as_bytes(), &[t.as_bytes(), b".", body.as_bytes()]);
    format!("t={t},v1={}", hex_encode(&mac))
}

/// Errors returned by [`verify_webhook`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebhookSignatureError {
    Malformed,
    Mismatch,
    Stale,
    NoEventId,
}

impl fmt::Display for WebhookSignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed X-XCR-Signature header",
            Self::Mismatch => "X-XCR-Signature does not match the body",
            Self::Stale => "X-XCR-Signature timestamp is outside the tolerance (replayed?)",
            Self::NoEventId => "the webhook body does not start with an event id",
        })
    }
}

impl core::error::Error for WebhookSignatureError {}

/// A webhook whose signature, timestamp, and event ID checked out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedWebhook {
    pub timestamp: u64,
    pub event_id: String,
}

/// Extracts the leading event ID (`{"id":"<id>",…`) from a webhook JSON body.
pub fn webhook_event_id(body: &str) -> Option<&str> {
    let rest = body.strip_prefix(r#"{"id":""#)?;
    let (id, _) = rest.split_once('"')?;
    (!id.is_empty()
        && id.len() <= MAX_EVENT_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
    .then_some(id)
}

/// Verifies an `X-XCR-Signature` header against `secret`, `body`, `now_unix`, and `tolerance_secs`.
pub fn verify_webhook(
    secret: &str,
    body: &str,
    header_value: &str,
    now_unix: u64,
    tolerance_secs: u64,
) -> Result<VerifiedWebhook, WebhookSignatureError> {
    let mut timestamp = None;
    let mut candidates = Vec::new();
    for item in header_value.trim().split(',') {
        let (k, v) = item
            .trim()
            .split_once('=')
            .ok_or(WebhookSignatureError::Malformed)?;
        match k {
            "t" if timestamp.is_none()
                && !v.is_empty()
                && v.len() <= 20
                && v.bytes().all(|b| b.is_ascii_digit()) =>
            {
                timestamp = Some(
                    v.parse::<u64>()
                        .map_err(|_| WebhookSignatureError::Malformed)?,
                );
            }
            "t" => return Err(WebhookSignatureError::Malformed),
            "v1" => candidates.push(v),
            _ => {}
        }
    }
    let t = timestamp.ok_or(WebhookSignatureError::Malformed)?;
    if candidates.is_empty() {
        return Err(WebhookSignatureError::Malformed);
    }
    let expected = webhook_signature(secret, t, body);
    let expected = expected.split_once(",v1=").map_or("", |(_, v)| v);
    let mut matched = false;
    for c in candidates {
        matched |= ct_eq_slice(c.to_ascii_lowercase().as_bytes(), expected.as_bytes());
    }
    if !matched {
        return Err(WebhookSignatureError::Mismatch);
    }
    if now_unix.abs_diff(t) > tolerance_secs {
        return Err(WebhookSignatureError::Stale);
    }
    let event_id = webhook_event_id(body).ok_or(WebhookSignatureError::NoEventId)?;
    Ok(VerifiedWebhook {
        timestamp: t,
        event_id: event_id.to_owned(),
    })
}

/// Convenience wrapper around [`verify_webhook`] returning only the signed timestamp.
pub fn verify_webhook_signature(
    secret: &str,
    body: &str,
    header_value: &str,
    now_unix: u64,
    tolerance_secs: u64,
) -> Result<u64, WebhookSignatureError> {
    verify_webhook(secret, body, header_value, now_unix, tolerance_secs).map(|v| v.timestamp)
}

/// Validates that a merchant webhook secret is not retired and meets the minimum length.
pub fn check_webhook_secret(secret: &str) -> Result<(), String> {
    if secret == RETIRED_DEFAULT_WEBHOOK_SECRET {
        return Err(format!(
            "the webhook secret `{RETIRED_DEFAULT_WEBHOOK_SECRET}` is public, so anyone could forge a notification with it; choose your own"
        ));
    }
    if secret.chars().count() < MIN_WEBHOOK_SECRET_LEN {
        return Err(format!(
            "the webhook secret must be at least {MIN_WEBHOOK_SECRET_LEN} characters"
        ));
    }
    Ok(())
}

// ===============================================================================================
// 4. Merchant POS Signed Checkout Intents (`xcr-checkout-intent.v1.*`)
// ===============================================================================================

/// Longest validity duration permitted for a signed checkout intent (`30` days).
pub const MAX_CHECKOUT_INTENT_SECS: u64 = 30 * 86_400;
/// Canonical HMAC message prefix for signed checkout intents.
pub const CHECKOUT_INTENT_PREFIX: &str = "xcr-checkout-intent.v1";

fn checkout_intent_message(invoice: &str, amount_bits: u128, expires_unix: u64) -> String {
    format!("{CHECKOUT_INTENT_PREFIX}.{amount_bits}.{expires_unix}.{invoice}")
}

/// Signs a checkout intent returning the 64-character lowercase hex HMAC-SHA256 signature:
/// `HMAC-SHA256(secret, "xcr-checkout-intent.v1.{amount_bits}.{expires_unix}.{invoice}")`.
pub fn sign_checkout_intent(
    secret: &str,
    invoice: &str,
    amount_bits: u128,
    expires_unix: u64,
) -> String {
    hex_encode(&hmac_sha256(
        secret.as_bytes(),
        checkout_intent_message(invoice, amount_bits, expires_unix).as_bytes(),
    ))
}

/// Parses a query string into unique `key -> value` pairs, rejecting duplicate keys (HTTP
/// Parameter Pollution / HPP smuggling, `08 MED-13`) and pairs missing `'='`.
fn parse_unique_query_params(query: &str) -> Option<BTreeMap<&str, &str>> {
    let mut map = BTreeMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=')?;
        if k.is_empty() || map.insert(k, v).is_some() {
            return None;
        }
    }
    Some(map)
}

/// A merchant-signed checkout intent (`invoice`, `amount_bits`, `expires`, `sig`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckoutIntent {
    pub invoice: String,
    pub amount_bits: u128,
    pub expires_unix: u64,
    pub sig: String,
}

impl CheckoutIntent {
    /// Creates and signs a new checkout intent under `secret`.
    pub fn sign(secret: &str, invoice: &str, amount_bits: u128, expires_unix: u64) -> Self {
        Self {
            invoice: invoice.to_owned(),
            amount_bits,
            expires_unix,
            sig: sign_checkout_intent(secret, invoice, amount_bits, expires_unix),
        }
    }

    /// Parses a checkout intent from an HTTP query string (`sig` required), rejecting duplicate
    /// query parameter keys (`08 MED-13`) and non-numeric `amount_bits` / `expires` values.
    pub fn from_query(query: &str) -> Option<Self> {
        let params = parse_unique_query_params(query)?;
        let sig = url_decode(params.get("sig")?);
        let invoice = params
            .get("invoice")
            .copied()
            .map(url_decode)
            .unwrap_or_default();
        let amount_bits = match params.get("amount_bits") {
            None => 0,
            Some(raw) => {
                let dec = url_decode(raw);
                if dec.is_empty() || !dec.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                dec.parse::<u128>().ok()?
            }
        };
        let expires_unix = match params.get("expires") {
            None => 0,
            Some(raw) => {
                let dec = url_decode(raw);
                if dec.is_empty() || !dec.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                dec.parse::<u64>().ok()?
            }
        };
        Some(Self {
            invoice,
            amount_bits,
            expires_unix,
            sig,
        })
    }

    /// Formats this checkout intent as URL query parameters.
    pub fn to_query(&self) -> String {
        format!(
            "invoice={}&amount_bits={}&expires={}&sig={}",
            url_encode(&self.invoice),
            self.amount_bits,
            self.expires_unix,
            self.sig
        )
    }

    /// Verifies the invoice constraints, HMAC signature, and expiration window at `now_unix`.
    pub fn verify(&self, secret: &str, now_unix: u64) -> Result<(), &'static str> {
        if secret.is_empty() {
            return Err(
                "this shop has no checkout secret (--webhook-secret-file or XCR_WEBHOOK_SECRET), so it cannot take checkout intents",
            );
        }
        if secret == RETIRED_DEFAULT_WEBHOOK_SECRET {
            return Err(
                "the retired default webhook secret is public and cannot verify checkout intents",
            );
        }
        if self.invoice.len() < 4
            || self.invoice.len() > 128
            || self.invoice.contains(':')
            || self.invoice.contains(" (fee covered)")
            || self.invoice.chars().any(char::is_control)
        {
            return Err(
                "an invoice is 4 to 128 printable characters without ':' or ' (fee covered)'",
            );
        }
        if self.amount_bits == 0 {
            return Err("a checkout intent needs a price");
        }
        let want = sign_checkout_intent(secret, &self.invoice, self.amount_bits, self.expires_unix);
        if !ct_eq_slice(self.sig.to_ascii_lowercase().as_bytes(), want.as_bytes()) {
            return Err("the checkout intent's signature does not match");
        }
        if self.expires_unix <= now_unix {
            return Err("the checkout intent has expired");
        }
        if self.expires_unix - now_unix > MAX_CHECKOUT_INTENT_SECS {
            return Err("a checkout intent may be valid for 30 days at most");
        }
        Ok(())
    }
}

// ===============================================================================================
// 5. Keyless Relay / Offline Wire Envelopes (`xcrrelay1_` / `xcroffline1_`)
// ===============================================================================================

/// Prefix for base64url-encoded parallel-lane relay envelopes.
pub const RELAY_ENVELOPE_PREFIX: &str = "xcrrelay1_";
/// Prefix for base64url-encoded offline allowance payment envelopes.
pub const OFFLINE_ENVELOPE_PREFIX: &str = "xcroffline1_";
/// Maximum whitespace-separated relay items accepted in one `POST /api/relay` batch.
pub const MAX_RELAY_BATCH_ITEMS: usize = 4;

/// Discriminant for a relay desk wire envelope.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayEnvelopeKind {
    /// `xcrrelay1_<b64url>`
    Relay = 0,
    /// `xcroffline1_<b64url>`
    Offline = 1,
}

const _: () = assert!(core::mem::size_of::<RelayEnvelopeKind>() == 1);

impl RelayEnvelopeKind {
    /// Canonical string prefix for this envelope kind.
    #[inline]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Relay => RELAY_ENVELOPE_PREFIX,
            Self::Offline => OFFLINE_ENVELOPE_PREFIX,
        }
    }
}

/// Decoded relay desk wire envelope (`xcrrelay1_` or `xcroffline1_`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayEnvelope {
    pub kind: RelayEnvelopeKind,
    pub payload: Vec<u8>,
}

/// Errors returned when decoding an `xcrrelay1_` or `xcroffline1_` envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayEnvelopeError {
    UnknownPrefix,
    EmptyPayload,
    InvalidBase64,
}

impl fmt::Display for RelayEnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownPrefix => {
                f.write_str("relay code must start with xcrrelay1_ or xcroffline1_")
            }
            Self::EmptyPayload => f.write_str("relay code payload is empty"),
            Self::InvalidBase64 => f.write_str("malformed base64url payload in relay code"),
        }
    }
}

impl core::error::Error for RelayEnvelopeError {}

/// Encodes `payload` into a canonical unpadded URL-safe base64 envelope with `kind`'s prefix.
pub fn encode_relay_envelope(kind: RelayEnvelopeKind, payload: &[u8]) -> String {
    format!("{}{}", kind.prefix(), b64url_encode(payload))
}

/// Encodes `payload` as `xcrrelay1_<b64url>`.
pub fn encode_relay_code(payload: &[u8]) -> String {
    encode_relay_envelope(RelayEnvelopeKind::Relay, payload)
}

/// Encodes `payload` as `xcroffline1_<b64url>`.
pub fn encode_offline_code(payload: &[u8]) -> String {
    encode_relay_envelope(RelayEnvelopeKind::Offline, payload)
}

/// Decodes an `xcrrelay1_...` or `xcroffline1_...` envelope into its kind and raw payload bytes.
///
/// Accepts optional trailing `=` padding (matching `xcr-tx-broadcaster`) while rejecting empty
/// payloads, embedded whitespace, and non-canonical trailing base64 bits.
pub fn decode_relay_envelope(code: &str) -> Result<RelayEnvelope, RelayEnvelopeError> {
    let trimmed = code.trim();
    let (kind, body) = if let Some(b64) = trimmed.strip_prefix(RELAY_ENVELOPE_PREFIX) {
        (RelayEnvelopeKind::Relay, b64)
    } else if let Some(b64) = trimmed.strip_prefix(OFFLINE_ENVELOPE_PREFIX) {
        (RelayEnvelopeKind::Offline, b64)
    } else {
        return Err(RelayEnvelopeError::UnknownPrefix);
    };
    let unpadded = body.trim_end_matches('=');
    if unpadded.is_empty() {
        return Err(RelayEnvelopeError::EmptyPayload);
    }
    if unpadded.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(RelayEnvelopeError::InvalidBase64);
    }
    let payload = b64url_decode(unpadded).ok_or(RelayEnvelopeError::InvalidBase64)?;
    Ok(RelayEnvelope { kind, payload })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc_4231_vectors() {
        let cases: [(Vec<u8>, Vec<u8>, &str); 4] = [
            (
                vec![0x0b; 20],
                b"Hi There".to_vec(),
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?".to_vec(),
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                vec![0xaa; 20],
                vec![0xdd; 50],
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                vec![0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
        ];
        for (key, msg, expected) in &cases {
            assert_eq!(hex_encode(&hmac_sha256(key, msg)), *expected);
        }
        assert_eq!(
            hmac_sha256_parts(b"Jefe", &[b"what do ya ", b"", b"want for nothing?"]),
            hmac_sha256(b"Jefe", b"what do ya want for nothing?")
        );
    }

    #[test]
    fn http402_headers_and_stateless_mac_roundtrip_and_reject_tamper() {
        let secret = [0x55u8; 32];
        let challenge_id = format_http402_challenge_id(&[0xab; 16]);
        assert_eq!(challenge_id, "X402-abababababababababababababababab");

        let price = Amount::from_chips(25).unwrap();
        let expires = 1_800_000_300;
        let mac_hex = http402_challenge_mac(
            &secret,
            &challenge_id,
            "/api/v1/inference",
            "address/private:demo",
            price.bits(),
            "xcr-mainnet-2027",
            expires,
        );
        assert!(verify_http402_challenge_mac(
            &secret,
            &challenge_id,
            "/api/v1/inference",
            "address/private:demo",
            price.bits(),
            "xcr-mainnet-2027",
            expires,
            &mac_hex,
        ));
        assert!(!verify_http402_challenge_mac(
            &[0x56u8; 32],
            &challenge_id,
            "/api/v1/inference",
            "address/private:demo",
            price.bits(),
            "xcr-mainnet-2027",
            expires,
            &mac_hex,
        ));

        let ch = Http402Challenge {
            challenge_id: challenge_id.clone(),
            resource: "/api/v1/inference".to_owned(),
            recipient: "address/private:demo".to_owned(),
            amount: price,
            network: "xcr-mainnet-2027".to_owned(),
            expires_unix: expires,
            mac_hex: mac_hex.clone(),
        };
        let hdr = ch.to_www_authenticate_header();
        assert_eq!(Http402Challenge::parse_header(&hdr).unwrap(), ch);
        assert!(ch.to_json_body().contains("\"status\":402"));
        assert!(Http402Challenge::parse_header("Bearer abc").is_none());

        let cred = Http402Credential {
            challenge_id,
            tx_id: "aa".repeat(32),
            paid_bits: price.bits(),
            resource: "/api/v1/inference".to_owned(),
            expires_unix: expires,
            mac_hex,
        };
        let auth = cred.to_authorization_header();
        assert_eq!(Http402Credential::parse_header(&auth).unwrap(), cred);
    }

    #[test]
    fn webhook_signature_and_checkout_intent_verify_and_reject_tamper() {
        let secret = "whsec_sovereign_test_key";
        let now = 1_765_000_000;
        let body = r#"{"id":"evt_0123456789abcdef","event":"payment.settled"}"#;
        let sig = webhook_signature(secret, now, body);
        assert!(sig.starts_with(&format!("t={now},v1=")));

        let verified =
            verify_webhook(secret, body, &sig, now + 10, DEFAULT_WEBHOOK_TOLERANCE_SECS).unwrap();
        assert_eq!(verified.timestamp, now);
        assert_eq!(verified.event_id, "evt_0123456789abcdef");
        assert_eq!(
            verify_webhook_signature(secret, body, &sig, now + 10, DEFAULT_WEBHOOK_TOLERANCE_SECS),
            Ok(now)
        );

        // Stale, tampered body, missing event id, malformed header:
        assert_eq!(
            verify_webhook(
                secret,
                body,
                &sig,
                now + 301,
                DEFAULT_WEBHOOK_TOLERANCE_SECS
            ),
            Err(WebhookSignatureError::Stale)
        );
        assert_eq!(
            verify_webhook(secret, r#"{"id":"evt_other"}"#, &sig, now, 300),
            Err(WebhookSignatureError::Mismatch)
        );
        let no_id_body = r#"{"event":"payment.settled"}"#;
        let no_id_sig = webhook_signature(secret, now, no_id_body);
        assert_eq!(
            verify_webhook(secret, no_id_body, &no_id_sig, now, 300),
            Err(WebhookSignatureError::NoEventId)
        );
        assert_eq!(
            verify_webhook(secret, body, "badheader", now, 300),
            Err(WebhookSignatureError::Malformed)
        );
        assert!(check_webhook_secret(RETIRED_DEFAULT_WEBHOOK_SECRET).is_err());
        assert!(check_webhook_secret("short").is_err());
        assert!(check_webhook_secret(secret).is_ok());

        // Checkout intent roundtrip & tamper rejection:
        let intent = CheckoutIntent::sign(secret, "ORDER-1042", 4_950_000, now + 900);
        assert_eq!(intent.verify(secret, now), Ok(()));
        assert_eq!(
            intent.sig,
            hex_encode(&hmac_sha256(
                secret.as_bytes(),
                format!("xcr-checkout-intent.v1.4950000.{}.ORDER-1042", now + 900).as_bytes()
            ))
        );
        let back = CheckoutIntent::from_query(&format!("memo=x&{}", intent.to_query())).unwrap();
        assert_eq!(back, intent);

        let mut bad = intent.clone();
        bad.amount_bits = 1;
        assert!(bad.verify(secret, now).is_err());
        assert!(intent.verify("wrong_secret_1234", now).is_err());
        assert!(intent.verify(secret, now + 900).is_err());
        assert!(CheckoutIntent::from_query("invoice=ORDER-1&amount_bits=5").is_none());
    }

    #[test]
    fn relay_and_offline_wire_envelopes_roundtrip_and_reject_corrupt() {
        let payload = b"\x01\x02\x03Credits relay payload\xff";
        let relay = encode_relay_code(payload);
        assert!(relay.starts_with(RELAY_ENVELOPE_PREFIX));
        let dec_relay = decode_relay_envelope(&relay).unwrap();
        assert_eq!(dec_relay.kind, RelayEnvelopeKind::Relay);
        assert_eq!(dec_relay.payload, payload);

        // Optional `=` padding is accepted:
        let padded = format!("{relay}==");
        assert_eq!(decode_relay_envelope(&padded).unwrap(), dec_relay);

        let offline = encode_offline_code(payload);
        assert!(offline.starts_with(OFFLINE_ENVELOPE_PREFIX));
        let dec_off = decode_relay_envelope(&offline).unwrap();
        assert_eq!(dec_off.kind, RelayEnvelopeKind::Offline);
        assert_eq!(dec_off.payload, payload);

        assert_eq!(
            decode_relay_envelope("other_abc"),
            Err(RelayEnvelopeError::UnknownPrefix)
        );
        assert_eq!(
            decode_relay_envelope("xcrrelay1_"),
            Err(RelayEnvelopeError::EmptyPayload)
        );
        assert_eq!(
            decode_relay_envelope("xcroffline1_!@#"),
            Err(RelayEnvelopeError::InvalidBase64)
        );
        assert_eq!(
            decode_relay_envelope("xcrrelay1_Q3Jl ZGl0cw"),
            Err(RelayEnvelopeError::InvalidBase64)
        );
    }

    #[test]
    fn http402_sub_chip_amount_preserves_exact_bits_and_checkout_rejects_hpp_and_default_secret() {
        // 08 MED-10 regression: sub-chip micropayment (`500_000 bits < 1 chip`) and non-chip
        // multiple (`1 chip + 7 bits`) MUST preserve exact `bits=` rather than truncating to `chips=0`.
        let sub_chip_amount = Amount::from_bits(500_000);
        let ch = Http402Challenge {
            challenge_id: "X402-0123456789abcdef0123456789abcdef".to_owned(),
            resource: "/api/micro".to_owned(),
            recipient: "@api.xcr".to_owned(),
            amount: sub_chip_amount,
            network: "xcr-mainnet-2027".to_owned(),
            expires_unix: 1_800_000_300,
            mac_hex: "aa".repeat(32),
        };
        let json = ch.to_json_body();
        assert!(json.contains("\"payment_uri\":\"xcr:@api.xcr?bits=500000&invoice="));
        assert!(!json.contains("chips=0"));
        let uri_start = json.find("xcr:@api.xcr?").unwrap();
        let uri_end = json[uri_start..].find('"').unwrap() + uri_start;
        let parsed_uri =
            crate::payment_uri::PaymentRequestUri::parse(&json[uri_start..uri_end]).unwrap();
        assert_eq!(parsed_uri.amount, Some(sub_chip_amount));

        let frac_chip = Amount::from_bits(BITS_PER_CHIP + 7);
        let mut ch_frac = ch.clone();
        ch_frac.amount = frac_chip;
        let json_frac = ch_frac.to_json_body();
        assert!(json_frac.contains(&format!("bits={}", BITS_PER_CHIP + 7)));

        // Whole chip multiple still uses canonical `chips=25`.
        let mut ch_whole = ch;
        ch_whole.amount = Amount::from_chips(25).unwrap();
        assert!(
            ch_whole
                .to_json_body()
                .contains("xcr:@api.xcr?chips=25&invoice=")
        );

        // 08 MED-13 regression: duplicate query keys (HPP smuggling) are rejected.
        let secret = "whsec_sovereign_test_key";
        let now = 1_765_000_000;
        let intent = CheckoutIntent::sign(secret, "ORDER-7777", 500_000, now + 900);
        assert!(
            CheckoutIntent::from_query(&format!("amount_bits=1&{}", intent.to_query())).is_none()
        );
        assert!(
            CheckoutIntent::from_query(&format!("invoice=EVIL&{}", intent.to_query())).is_none()
        );
        assert!(
            CheckoutIntent::from_query(&format!("sig=deadbeef&{}", intent.to_query())).is_none()
        );
        assert!(CheckoutIntent::from_query("invoice=ORDER-1&amount_bits=abc&sig=1234").is_none());

        // 08 LOW-04 regression: retired default webhook secret is rejected.
        let default_intent = CheckoutIntent::sign(
            RETIRED_DEFAULT_WEBHOOK_SECRET,
            "ORDER-8888",
            500_000,
            now + 900,
        );
        assert!(
            default_intent
                .verify(RETIRED_DEFAULT_WEBHOOK_SECRET, now)
                .is_err()
        );
    }
}
