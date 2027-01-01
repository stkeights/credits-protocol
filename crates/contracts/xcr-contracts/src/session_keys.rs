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

//! Scoped session spending keys (`LimitedKeyGrant`, `LimitedKeyAdjustment`).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::wire::WireError;
use xcr_crypto::{
    Keypair, P256_SIGNATURE_BYTES, PublicKey, SigSuiteId, Signature, SignatureScheme,
    chain_domain_hash, domain_hash, sha256, validate_p256_public_key, verify_p256_prehash_low_s,
    verify_webauthn_p256_strict, zeroize_bytes,
};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

use xcr_codec::hex::{hex_decode, hex_encode};

/// Maximum number of allowed opcodes attached to a [`LimitedKeyGrant`].
pub const MAX_SESSION_OPCODES: usize = 32;
/// Maximum number of per-asset spend caps attached to a [`LimitedKeyGrant`].
pub const MAX_SESSION_ASSET_CAPS: usize = 32;
/// Maximum number of explicit recipients in [`LimitedKeyGrant::allowed_recipients`].
pub const MAX_SESSION_RECIPIENTS: usize = 32;
/// Maximum encoded length of [`LimitedKeyGrant::p256_webauthn_pk`] (uncompressed SEC1 P-256 = 65B).
pub const MAX_SESSION_P256_PK_BYTES: usize = 65;
/// Maximum ASCII byte length of [`LimitedKeyGrant::webauthn_rp_id`].
pub const MAX_SESSION_WEBAUTHN_RP_ID_BYTES: usize = 128;
/// Maximum ASCII byte length of [`LimitedKeyGrant::webauthn_origin`].
pub const MAX_SESSION_WEBAUTHN_ORIGIN_BYTES: usize = 256;

/// Signature suite identifier reserved for hardware-enclave P-256/WebAuthn session keys (`U-02`).
pub const SESSION_P256_SUITE: SigSuiteId = SigSuiteId::P256WebAuthnSession;

/// Mode tag for a raw low-S ECDSA P-256 prehash signature (`0x06 || 0x01 || sig_rs(64)`).
pub const SESSION_P256_MODE_RAW_PREHASH: u8 = 0x01;
/// Mode tag for a WebAuthn P-256 assertion (`0x06 || 0x02 || auth_len(u16) || auth_data ||
/// client_json_len(u16) || client_data_json || sig_rs(64)`).
pub const SESSION_P256_MODE_WEBAUTHN: u8 = 0x02;
/// Maximum `authenticator_data` length in a WebAuthn session assertion.
pub const MAX_SESSION_WEBAUTHN_AUTH_DATA: usize = 1_024;
/// Maximum `client_data_json` length in a WebAuthn session assertion.
pub const MAX_SESSION_WEBAUTHN_CLIENT_JSON: usize = 2_048;
/// Canonical Credits WebAuthn Relying Party ID enforced by
/// [`LimitedKeyGrant::verify_session_spend_signature`] for [`SESSION_P256_MODE_WEBAUTHN`]
/// assertions (`P0-1`).
pub const CREDITS_WEBAUTHN_RP_ID: &str = "xcr-credits.com";
/// Canonical Credits WebAuthn origin enforced by
/// [`LimitedKeyGrant::verify_session_spend_signature`] for [`SESSION_P256_MODE_WEBAUTHN`]
/// assertions (`P0-1`).
pub const CREDITS_WEBAUTHN_ORIGIN: &str = "https://xcr-credits.com";

/// Returns `SHA-256(CREDITS_WEBAUTHN_RP_ID)` used for strict WebAuthn `rpIdHash` verification.
#[inline]
#[must_use]
pub fn credits_webauthn_rp_id_hash() -> [u8; 32] {
    sha256(CREDITS_WEBAUTHN_RP_ID.as_bytes())
}

/// Validates a custom WebAuthn Relying Party ID (non-empty lowercase ASCII domain or loopback
/// literal, max [`MAX_SESSION_WEBAUTHN_RP_ID_BYTES`] bytes).
#[must_use]
pub fn is_valid_webauthn_rp_id(rp_id: &str) -> bool {
    if rp_id.is_empty() || rp_id.len() > MAX_SESSION_WEBAUTHN_RP_ID_BYTES || !rp_id.is_ascii() {
        return false;
    }
    if rp_id.starts_with('.') || rp_id.ends_with('.') {
        return false;
    }
    for label in rp_id.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            return false;
        }
    }
    true
}

fn is_valid_port_str(port: &str) -> bool {
    if port.is_empty() || port.len() > 5 || port.starts_with('0') {
        return false;
    }
    port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|p| p > 0)
}

/// Validates a custom WebAuthn origin (`https://<host>[:<port>]`, `http://localhost[:<port>]`,
/// `http://127.0.0.1[:<port>]`, or `android:apk-key-hash:<base64url>`, max
/// [`MAX_SESSION_WEBAUTHN_ORIGIN_BYTES`] visible ASCII bytes).
#[must_use]
pub fn is_valid_webauthn_origin(origin: &str) -> bool {
    if origin.is_empty()
        || origin.len() > MAX_SESSION_WEBAUTHN_ORIGIN_BYTES
        || !origin.bytes().all(|b| b.is_ascii_graphic())
    {
        return false;
    }
    if let Some(rest) = origin.strip_prefix("https://") {
        if rest.is_empty()
            || rest
                .bytes()
                .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
        {
            return false;
        }
        let host = if let Some((h, port)) = rest.rsplit_once(':') {
            if !is_valid_port_str(port) {
                return false;
            }
            h
        } else {
            rest
        };
        return is_valid_webauthn_rp_id(host);
    }
    if let Some(rest) = origin.strip_prefix("http://localhost") {
        return rest.is_empty() || rest.strip_prefix(':').is_some_and(is_valid_port_str);
    }
    if let Some(rest) = origin.strip_prefix("http://127.0.0.1") {
        return rest.is_empty() || rest.strip_prefix(':').is_some_and(is_valid_port_str);
    }
    if let Some(hash) = origin.strip_prefix("android:apk-key-hash:") {
        return !hash.is_empty()
            && hash
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='));
    }
    false
}

/// Why a delegated spend violates a [`LimitedKeyGrant`] V3 policy (`08 HIGH-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitedKeyPolicyError {
    /// Recipient is not permitted by `allowed_recipient` or `allowed_recipients`.
    RecipientNotAllowed,
    /// Active opcode is not in the grant's non-empty `allowed_opcodes` whitelist.
    OpcodeNotAllowed { opcode: u16 },
    /// Asset is not listed in the grant's non-empty `per_asset_caps` policy.
    AssetNotAllowed,
    /// Cumulative/requested spend for `asset_id` exceeds its `per_asset_caps` ceiling.
    AssetCapExceeded { cap: Amount, requested: Amount },
    /// Grant carries an invalid SEC1 P-256 public key.
    InvalidP256WebAuthnKey,
    /// Session key signature (Schnorr or P-256/WebAuthn enclave assertion) failed verification.
    BadSessionSignature,
}

impl fmt::Display for LimitedKeyPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RecipientNotAllowed => {
                f.write_str("recipient violates limited key allowed_recipients policy")
            }
            Self::OpcodeNotAllowed { opcode } => {
                write!(
                    f,
                    "opcode 0x{opcode:04x} violates limited key allowed_opcodes policy"
                )
            }
            Self::AssetNotAllowed => {
                f.write_str("asset violates limited key per_asset_caps policy")
            }
            Self::AssetCapExceeded { cap, requested } => write!(
                f,
                "spend {} exceeds limited key per-asset cap {}",
                requested.bits(),
                cap.bits()
            ),
            Self::InvalidP256WebAuthnKey => {
                f.write_str("limited key carries an invalid P-256 WebAuthn public key")
            }
            Self::BadSessionSignature => f.write_str("invalid limited key spend signature"),
        }
    }
}

impl core::error::Error for LimitedKeyPolicyError {}

/// Encodes a 64-byte low-S ECDSA P-256 prehash signature for a `p256_webauthn_pk` session grant.
pub fn encode_p256_session_sig(sig_rs: &[u8; P256_SIGNATURE_BYTES]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + P256_SIGNATURE_BYTES);
    out.push(SESSION_P256_SUITE as u8);
    out.push(SESSION_P256_MODE_RAW_PREHASH);
    out.extend_from_slice(sig_rs);
    out
}

/// Encodes a WebAuthn P-256 assertion for a `p256_webauthn_pk` session grant.
pub fn encode_webauthn_session_sig(
    authenticator_data: &[u8],
    client_data_json: &[u8],
    sig_rs: &[u8; P256_SIGNATURE_BYTES],
) -> Result<Vec<u8>, WireError> {
    if authenticator_data.len() > MAX_SESSION_WEBAUTHN_AUTH_DATA {
        return Err(WireError::LengthOverflow {
            len: authenticator_data.len(),
            max: MAX_SESSION_WEBAUTHN_AUTH_DATA,
        });
    }
    if client_data_json.len() > MAX_SESSION_WEBAUTHN_CLIENT_JSON {
        return Err(WireError::LengthOverflow {
            len: client_data_json.len(),
            max: MAX_SESSION_WEBAUTHN_CLIENT_JSON,
        });
    }
    let auth_len_u16 =
        u16::try_from(authenticator_data.len()).map_err(|_| WireError::LengthOverflow {
            len: authenticator_data.len(),
            max: MAX_SESSION_WEBAUTHN_AUTH_DATA,
        })?;
    let json_len_u16 =
        u16::try_from(client_data_json.len()).map_err(|_| WireError::LengthOverflow {
            len: client_data_json.len(),
            max: MAX_SESSION_WEBAUTHN_CLIENT_JSON,
        })?;
    let mut out = Vec::with_capacity(
        2usize
            .saturating_add(2)
            .saturating_add(authenticator_data.len())
            .saturating_add(2)
            .saturating_add(client_data_json.len())
            .saturating_add(P256_SIGNATURE_BYTES),
    );
    out.push(SESSION_P256_SUITE as u8);
    out.push(SESSION_P256_MODE_WEBAUTHN);
    out.extend_from_slice(&auth_len_u16.to_le_bytes());
    out.extend_from_slice(authenticator_data);
    out.extend_from_slice(&json_len_u16.to_le_bytes());
    out.extend_from_slice(client_data_json);
    out.extend_from_slice(sig_rs);
    Ok(out)
}

/// Owner-signed delegation grant bundled with the ephemeral `session_secret` (`xcrlimitkey1_<hex>`).
///
/// # Examples
///
/// ```
/// use xcr_contracts::session_keys::LimitedKeyGrant;
/// use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
///
/// let chain = ChainDomain::new("xcr-doc-test", Hash32([0x11; 32]));
/// let merchant = Address::from_bytes([0x22; 32]);
/// let grant = LimitedKeyGrant::issue(
///     &chain,
///     &[0x33; 32],
///     Amount::from_bits(1_000_000),
///     Some(merchant),
///     2_000_000_000,
///     [0x44; 32],
/// )
/// .unwrap();
/// assert!(grant.verify_grant(&chain));
/// assert!(grant.public_grant().session_secret.is_none());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct LimitedKeyGrant {
    pub session_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub session_pubkey: PublicKey,
    pub max_spend: Amount,
    pub allowed_recipient: Option<Address>,
    pub expiry_unix: u64,
    pub salt: [u8; 16],
    pub owner_signature_bytes: Vec<u8>,
    /// Optional 32-byte session secret included when exporting `xcrlimitkey1_` to the authorized app.
    pub session_secret: Option<[u8; 32]>,
    /// Optional whitelist of `ConsensusTx` opcodes this session key may invoke (`U-04`).
    pub allowed_opcodes: Vec<u16>,
    /// Optional per-asset `(asset_id, max_amount)` spend caps (`U-04`).
    pub per_asset_caps: Vec<(Hash32, Amount)>,
    /// Optional multi-recipient allowlist extending `allowed_recipient` (`U-04`).
    pub allowed_recipients: Option<Vec<Address>>,
    /// Optional P-256 / WebAuthn public key (compressed 33B or uncompressed 65B,
    /// `SigSuiteId::P256WebAuthnSession`, session-only, `U-02`).
    pub p256_webauthn_pk: Option<Vec<u8>>,
    /// Optional custom WebAuthn Relying Party ID (max 128 ASCII bytes); empty defaults to
    /// [`CREDITS_WEBAUTHN_RP_ID`]. Must be empty when `p256_webauthn_pk` is `None` or when
    /// `mode != SESSION_P256_MODE_WEBAUTHN`.
    pub webauthn_rp_id: String,
    /// Optional custom WebAuthn origin (max 256 ASCII bytes); empty defaults to
    /// [`CREDITS_WEBAUTHN_ORIGIN`]. Must be empty when `p256_webauthn_pk` is `None` or when
    /// `mode != SESSION_P256_MODE_WEBAUTHN`.
    pub webauthn_origin: String,
}

impl fmt::Debug for LimitedKeyGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LimitedKeyGrant")
            .field("session_id", &self.session_id)
            .field("owner", &self.owner)
            .field("owner_pubkey", &self.owner_pubkey)
            .field("session_pubkey", &self.session_pubkey)
            .field("max_spend", &self.max_spend)
            .field("allowed_recipient", &self.allowed_recipient)
            .field("expiry_unix", &self.expiry_unix)
            .field("salt", &self.salt)
            .field("owner_signature_bytes", &self.owner_signature_bytes)
            .field(
                "session_secret",
                &self.session_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("allowed_opcodes", &self.allowed_opcodes)
            .field("per_asset_caps", &self.per_asset_caps)
            .field("allowed_recipients", &self.allowed_recipients)
            .field("p256_webauthn_pk", &self.p256_webauthn_pk)
            .field("webauthn_rp_id", &self.webauthn_rp_id)
            .field("webauthn_origin", &self.webauthn_origin)
            .finish()
    }
}

impl Drop for LimitedKeyGrant {
    fn drop(&mut self) {
        if let Some(ref mut sk) = self.session_secret {
            zeroize_bytes(sk);
        }
    }
}

impl LimitedKeyGrant {
    pub const PREFIX: &'static str = "xcrlimitkey1_";
    /// Maximum canonical encoded length in bytes of a [`LimitedKeyGrant`].
    pub const MAX_RAW_LEN: usize = 32
        + 32
        + 33
        + 33
        + 16
        + 33
        + 8
        + 16
        + 2
        + crate::wire::MAX_ACCOUNT_SIG_BYTES
        + 33
        + 1
        + 1
        + MAX_SESSION_OPCODES * 2
        + 1
        + MAX_SESSION_ASSET_CAPS * 48
        + 2
        + MAX_SESSION_RECIPIENTS * 32
        + 2
        + MAX_SESSION_P256_PK_BYTES
        + 1
        + MAX_SESSION_WEBAUTHN_RP_ID_BYTES
        + 2
        + MAX_SESSION_WEBAUTHN_ORIGIN_BYTES;

    #[allow(clippy::too_many_arguments)]
    pub fn compute_id(
        chain: &ChainDomain,
        owner: &Address,
        owner_pubkey: &PublicKey,
        session_pubkey: &PublicKey,
        max_spend: Amount,
        allowed_recipient: Option<&Address>,
        expiry_unix: u64,
        salt: &[u8; 16],
    ) -> Hash32 {
        let mut rcpt_buf = [0u8; 33];
        if let Some(r) = allowed_recipient {
            rcpt_buf[0] = 1;
            rcpt_buf[1..33].copy_from_slice(r.as_bytes());
        }
        chain_domain_hash(
            "XCR.LIMITED_KEY.GRANT_ID.V2",
            chain,
            &[
                owner.as_bytes(),
                &[owner_pubkey.scheme as u8],
                owner_pubkey.merkle_root.as_bytes(),
                &[session_pubkey.scheme as u8],
                session_pubkey.merkle_root.as_bytes(),
                &max_spend.bits().to_le_bytes(),
                &rcpt_buf,
                &expiry_unix.to_le_bytes(),
                salt,
            ],
        )
    }

    /// Domain-separated grant id committing to all extended `U-02`/`U-04` policy fields,
    /// including optional custom WebAuthn RP ID and origin.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_id_with_policy(
        chain: &ChainDomain,
        owner: &Address,
        owner_pubkey: &PublicKey,
        session_pubkey: &PublicKey,
        max_spend: Amount,
        allowed_recipient: Option<&Address>,
        expiry_unix: u64,
        salt: &[u8; 16],
        allowed_opcodes: &[u16],
        per_asset_caps: &[(Hash32, Amount)],
        allowed_recipients: Option<&[Address]>,
        p256_webauthn_pk: Option<&[u8]>,
        webauthn_rp_id: &str,
        webauthn_origin: &str,
    ) -> Hash32 {
        let mut rcpt_buf = [0u8; 33];
        if let Some(r) = allowed_recipient {
            rcpt_buf[0] = 1;
            rcpt_buf[1..33].copy_from_slice(r.as_bytes());
        }
        let mut ops_buf = Vec::with_capacity(allowed_opcodes.len() * 2);
        for op in allowed_opcodes {
            ops_buf.extend_from_slice(&op.to_le_bytes());
        }
        let mut caps_buf = Vec::with_capacity(per_asset_caps.len() * 48);
        for (aid, cap) in per_asset_caps {
            caps_buf.extend_from_slice(aid.as_bytes());
            caps_buf.extend_from_slice(&cap.bits().to_le_bytes());
        }
        let mut list_buf = Vec::new();
        if let Some(list) = allowed_recipients {
            list_buf.push(1);
            for a in list {
                list_buf.extend_from_slice(a.as_bytes());
            }
        } else {
            list_buf.push(0);
        }
        let pk_slice = p256_webauthn_pk.unwrap_or(&[]);
        let has_pk = [u8::from(p256_webauthn_pk.is_some())];
        chain_domain_hash(
            "XCR.LIMITED_KEY.GRANT_ID.V3",
            chain,
            &[
                owner.as_bytes(),
                &[owner_pubkey.scheme as u8],
                owner_pubkey.merkle_root.as_bytes(),
                &[session_pubkey.scheme as u8],
                session_pubkey.merkle_root.as_bytes(),
                &max_spend.bits().to_le_bytes(),
                &rcpt_buf,
                &expiry_unix.to_le_bytes(),
                salt,
                &ops_buf,
                &caps_buf,
                &list_buf,
                &has_pk,
                pk_slice,
                webauthn_rp_id.as_bytes(),
                webauthn_origin.as_bytes(),
            ],
        )
    }

    /// Mints and owner-signs a fresh `LimitedKeyGrant` bounded by `max_spend` and `expiry_unix`
    /// using an explicit `(owner, owner_kp)` pair so rotated accounts sign device-pairing grants
    /// with their active post-rotation keypair instead of the revoked genesis seed (`S1-09`).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_for_account(
        chain: &ChainDomain,
        owner: Address,
        owner_kp: &mut Keypair,
        max_spend: Amount,
        allowed_recipient: Option<Address>,
        expiry_unix: u64,
        entropy: [u8; 32],
    ) -> Result<Self, &'static str> {
        if max_spend.is_zero() {
            return Err("limited key max_spend must be > 0");
        }
        let owner_pubkey = owner_kp.public_key();

        let session_secret =
            domain_hash("XCR.LIMITED_KEY.EPH_SK.V1", &[&entropy, owner.as_bytes()]).0;
        let session_kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, session_secret);
        let session_pubkey = session_kp.public_key();

        // The salt is published in the grant, so derive it independently instead of exposing
        // half of the entropy that the session secret key is derived from.
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&domain_hash("XCR.LIMITED_KEY.SALT.V1", &[&entropy]).0[..16]);

        let session_id = Self::compute_id(
            chain,
            &owner,
            &owner_pubkey,
            &session_pubkey,
            max_spend,
            allowed_recipient.as_ref(),
            expiry_unix,
            &salt,
        );
        let owner_signature_bytes =
            crate::keys::sign_self_contained(owner_kp, session_id.as_bytes());
        Ok(Self {
            session_id,
            owner,
            owner_pubkey,
            session_pubkey,
            max_spend,
            allowed_recipient,
            expiry_unix,
            salt,
            owner_signature_bytes,
            session_secret: Some(session_secret),
            allowed_opcodes: Vec::new(),
            per_asset_caps: Vec::new(),
            allowed_recipients: None,
            p256_webauthn_pk: None,
            webauthn_rp_id: String::new(),
            webauthn_origin: String::new(),
        })
    }

    /// Mints and owner-signs a fresh `LimitedKeyGrant` bounded by `max_spend` and `expiry_unix`.
    pub fn issue(
        chain: &ChainDomain,
        owner_master_seed: &[u8; 32],
        max_spend: Amount,
        allowed_recipient: Option<Address>,
        expiry_unix: u64,
        entropy: [u8; 32],
    ) -> Result<Self, &'static str> {
        let mut owner_kp = crate::keys::account_keypair(owner_master_seed);
        let owner = owner_kp.address();
        Self::issue_for_account(
            chain,
            owner,
            &mut owner_kp,
            max_spend,
            allowed_recipient,
            expiry_unix,
            entropy,
        )
    }

    /// Mints and owner-signs a V3 `LimitedKeyGrant` committing cryptographically to extended
    /// `allowed_opcodes`, `per_asset_caps`, `allowed_recipients`, optional `p256_webauthn_pk`,
    /// and optional custom `webauthn_rp_id` / `webauthn_origin` using an explicit
    /// `(owner, owner_kp)` pair for rotated accounts (`S1-09`, `AUD-03`).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_webauthn_policy_for_account(
        chain: &ChainDomain,
        owner: Address,
        owner_kp: &mut Keypair,
        max_spend: Amount,
        allowed_recipient: Option<Address>,
        expiry_unix: u64,
        entropy: [u8; 32],
        allowed_opcodes: Vec<u16>,
        per_asset_caps: Vec<(Hash32, Amount)>,
        allowed_recipients: Option<Vec<Address>>,
        p256_webauthn_pk: Option<Vec<u8>>,
        webauthn_rp_id: String,
        webauthn_origin: String,
    ) -> Result<Self, &'static str> {
        if max_spend.is_zero() {
            return Err("limited key max_spend must be > 0");
        }
        if allowed_opcodes.len() > MAX_SESSION_OPCODES
            || per_asset_caps.len() > MAX_SESSION_ASSET_CAPS
            || allowed_recipients
                .as_ref()
                .is_some_and(|list| list.len() > MAX_SESSION_RECIPIENTS)
        {
            return Err("limited key policy exceeds maximum length");
        }
        let mut seen_assets = BTreeSet::new();
        for (aid, _) in &per_asset_caps {
            if !seen_assets.insert(*aid) {
                return Err("duplicate asset in per_asset_caps");
            }
        }
        if let Some(ref pk) = p256_webauthn_pk {
            if pk.is_empty()
                || pk.len() > MAX_SESSION_P256_PK_BYTES
                || !validate_p256_public_key(pk)
            {
                return Err("invalid P-256 WebAuthn session public key");
            }
            if !webauthn_rp_id.is_empty() && !is_valid_webauthn_rp_id(&webauthn_rp_id) {
                return Err("invalid WebAuthn RP ID");
            }
            if !webauthn_origin.is_empty() && !is_valid_webauthn_origin(&webauthn_origin) {
                return Err("invalid WebAuthn origin");
            }
        } else if !webauthn_rp_id.is_empty() || !webauthn_origin.is_empty() {
            return Err(
                "webauthn_rp_id and webauthn_origin must be empty without p256_webauthn_pk",
            );
        }
        let owner_pubkey = owner_kp.public_key();

        let session_secret =
            domain_hash("XCR.LIMITED_KEY.EPH_SK.V1", &[&entropy, owner.as_bytes()]).0;
        let session_kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, session_secret);
        let session_pubkey = session_kp.public_key();

        let mut salt = [0u8; 16];
        salt.copy_from_slice(&domain_hash("XCR.LIMITED_KEY.SALT.V1", &[&entropy]).0[..16]);

        let has_ext = !allowed_opcodes.is_empty()
            || !per_asset_caps.is_empty()
            || allowed_recipients.is_some()
            || p256_webauthn_pk.is_some()
            || !webauthn_rp_id.is_empty()
            || !webauthn_origin.is_empty();
        let session_id = if has_ext {
            Self::compute_id_with_policy(
                chain,
                &owner,
                &owner_pubkey,
                &session_pubkey,
                max_spend,
                allowed_recipient.as_ref(),
                expiry_unix,
                &salt,
                &allowed_opcodes,
                &per_asset_caps,
                allowed_recipients.as_deref(),
                p256_webauthn_pk.as_deref(),
                &webauthn_rp_id,
                &webauthn_origin,
            )
        } else {
            Self::compute_id(
                chain,
                &owner,
                &owner_pubkey,
                &session_pubkey,
                max_spend,
                allowed_recipient.as_ref(),
                expiry_unix,
                &salt,
            )
        };
        let owner_signature_bytes =
            crate::keys::sign_self_contained(owner_kp, session_id.as_bytes());
        Ok(Self {
            session_id,
            owner,
            owner_pubkey,
            session_pubkey,
            max_spend,
            allowed_recipient,
            expiry_unix,
            salt,
            owner_signature_bytes,
            session_secret: Some(session_secret),
            allowed_opcodes,
            per_asset_caps,
            allowed_recipients,
            p256_webauthn_pk,
            webauthn_rp_id,
            webauthn_origin,
        })
    }

    /// Mints and owner-signs a V3 `LimitedKeyGrant` committing cryptographically to extended
    /// `allowed_opcodes`, `per_asset_caps`, `allowed_recipients`, and optional `p256_webauthn_pk`
    /// using an explicit `(owner, owner_kp)` pair for rotated accounts (`S1-09`).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_policy_for_account(
        chain: &ChainDomain,
        owner: Address,
        owner_kp: &mut Keypair,
        max_spend: Amount,
        allowed_recipient: Option<Address>,
        expiry_unix: u64,
        entropy: [u8; 32],
        allowed_opcodes: Vec<u16>,
        per_asset_caps: Vec<(Hash32, Amount)>,
        allowed_recipients: Option<Vec<Address>>,
        p256_webauthn_pk: Option<Vec<u8>>,
    ) -> Result<Self, &'static str> {
        Self::issue_with_webauthn_policy_for_account(
            chain,
            owner,
            owner_kp,
            max_spend,
            allowed_recipient,
            expiry_unix,
            entropy,
            allowed_opcodes,
            per_asset_caps,
            allowed_recipients,
            p256_webauthn_pk,
            String::new(),
            String::new(),
        )
    }

    /// Mints and owner-signs a V3 `LimitedKeyGrant` committing cryptographically to extended
    /// policy fields including custom WebAuthn RP ID and origin.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_webauthn_policy(
        chain: &ChainDomain,
        owner_master_seed: &[u8; 32],
        max_spend: Amount,
        allowed_recipient: Option<Address>,
        expiry_unix: u64,
        entropy: [u8; 32],
        allowed_opcodes: Vec<u16>,
        per_asset_caps: Vec<(Hash32, Amount)>,
        allowed_recipients: Option<Vec<Address>>,
        p256_webauthn_pk: Option<Vec<u8>>,
        webauthn_rp_id: String,
        webauthn_origin: String,
    ) -> Result<Self, &'static str> {
        let mut owner_kp = crate::keys::account_keypair(owner_master_seed);
        let owner = owner_kp.address();
        Self::issue_with_webauthn_policy_for_account(
            chain,
            owner,
            &mut owner_kp,
            max_spend,
            allowed_recipient,
            expiry_unix,
            entropy,
            allowed_opcodes,
            per_asset_caps,
            allowed_recipients,
            p256_webauthn_pk,
            webauthn_rp_id,
            webauthn_origin,
        )
    }

    /// Mints and owner-signs a V3 `LimitedKeyGrant` committing cryptographically to extended
    /// `allowed_opcodes`, `per_asset_caps`, `allowed_recipients`, and optional `p256_webauthn_pk`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_policy(
        chain: &ChainDomain,
        owner_master_seed: &[u8; 32],
        max_spend: Amount,
        allowed_recipient: Option<Address>,
        expiry_unix: u64,
        entropy: [u8; 32],
        allowed_opcodes: Vec<u16>,
        per_asset_caps: Vec<(Hash32, Amount)>,
        allowed_recipients: Option<Vec<Address>>,
        p256_webauthn_pk: Option<Vec<u8>>,
    ) -> Result<Self, &'static str> {
        let mut owner_kp = crate::keys::account_keypair(owner_master_seed);
        let owner = owner_kp.address();
        Self::issue_with_policy_for_account(
            chain,
            owner,
            &mut owner_kp,
            max_spend,
            allowed_recipient,
            expiry_unix,
            entropy,
            allowed_opcodes,
            per_asset_caps,
            allowed_recipients,
            p256_webauthn_pk,
        )
    }

    /// Returns the effective WebAuthn Relying Party ID, defaulting empty to
    /// [`CREDITS_WEBAUTHN_RP_ID`].
    #[inline]
    #[must_use]
    pub fn effective_webauthn_rp_id(&self) -> &str {
        if self.webauthn_rp_id.is_empty() {
            CREDITS_WEBAUTHN_RP_ID
        } else {
            &self.webauthn_rp_id
        }
    }

    /// Returns the effective WebAuthn origin, defaulting empty to [`CREDITS_WEBAUTHN_ORIGIN`].
    #[inline]
    #[must_use]
    pub fn effective_webauthn_origin(&self) -> &str {
        if self.webauthn_origin.is_empty() {
            CREDITS_WEBAUTHN_ORIGIN
        } else {
            &self.webauthn_origin
        }
    }

    /// Returns `true` iff `webauthn_rp_id` and `webauthn_origin` satisfy structural and
    /// policy bounds (both empty when `p256_webauthn_pk` is `None`; otherwise each is empty or
    /// valid per [`is_valid_webauthn_rp_id`] / [`is_valid_webauthn_origin`]).
    #[must_use]
    pub fn has_valid_webauthn_policy(&self) -> bool {
        if self.p256_webauthn_pk.is_none() {
            return self.webauthn_rp_id.is_empty() && self.webauthn_origin.is_empty();
        }
        (self.webauthn_rp_id.is_empty() || is_valid_webauthn_rp_id(&self.webauthn_rp_id))
            && (self.webauthn_origin.is_empty() || is_valid_webauthn_origin(&self.webauthn_origin))
    }

    /// Returns `true` when `p256_webauthn_pk`, if present, is a valid SEC1 P-256 public key.
    #[must_use]
    pub fn has_valid_session_p256_pk(&self) -> bool {
        match &self.p256_webauthn_pk {
            None => true,
            Some(pk) => {
                debug_assert!(SESSION_P256_SUITE.is_session_only());
                validate_p256_public_key(pk)
            }
        }
    }

    /// Deterministically verifies all V2 & V3 policy restrictions attached to this grant
    /// (`08 HIGH-10`):
    ///
    /// 1. Legacy single `allowed_recipient` (when `Some`).
    /// 2. V3 multi-recipient `allowed_recipients` (when `Some`).
    /// 3. V3 `allowed_opcodes` whitelist (when non-empty).
    /// 4. V3 `per_asset_caps` ceiling (when non-empty: fails closed if `asset_id` is absent or
    ///    `amount` exceeds the cap; pass cumulative spend for `asset_id` on-chain).
    /// 5. Validity of `p256_webauthn_pk` (when `Some`).
    pub fn check_v3_policy(
        &self,
        recipient: &Address,
        opcode: u16,
        asset_id: &Hash32,
        amount: Amount,
    ) -> Result<(), LimitedKeyPolicyError> {
        if let Some(allowed) = self.allowed_recipient
            && allowed != *recipient
        {
            return Err(LimitedKeyPolicyError::RecipientNotAllowed);
        }
        if let Some(list) = &self.allowed_recipients
            && !list.contains(recipient)
        {
            return Err(LimitedKeyPolicyError::RecipientNotAllowed);
        }
        if !self.allowed_opcodes.is_empty() && !self.allowed_opcodes.contains(&opcode) {
            return Err(LimitedKeyPolicyError::OpcodeNotAllowed { opcode });
        }
        if !self.per_asset_caps.is_empty() {
            let Some((_, cap)) = self.per_asset_caps.iter().find(|(aid, _)| aid == asset_id) else {
                return Err(LimitedKeyPolicyError::AssetNotAllowed);
            };
            if amount > *cap {
                return Err(LimitedKeyPolicyError::AssetCapExceeded {
                    cap: *cap,
                    requested: amount,
                });
            }
        }
        if !self.has_valid_session_p256_pk() {
            return Err(LimitedKeyPolicyError::InvalidP256WebAuthnKey);
        }
        Ok(())
    }

    /// Verifies the delegated spend signature over `spend_id` (`08 HIGH-10`, `P0-1`):
    ///
    /// - When `p256_webauthn_pk` is `None`, requires `actor_pubkey == self.session_pubkey` and a
    ///   valid signature from `session_pubkey`.
    /// - When `p256_webauthn_pk` is `Some(p256_pk)`, **mandatorily** verifies a
    ///   [`SESSION_P256_SUITE`] (`0x06`) low-S ECDSA P-256 prehash signature (`mode 0x01`) or
    ///   strict W3C WebAuthn §7.2 assertion (`mode 0x02`, enforcing
    ///   [`CREDITS_WEBAUTHN_RP_ID`], [`CREDITS_WEBAUTHN_ORIGIN`], `"type": "webauthn.get"`,
    ///   `!crossOrigin`, `UP | UV`, and `challenge = spend_id`) against `p256_pk`,
    ///   refusing plain Schnorr bypasses.
    pub fn verify_session_spend_signature(
        &self,
        spend_id: &Hash32,
        actor_pubkey: &PublicKey,
        actor_signature_bytes: &[u8],
    ) -> Result<(), LimitedKeyPolicyError> {
        let expected_rp_id_hash = sha256(self.effective_webauthn_rp_id().as_bytes());
        self.verify_session_spend_signature_with_policy(
            spend_id,
            actor_pubkey,
            actor_signature_bytes,
            &expected_rp_id_hash,
            self.effective_webauthn_origin().as_bytes(),
        )
    }

    /// Alias for [`Self::verify_session_spend_signature_with_policy`].
    #[inline]
    pub fn verify_session_spend_signature_with_webauthn_policy(
        &self,
        spend_id: &Hash32,
        actor_pubkey: &PublicKey,
        actor_signature_bytes: &[u8],
        expected_rp_id_hash: &[u8; 32],
        expected_origin: &[u8],
    ) -> Result<(), LimitedKeyPolicyError> {
        self.verify_session_spend_signature_with_policy(
            spend_id,
            actor_pubkey,
            actor_signature_bytes,
            expected_rp_id_hash,
            expected_origin,
        )
    }

    /// Like [`Self::verify_session_spend_signature`], binding WebAuthn assertions
    /// (`mode 0x02`) strictly to `(expected_rp_id_hash, expected_origin)` with `require_uv = true`
    /// via [`verify_webauthn_p256_strict`] (`P0-1`, `AUD-03`), and requiring `webauthn_rp_id` and
    /// `webauthn_origin` to be empty whenever `mode != SESSION_P256_MODE_WEBAUTHN`.
    pub fn verify_session_spend_signature_with_policy(
        &self,
        spend_id: &Hash32,
        actor_pubkey: &PublicKey,
        actor_signature_bytes: &[u8],
        expected_rp_id_hash: &[u8; 32],
        expected_origin: &[u8],
    ) -> Result<(), LimitedKeyPolicyError> {
        if !self.has_valid_webauthn_policy() {
            return Err(LimitedKeyPolicyError::BadSessionSignature);
        }
        if let Some(p256_pk) = &self.p256_webauthn_pk {
            if !validate_p256_public_key(p256_pk) {
                return Err(LimitedKeyPolicyError::InvalidP256WebAuthnKey);
            }
            let Some(&suite_byte) = actor_signature_bytes.first() else {
                return Err(LimitedKeyPolicyError::BadSessionSignature);
            };
            if suite_byte != SESSION_P256_SUITE as u8 {
                return Err(LimitedKeyPolicyError::BadSessionSignature);
            }
            let Some(&mode) = actor_signature_bytes.get(1) else {
                return Err(LimitedKeyPolicyError::BadSessionSignature);
            };
            if mode != SESSION_P256_MODE_WEBAUTHN
                && (!self.webauthn_rp_id.is_empty() || !self.webauthn_origin.is_empty())
            {
                return Err(LimitedKeyPolicyError::BadSessionSignature);
            }
            let ok = match mode {
                SESSION_P256_MODE_RAW_PREHASH => {
                    if actor_signature_bytes.len() != 2 + P256_SIGNATURE_BYTES {
                        false
                    } else if let Ok(sig_rs) =
                        <&[u8; P256_SIGNATURE_BYTES]>::try_from(&actor_signature_bytes[2..])
                    {
                        verify_p256_prehash_low_s(p256_pk, &spend_id.0, sig_rs)
                    } else {
                        false
                    }
                }
                SESSION_P256_MODE_WEBAUTHN => {
                    let mut pos = 2usize;
                    let parse_ok = (|| -> Option<bool> {
                        let auth_len_end = pos.checked_add(2)?;
                        let auth_len = u16::from_le_bytes(
                            actor_signature_bytes
                                .get(pos..auth_len_end)?
                                .try_into()
                                .ok()?,
                        ) as usize;
                        pos = auth_len_end;
                        if auth_len > MAX_SESSION_WEBAUTHN_AUTH_DATA {
                            return None;
                        }
                        let auth_end = pos.checked_add(auth_len)?;
                        let auth_data = actor_signature_bytes.get(pos..auth_end)?;
                        pos = auth_end;
                        let json_len_end = pos.checked_add(2)?;
                        let json_len = u16::from_le_bytes(
                            actor_signature_bytes
                                .get(pos..json_len_end)?
                                .try_into()
                                .ok()?,
                        ) as usize;
                        pos = json_len_end;
                        if json_len > MAX_SESSION_WEBAUTHN_CLIENT_JSON {
                            return None;
                        }
                        let json_end = pos.checked_add(json_len)?;
                        let client_data_json = actor_signature_bytes.get(pos..json_end)?;
                        pos = json_end;
                        let sig_end = pos.checked_add(P256_SIGNATURE_BYTES)?;
                        if sig_end != actor_signature_bytes.len() {
                            return None;
                        }
                        let sig_rs: &[u8; P256_SIGNATURE_BYTES] =
                            actor_signature_bytes.get(pos..sig_end)?.try_into().ok()?;
                        Some(verify_webauthn_p256_strict(
                            p256_pk,
                            auth_data,
                            client_data_json,
                            spend_id.as_bytes(),
                            expected_rp_id_hash,
                            expected_origin,
                            true,
                            sig_rs,
                        ))
                    })();
                    parse_ok.unwrap_or(false)
                }
                _ => false,
            };
            return if ok {
                Ok(())
            } else {
                Err(LimitedKeyPolicyError::BadSessionSignature)
            };
        }

        if *actor_pubkey != self.session_pubkey {
            return Err(LimitedKeyPolicyError::BadSessionSignature);
        }
        let Some(sig) = Signature::from_bytes(actor_signature_bytes) else {
            return Err(LimitedKeyPolicyError::BadSessionSignature);
        };
        if actor_pubkey.verify(spend_id.as_bytes(), &sig) {
            Ok(())
        } else {
            Err(LimitedKeyPolicyError::BadSessionSignature)
        }
    }

    /// Public-only certificate stripped of `session_secret` for network transmission.
    pub fn public_grant(&self) -> Self {
        let mut c = self.clone();
        c.session_secret = None;
        c
    }

    /// Verifies owner authorization over `session_id`.
    ///
    ///
    ///
    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    #[must_use]
    pub fn verify_grant(&self, chain: &ChainDomain) -> bool {
        self.verify_grant_in(&crate::key_rotation::NotRotated, chain)
    }

    /// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
    #[must_use]
    pub fn verify_grant_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
    ) -> bool {
        if self.max_spend.is_zero()
            || self.owner_signature_bytes.len() > crate::wire::MAX_ACCOUNT_SIG_BYTES
            || self.allowed_opcodes.len() > MAX_SESSION_OPCODES
            || self.per_asset_caps.len() > MAX_SESSION_ASSET_CAPS
            || self
                .allowed_recipients
                .as_ref()
                .is_some_and(|list| list.len() > MAX_SESSION_RECIPIENTS)
            || self
                .p256_webauthn_pk
                .as_ref()
                .is_some_and(|pk| pk.is_empty() || pk.len() > MAX_SESSION_P256_PK_BYTES)
            || !self.has_valid_session_p256_pk()
            || !self.has_valid_webauthn_policy()
            || !crate::key_rotation::may_act(keys, &self.owner, &self.owner_pubkey)
        {
            return false;
        }
        let mut seen_assets = BTreeSet::new();
        for (aid, _) in &self.per_asset_caps {
            if !seen_assets.insert(*aid) {
                return false;
            }
        }
        let expected = if self.allowed_opcodes.is_empty()
            && self.per_asset_caps.is_empty()
            && self.allowed_recipients.is_none()
            && self.p256_webauthn_pk.is_none()
            && self.webauthn_rp_id.is_empty()
            && self.webauthn_origin.is_empty()
        {
            Self::compute_id(
                chain,
                &self.owner,
                &self.owner_pubkey,
                &self.session_pubkey,
                self.max_spend,
                self.allowed_recipient.as_ref(),
                self.expiry_unix,
                &self.salt,
            )
        } else {
            Self::compute_id_with_policy(
                chain,
                &self.owner,
                &self.owner_pubkey,
                &self.session_pubkey,
                self.max_spend,
                self.allowed_recipient.as_ref(),
                self.expiry_unix,
                &self.salt,
                &self.allowed_opcodes,
                &self.per_asset_caps,
                self.allowed_recipients.as_deref(),
                self.p256_webauthn_pk.as_deref(),
                &self.webauthn_rp_id,
                &self.webauthn_origin,
            )
        };
        if expected != self.session_id {
            return false;
        }
        let Some(sig) = Signature::from_bytes(&self.owner_signature_bytes) else {
            return false;
        };
        self.owner_pubkey.verify(self.session_id.as_bytes(), &sig)
    }

    /// Checked canonical encoding enforcing `MAX_SESSION_*` and `MAX_ACCOUNT_SIG_BYTES`.
    pub fn try_to_bytes(&self) -> Result<Vec<u8>, WireError> {
        let sig_max = crate::wire::MAX_ACCOUNT_SIG_BYTES.min(u16::MAX as usize);
        if self.owner_signature_bytes.len() > sig_max {
            return Err(WireError::LengthOverflow {
                len: self.owner_signature_bytes.len(),
                max: sig_max,
            });
        }
        if self.allowed_opcodes.len() > MAX_SESSION_OPCODES {
            return Err(WireError::LengthOverflow {
                len: self.allowed_opcodes.len(),
                max: MAX_SESSION_OPCODES,
            });
        }
        if self.per_asset_caps.len() > MAX_SESSION_ASSET_CAPS {
            return Err(WireError::LengthOverflow {
                len: self.per_asset_caps.len(),
                max: MAX_SESSION_ASSET_CAPS,
            });
        }
        if let Some(list) = &self.allowed_recipients
            && list.len() > MAX_SESSION_RECIPIENTS
        {
            return Err(WireError::LengthOverflow {
                len: list.len(),
                max: MAX_SESSION_RECIPIENTS,
            });
        }
        if let Some(pk) = &self.p256_webauthn_pk {
            if pk.is_empty() {
                return Err(WireError::LengthUnderflow { len: 0, min: 1 });
            }
            if pk.len() > MAX_SESSION_P256_PK_BYTES {
                return Err(WireError::LengthOverflow {
                    len: pk.len(),
                    max: MAX_SESSION_P256_PK_BYTES,
                });
            }
        }
        if self.webauthn_rp_id.len() > MAX_SESSION_WEBAUTHN_RP_ID_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.webauthn_rp_id.len(),
                max: MAX_SESSION_WEBAUTHN_RP_ID_BYTES,
            });
        }
        if self.webauthn_origin.len() > MAX_SESSION_WEBAUTHN_ORIGIN_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.webauthn_origin.len(),
                max: MAX_SESSION_WEBAUTHN_ORIGIN_BYTES,
            });
        }
        if !self.has_valid_webauthn_policy() {
            return Err(WireError::InvalidStructure);
        }
        Ok(self.to_bytes())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(264);
        out.extend_from_slice(self.session_id.as_bytes());
        out.extend_from_slice(self.owner.as_bytes());
        out.push(self.owner_pubkey.scheme as u8);
        out.extend_from_slice(self.owner_pubkey.merkle_root.as_bytes());
        out.push(self.session_pubkey.scheme as u8);
        out.extend_from_slice(self.session_pubkey.merkle_root.as_bytes());
        out.extend_from_slice(&self.max_spend.bits().to_le_bytes());
        match self.allowed_recipient {
            Some(r) => {
                out.push(1);
                out.extend_from_slice(r.as_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.expiry_unix.to_le_bytes());
        out.extend_from_slice(&self.salt);
        // Length-prefixed: 65 bytes for Schnorr owners, up to 5,359 for hybrid owners.
        let sig_len = u16::try_from(self.owner_signature_bytes.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&sig_len.to_le_bytes());
        out.extend_from_slice(&self.owner_signature_bytes[..usize::from(sig_len)]);
        match self.session_secret {
            Some(sk) => {
                out.push(1);
                out.extend_from_slice(&sk);
            }
            None => out.push(0),
        }
        let has_ext = !self.allowed_opcodes.is_empty()
            || !self.per_asset_caps.is_empty()
            || self.allowed_recipients.is_some()
            || self.p256_webauthn_pk.is_some()
            || !self.webauthn_rp_id.is_empty()
            || !self.webauthn_origin.is_empty();
        if has_ext {
            out.push(1);
            let n_ops = u8::try_from(self.allowed_opcodes.len()).unwrap_or(u8::MAX);
            out.push(n_ops);
            for op in self.allowed_opcodes.iter().take(usize::from(n_ops)) {
                out.extend_from_slice(&op.to_le_bytes());
            }
            let n_caps = u8::try_from(self.per_asset_caps.len()).unwrap_or(u8::MAX);
            out.push(n_caps);
            for (aid, cap) in self.per_asset_caps.iter().take(usize::from(n_caps)) {
                out.extend_from_slice(aid.as_bytes());
                out.extend_from_slice(&cap.bits().to_le_bytes());
            }
            match &self.allowed_recipients {
                None => out.push(0),
                Some(list) => {
                    out.push(1);
                    let n_rcpts = u8::try_from(list.len()).unwrap_or(u8::MAX);
                    out.push(n_rcpts);
                    for addr in list.iter().take(usize::from(n_rcpts)) {
                        out.extend_from_slice(addr.as_bytes());
                    }
                }
            }
            match &self.p256_webauthn_pk {
                None => out.push(0),
                Some(pk) => {
                    out.push(1);
                    let pk_len = u8::try_from(pk.len()).unwrap_or(u8::MAX);
                    out.push(pk_len);
                    out.extend_from_slice(&pk[..usize::from(pk_len)]);
                }
            }
            let rp_bytes = self.webauthn_rp_id.as_bytes();
            let rp_len = u8::try_from(rp_bytes.len().min(MAX_SESSION_WEBAUTHN_RP_ID_BYTES))
                .unwrap_or(u8::MAX);
            out.push(rp_len);
            out.extend_from_slice(&rp_bytes[..usize::from(rp_len)]);
            let origin_bytes = self.webauthn_origin.as_bytes();
            let origin_len =
                u16::try_from(origin_bytes.len().min(MAX_SESSION_WEBAUTHN_ORIGIN_BYTES))
                    .unwrap_or(u16::MAX);
            out.extend_from_slice(&origin_len.to_le_bytes());
            out.extend_from_slice(&origin_bytes[..usize::from(origin_len)]);
        }
        out
    }

    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    pub fn from_bytes(chain: &ChainDomain, raw: &[u8]) -> Option<Self> {
        Self::from_bytes_in(&crate::key_rotation::NotRotated, chain, raw)
    }

    /// [`Self::from_bytes`], checking the owner's key as the ledger `keys` says.
    pub fn from_bytes_in(
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
        raw: &[u8],
    ) -> Option<Self> {
        if raw.len() < 32 + 32 + 33 + 33 + 16 + 1 + 8 + 16 + 2 + 65 + 1 {
            return None;
        }
        let session_id = Hash32::from_bytes(raw[0..32].try_into().ok()?);
        let owner = Address::from_bytes(raw[32..64].try_into().ok()?);
        let o_scheme = SignatureScheme::from_u8(raw[64])?;
        let o_root = Hash32::from_bytes(raw[65..97].try_into().ok()?);
        let s_scheme = SignatureScheme::from_u8(raw[97])?;
        let s_root = Hash32::from_bytes(raw[98..130].try_into().ok()?);
        let max_spend = Amount::from_bits(u128::from_le_bytes(raw[130..146].try_into().ok()?));
        let take_n = |pos: &mut usize, len: usize| -> Option<&[u8]> {
            let end = pos.checked_add(len)?;
            let slice = raw.get(*pos..end)?;
            *pos = end;
            Some(slice)
        };
        let mut pos = 146usize;
        let has_rcpt = *take_n(&mut pos, 1)?.first()?;
        let allowed_recipient = if has_rcpt == 1 {
            Some(Address::from_bytes(take_n(&mut pos, 32)?.try_into().ok()?))
        } else if has_rcpt == 0 {
            None
        } else {
            return None;
        };
        let expiry_unix = u64::from_le_bytes(take_n(&mut pos, 8)?.try_into().ok()?);
        let salt: [u8; 16] = take_n(&mut pos, 16)?.try_into().ok()?;
        let sig_len = u16::from_le_bytes(take_n(&mut pos, 2)?.try_into().ok()?) as usize;
        if sig_len > crate::wire::MAX_ACCOUNT_SIG_BYTES {
            return None;
        }
        let owner_signature_bytes = take_n(&mut pos, sig_len)?.to_vec();
        let has_sk = *take_n(&mut pos, 1)?.first()?;
        let session_secret = if has_sk == 1 {
            let sk: [u8; 32] = take_n(&mut pos, 32)?.try_into().ok()?;
            Some(sk)
        } else if has_sk == 0 {
            None
        } else {
            return None;
        };
        let mut allowed_opcodes = Vec::new();
        let mut per_asset_caps = Vec::new();
        let mut allowed_recipients = None;
        let mut p256_webauthn_pk = None;
        let mut webauthn_rp_id = String::new();
        let mut webauthn_origin = String::new();
        if pos < raw.len() {
            let ext_flag = *take_n(&mut pos, 1)?.first()?;
            if ext_flag != 1 {
                return None;
            }
            let n_ops = *take_n(&mut pos, 1)?.first()? as usize;
            if n_ops > MAX_SESSION_OPCODES {
                return None;
            }
            allowed_opcodes.reserve(n_ops);
            for _ in 0..n_ops {
                let op = u16::from_le_bytes(take_n(&mut pos, 2)?.try_into().ok()?);
                allowed_opcodes.push(op);
            }
            let n_caps = *take_n(&mut pos, 1)?.first()? as usize;
            if n_caps > MAX_SESSION_ASSET_CAPS {
                return None;
            }
            per_asset_caps.reserve(n_caps);
            for _ in 0..n_caps {
                let aid = Hash32::from_bytes(take_n(&mut pos, 32)?.try_into().ok()?);
                let cap =
                    Amount::from_bits(u128::from_le_bytes(take_n(&mut pos, 16)?.try_into().ok()?));
                per_asset_caps.push((aid, cap));
            }
            match *take_n(&mut pos, 1)?.first()? {
                0 => {}
                1 => {
                    let n_rcpts = *take_n(&mut pos, 1)?.first()? as usize;
                    if n_rcpts > MAX_SESSION_RECIPIENTS {
                        return None;
                    }
                    let mut list = Vec::with_capacity(n_rcpts);
                    for _ in 0..n_rcpts {
                        let a = Address::from_bytes(take_n(&mut pos, 32)?.try_into().ok()?);
                        list.push(a);
                    }
                    allowed_recipients = Some(list);
                }
                _ => return None,
            }
            match *take_n(&mut pos, 1)?.first()? {
                0 => {}
                1 => {
                    let pk_len = *take_n(&mut pos, 1)?.first()? as usize;
                    if pk_len == 0 || pk_len > MAX_SESSION_P256_PK_BYTES {
                        return None;
                    }
                    let pk = take_n(&mut pos, pk_len)?.to_vec();
                    p256_webauthn_pk = Some(pk);
                }
                _ => return None,
            }
            let rp_len = *take_n(&mut pos, 1)?.first()? as usize;
            if rp_len > MAX_SESSION_WEBAUTHN_RP_ID_BYTES {
                return None;
            }
            let rp_bytes = take_n(&mut pos, rp_len)?;
            if !rp_bytes.is_ascii() {
                return None;
            }
            webauthn_rp_id = core::str::from_utf8(rp_bytes).ok()?.into();

            let origin_len = u16::from_le_bytes(take_n(&mut pos, 2)?.try_into().ok()?) as usize;
            if origin_len > MAX_SESSION_WEBAUTHN_ORIGIN_BYTES {
                return None;
            }
            let origin_bytes = take_n(&mut pos, origin_len)?;
            if !origin_bytes.is_ascii() {
                return None;
            }
            webauthn_origin = core::str::from_utf8(origin_bytes).ok()?.into();

            if allowed_opcodes.is_empty()
                && per_asset_caps.is_empty()
                && allowed_recipients.is_none()
                && p256_webauthn_pk.is_none()
                && webauthn_rp_id.is_empty()
                && webauthn_origin.is_empty()
            {
                return None;
            }
        }
        if pos != raw.len() {
            return None;
        }
        let g = Self {
            session_id,
            owner,
            owner_pubkey: PublicKey {
                scheme: o_scheme,
                merkle_root: o_root,
            },
            session_pubkey: PublicKey {
                scheme: s_scheme,
                merkle_root: s_root,
            },
            max_spend,
            allowed_recipient,
            expiry_unix,
            salt,
            owner_signature_bytes,
            session_secret,
            allowed_opcodes,
            per_asset_caps,
            allowed_recipients,
            p256_webauthn_pk,
            webauthn_rp_id,
            webauthn_origin,
        };
        g.verify_grant_in(keys, chain).then_some(g)
    }

    pub fn to_uri(&self) -> String {
        format!("{}{}", Self::PREFIX, hex_encode(&self.to_bytes()))
    }

    pub fn from_uri(chain: &ChainDomain, uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        if hex_part.len() > Self::MAX_RAW_LEN * 2 {
            return None;
        }
        Self::from_bytes(chain, &hex_decode(hex_part)?)
    }

    /// Signs a spend order using ONLY the delegated `session_secret` (master seed not required!).
    pub fn sign_session_spend(
        &self,
        chain: &ChainDomain,
        recipient: Address,
        amount: Amount,
        fee_cap: Amount,
        spend_salt: [u8; 16],
    ) -> Result<(Hash32, Vec<u8>), &'static str> {
        let Some(sk) = self.session_secret else {
            return Err("LimitedKeyGrant does not contain private session_secret");
        };
        if self.p256_webauthn_pk.is_some() {
            return Err(
                "P-256 WebAuthn session grants must be signed by the bound P-256 enclave key",
            );
        }
        if let Err(err) = self.check_v3_policy(
            &recipient,
            crate::consensus_tx::opcodes::OP_SESSION_KEYS,
            &Hash32::ZERO,
            amount,
        ) {
            return Err(match err {
                LimitedKeyPolicyError::RecipientNotAllowed => {
                    "recipient violates limited key allowed_recipients policy"
                }
                LimitedKeyPolicyError::OpcodeNotAllowed { .. } => {
                    "opcode violates limited key allowed_opcodes policy"
                }
                LimitedKeyPolicyError::AssetNotAllowed => {
                    "asset violates limited key per_asset_caps policy"
                }
                LimitedKeyPolicyError::AssetCapExceeded { .. } => {
                    "spend exceeds limited key per_asset_caps allowance"
                }
                LimitedKeyPolicyError::InvalidP256WebAuthnKey => {
                    "limited key carries an invalid P-256 WebAuthn public key"
                }
                LimitedKeyPolicyError::BadSessionSignature => "invalid limited key spend signature",
            });
        }
        let mut kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, sk);
        if kp.public_key() != self.session_pubkey {
            return Err("session_secret does not match session_pubkey");
        }
        let spend_id = limited_key_spend_digest(
            chain,
            &self.session_id,
            &recipient,
            amount,
            fee_cap,
            &spend_salt,
        );
        let sig_vec = crate::keys::sign_self_contained(&mut kp, spend_id.as_bytes());
        let signature_bytes = sig_vec;
        Ok((spend_id, signature_bytes))
    }
}

pub fn limited_key_spend_digest(
    chain: &ChainDomain,
    session_id: &Hash32,
    recipient: &Address,
    amount: Amount,
    fee_cap: Amount,
    spend_salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.LIMITED_KEY.SPEND.V3",
        chain,
        &[
            session_id.as_bytes(),
            recipient.as_bytes(),
            &amount.bits().to_le_bytes(),
            &fee_cap.bits().to_le_bytes(),
            spend_salt,
        ],
    )
}

pub fn limited_key_revoke_digest(chain: &ChainDomain, session_id: &Hash32) -> Hash32 {
    chain_domain_hash("XCR.LIMITED_KEY.REVOKE.V2", chain, &[session_id.as_bytes()])
}

/// Signs a session-key revocation digest with the owner's account seed.
pub fn sign_limited_key_revoke(
    chain: &ChainDomain,
    owner_master_seed: &[u8; 32],
    session_id: &Hash32,
) -> (Address, PublicKey, Vec<u8>) {
    let mut kp = crate::keys::account_keypair(owner_master_seed);
    let msg = limited_key_revoke_digest(chain, session_id);
    let sig_vec = crate::keys::sign_self_contained(&mut kp, msg.as_bytes());
    let signature_bytes = sig_vec;
    (kp.address(), kp.public_key(), signature_bytes)
}

/// What the owner signs to change a limited key's cap and end date. Also the change's id.
pub fn limited_key_adjust_digest(
    chain: &ChainDomain,
    session_id: &Hash32,
    version: u32,
    max_spend: Amount,
    expiry_unix: u64,
) -> Hash32 {
    chain_domain_hash(
        "XCR.LIMITED_KEY.ADJUST.V2",
        chain,
        &[
            session_id.as_bytes(),
            &version.to_le_bytes(),
            &max_spend.bits().to_le_bytes(),
            &expiry_unix.to_le_bytes(),
        ],
    )
}

/// An owner's signed change to a limited key's cap and end date.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitedKeyAdjustment {
    pub tx_id: Hash32,
    pub owner_pubkey: PublicKey,
    pub sig: Vec<u8>,
}

/// Signs a change to `grant`'s cap and end date with the owner's account key.
pub fn sign_limited_key_adjust(
    chain: &ChainDomain,
    owner_seed: &[u8; 32],
    grant: &LimitedKeyGrant,
    version: u32,
    max_spend: Amount,
    expiry_unix: u64,
) -> LimitedKeyAdjustment {
    let mut kp = crate::keys::account_keypair(owner_seed);
    let tx_id =
        limited_key_adjust_digest(chain, &grant.session_id, version, max_spend, expiry_unix);
    let sig = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    LimitedKeyAdjustment {
        tx_id,
        owner_pubkey: kp.public_key(),
        sig,
    }
}

/// Checks a change's signature: it must come from the key's owner.
///
/// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
/// problem 1). A node checks through the ledger with the `_in` form.
#[must_use]
pub fn verify_limited_key_adjust_sig(
    grant: &LimitedKeyGrant,
    owner_pubkey: &PublicKey,
    tx_id: &Hash32,
    sig: &[u8],
) -> bool {
    verify_limited_key_adjust_sig_in(
        &crate::key_rotation::NotRotated,
        grant,
        owner_pubkey,
        tx_id,
        sig,
    )
}

/// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
#[must_use]
pub fn verify_limited_key_adjust_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    grant: &LimitedKeyGrant,
    owner_pubkey: &PublicKey,
    tx_id: &Hash32,
    sig: &[u8],
) -> bool {
    crate::key_rotation::may_act(keys, &grant.owner, owner_pubkey)
        && Signature::from_bytes(sig).is_some_and(|s| owner_pubkey.verify(tx_id.as_bytes(), &s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fee_sponsorship::{covered_fee_digest, sign_covered_fee};

    #[test]
    fn scoped_limited_key_enforces_recipient_and_supports_covered_fees() {
        let alice = [0x41; 32];
        let merchant = [0x52; 32];
        let game_server = Address::from_bytes([0x88; 32]);
        let wrong_dest = Address::from_bytes([0x99; 32]);

        let grant = LimitedKeyGrant::issue(
            &crate::TEST_CHAIN,
            &alice,
            Amount::from_credits(5).unwrap(),
            Some(game_server),
            1_900_000_000,
            [7u8; 32],
        )
        .unwrap();
        let parsed = LimitedKeyGrant::from_uri(&crate::TEST_CHAIN, &grant.to_uri()).unwrap();
        assert_eq!(parsed, grant);

        // App can sign for allowed `game_server`, but NOT `wrong_dest`!
        let fee_cap = Amount::from_bits(1_000);
        assert!(
            parsed
                .sign_session_spend(
                    &crate::TEST_CHAIN,
                    wrong_dest,
                    Amount::from_chips(50).unwrap(),
                    fee_cap,
                    [1u8; 16]
                )
                .is_err()
        );
        let (spend_id, sp_sig) = parsed
            .sign_session_spend(
                &crate::TEST_CHAIN,
                game_server,
                Amount::from_chips(50).unwrap(),
                fee_cap,
                [1u8; 16],
            )
            .unwrap();
        assert!(parsed.session_pubkey.verify(
            spend_id.as_bytes(),
            &Signature::from_bytes(&sp_sig).unwrap()
        ));

        // The covered-fee signature verifies:
        let fee = Amount::from_bits(500);
        let (_, sponsor_pk, sponsor_sig) =
            sign_covered_fee(&crate::TEST_CHAIN, &merchant, &spend_id, fee);
        assert!(sponsor_pk.verify(
            covered_fee_digest(&crate::TEST_CHAIN, &spend_id, fee).as_bytes(),
            &Signature::from_bytes(&sponsor_sig).unwrap()
        ));
    }

    #[test]
    fn v3_policy_enforces_allowed_recipients_opcodes_asset_caps_and_p256_webauthn() {
        use crate::consensus_tx::opcodes::{OP_CHEQUES, OP_SESSION_KEYS};

        let alice = [0x41; 32];
        let m1 = Address::from_bytes([0x11; 32]);
        let m2 = Address::from_bytes([0x22; 32]);
        let attacker = Address::from_bytes([0x99; 32]);
        let usdc = Hash32([0x55; 32]);
        let unlisted_asset = Hash32([0x66; 32]);

        let grant = LimitedKeyGrant::issue_with_policy(
            &crate::TEST_CHAIN,
            &alice,
            Amount::from_credits(10).unwrap(),
            None,
            1_900_000_000,
            [9u8; 32],
            alloc::vec![OP_SESSION_KEYS],
            alloc::vec![
                (Hash32::ZERO, Amount::from_credits(2).unwrap()),
                (usdc, Amount::from_bits(500)),
            ],
            Some(alloc::vec![m1, m2]),
            None,
        )
        .unwrap();
        let parsed = LimitedKeyGrant::from_bytes(&crate::TEST_CHAIN, &grant.to_bytes()).unwrap();
        assert_eq!(parsed, grant);

        // Allowed recipient, opcode, asset, and amount pass.
        assert_eq!(
            parsed.check_v3_policy(
                &m1,
                OP_SESSION_KEYS,
                &Hash32::ZERO,
                Amount::from_credits(2).unwrap()
            ),
            Ok(())
        );
        assert_eq!(
            parsed.check_v3_policy(&m2, OP_SESSION_KEYS, &usdc, Amount::from_bits(500)),
            Ok(())
        );

        // Unauthorized recipient rejected (08 HIGH-10).
        assert_eq!(
            parsed.check_v3_policy(
                &attacker,
                OP_SESSION_KEYS,
                &Hash32::ZERO,
                Amount::from_bits(1)
            ),
            Err(LimitedKeyPolicyError::RecipientNotAllowed)
        );
        // Unauthorized opcode rejected.
        assert_eq!(
            parsed.check_v3_policy(&m1, OP_CHEQUES, &Hash32::ZERO, Amount::from_bits(1)),
            Err(LimitedKeyPolicyError::OpcodeNotAllowed { opcode: OP_CHEQUES })
        );
        // Unlisted asset fails closed.
        assert_eq!(
            parsed.check_v3_policy(&m1, OP_SESSION_KEYS, &unlisted_asset, Amount::from_bits(1)),
            Err(LimitedKeyPolicyError::AssetNotAllowed)
        );
        // Per-asset cap exceeded rejected even when below global max_spend (10 XCR).
        assert_eq!(
            parsed.check_v3_policy(
                &m1,
                OP_SESSION_KEYS,
                &Hash32::ZERO,
                Amount::from_credits(3).unwrap()
            ),
            Err(LimitedKeyPolicyError::AssetCapExceeded {
                cap: Amount::from_credits(2).unwrap(),
                requested: Amount::from_credits(3).unwrap(),
            })
        );

        // Normal Schnorr session spend verifies cleanly via `verify_session_spend_signature`.
        let (spend_id, sp_sig) = parsed
            .sign_session_spend(
                &crate::TEST_CHAIN,
                m1,
                Amount::from_credits(1).unwrap(),
                Amount::from_bits(1_000),
                [3u8; 16],
            )
            .unwrap();
        assert_eq!(
            parsed.verify_session_spend_signature(&spend_id, &parsed.session_pubkey, &sp_sig),
            Ok(())
        );

        // P-256 WebAuthn session grant refuses Schnorr bypass!
        let p256_pk = xcr_crypto::p256_public_key_from_secret(&[0x07; 32]).unwrap();
        let webauthn_grant = LimitedKeyGrant::issue_with_policy(
            &crate::TEST_CHAIN,
            &alice,
            Amount::from_credits(5).unwrap(),
            Some(m1),
            1_900_000_000,
            [11u8; 32],
            alloc::vec![OP_SESSION_KEYS],
            alloc::vec![],
            None,
            Some(p256_pk.to_vec()),
        )
        .unwrap();
        assert!(webauthn_grant.verify_grant(&crate::TEST_CHAIN));
        assert!(
            webauthn_grant
                .sign_session_spend(
                    &crate::TEST_CHAIN,
                    m1,
                    Amount::from_bits(100),
                    Amount::from_bits(500),
                    [4u8; 16],
                )
                .is_err()
        );
        // Direct Schnorr sig over `spend_id` MUST be refused when `p256_webauthn_pk` is bound.
        let mut raw_schnorr_kp = Keypair::from_seed(
            SignatureScheme::AccountSchnorr25519,
            webauthn_grant.session_secret.unwrap(),
        );
        let bypass_spend_id = limited_key_spend_digest(
            &crate::TEST_CHAIN,
            &webauthn_grant.session_id,
            &m1,
            Amount::from_bits(100),
            Amount::from_bits(500),
            &[4u8; 16],
        );
        let bypass_sig =
            crate::keys::sign_self_contained(&mut raw_schnorr_kp, bypass_spend_id.as_bytes());
        assert_eq!(
            webauthn_grant.verify_session_spend_signature(
                &bypass_spend_id,
                &webauthn_grant.session_pubkey,
                &bypass_sig,
            ),
            Err(LimitedKeyPolicyError::BadSessionSignature)
        );
        // Bogus P-256 suite signature is also refused cleanly (no panic).
        let bad_p256 = encode_p256_session_sig(&[0u8; P256_SIGNATURE_BYTES]);
        assert_eq!(
            webauthn_grant.verify_session_spend_signature(
                &bypass_spend_id,
                &webauthn_grant.session_pubkey,
                &bad_p256,
            ),
            Err(LimitedKeyPolicyError::BadSessionSignature)
        );
    }

    #[test]
    fn s1_09_rotated_account_issues_grant_passing_onchain_verification() {
        struct RotatedKeyView {
            account: Address,
            record: crate::key_rotation::KeyRecord,
        }
        impl crate::key_rotation::AccountKeys for RotatedKeyView {
            fn key_record(&self, account: &Address) -> Option<crate::key_rotation::KeyRecord> {
                (*account == self.account).then_some(self.record)
            }
        }

        let genesis_seed = [0x61; 32];
        let owner_addr = crate::keys::account_keypair(&genesis_seed).address();
        let mut rotated_kp = Keypair::from_seed(SignatureScheme::HybridMlDsa87, [0x62; 32]);
        let view = RotatedKeyView {
            account: owner_addr,
            record: crate::key_rotation::KeyRecord {
                generation: 1,
                active_pubkey: rotated_kp.public_key(),
                escape_root: None,
                escape_signed_only: false,
            },
        };

        // Grant issued by the rotated account's active keypair passes on-chain `verify_grant_in`.
        let grant = LimitedKeyGrant::issue_for_account(
            &crate::TEST_CHAIN,
            owner_addr,
            &mut rotated_kp,
            Amount::from_credits(10).unwrap(),
            None,
            2_000_000_000,
            [0x77; 32],
        )
        .unwrap();
        assert_eq!(grant.owner, owner_addr);
        assert_eq!(grant.owner_pubkey, rotated_kp.public_key());
        assert!(grant.verify_grant_in(&view, &crate::TEST_CHAIN));
        // Stateless pre-rotation check rejects because owner_pubkey != genesis key.
        assert!(!grant.verify_grant(&crate::TEST_CHAIN));

        // Grant signed with the revoked genesis seed MUST fail against the rotated key record.
        let revoked_grant = LimitedKeyGrant::issue(
            &crate::TEST_CHAIN,
            &genesis_seed,
            Amount::from_credits(10).unwrap(),
            None,
            2_000_000_000,
            [0x78; 32],
        )
        .unwrap();
        assert!(!revoked_grant.verify_grant_in(&view, &crate::TEST_CHAIN));

        // V3 policy grant issued via `issue_with_policy_for_account` also passes after rotation.
        let v3_grant = LimitedKeyGrant::issue_with_policy_for_account(
            &crate::TEST_CHAIN,
            owner_addr,
            &mut rotated_kp,
            Amount::from_credits(5).unwrap(),
            None,
            2_000_000_000,
            [0x79; 32],
            alloc::vec![crate::consensus_tx::opcodes::OP_SESSION_KEYS],
            alloc::vec![],
            None,
            None,
        )
        .unwrap();
        assert!(v3_grant.verify_grant_in(&view, &crate::TEST_CHAIN));
    }

    #[test]
    fn p0_1_webauthn_strict_rejects_cross_rp_cross_origin_ceremony_and_missing_uv() {
        use crate::consensus_tx::opcodes::OP_SESSION_KEYS;
        use xcr_crypto::{WEBAUTHN_FLAG_UP, WEBAUTHN_FLAG_UV, normalize_low_s};

        // P-256 group order `n` (little-endian limbs) for deterministic test signing with `k = 1`.
        const N_MOD: [u64; 4] = [
            0xF3B9_CAC2_FC63_2551,
            0xBCE6_FAAD_A717_9E84,
            0xFFFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_0000_0000,
        ];
        fn be_to_limbs(b: &[u8; 32]) -> [u64; 4] {
            [
                u64::from_be_bytes(b[24..32].try_into().unwrap()),
                u64::from_be_bytes(b[16..24].try_into().unwrap()),
                u64::from_be_bytes(b[8..16].try_into().unwrap()),
                u64::from_be_bytes(b[0..8].try_into().unwrap()),
            ]
        }
        fn limbs_to_be(a: [u64; 4]) -> [u8; 32] {
            let mut out = [0u8; 32];
            out[0..8].copy_from_slice(&a[3].to_be_bytes());
            out[8..16].copy_from_slice(&a[2].to_be_bytes());
            out[16..24].copy_from_slice(&a[1].to_be_bytes());
            out[24..32].copy_from_slice(&a[0].to_be_bytes());
            out
        }
        fn sbb4(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], u64) {
            let (d0, b0) = a[0].overflowing_sub(b[0]);
            let (t1, b1a) = a[1].overflowing_sub(b[1]);
            let (d1, b1b) = t1.overflowing_sub(b0 as u64);
            let br1 = (b1a as u64) + (b1b as u64);
            let (t2, b2a) = a[2].overflowing_sub(b[2]);
            let (d2, b2b) = t2.overflowing_sub(br1);
            let br2 = (b2a as u64) + (b2b as u64);
            let (t3, b3a) = a[3].overflowing_sub(b[3]);
            let (d3, b3b) = t3.overflowing_sub(br2);
            ([d0, d1, d2, d3], (b3a as u64) + (b3b as u64))
        }
        fn add_mod_n(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
            let (s0, c0) = a[0].overflowing_add(b[0]);
            let (t1, c1a) = a[1].overflowing_add(b[1]);
            let (s1, c1b) = t1.overflowing_add(c0 as u64);
            let c1 = (c1a as u64) + (c1b as u64);
            let (t2, c2a) = a[2].overflowing_add(b[2]);
            let (s2, c2b) = t2.overflowing_add(c1);
            let c2 = (c2a as u64) + (c2b as u64);
            let (t3, c3a) = a[3].overflowing_add(b[3]);
            let (s3, c3b) = t3.overflowing_add(c2);
            let carry = (c3a as u64) + (c3b as u64);
            let sum = [s0, s1, s2, s3];
            let (sub, borrow) = sbb4(sum, N_MOD);
            if carry != 0 || borrow == 0 { sub } else { sum }
        }
        fn mod_n(a: [u64; 4]) -> [u64; 4] {
            let (sub, borrow) = sbb4(a, N_MOD);
            if borrow == 0 { sub } else { a }
        }
        fn base64url_nopad(input: &[u8]) -> String {
            const TABLE: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
            let mut i = 0;
            while i + 3 <= input.len() {
                let n = ((input[i] as u32) << 16)
                    | ((input[i + 1] as u32) << 8)
                    | (input[i + 2] as u32);
                out.push(TABLE[((n >> 18) & 0x3f) as usize]);
                out.push(TABLE[((n >> 12) & 0x3f) as usize]);
                out.push(TABLE[((n >> 6) & 0x3f) as usize]);
                out.push(TABLE[(n & 0x3f) as usize]);
                i += 3;
            }
            let rem = input.len() - i;
            if rem == 1 {
                let n = (input[i] as u32) << 16;
                out.push(TABLE[((n >> 18) & 0x3f) as usize]);
                out.push(TABLE[((n >> 12) & 0x3f) as usize]);
            } else if rem == 2 {
                let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
                out.push(TABLE[((n >> 18) & 0x3f) as usize]);
                out.push(TABLE[((n >> 12) & 0x3f) as usize]);
                out.push(TABLE[((n >> 6) & 0x3f) as usize]);
            }
            String::from_utf8(out).unwrap()
        }
        // Test-only ECDSA P-256 signing using secret key `sk = 7` and nonce `k = 1` (R = G).
        let mut sk_bytes = [0u8; 32];
        sk_bytes[31] = 7;
        let pk_sec1 = xcr_crypto::p256_public_key_from_secret(&sk_bytes).unwrap();
        let mut k1_bytes = [0u8; 32];
        k1_bytes[31] = 1;
        let g_sec1 = xcr_crypto::p256_public_key_from_secret(&k1_bytes).unwrap();
        let rx: [u8; 32] = g_sec1[1..33].try_into().unwrap();
        let r_limbs = mod_n(be_to_limbs(&rx));

        let sign_webauthn = |auth_data: &[u8], client_data_json: &[u8]| -> Vec<u8> {
            let cdh = sha256(client_data_json);
            let mut msg = Vec::with_capacity(auth_data.len() + 32);
            msg.extend_from_slice(auth_data);
            msg.extend_from_slice(&cdh);
            let digest = sha256(&msg);
            let z = mod_n(be_to_limbs(&digest));
            // s = k^-1 * (z + 7 * r) mod n = z + 7 * r mod n (since k = 1).
            let mut s = z;
            for _ in 0..7 {
                s = add_mod_n(s, r_limbs);
            }
            let mut raw_sig = [0u8; P256_SIGNATURE_BYTES];
            raw_sig[..32].copy_from_slice(&limbs_to_be(r_limbs));
            raw_sig[32..].copy_from_slice(&limbs_to_be(s));
            let low_s = normalize_low_s(&raw_sig).unwrap();
            encode_webauthn_session_sig(auth_data, client_data_json, &low_s).unwrap()
        };

        let alice = [0x41; 32];
        let merchant = Address::from_bytes([0x11; 32]);
        let grant = LimitedKeyGrant::issue_with_policy(
            &crate::TEST_CHAIN,
            &alice,
            Amount::from_credits(5).unwrap(),
            Some(merchant),
            1_900_000_000,
            [0x55; 32],
            alloc::vec![OP_SESSION_KEYS],
            alloc::vec![],
            None,
            Some(pk_sec1.to_vec()),
        )
        .unwrap();
        let spend_id = limited_key_spend_digest(
            &crate::TEST_CHAIN,
            &grant.session_id,
            &merchant,
            Amount::from_bits(1_000),
            Amount::from_bits(500),
            &[0x99; 16],
        );
        let chal_b64 = base64url_nopad(spend_id.as_bytes());

        let make_auth = |rp_id: &str, flags: u8| -> [u8; 37] {
            let mut ad = [0u8; 37];
            ad[..32].copy_from_slice(&sha256(rp_id.as_bytes()));
            ad[32] = flags;
            ad[33..37].copy_from_slice(&1u32.to_be_bytes());
            ad
        };

        // 1. Valid strict WebAuthn assertion (matching RP ID, origin, webauthn.get, !crossOrigin, UP|UV) PASSES.
        let valid_auth = make_auth(CREDITS_WEBAUTHN_RP_ID, WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV);
        let valid_json = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"{chal_b64}\",\"origin\":\"{CREDITS_WEBAUTHN_ORIGIN}\",\"crossOrigin\":false}}"
        );
        let valid_sig = sign_webauthn(&valid_auth, valid_json.as_bytes());
        assert_eq!(
            grant.verify_session_spend_signature(&spend_id, &grant.session_pubkey, &valid_sig),
            Ok(())
        );

        // 2. Cross-RP (`wrong rpIdHash`) with valid P-256 signature -> REJECTED!
        let cross_rp_auth = make_auth("evil.example", WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV);
        let cross_rp_sig = sign_webauthn(&cross_rp_auth, valid_json.as_bytes());
        assert_eq!(
            grant.verify_session_spend_signature(&spend_id, &grant.session_pubkey, &cross_rp_sig),
            Err(LimitedKeyPolicyError::BadSessionSignature)
        );

        // 3a. Cross-origin (`crossOrigin: true`) with valid P-256 signature -> REJECTED!
        let cross_origin_true_json = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"{chal_b64}\",\"origin\":\"{CREDITS_WEBAUTHN_ORIGIN}\",\"crossOrigin\":true}}"
        );
        let cross_origin_true_sig = sign_webauthn(&valid_auth, cross_origin_true_json.as_bytes());
        assert_eq!(
            grant.verify_session_spend_signature(
                &spend_id,
                &grant.session_pubkey,
                &cross_origin_true_sig
            ),
            Err(LimitedKeyPolicyError::BadSessionSignature)
        );

        // 3b. Wrong origin (`https://phishing.example`) with valid P-256 signature -> REJECTED!
        let wrong_origin_json = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"{chal_b64}\",\"origin\":\"https://phishing.example\",\"crossOrigin\":false}}"
        );
        let wrong_origin_sig = sign_webauthn(&valid_auth, wrong_origin_json.as_bytes());
        assert_eq!(
            grant.verify_session_spend_signature(
                &spend_id,
                &grant.session_pubkey,
                &wrong_origin_sig
            ),
            Err(LimitedKeyPolicyError::BadSessionSignature)
        );

        // 4. Ceremony confusion (`"type": "webauthn.create"`) with valid P-256 signature -> REJECTED!
        let create_ceremony_json = format!(
            "{{\"type\":\"webauthn.create\",\"challenge\":\"{chal_b64}\",\"origin\":\"{CREDITS_WEBAUTHN_ORIGIN}\",\"crossOrigin\":false}}"
        );
        let create_ceremony_sig = sign_webauthn(&valid_auth, create_ceremony_json.as_bytes());
        assert_eq!(
            grant.verify_session_spend_signature(
                &spend_id,
                &grant.session_pubkey,
                &create_ceremony_sig
            ),
            Err(LimitedKeyPolicyError::BadSessionSignature)
        );

        // 5. Missing UV flag (`WEBAUTHN_FLAG_UP` only) with valid P-256 signature -> REJECTED!
        let no_uv_auth = make_auth(CREDITS_WEBAUTHN_RP_ID, WEBAUTHN_FLAG_UP);
        let no_uv_sig = sign_webauthn(&no_uv_auth, valid_json.as_bytes());
        assert_eq!(
            grant.verify_session_spend_signature(&spend_id, &grant.session_pubkey, &no_uv_sig),
            Err(LimitedKeyPolicyError::BadSessionSignature)
        );

        // 6. Custom WebAuthn RP ID + origin (localhost / 127.0.0.1 / https / android) round-trips,
        //    verifies WebAuthn assertions, and rejects raw prehash mode bypasses (`AUD-03`).
        for (rp_id, custom_origin) in [
            ("wallet.example.org", "https://wallet.example.org:8443"),
            ("localhost", "http://localhost:3000"),
            ("127.0.0.1", "http://127.0.0.1:8080"),
            (
                "wallet.example.org",
                "android:apk-key-hash:abcDEF0123456789-_",
            ),
        ] {
            let custom_grant = LimitedKeyGrant::issue_with_webauthn_policy(
                &crate::TEST_CHAIN,
                &alice,
                Amount::from_credits(5).unwrap(),
                Some(merchant),
                1_900_000_000,
                [0x56; 32],
                alloc::vec![OP_SESSION_KEYS],
                alloc::vec![],
                None,
                Some(pk_sec1.to_vec()),
                rp_id.into(),
                custom_origin.into(),
            )
            .unwrap();
            let decoded = LimitedKeyGrant::from_bytes(
                &crate::TEST_CHAIN,
                &custom_grant.try_to_bytes().unwrap(),
            )
            .unwrap();
            assert_eq!(decoded, custom_grant);
            assert_eq!(decoded.effective_webauthn_rp_id(), rp_id);
            assert_eq!(decoded.effective_webauthn_origin(), custom_origin);

            let custom_spend_id = limited_key_spend_digest(
                &crate::TEST_CHAIN,
                &decoded.session_id,
                &merchant,
                Amount::from_bits(1_000),
                Amount::from_bits(500),
                &[0x9a; 16],
            );
            let custom_chal_b64 = base64url_nopad(custom_spend_id.as_bytes());
            let custom_auth = make_auth(rp_id, WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV);
            let custom_json = format!(
                "{{\"type\":\"webauthn.get\",\"challenge\":\"{custom_chal_b64}\",\"origin\":\"{custom_origin}\",\"crossOrigin\":false}}"
            );
            let custom_sig = sign_webauthn(&custom_auth, custom_json.as_bytes());
            assert_eq!(
                decoded.verify_session_spend_signature(
                    &custom_spend_id,
                    &decoded.session_pubkey,
                    &custom_sig
                ),
                Ok(())
            );
            // Raw prehash mode (`mode != SESSION_P256_MODE_WEBAUTHN`) MUST be refused when
            // custom WebAuthn RP ID / origin are set!
            let raw_sig = encode_p256_session_sig(&[1u8; P256_SIGNATURE_BYTES]);
            assert_eq!(
                decoded.verify_session_spend_signature(
                    &custom_spend_id,
                    &decoded.session_pubkey,
                    &raw_sig
                ),
                Err(LimitedKeyPolicyError::BadSessionSignature)
            );
        }

        // Invalid custom RP IDs / origins and non-P256 grants with WebAuthn policy are rejected.
        assert!(!is_valid_webauthn_rp_id(""));
        assert!(!is_valid_webauthn_rp_id("BadCase.com"));
        assert!(!is_valid_webauthn_rp_id("evil.com/path"));
        assert!(!is_valid_webauthn_origin("http://evil.example"));
        assert!(!is_valid_webauthn_origin("http://localhost.evil.example"));
        assert!(!is_valid_webauthn_origin("https://xcr-credits.com/path"));
        assert!(
            LimitedKeyGrant::issue_with_webauthn_policy(
                &crate::TEST_CHAIN,
                &alice,
                Amount::from_credits(5).unwrap(),
                Some(merchant),
                1_900_000_000,
                [0x57; 32],
                alloc::vec![OP_SESSION_KEYS],
                alloc::vec![],
                None,
                None,
                "xcr-credits.com".into(),
                "https://xcr-credits.com".into(),
            )
            .is_err()
        );
    }

    #[test]
    fn limited_key_grant_debug_redacts_session_secret() {
        let mut grant = LimitedKeyGrant::issue(
            &crate::TEST_CHAIN,
            &[0x41; 32],
            Amount::from_credits(1).unwrap(),
            None,
            1_900_000_000,
            [0x22; 32],
        )
        .unwrap();
        grant.session_secret = Some([0xDE; 32]);
        let dbg = format!("{grant:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("222, 222, 222"));
    }
}
