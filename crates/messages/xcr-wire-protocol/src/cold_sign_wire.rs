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

//! Pure, zero-I/O framing and codecs for air-gapped cold signing (`xcrunsigned1_`,
//! `xcrunsigned2_`, `xcrsigned2_`, `xcrview1_`, `xcrclaimreq1_`, `xcrclaimsig1_`, `xcrpart1_`)
//! and post-quantum proof-of-reserves artifacts (`xcrreserves1_`, `xcrreserve1_`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: These ASCII prefixes, binary layouts, base64url/hex envelopes, and
//!   challenge formats are exchanged across independently upgraded air-gapped signers, watch-only
//!   wallets, and external reserve auditors; preserve strict backwards compatibility.

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::base64url::{b64url_decode, b64url_encode};
use xcr_codec::hex::{hex_decode, hex_encode};
use xcr_codec::wire::WireError;
use xcr_consensus::tx_signing_digest;
pub use xcr_contracts::multipart_qr::{
    MAX_PARTS, PART_PREFIX, Part, PartCollector, PartProgress, QR_PART_CHARS, SMS_PART_CHARS,
    TEXT_PARTS_DOMAIN, parse_part, split_into_parts,
};
use xcr_crypto::{
    HYBRID_SIGNATURE_WITH_KEY_BYTES, MAX_STEALTH_MEMO_BYTES, PublicKey,
    SLH_DSA_256S_WIRE_SIG_BYTES, SLH_DSA_SHAKE_128F_SIG_BYTES, SLH_DSA_SHAKE_128S_SIG_BYTES,
    STEALTH_META_ADDRESS_BYTES, STEALTH_UNLINKABLE_CLAIM_BYTES, Signature, SignatureScheme,
    StealthMetaAddress, StealthViewKey, chain_domain_hash, domain_hash, verify_account_spend,
    zeroize_bytes, zeroize_slice, zeroize_vec,
};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32, Transaction, TransactionKind};

// ── Air-Gapped Cold-Sign Wire Codecs ────────────────────────────────────────────────────────────

/// Domain tag mapping a 32-byte Pedersen value commitment to a FastTransfer commitment tag.
pub const COLD_COMMIT_TAG_DOMAIN: &str = "XCR.CLI.COMMIT_TAG.V1";
/// Domain tag identifying a [`ColdClaimRequest`] body in `xcrclaimsig1_` replies.
pub const COLD_CLAIM_REQUEST_DOMAIN: &str = "XCR.COLD.CLAIM_REQUEST.V1";
/// Prefix of an exported stealth view key.
pub const VIEW_KEY_PREFIX: &str = "xcrview1_";
/// Most private payments carried in one `xcrclaimreq1_` / `xcrclaimsig1_` round.
pub const MAX_COLD_CLAIMS: usize = 8;

/// Why a cold-signing framing or verification step was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColdSignError {
    RetiredReplyFormat,
    NotAReply,
    SignatureNotHybrid,
    AccountNotQuantumSafe,
    WrongWallet,
    WrongAccountKey,
    DifferentTransfer,
    InvalidSignature,
    NotARequest,
    RecipientMismatch,
    AmountMismatch,
    AmountOverflow,
    NotYourPayment,
    ClaimToAnotherAccount,
    TooManyClaims,
    DifferentClaimRequest,
}

impl ColdSignError {
    pub const fn message(self) -> &'static str {
        match self {
            Self::RetiredReplyFormat => {
                "`xcrsigned1_` replies are no longer accepted: sign the transfer again with a current wallet to get an `xcrsigned2_` reply"
            }
            Self::NotAReply => "not a complete `xcrsigned2_` cold-signing reply",
            Self::SignatureNotHybrid => {
                "the reply must carry a hybrid (Schnorr + ML-DSA-65) signature with its key bundle, or a multisig of them"
            }
            Self::AccountNotQuantumSafe => {
                "cold signing needs a hybrid (Schnorr + ML-DSA-65) or hybrid multisig account key"
            }
            Self::WrongWallet => "this wallet does not own the transfer's `from` Pocket",
            Self::WrongAccountKey => "the account key does not match the transfer's `from` Pocket",
            Self::DifferentTransfer => "the reply answers a different transfer",
            Self::InvalidSignature => "the reply's signature does not verify for this account",
            Self::NotARequest => {
                "not a complete cold-signing request (`xcrunsigned2_`, `xcrunsigned1_` or `xcrclaimreq1_`)"
            }
            Self::RecipientMismatch => {
                "the request does not pay the recipient it names: its one-time address isn't the one their private address makes, so it was changed and is refused"
            }
            Self::AmountMismatch => {
                "the request's value commitment doesn't match its amount, so it was changed and is refused"
            }
            Self::AmountOverflow => "the amounts add up to more than an amount can hold",
            Self::NotYourPayment => {
                "the claim request names a payment that wasn't sent to this wallet"
            }
            Self::ClaimToAnotherAccount => {
                "the claim request would move the payments into a Pocket that isn't this wallet's own, so it is refused"
            }
            Self::TooManyClaims => "a claim request holds between 1 and 8 payments",
            Self::DifferentClaimRequest => "the reply answers a different claim request",
        }
    }
}

impl fmt::Display for ColdSignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ColdSignError {}

/// Requires a quantum-safe (`Hybrid` or `HybridMultisig`) account key for cold signing.
pub fn require_quantum_safe_account(account_key: &PublicKey) -> Result<(), ColdSignError> {
    if account_key.scheme.is_quantum_safe_account() {
        Ok(())
    } else {
        Err(ColdSignError::AccountNotQuantumSafe)
    }
}

fn is_self_contained_agile_pq(signature: &Signature) -> bool {
    match signature {
        Signature::Hybrid { key_bundle, .. } => key_bundle.is_some(),
        Signature::Hybrid87 { key_bundle, .. } => key_bundle.is_some(),
        Signature::SlhDsa(raw) => {
            matches!(
                raw.len(),
                SLH_DSA_SHAKE_128S_SIG_BYTES | SLH_DSA_SHAKE_128F_SIG_BYTES
            ) || raw.len() + 1 == SLH_DSA_256S_WIRE_SIG_BYTES
        }
        Signature::FastSchnorr { .. } | Signature::PqWots { .. } | Signature::Multisig { .. } => {
            false
        }
    }
}

/// Normalizes a cold transfer memo to trimmed UTF-8 truncated at a char boundary to
/// [`MAX_STEALTH_MEMO_BYTES`].
pub fn cold_memo(memo: &str) -> String {
    let trimmed = memo.trim();
    let mut end = trimmed.len().min(MAX_STEALTH_MEMO_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

/// Compact 137-byte unsigned FastTransfer request (`xcrunsigned1_<274-hex>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedColdTransfer {
    pub from: Address,
    pub to_stealth: Address,
    pub stealth_view_tag: u8,
    pub amount: Amount,
    pub fee: Amount,
    pub nonce: u64,
    pub value_commitment: [u8; 32],
}

impl UnsignedColdTransfer {
    pub const PREFIX: &'static str = "xcrunsigned1_";
    pub const RAW_LEN: usize = 137;

    pub fn to_transaction_kind(&self) -> TransactionKind {
        let commitment = domain_hash(COLD_COMMIT_TAG_DOMAIN, &[&self.value_commitment]);
        TransactionKind::FastTransfer {
            from: self.from,
            to_stealth: self.to_stealth,
            stealth_view_tag: self.stealth_view_tag,
            amount: self.amount,
            fee: self.fee,
            nonce: self.nonce,
            commitment,
            innocence_nullifier: None,
        }
    }

    pub fn signing_digest(&self, chain: &ChainDomain) -> Hash32 {
        tx_signing_digest(chain, &self.to_transaction_kind())
    }

    pub fn to_bytes(&self) -> [u8; Self::RAW_LEN] {
        let mut raw = [0u8; Self::RAW_LEN];
        raw[0..32].copy_from_slice(self.from.as_bytes());
        raw[32..64].copy_from_slice(self.to_stealth.as_bytes());
        raw[64] = self.stealth_view_tag;
        raw[65..81].copy_from_slice(&self.amount.bits().to_le_bytes());
        raw[81..97].copy_from_slice(&self.fee.bits().to_le_bytes());
        raw[97..105].copy_from_slice(&self.nonce.to_le_bytes());
        raw[105..137].copy_from_slice(&self.value_commitment);
        raw
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() != Self::RAW_LEN {
            return None;
        }
        let mut from = [0u8; 32];
        from.copy_from_slice(&raw[0..32]);
        let mut to_stealth = [0u8; 32];
        to_stealth.copy_from_slice(&raw[32..64]);
        let stealth_view_tag = raw[64];
        let amount = Amount::from_bits(u128::from_le_bytes(raw[65..81].try_into().ok()?));
        let fee = Amount::from_bits(u128::from_le_bytes(raw[81..97].try_into().ok()?));
        let nonce = u64::from_le_bytes(raw[97..105].try_into().ok()?);
        let mut value_commitment = [0u8; 32];
        value_commitment.copy_from_slice(&raw[105..137]);
        Some(Self {
            from: Address::from_bytes(from),
            to_stealth: Address::from_bytes(to_stealth),
            stealth_view_tag,
            amount,
            fee,
            nonce,
            value_commitment,
        })
    }

    pub fn to_uri(&self) -> String {
        format!("{}{}", Self::PREFIX, hex_encode(&self.to_bytes()))
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        Self::from_bytes(&hex_decode(hex_part)?)
    }

    pub fn attach_verified_signature(
        &self,
        chain: &ChainDomain,
        signed: &SignedColdTransfer,
        account_key: &PublicKey,
    ) -> Result<Transaction, ColdSignError> {
        require_quantum_safe_account(account_key)?;
        if account_key.to_address() != self.from {
            return Err(ColdSignError::WrongAccountKey);
        }
        let expected_id = self.signing_digest(chain);
        if signed.tx_id != expected_id {
            return Err(ColdSignError::DifferentTransfer);
        }
        verify_account_spend(account_key, expected_id.as_bytes(), &signed.signature, None)
            .map_err(|_| ColdSignError::InvalidSignature)?;
        Ok(Transaction::new(
            expected_id,
            self.to_transaction_kind(),
            signed.signature.to_bytes(),
        ))
    }
}

/// Checked cold transfer request wire payload (`xcrunsigned2_<base64url>`).
#[derive(Clone, PartialEq, Eq)]
pub struct ColdTransferRequest {
    pub transfer: UnsignedColdTransfer,
    pub recipient: StealthMetaAddress,
    pub entropy: [u8; 32],
    pub memo: String,
}

impl fmt::Debug for ColdTransferRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ColdTransferRequest")
            .field("transfer", &self.transfer)
            .field("recipient", &self.recipient)
            .field("entropy", &"[REDACTED]")
            .field("memo", &"[REDACTED]")
            .finish()
    }
}

impl Drop for ColdTransferRequest {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.entropy);
        let mut memo_bytes = core::mem::take(&mut self.memo).into_bytes();
        zeroize_vec(&mut memo_bytes);
    }
}

impl ColdTransferRequest {
    pub const PREFIX: &'static str = "xcrunsigned2_";
    pub const RECIPIENT_PRIVATE: u8 = 1;
    pub const MIN_RAW_LEN: usize =
        UnsignedColdTransfer::RAW_LEN + 32 + 1 + STEALTH_META_ADDRESS_BYTES + 1;
    pub const MAX_RAW_LEN: usize = Self::MIN_RAW_LEN + MAX_STEALTH_MEMO_BYTES;

    pub fn to_bytes(&self) -> Vec<u8> {
        let memo = self.memo.as_bytes();
        let memo_len = memo.len().min(MAX_STEALTH_MEMO_BYTES);
        let mut raw = Vec::with_capacity(Self::MIN_RAW_LEN + memo_len);
        raw.extend_from_slice(&self.transfer.to_bytes());
        raw.extend_from_slice(&self.entropy);
        raw.push(Self::RECIPIENT_PRIVATE);
        raw.extend_from_slice(&self.recipient.to_bytes());
        raw.push(memo_len as u8);
        raw.extend_from_slice(&memo[..memo_len]);
        raw
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, ColdSignError> {
        if raw.len() < Self::MIN_RAW_LEN || raw.len() > Self::MAX_RAW_LEN {
            return Err(ColdSignError::NotARequest);
        }
        let (v1, rest) = raw.split_at(UnsignedColdTransfer::RAW_LEN);
        let transfer = UnsignedColdTransfer::from_bytes(v1).ok_or(ColdSignError::NotARequest)?;
        let (entropy, rest) = rest.split_at(32);
        let (kind, rest) = rest.split_at(1);
        if kind[0] != Self::RECIPIENT_PRIVATE {
            return Err(ColdSignError::NotARequest);
        }
        let (meta, rest) = rest.split_at(STEALTH_META_ADDRESS_BYTES);
        let recipient = StealthMetaAddress::from_bytes(meta).ok_or(ColdSignError::NotARequest)?;
        let (memo_len, memo) = rest.split_at(1);
        if usize::from(memo_len[0]) != memo.len() {
            return Err(ColdSignError::NotARequest);
        }
        let memo = String::from_utf8(memo.to_vec()).map_err(|_| ColdSignError::NotARequest)?;
        Ok(Self {
            transfer,
            recipient,
            entropy: entropy.try_into().map_err(|_| ColdSignError::NotARequest)?,
            memo,
        })
    }

    pub fn to_uri(&self) -> String {
        format!("{}{}", Self::PREFIX, b64url_encode(&self.to_bytes()))
    }

    pub fn from_uri(uri: &str) -> Result<Self, ColdSignError> {
        let body = uri
            .trim()
            .strip_prefix(Self::PREFIX)
            .ok_or(ColdSignError::NotARequest)?;
        let raw = b64url_decode(body).ok_or(ColdSignError::NotARequest)?;
        Self::from_bytes(&raw)
    }

    pub fn to_qr_parts(&self) -> Vec<String> {
        split_into_parts(&self.to_uri(), QR_PART_CHARS).unwrap_or_default()
    }
}

const fn reply_chars(raw_len: usize) -> usize {
    SignedColdTransfer::PREFIX.len() + (raw_len * 4).div_ceil(3)
}

/// Air-gapped cold-signing reply (`xcrsigned2_<base64url: tx_id (32) || signature>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedColdTransfer {
    tx_id: Hash32,
    signature: Signature,
}

impl SignedColdTransfer {
    pub const PREFIX: &'static str = "xcrsigned2_";
    pub const RETIRED_PREFIX: &'static str = "xcrsigned1_";
    pub const SINGLE_KEY_RAW_LEN: usize = 32 + HYBRID_SIGNATURE_WITH_KEY_BYTES;
    /// Fits single-signer `SLH-DSA-256s` (`29,857 B`), 8-of-8 `HybridMlDsa87`, and up to 4-member
    /// `SLH-DSA-256s` multisig replies inside [`MAX_PARTS`] (`250`) QR frames (`[E-04]`).
    pub const MAX_RAW_LEN: usize = 32 + 144 * 1024;
    pub const SINGLE_KEY_QR_PARTS: usize =
        reply_chars(Self::SINGLE_KEY_RAW_LEN).div_ceil(QR_PART_CHARS);
    pub const MAX_QR_PARTS: usize = reply_chars(Self::MAX_RAW_LEN).div_ceil(QR_PART_CHARS);

    pub fn new(tx_id: Hash32, signature: Signature) -> Result<Self, ColdSignError> {
        let quantum_safe = match &signature {
            Signature::Hybrid { .. } | Signature::Hybrid87 { .. } | Signature::SlhDsa(_) => {
                is_self_contained_agile_pq(&signature)
            }
            Signature::Multisig { shares, .. } => {
                !shares.is_empty() && shares.iter().all(|(_, s)| is_self_contained_agile_pq(s))
            }
            Signature::FastSchnorr { .. } | Signature::PqWots { .. } => false,
        };
        if quantum_safe {
            Ok(Self { tx_id, signature })
        } else {
            Err(ColdSignError::SignatureNotHybrid)
        }
    }

    pub const fn tx_id(&self) -> Hash32 {
        self.tx_id
    }

    pub const fn signature(&self) -> &Signature {
        &self.signature
    }

    pub fn to_uri(&self) -> String {
        let sig = self.signature.to_bytes();
        let mut raw = Vec::with_capacity(32 + sig.len());
        raw.extend_from_slice(self.tx_id.as_bytes());
        raw.extend_from_slice(&sig);
        format!("{}{}", Self::PREFIX, b64url_encode(&raw))
    }

    pub fn from_uri(uri: &str) -> Result<Self, ColdSignError> {
        let uri = uri.trim();
        if uri.starts_with(Self::RETIRED_PREFIX) {
            return Err(ColdSignError::RetiredReplyFormat);
        }
        let body = uri
            .strip_prefix(Self::PREFIX)
            .ok_or(ColdSignError::NotAReply)?;
        let raw = b64url_decode(body).ok_or(ColdSignError::NotAReply)?;
        if raw.len() <= 32 || raw.len() > Self::MAX_RAW_LEN {
            return Err(ColdSignError::NotAReply);
        }
        let mut tx_id = [0u8; 32];
        tx_id.copy_from_slice(&raw[..32]);
        let signature = Signature::from_bytes(&raw[32..]).ok_or(ColdSignError::NotAReply)?;
        Self::new(Hash32::from_bytes(tx_id), signature)
    }

    pub fn to_qr_parts(&self) -> Vec<String> {
        split_into_parts(&self.to_uri(), QR_PART_CHARS).unwrap_or_default()
    }
}

const _: () = assert!(SignedColdTransfer::MAX_QR_PARTS <= MAX_PARTS);

/// Progress of collecting an `xcrsigned2_` reply across multipart QR scans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ColdReplyProgress {
    Partial { have: usize, count: usize },
    Complete(Box<Transaction>),
}

const REPLY_HEAD_CHARS: usize = SignedColdTransfer::PREFIX.len() + 42;

/// Watch-only collector joining `xcrpart1_` parts of an `xcrsigned2_` reply and verifying it.
#[derive(Clone, Debug)]
pub struct ColdReplyCollector {
    chain: ChainDomain,
    unsigned: UnsignedColdTransfer,
    account_key: PublicKey,
    expected_head: String,
    parts: PartCollector,
}

impl ColdReplyCollector {
    pub fn new(
        chain: ChainDomain,
        unsigned: UnsignedColdTransfer,
        account_key: PublicKey,
    ) -> Result<Self, ColdSignError> {
        require_quantum_safe_account(&account_key)?;
        if account_key.to_address() != unsigned.from {
            return Err(ColdSignError::WrongAccountKey);
        }
        let mut expected_head = format!(
            "{}{}",
            SignedColdTransfer::PREFIX,
            b64url_encode(unsigned.signing_digest(&chain).as_bytes())
        );
        expected_head.truncate(REPLY_HEAD_CHARS);
        Ok(Self {
            chain,
            unsigned,
            account_key,
            expected_head,
            parts: PartCollector::new(),
        })
    }

    pub fn progress(&self) -> (usize, usize) {
        self.parts.progress()
    }

    pub fn reset(&mut self) {
        self.parts.reset();
    }

    pub fn add(&mut self, scanned: &str) -> Result<ColdReplyProgress, ColdSignError> {
        let result = self.add_inner(scanned);
        if result.is_err() {
            self.parts.reset();
        }
        result
    }

    fn add_inner(&mut self, scanned: &str) -> Result<ColdReplyProgress, ColdSignError> {
        for part in scanned.split_whitespace().filter_map(parse_part) {
            if part.index == 1 {
                self.check_head(&part.text)?;
            }
        }
        match self.parts.add(scanned) {
            PartProgress::Partial { have, count } => Ok(ColdReplyProgress::Partial { have, count }),
            PartProgress::Whole(code) | PartProgress::Complete(code) => {
                let signed = SignedColdTransfer::from_uri(&code)?;
                let tx = self.unsigned.attach_verified_signature(
                    &self.chain,
                    &signed,
                    &self.account_key,
                )?;
                Ok(ColdReplyProgress::Complete(Box::new(tx)))
            }
        }
    }

    fn check_head(&self, start: &str) -> Result<(), ColdSignError> {
        let n = start.len().min(self.expected_head.len());
        let (start, expected) = (&start.as_bytes()[..n], &self.expected_head.as_bytes()[..n]);
        if start == expected {
            return Ok(());
        }
        let retired = SignedColdTransfer::RETIRED_PREFIX.as_bytes();
        let current = SignedColdTransfer::PREFIX.as_bytes();
        Err(if start.starts_with(retired) {
            ColdSignError::RetiredReplyFormat
        } else if start.starts_with(current) {
            ColdSignError::DifferentTransfer
        } else {
            ColdSignError::NotAReply
        })
    }
}

/// Encodes a stealth view key as `xcrview1_<hex>`.
pub fn view_key_to_uri(view_key: &StealthViewKey) -> String {
    format!("{VIEW_KEY_PREFIX}{}", hex_encode(&view_key.to_bytes()))
}

/// Decodes an `xcrview1_` stealth view key URI.
pub fn view_key_from_uri(uri: &str) -> Option<StealthViewKey> {
    StealthViewKey::from_bytes(&hex_decode(uri.trim().strip_prefix(VIEW_KEY_PREFIX)?)?)
}

/// One private payment to claim in a [`ColdClaimRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColdClaim {
    pub one_time_address: Address,
    pub stealth_tweak: [u8; 32],
    pub amount: Amount,
}

const CLAIM_BYTES: usize = 32 + 32 + 16;

/// Request to claim up to [`MAX_COLD_CLAIMS`] private payments (`xcrclaimreq1_<base64url>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdClaimRequest {
    claimant: Address,
    claims: Vec<ColdClaim>,
}

impl ColdClaimRequest {
    pub const PREFIX: &'static str = "xcrclaimreq1_";

    pub fn new(claimant: Address, claims: Vec<ColdClaim>) -> Result<Self, ColdSignError> {
        if claims.is_empty() || claims.len() > MAX_COLD_CLAIMS {
            return Err(ColdSignError::TooManyClaims);
        }
        for (i, c) in claims.iter().enumerate() {
            if claims[..i]
                .iter()
                .any(|d| d.one_time_address == c.one_time_address)
            {
                return Err(ColdSignError::NotARequest);
            }
        }
        Ok(Self { claimant, claims })
    }

    pub const fn claimant(&self) -> Address {
        self.claimant
    }

    pub fn claims(&self) -> &[ColdClaim] {
        &self.claims
    }

    pub fn total(&self) -> Option<Amount> {
        self.claims
            .iter()
            .try_fold(Amount::ZERO, |sum, c| sum.checked_add(c.amount))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(33 + CLAIM_BYTES * self.claims.len());
        raw.extend_from_slice(self.claimant.as_bytes());
        raw.push(u8::try_from(self.claims.len()).unwrap_or(u8::MAX));
        for c in &self.claims {
            raw.extend_from_slice(c.one_time_address.as_bytes());
            raw.extend_from_slice(&c.stealth_tweak);
            raw.extend_from_slice(&c.amount.bits().to_le_bytes());
        }
        raw
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, ColdSignError> {
        if raw.len() < 33 {
            return Err(ColdSignError::NotARequest);
        }
        let count = usize::from(raw[32]);
        if raw.len() != 33 + CLAIM_BYTES * count {
            return Err(ColdSignError::NotARequest);
        }
        let claimant = Address::from_bytes(
            raw[..32]
                .try_into()
                .map_err(|_| ColdSignError::NotARequest)?,
        );
        let claims = raw[33..]
            .as_chunks::<CLAIM_BYTES>()
            .0
            .iter()
            .map(|c| ColdClaim {
                one_time_address: Address::from_bytes(c[..32].try_into().unwrap_or_default()),
                stealth_tweak: c[32..64].try_into().unwrap_or_default(),
                amount: Amount::from_bits(u128::from_le_bytes(
                    c[64..80].try_into().unwrap_or_default(),
                )),
            })
            .collect();
        Self::new(claimant, claims)
    }

    pub fn id(&self) -> Hash32 {
        domain_hash(COLD_CLAIM_REQUEST_DOMAIN, &[&self.to_bytes()])
    }

    pub fn to_uri(&self) -> String {
        format!("{}{}", Self::PREFIX, b64url_encode(&self.to_bytes()))
    }

    pub fn from_uri(uri: &str) -> Result<Self, ColdSignError> {
        let body = uri
            .trim()
            .strip_prefix(Self::PREFIX)
            .ok_or(ColdSignError::NotARequest)?;
        let raw = b64url_decode(body).ok_or(ColdSignError::NotARequest)?;
        Self::from_bytes(&raw)
    }

    pub fn to_qr_parts(&self) -> Vec<String> {
        split_into_parts(&self.to_uri(), QR_PART_CHARS).unwrap_or_default()
    }
}

/// Offline device's reply to a [`ColdClaimRequest`] (`xcrclaimsig1_<base64url>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedColdClaims {
    request_id: Hash32,
    signatures: Vec<Vec<u8>>,
}

impl SignedColdClaims {
    pub const PREFIX: &'static str = "xcrclaimsig1_";
    pub const MAX_RAW_LEN: usize = 33 + MAX_COLD_CLAIMS * STEALTH_UNLINKABLE_CLAIM_BYTES;
    pub const MAX_QR_PARTS: usize =
        (Self::PREFIX.len() + (Self::MAX_RAW_LEN * 4).div_ceil(3)).div_ceil(QR_PART_CHARS);

    pub fn new(request_id: Hash32, signatures: Vec<Vec<u8>>) -> Result<Self, ColdSignError> {
        if signatures.is_empty() || signatures.len() > MAX_COLD_CLAIMS {
            return Err(ColdSignError::TooManyClaims);
        }
        if signatures
            .iter()
            .any(|s| s.len() != STEALTH_UNLINKABLE_CLAIM_BYTES)
        {
            return Err(ColdSignError::SignatureNotHybrid);
        }
        Ok(Self {
            request_id,
            signatures,
        })
    }

    pub const fn request_id(&self) -> Hash32 {
        self.request_id
    }

    pub fn signatures(&self) -> &[Vec<u8>] {
        &self.signatures
    }

    pub fn to_uri(&self) -> String {
        let mut raw =
            Vec::with_capacity(33 + self.signatures.len() * STEALTH_UNLINKABLE_CLAIM_BYTES);
        raw.extend_from_slice(self.request_id.as_bytes());
        raw.push(u8::try_from(self.signatures.len()).unwrap_or(u8::MAX));
        for s in &self.signatures {
            raw.extend_from_slice(s);
        }
        format!("{}{}", Self::PREFIX, b64url_encode(&raw))
    }

    pub fn from_uri(uri: &str) -> Result<Self, ColdSignError> {
        let body = uri
            .trim()
            .strip_prefix(Self::PREFIX)
            .ok_or(ColdSignError::NotAReply)?;
        let raw = b64url_decode(body).ok_or(ColdSignError::NotAReply)?;
        if raw.len() < 33 || raw.len() > Self::MAX_RAW_LEN {
            return Err(ColdSignError::NotAReply);
        }
        let count = usize::from(raw[32]);
        if raw.len() != 33 + count * STEALTH_UNLINKABLE_CLAIM_BYTES {
            return Err(ColdSignError::NotAReply);
        }
        let request_id =
            Hash32::from_bytes(raw[..32].try_into().map_err(|_| ColdSignError::NotAReply)?);
        let signatures = raw[33..]
            .as_chunks::<STEALTH_UNLINKABLE_CLAIM_BYTES>()
            .0
            .iter()
            .map(|c| c.to_vec())
            .collect();
        Self::new(request_id, signatures)
    }

    pub fn to_qr_parts(&self) -> Vec<String> {
        split_into_parts(&self.to_uri(), QR_PART_CHARS).unwrap_or_default()
    }
}

const _: () = assert!(SignedColdClaims::MAX_QR_PARTS <= MAX_PARTS);

// ── Proof-of-Reserves Wire Codecs (xcrreserves1_ / xcrreserve1_) ────────────────────────────────

/// Text prefix of a post-quantum proof-of-reserves report.
pub const RESERVES_REPORT_PREFIX: &str = "xcrreserves1_";
/// Text prefix of one customer's proof-of-reserves Merkle-sum inclusion entry.
pub const RESERVES_ENTRY_PREFIX: &str = "xcrreserve1_";
/// Legacy V2 wire version of [`ReservesEntryWire`] (`u32` leaf index, `u64` sibling sum).
pub const RESERVES_ENTRY_VERSION_V2: u8 = 2;
/// Legacy V3 wire version of [`ReservesEntryWire`] (`u64` leaf index, `u64` sibling sum).
pub const RESERVES_ENTRY_VERSION_V3: u8 = 3;
/// Current V4 wire version of [`ReservesEntryWire`] (`4`: `u64` leaf index, 120-bit `u128`
/// sibling sum matching `PqCustomerSumSiblingV3`, `[STARK-H03]`).
pub const RESERVES_ENTRY_VERSION: u8 = 4;
/// Legacy V3 wire version of [`ReservesReportWire`] (`u32` entry count).
pub const RESERVES_REPORT_VERSION_V3: u8 = 3;
/// Current wire version of [`ReservesReportWire`] (`4`: `u64` entry count, `[H-01]`).
pub const RESERVES_REPORT_VERSION: u8 = 4;
/// Most customers (leaves) a report may list (`1,000,000,000`+ capable `u64` ceiling, `[H-01]`).
pub const MAX_RESERVES_LEAVES: u64 = 1u64 << 40;
/// Most accounts a report may count as assets.
pub const MAX_RESERVES_ADDRESSES: usize = 64;
/// Longest report label (shop name).
pub const MAX_RESERVES_LABEL_BYTES: usize = 64;
/// Longest customer id the shop may use.
pub const MAX_CUSTOMER_ID_BYTES: usize = 128;
/// Maximum byte length of an `xcrown1_` ownership proof string in a report (`128 KiB`, sized for
/// `SLH-DSA-256s` proofs, `[E-04]`).
pub const MAX_OWNERSHIP_PROOF_CHARS: usize = 128 * 1024;
/// Maximum customer Merkle-sum tree depth (`40`: up to `2^40` leaves, `[H-01]`).
pub const MAX_RESERVES_TREE_DEPTH: usize = 40;
/// Maximum 60-bit legacy V2/V3 note/liability value (`2^60 - 1`).
pub const MAX_RESERVES_NOTE_VALUE: u64 = (1u64 << 60) - 1;
/// Maximum 120-bit V4 solvency liability/sum value (`2^120 - 1`, matching `MAX_SOLVENCY_VALUE`).
pub const MAX_RESERVES_SOLVENCY_VALUE: u128 = (1u128 << 120) - 1;
/// Goldilocks prime modulus `P = 2^64 - 2^32 + 1`.
const GOLDILOCKS_MODULUS: u64 = 0xFFFF_FFFF_0000_0001;

/// Domain tag for salted customer liability leaf tags.
pub const RESERVES_CUSTOMER_DOMAIN: &str = "XCR.RESERVES.CUSTOMER.V1";
/// Domain tag for deriving 3 Goldilocks salt elements from a 16-byte customer salt.
pub const RESERVES_PQ_SALT_DOMAIN: &str = "XCR.RESERVES.PQ_SALT.V1";
/// Domain tag for deterministic leaf shuffling order.
pub const RESERVES_ORDER_DOMAIN: &str = "XCR.RESERVES.ORDER.V1";
/// Domain tag for deterministic per-leaf 16-byte customer salts.
pub const RESERVES_SALT_DOMAIN: &str = "XCR.RESERVES.SALT.V1";
/// Domain tag for deterministic STARK solvency prover seed derivation.
pub const RESERVES_SURPLUS_SEED_DOMAIN: &str = "XCR.RESERVES.SURPLUS_SEED.V2";
/// Domain tag for binding the custodian label into the STARK solvency statement.
pub const RESERVES_CUSTODIAN_DOMAIN: &str = "XCR.RESERVES.CUSTODIAN.V1";

/// Checks that `bytes` encodes four canonical Goldilocks field limbs (`< 2^64 - 2^32 + 1`).
#[must_use]
pub fn is_canonical_goldilocks_digest(bytes: &[u8; 32]) -> bool {
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .all(|chunk| u64::from_le_bytes(*chunk) < GOLDILOCKS_MODULUS)
}

/// Computes the salted customer leaf tag bound to `(label, as_of_unix, salt, customer_id)`.
#[must_use]
pub fn reserves_customer_tag(
    label: &str,
    as_of_unix: u64,
    salt: &[u8; 16],
    customer_id: &str,
) -> Hash32 {
    domain_hash(
        RESERVES_CUSTOMER_DOMAIN,
        &[
            label.as_bytes(),
            &as_of_unix.to_le_bytes(),
            salt,
            customer_id.as_bytes(),
        ],
    )
}

/// Computes the 32-byte custodian identifier from the report `label`.
#[must_use]
pub fn reserves_custodian_id(label: &str) -> [u8; 32] {
    domain_hash(RESERVES_CUSTODIAN_DOMAIN, &[label.as_bytes()]).0
}

/// Formats the canonical challenge text signed by every asset account's `xcrown1_` ownership proof.
#[must_use]
pub fn reserves_report_challenge(
    label: &str,
    as_of_unix: u64,
    pq_customer_tree_root: &[u8; 32],
    entry_count: u64,
    asset_total: Amount,
) -> String {
    format!(
        "Credits proof of reserves\nreport: {}\nas of: {}\npq_liabilities: {}\nentries: {}\nassets: {}",
        label.trim(),
        as_of_unix,
        hex_encode(pq_customer_tree_root),
        entry_count,
        asset_total.bits()
    )
}

/// Wire error for malformed `xcrreserves1_` / `xcrreserve1_` artifacts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservesWireError;

impl fmt::Display for ReservesWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("That isn't a reserves report or entry, or it's damaged.")
    }
}

impl core::error::Error for ReservesWireError {}

/// An account counted as assets in an `xcrreserves1_` report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetClaimWire {
    pub address: Address,
    pub balance: Amount,
    pub ownership_proof: String,
}

/// Pure wire representation of a V4 `xcrreserves1_` proof-of-reserves report (`u64` entry count).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservesReportWire {
    pub label: String,
    pub as_of_unix: u64,
    pub entry_count: u64,
    pub assets: Vec<AssetClaimWire>,
    pub surplus_proof: Vec<u8>,
}

impl ReservesReportWire {
    pub fn asset_total(&self) -> Option<Amount> {
        self.assets
            .iter()
            .try_fold(Amount::ZERO, |t, a| t.checked_add(a.balance))
    }

    /// Fallible canonical encoder enforcing all [`Self::from_bytes`] wire bounds
    /// (`label <= MAX_RESERVES_LABEL_BYTES`, `entry_count in 1..=MAX_RESERVES_LEAVES`,
    /// `assets in 1..=MAX_RESERVES_ADDRESSES`, each `ownership_proof <= MAX_OWNERSHIP_PROOF_CHARS`,
    /// and non-empty `surplus_proof`).
    pub fn try_to_bytes(&self) -> Result<Vec<u8>, WireError> {
        if self.label.len() > MAX_RESERVES_LABEL_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.label.len(),
                max: MAX_RESERVES_LABEL_BYTES,
            });
        }
        if self.entry_count == 0 {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        if self.entry_count > MAX_RESERVES_LEAVES {
            return Err(WireError::LengthOverflow {
                len: usize::try_from(self.entry_count).unwrap_or(usize::MAX),
                max: usize::try_from(MAX_RESERVES_LEAVES).unwrap_or(usize::MAX),
            });
        }
        if self.assets.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        if self.assets.len() > MAX_RESERVES_ADDRESSES {
            return Err(WireError::LengthOverflow {
                len: self.assets.len(),
                max: MAX_RESERVES_ADDRESSES,
            });
        }
        for a in &self.assets {
            if a.ownership_proof.len() > MAX_OWNERSHIP_PROOF_CHARS {
                return Err(WireError::LengthOverflow {
                    len: a.ownership_proof.len(),
                    max: MAX_OWNERSHIP_PROOF_CHARS,
                });
            }
        }
        if self.surplus_proof.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        Ok(self.to_bytes())
    }

    /// Fallible canonical text encoder returning `xcrreserves1_<hex>` after checking all wire bounds.
    pub fn try_to_text(&self) -> Result<String, WireError> {
        Ok(format!(
            "{RESERVES_REPORT_PREFIX}{}",
            hex_encode(&self.try_to_bytes()?)
        ))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let asset_count = self.assets.len().min(usize::from(u8::MAX));
        let mut raw = Vec::with_capacity(32 + self.surplus_proof.len());
        raw.push(RESERVES_REPORT_VERSION);
        push_str8(&mut raw, &self.label);
        raw.extend_from_slice(&self.as_of_unix.to_le_bytes());
        raw.extend_from_slice(&self.entry_count.to_le_bytes());
        raw.push(asset_count as u8);
        for a in self.assets.iter().take(asset_count) {
            raw.extend_from_slice(a.address.as_bytes());
            raw.extend_from_slice(&a.balance.bits().to_le_bytes());
            let proof_len = a.ownership_proof.len().min(u32::MAX as usize);
            raw.extend_from_slice(&(proof_len as u32).to_le_bytes());
            raw.extend_from_slice(&a.ownership_proof.as_bytes()[..proof_len]);
        }
        raw.extend_from_slice(&self.surplus_proof);
        raw
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, ReservesWireError> {
        let mut r = ReservesReader::new(raw);
        let version = r.u8()?;
        if version != RESERVES_REPORT_VERSION && version != RESERVES_REPORT_VERSION_V3 {
            return Err(ReservesWireError);
        }
        let label = r.str8()?;
        if label.len() > MAX_RESERVES_LABEL_BYTES {
            return Err(ReservesWireError);
        }
        let as_of_unix = r.u64()?;
        let entry_count = if version == RESERVES_REPORT_VERSION {
            r.u64()?
        } else {
            u64::from(r.u32()?)
        };
        if entry_count == 0 || entry_count > MAX_RESERVES_LEAVES {
            return Err(ReservesWireError);
        }
        let m = r.u8()? as usize;
        if m == 0 || m > MAX_RESERVES_ADDRESSES {
            return Err(ReservesWireError);
        }
        let mut assets = Vec::with_capacity(m);
        for _ in 0..m {
            let address = Address(r.array::<32>()?);
            let balance = Amount::from_bits(r.u128()?);
            let len = r.u32()? as usize;
            if len > MAX_OWNERSHIP_PROOF_CHARS {
                return Err(ReservesWireError);
            }
            let ownership_proof =
                String::from_utf8(r.take(len)?.to_vec()).map_err(|_| ReservesWireError)?;
            assets.push(AssetClaimWire {
                address,
                balance,
                ownership_proof,
            });
        }
        let surplus_proof = r.rest()?.to_vec();
        if surplus_proof.is_empty() {
            return Err(ReservesWireError);
        }
        Ok(Self {
            label,
            as_of_unix,
            entry_count,
            assets,
            surplus_proof,
        })
    }

    pub fn to_text(&self) -> String {
        format!("{RESERVES_REPORT_PREFIX}{}", hex_encode(&self.to_bytes()))
    }

    pub fn from_text(text: &str) -> Result<Self, ReservesWireError> {
        let raw = text
            .trim()
            .strip_prefix(RESERVES_REPORT_PREFIX)
            .and_then(hex_decode)
            .ok_or(ReservesWireError)?;
        Self::from_bytes(&raw)
    }
}

/// Wire form of one `RPO-256` Merkle-sum sibling (`32` canonical Goldilocks digest bytes +
/// 120-bit `u128` sum in V4, or `u64` sum in legacy V2/V3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservesSiblingWire {
    pub hash_bytes: [u8; 32],
    pub sum_bits: u128,
}

/// Pure wire representation of an `xcrreserve1_` customer Merkle-sum inclusion entry (encodes V4
/// with `u64` leaf index and 120-bit `u128` sibling sums; decodes V4, V3, and legacy V2).
#[derive(Clone, PartialEq, Eq)]
pub struct ReservesEntryWire {
    pub label: String,
    pub as_of_unix: u64,
    pub index: u64,
    pub customer_id: String,
    pub salt: [u8; 16],
    pub balance: Amount,
    pub siblings: Vec<ReservesSiblingWire>,
}

impl fmt::Debug for ReservesEntryWire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReservesEntryWire")
            .field("label", &self.label)
            .field("as_of_unix", &self.as_of_unix)
            .field("index", &self.index)
            .field("customer_id", &"[redacted]")
            .field("salt", &"[redacted]")
            .field("balance", &"[redacted]")
            .field("siblings", &"[redacted]")
            .finish()
    }
}

impl Drop for ReservesEntryWire {
    fn drop(&mut self) {
        let mut id_bytes = core::mem::take(&mut self.customer_id).into_bytes();
        zeroize_vec(&mut id_bytes);
        zeroize_bytes(&mut self.salt);
        self.balance = Amount::ZERO;
        for sib in &mut self.siblings {
            zeroize_bytes(&mut sib.hash_bytes);
            zeroize_slice(core::slice::from_mut(&mut sib.sum_bits));
        }
        self.siblings.clear();
    }
}

impl ReservesEntryWire {
    pub fn tag(&self) -> Hash32 {
        reserves_customer_tag(&self.label, self.as_of_unix, &self.salt, &self.customer_id)
    }

    /// Fallible canonical encoder enforcing all [`Self::from_code`] wire bounds
    /// (`label <= MAX_RESERVES_LABEL_BYTES`, `customer_id in 1..=MAX_CUSTOMER_ID_BYTES`,
    /// `balance <= MAX_RESERVES_SOLVENCY_VALUE`, `siblings in 1..=MAX_RESERVES_TREE_DEPTH`,
    /// canonical Goldilocks sibling hashes, and sibling sums `<= MAX_RESERVES_SOLVENCY_VALUE`).
    pub fn try_to_code(&self) -> Result<String, WireError> {
        if self.label.len() > MAX_RESERVES_LABEL_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.label.len(),
                max: MAX_RESERVES_LABEL_BYTES,
            });
        }
        if self.customer_id.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        if self.customer_id.len() > MAX_CUSTOMER_ID_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.customer_id.len(),
                max: MAX_CUSTOMER_ID_BYTES,
            });
        }
        if self.balance.bits() > MAX_RESERVES_SOLVENCY_VALUE {
            return Err(WireError::InvalidDiscriminant(0));
        }
        if self.siblings.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        if self.siblings.len() > MAX_RESERVES_TREE_DEPTH {
            return Err(WireError::LengthOverflow {
                len: self.siblings.len(),
                max: MAX_RESERVES_TREE_DEPTH,
            });
        }
        for sib in &self.siblings {
            if !is_canonical_goldilocks_digest(&sib.hash_bytes) {
                return Err(WireError::InvalidDiscriminant(1));
            }
            if sib.sum_bits > MAX_RESERVES_SOLVENCY_VALUE {
                return Err(WireError::InvalidDiscriminant(2));
            }
        }
        Ok(self.to_code())
    }

    pub fn to_code(&self) -> String {
        let depth = self.siblings.len().min(MAX_RESERVES_TREE_DEPTH) as u8;
        let mut raw = Vec::with_capacity(64 + (depth as usize) * 48);
        raw.push(RESERVES_ENTRY_VERSION);
        push_str8(&mut raw, &self.label);
        raw.extend_from_slice(&self.as_of_unix.to_le_bytes());
        raw.extend_from_slice(&self.index.to_le_bytes());
        push_str8(&mut raw, &self.customer_id);
        raw.extend_from_slice(&self.salt);
        raw.extend_from_slice(&self.balance.bits().to_le_bytes());
        raw.push(depth);
        for sib in self.siblings.iter().take(depth as usize) {
            raw.extend_from_slice(&sib.hash_bytes);
            raw.extend_from_slice(&sib.sum_bits.to_le_bytes());
        }
        let code = format!("{RESERVES_ENTRY_PREFIX}{}", hex_encode(&raw));
        zeroize_vec(&mut raw);
        code
    }

    pub fn from_code(code: &str) -> Result<Self, ReservesWireError> {
        let mut raw = code
            .trim()
            .strip_prefix(RESERVES_ENTRY_PREFIX)
            .and_then(hex_decode)
            .ok_or(ReservesWireError)?;
        let res = (|| {
            let mut r = ReservesReader::new(&raw);
            let version = r.u8()?;
            if version != RESERVES_ENTRY_VERSION
                && version != RESERVES_ENTRY_VERSION_V3
                && version != RESERVES_ENTRY_VERSION_V2
            {
                return Err(ReservesWireError);
            }
            let label = r.str8()?;
            if label.len() > MAX_RESERVES_LABEL_BYTES {
                return Err(ReservesWireError);
            }
            let as_of_unix = r.u64()?;
            let index = if version >= RESERVES_ENTRY_VERSION_V3 {
                r.u64()?
            } else {
                u64::from(r.u32()?)
            };
            let customer_id = r.str8()?;
            if customer_id.is_empty() || customer_id.len() > MAX_CUSTOMER_ID_BYTES {
                return Err(ReservesWireError);
            }
            let salt = r.array::<16>()?;
            let balance_bits = r.u128()?;
            let max_value = if version >= RESERVES_ENTRY_VERSION {
                MAX_RESERVES_SOLVENCY_VALUE
            } else {
                u128::from(MAX_RESERVES_NOTE_VALUE)
            };
            if balance_bits > max_value {
                return Err(ReservesWireError);
            }
            let balance = Amount::from_bits(balance_bits);
            let depth = r.u8()? as usize;
            if !(1..=MAX_RESERVES_TREE_DEPTH).contains(&depth) {
                return Err(ReservesWireError);
            }
            let mut siblings = Vec::with_capacity(depth);
            for _ in 0..depth {
                let hash_bytes = r.array::<32>()?;
                if !is_canonical_goldilocks_digest(&hash_bytes) {
                    return Err(ReservesWireError);
                }
                let sum_bits = if version >= RESERVES_ENTRY_VERSION {
                    r.u128()?
                } else {
                    u128::from(r.u64()?)
                };
                if sum_bits > max_value {
                    return Err(ReservesWireError);
                }
                siblings.push(ReservesSiblingWire {
                    hash_bytes,
                    sum_bits,
                });
            }
            r.end()?;
            Ok(Self {
                label,
                as_of_unix,
                index,
                customer_id,
                salt,
                balance,
                siblings,
            })
        })();
        zeroize_vec(&mut raw);
        res
    }
}

fn push_str8(out: &mut Vec<u8>, s: &str) {
    let mut end = s.len().min(255);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let b = &s.as_bytes()[..end];
    out.push(u8::try_from(b.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(b);
}

struct ReservesReader<'a> {
    raw: &'a [u8],
    pos: usize,
}

impl<'a> ReservesReader<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], ReservesWireError> {
        let end = self.pos.checked_add(n).ok_or(ReservesWireError)?;
        let s = self.raw.get(self.pos..end).ok_or(ReservesWireError)?;
        self.pos = end;
        Ok(s)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], ReservesWireError> {
        self.take(N)?.try_into().map_err(|_| ReservesWireError)
    }
    fn u8(&mut self) -> Result<u8, ReservesWireError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, ReservesWireError> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, ReservesWireError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn u128(&mut self) -> Result<u128, ReservesWireError> {
        Ok(u128::from_le_bytes(self.array()?))
    }
    fn str8(&mut self) -> Result<String, ReservesWireError> {
        let n = self.u8()? as usize;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| ReservesWireError)
    }
    fn end(&self) -> Result<(), ReservesWireError> {
        (self.pos == self.raw.len())
            .then_some(())
            .ok_or(ReservesWireError)
    }
    fn rest(&mut self) -> Result<&'a [u8], ReservesWireError> {
        let s = self.raw.get(self.pos..).ok_or(ReservesWireError)?;
        self.pos = self.raw.len();
        Ok(s)
    }
}

// ── Sponsored Registration Fee Voucher (`IFR-06`, `xcrsponsor1:`) ───────────────────────────────

/// URI prefix of a sponsored registration fee voucher (`xcrsponsor1:<base64url>`).
pub const SPONSOR_VOUCHER_PREFIX: &str = "xcrsponsor1:";
/// Chain-bound signing domain for [`SponsoredFeeVoucherWire`] (`IFR-06`).
pub const SPONSOR_VOUCHER_DOMAIN: &str = "XCR.WALLET.SPONSORED_FEE_VOUCHER.V2";
/// Fixed binary header length of [`SponsoredFeeVoucherWire`] before `signature_bytes`:
/// `sponsor(32) + sponsor_pubkey(33) + beneficiary(32) + max_fee_bits(16) + expires_unix(8)
/// + nonce(16) + sig_len(4) = 141`.
pub const SPONSOR_VOUCHER_FIXED_LEN: usize = 32 + 33 + 32 + 16 + 8 + 16 + 4;
/// Maximum canonical encoded length of a [`SponsoredFeeVoucherWire`], accommodating full agile PQ
/// and `SLH-DSA-256s` self-contained signatures (`[E-04]`).
pub const MAX_SPONSOR_VOUCHER_BYTES: usize =
    SPONSOR_VOUCHER_FIXED_LEN + xcr_contracts::wire::MAX_ACCOUNT_SIG_BYTES;

/// Signed off-chain fee sponsorship voucher (`IFR-06`) authorizing a `sponsor` account to pay the
/// onboarding fee (up to `max_fee_bits`, before `expires_unix`) for `beneficiary`'s
/// `SponsoredRegisterAccount` or `SponsoredRegisterOrTransferHandle` operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SponsoredFeeVoucherWire {
    pub sponsor: Address,
    pub sponsor_pubkey: PublicKey,
    pub beneficiary: Address,
    pub max_fee_bits: u128,
    pub expires_unix: u64,
    pub nonce: [u8; 16],
    pub signature_bytes: Vec<u8>,
}

impl SponsoredFeeVoucherWire {
    /// Canonical chain-bound signing digest (`XCR.WALLET.SPONSORED_FEE_VOUCHER.V2`).
    #[must_use]
    pub fn signing_digest(&self, chain: &ChainDomain) -> Hash32 {
        chain_domain_hash(
            SPONSOR_VOUCHER_DOMAIN,
            chain,
            &[
                self.sponsor.as_bytes(),
                &[self.sponsor_pubkey.scheme as u8],
                self.sponsor_pubkey.merkle_root.as_bytes(),
                self.beneficiary.as_bytes(),
                &self.max_fee_bits.to_le_bytes(),
                &self.expires_unix.to_le_bytes(),
                &self.nonce,
            ],
        )
    }

    /// Creates and signs a [`SponsoredFeeVoucherWire`] using `sponsor_kp`.
    pub fn sign(
        chain: &ChainDomain,
        sponsor_kp: &mut xcr_crypto::Keypair,
        beneficiary: Address,
        max_fee_bits: u128,
        expires_unix: u64,
        nonce: [u8; 16],
    ) -> Result<Self, &'static str> {
        Self::sign_for_sponsor(
            chain,
            sponsor_kp.address(),
            sponsor_kp,
            beneficiary,
            max_fee_bits,
            expires_unix,
            nonce,
        )
    }

    /// Creates and signs a [`SponsoredFeeVoucherWire`] for an explicit `sponsor` address
    /// (supporting sponsors whose active signing key has been rotated on-chain).
    pub fn sign_for_sponsor(
        chain: &ChainDomain,
        sponsor: Address,
        sponsor_kp: &mut xcr_crypto::Keypair,
        beneficiary: Address,
        max_fee_bits: u128,
        expires_unix: u64,
        nonce: [u8; 16],
    ) -> Result<Self, &'static str> {
        if max_fee_bits == 0 {
            return Err("sponsor voucher max_fee_bits must be positive");
        }
        let mut voucher = Self {
            sponsor,
            sponsor_pubkey: sponsor_kp.public_key(),
            beneficiary,
            max_fee_bits,
            expires_unix,
            nonce,
            signature_bytes: Vec::new(),
        };
        let digest = voucher.signing_digest(chain);
        voucher.signature_bytes =
            xcr_contracts::keys::sign_self_contained(sponsor_kp, digest.as_bytes());
        if voucher.signature_bytes.is_empty()
            || voucher.signature_bytes.len() > xcr_contracts::wire::MAX_ACCOUNT_SIG_BYTES
        {
            return Err("sponsor voucher signature length out of bounds");
        }
        Ok(voucher)
    }

    /// Verifies `signature_bytes` against `sponsor_pubkey` over [`Self::signing_digest`].
    #[must_use]
    pub fn verify_signature(&self, chain: &ChainDomain) -> bool {
        if self.signature_bytes.is_empty()
            || self.signature_bytes.len() > xcr_contracts::wire::MAX_ACCOUNT_SIG_BYTES
        {
            return false;
        }
        let digest = self.signing_digest(chain);
        Signature::from_bytes(&self.signature_bytes)
            .is_some_and(|sig| self.sponsor_pubkey.verify(digest.as_bytes(), &sig))
    }

    /// Verifies voucher bounds (`max_fee_bits > 0`, `now_unix <= expires_unix`) and signature
    /// without pinning `sponsor_pubkey.to_address() == sponsor` — callers with ledger state MUST
    /// additionally check `may_act(state, &voucher.sponsor, &voucher.sponsor_pubkey)`.
    #[must_use]
    pub fn verify_for_state_lookup(&self, chain: &ChainDomain, now_unix: u64) -> bool {
        self.max_fee_bits > 0 && now_unix <= self.expires_unix && self.verify_signature(chain)
    }

    /// Statelessly verifies voucher bounds, `sponsor_pubkey.to_address() == sponsor`, and signature.
    #[must_use]
    pub fn verify(&self, chain: &ChainDomain, now_unix: u64) -> bool {
        self.sponsor_pubkey.to_address() == self.sponsor
            && self.verify_for_state_lookup(chain, now_unix)
    }

    /// Fallible, non-panicking binary encoder.
    pub fn try_encode(&self) -> Result<Vec<u8>, &'static str> {
        if self.signature_bytes.is_empty()
            || self.signature_bytes.len() > xcr_contracts::wire::MAX_ACCOUNT_SIG_BYTES
        {
            return Err("sponsor voucher signature length out of bounds");
        }
        let sig_len = u32::try_from(self.signature_bytes.len())
            .map_err(|_| "sponsor voucher signature length exceeds u32")?;
        let mut out = Vec::with_capacity(SPONSOR_VOUCHER_FIXED_LEN + self.signature_bytes.len());
        out.extend_from_slice(self.sponsor.as_bytes());
        out.push(self.sponsor_pubkey.scheme as u8);
        out.extend_from_slice(self.sponsor_pubkey.merkle_root.as_bytes());
        out.extend_from_slice(self.beneficiary.as_bytes());
        out.extend_from_slice(&self.max_fee_bits.to_le_bytes());
        out.extend_from_slice(&self.expires_unix.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&sig_len.to_le_bytes());
        out.extend_from_slice(&self.signature_bytes);
        Ok(out)
    }

    /// Encodes this voucher into canonical wire bytes (returning an empty `Vec` if invalid).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.try_encode().unwrap_or_default()
    }

    /// Decodes a canonical [`SponsoredFeeVoucherWire`], failing closed on truncated, oversized,
    /// or trailing bytes.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < SPONSOR_VOUCHER_FIXED_LEN || bytes.len() > MAX_SPONSOR_VOUCHER_BYTES {
            return None;
        }
        let sponsor = Address::from_bytes(bytes[0..32].try_into().ok()?);
        let scheme = SignatureScheme::from_u8(bytes[32])?;
        let merkle_root = Hash32::from_bytes(bytes[33..65].try_into().ok()?);
        let sponsor_pubkey = PublicKey {
            scheme,
            merkle_root,
        };
        let beneficiary = Address::from_bytes(bytes[65..97].try_into().ok()?);
        let max_fee_bits = u128::from_le_bytes(bytes[97..113].try_into().ok()?);
        let expires_unix = u64::from_le_bytes(bytes[113..121].try_into().ok()?);
        let nonce: [u8; 16] = bytes[121..137].try_into().ok()?;
        let sig_len = u32::from_le_bytes(bytes[137..141].try_into().ok()?) as usize;
        if sig_len == 0
            || sig_len > xcr_contracts::wire::MAX_ACCOUNT_SIG_BYTES
            || SPONSOR_VOUCHER_FIXED_LEN.checked_add(sig_len)? != bytes.len()
        {
            return None;
        }
        Some(Self {
            sponsor,
            sponsor_pubkey,
            beneficiary,
            max_fee_bits,
            expires_unix,
            nonce,
            signature_bytes: bytes[SPONSOR_VOUCHER_FIXED_LEN..].to_vec(),
        })
    }

    /// Encodes as an `xcrsponsor1:<base64url>` shareable URI.
    #[must_use]
    pub fn to_uri(&self) -> String {
        format!("{SPONSOR_VOUCHER_PREFIX}{}", b64url_encode(&self.encode()))
    }

    /// Parses an `xcrsponsor1:<base64url>` URI into a [`SponsoredFeeVoucherWire`].
    #[must_use]
    pub fn from_uri(uri: &str) -> Option<Self> {
        let body = uri.trim().strip_prefix(SPONSOR_VOUCHER_PREFIX)?;
        let max_b64_len = MAX_SPONSOR_VOUCHER_BYTES.div_ceil(3) * 4;
        if body.is_empty() || body.len() > max_b64_len {
            return None;
        }
        let raw = b64url_decode(body)?;
        Self::decode(&raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use xcr_crypto::{Keypair, SignatureScheme, StealthKeypair};

    #[test]
    fn cold_unsigned_v1_v2_and_signed_v2_roundtrip() {
        let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let chain = ChainDomain::new("xcr-testnet-beta-2027", Hash32::ZERO);
        let u1 = UnsignedColdTransfer {
            from: kp.address(),
            to_stealth: Address::from_bytes([0x22; 32]),
            stealth_view_tag: 7,
            amount: Amount::from_credits(10).unwrap(),
            fee: Amount::from_bits(1_000),
            nonce: 3,
            value_commitment: [0x33; 32],
        };
        let uri1 = u1.to_uri();
        assert!(uri1.starts_with(UnsignedColdTransfer::PREFIX));
        assert_eq!(UnsignedColdTransfer::from_uri(&uri1), Some(u1.clone()));

        let recipient = StealthKeypair::from_seed(&[0x44; 32]).meta_address();
        let req2 = ColdTransferRequest {
            transfer: u1.clone(),
            recipient,
            entropy: [0x55; 32],
            memo: cold_memo("  coffee  "),
        };
        let uri2 = req2.to_uri();
        assert!(uri2.starts_with(ColdTransferRequest::PREFIX));
        assert_eq!(ColdTransferRequest::from_uri(&uri2), Ok(req2.clone()));
        assert!(!req2.to_qr_parts().is_empty());

        let tx_id = u1.signing_digest(&chain);
        let sig = kp.sign_publishing_key_bundle(tx_id.as_bytes()).unwrap();
        let reply = SignedColdTransfer::new(tx_id, sig).unwrap();
        let reply_uri = reply.to_uri();
        assert!(reply_uri.starts_with(SignedColdTransfer::PREFIX));
        assert_eq!(SignedColdTransfer::from_uri(&reply_uri), Ok(reply.clone()));
        assert_eq!(
            SignedColdTransfer::from_uri("xcrsigned1_abc"),
            Err(ColdSignError::RetiredReplyFormat)
        );

        let mut collector = ColdReplyCollector::new(chain, u1, kp.public_key()).unwrap();
        let parts = reply.to_qr_parts();
        let mut final_tx = None;
        for part in parts.iter().rev() {
            if let ColdReplyProgress::Complete(tx) = collector.add(part).unwrap() {
                final_tx = Some(tx);
            }
        }
        assert!(final_tx.is_some());
    }

    #[test]
    fn cold_claim_and_view_key_wire_roundtrip() {
        let vk = StealthViewKey::from_seed(&[0x77; 32]);
        let vk_uri = view_key_to_uri(&vk);
        assert!(vk_uri.starts_with(VIEW_KEY_PREFIX));
        assert_eq!(
            view_key_from_uri(&vk_uri).unwrap().to_bytes(),
            vk.to_bytes()
        );

        let req = ColdClaimRequest::new(
            Address::from_bytes([0xaa; 32]),
            vec![ColdClaim {
                one_time_address: Address::from_bytes([0xbb; 32]),
                stealth_tweak: [0xcc; 32],
                amount: Amount::from_credits(5).unwrap(),
            }],
        )
        .unwrap();
        let req_uri = req.to_uri();
        assert!(req_uri.starts_with(ColdClaimRequest::PREFIX));
        assert_eq!(ColdClaimRequest::from_uri(&req_uri), Ok(req.clone()));

        let sigs =
            SignedColdClaims::new(req.id(), vec![vec![0x11; STEALTH_UNLINKABLE_CLAIM_BYTES]])
                .unwrap();
        let sigs_uri = sigs.to_uri();
        assert!(sigs_uri.starts_with(SignedColdClaims::PREFIX));
        assert_eq!(SignedColdClaims::from_uri(&sigs_uri), Ok(sigs));
    }

    #[test]
    fn reserves_report_and_entry_wire_roundtrip_and_rejection() {
        let report = ReservesReportWire {
            label: "Acme Exchange".to_owned(),
            as_of_unix: 1_750_000_000,
            entry_count: 16,
            assets: vec![AssetClaimWire {
                address: Address::from_bytes([0x12; 32]),
                balance: Amount::from_credits(1_000).unwrap(),
                ownership_proof: "xcrown1_deadbeef".to_owned(),
            }],
            surplus_proof: vec![0x99; 64],
        };
        let text = report.to_text();
        assert!(text.starts_with(RESERVES_REPORT_PREFIX));
        assert_eq!(ReservesReportWire::from_text(&text), Ok(report.clone()));
        assert!(ReservesReportWire::from_text("xcrreserves1_00").is_err());

        let challenge = reserves_report_challenge(
            &report.label,
            report.as_of_unix,
            &[0xaa; 32],
            report.entry_count,
            report.asset_total().unwrap(),
        );
        assert!(challenge.starts_with("Credits proof of reserves\nreport: Acme Exchange\n"));

        let mut sib_hash = [0u8; 32];
        sib_hash[0..8].copy_from_slice(&42u64.to_le_bytes());
        let entry = ReservesEntryWire {
            label: "Acme Exchange".to_owned(),
            as_of_unix: 1_750_000_000,
            index: 3,
            customer_id: "alice@example.com".to_owned(),
            salt: [0x55; 16],
            balance: Amount::from_bits(50_000),
            siblings: vec![ReservesSiblingWire {
                hash_bytes: sib_hash,
                sum_bits: 100_000,
            }],
        };
        let code = entry.to_code();
        assert!(code.starts_with(RESERVES_ENTRY_PREFIX));
        let decoded = ReservesEntryWire::from_code(&code).unwrap();
        assert_eq!(decoded, entry);
        assert_eq!(decoded.tag(), entry.tag());

        // Non-canonical Goldilocks limb rejected
        let mut bad_entry = entry;
        bad_entry.siblings[0].hash_bytes[0..8].copy_from_slice(&GOLDILOCKS_MODULUS.to_le_bytes());
        let bad_code = bad_entry.to_code();
        assert!(ReservesEntryWire::from_code(&bad_code).is_err());
    }

    #[test]
    fn reserves_wire_hardening_utf8_boundaries_label_cap_and_fallible_encoders() {
        // 1. `push_str8` clamps strictly on valid UTF-8 char boundaries for >255-byte multi-byte strings.
        for s in [
            "é".repeat(130),                        // 260 bytes (2-byte UTF-8 splits at 255)
            "🚀".repeat(70),                        // 280 bytes (4-byte UTF-8 splits at 255)
            alloc::format!("a{}", "🚀".repeat(65)), // 261 bytes (4-byte UTF-8 straddles 255)
            alloc::format!("ab{}", "€".repeat(90)), // 272 bytes (3-byte UTF-8 straddles 255)
        ] {
            let mut buf = Vec::new();
            push_str8(&mut buf, &s);
            let n = usize::from(buf[0]);
            assert!(n <= 255 && n + 1 == buf.len());
            let decoded = core::str::from_utf8(&buf[1..]).expect("push_str8 must emit valid UTF-8");
            assert!(s.starts_with(decoded));
        }

        // 2. `ReservesReportWire`: 64-byte label accepted; 65-byte label rejected by both
        //    `from_bytes` and `try_to_bytes`; all documented bounds enforced by `try_to_bytes`.
        let asset = AssetClaimWire {
            address: Address::from_bytes([0x12; 32]),
            balance: Amount::from_credits(10).unwrap(),
            ownership_proof: "xcrown1_abcd".to_owned(),
        };
        let valid_report = ReservesReportWire {
            label: "a".repeat(MAX_RESERVES_LABEL_BYTES),
            as_of_unix: 1_800_000_000,
            entry_count: 10,
            assets: vec![asset.clone()],
            surplus_proof: vec![0x77; 32],
        };
        let checked_bytes = valid_report.try_to_bytes().expect("64B label encodes");
        assert_eq!(checked_bytes, valid_report.to_bytes());
        assert_eq!(
            ReservesReportWire::from_bytes(&checked_bytes),
            Ok(valid_report.clone())
        );
        assert_eq!(valid_report.try_to_text(), Ok(valid_report.to_text()));

        let mut over_label_report = valid_report.clone();
        over_label_report.label = "a".repeat(MAX_RESERVES_LABEL_BYTES + 1);
        assert_eq!(
            over_label_report.try_to_bytes(),
            Err(WireError::LengthOverflow {
                len: MAX_RESERVES_LABEL_BYTES + 1,
                max: MAX_RESERVES_LABEL_BYTES,
            })
        );
        // Raw wire encoding of a 65-byte label MUST be rejected on decode.
        let raw_over_label = over_label_report.to_bytes();
        assert!(ReservesReportWire::from_bytes(&raw_over_label).is_err());

        // Multi-byte UTF-8 > 255B label never panics in legacy `to_bytes` and fails cleanly in `try_to_bytes` & `from_bytes`.
        let mut utf8_over_report = valid_report.clone();
        utf8_over_report.label = "🚀".repeat(70);
        assert!(utf8_over_report.try_to_bytes().is_err());
        let raw_utf8_over = utf8_over_report.to_bytes();
        assert!(ReservesReportWire::from_bytes(&raw_utf8_over).is_err());

        // `assets.len() == 0` and `assets.len() > 64` rejected by `try_to_bytes`.
        let mut empty_assets = valid_report.clone();
        empty_assets.assets.clear();
        assert_eq!(
            empty_assets.try_to_bytes(),
            Err(WireError::LengthUnderflow { len: 0, min: 1 })
        );
        let mut too_many_assets = valid_report.clone();
        too_many_assets.assets = vec![asset; MAX_RESERVES_ADDRESSES + 1];
        assert_eq!(
            too_many_assets.try_to_bytes(),
            Err(WireError::LengthOverflow {
                len: MAX_RESERVES_ADDRESSES + 1,
                max: MAX_RESERVES_ADDRESSES,
            })
        );

        // `ownership_proof > 128 KiB`, empty `surplus_proof`, `entry_count == 0` rejected.
        let mut huge_proof = valid_report.clone();
        huge_proof.assets[0].ownership_proof = "x".repeat(MAX_OWNERSHIP_PROOF_CHARS + 1);
        assert!(huge_proof.try_to_bytes().is_err());

        let mut empty_surplus = valid_report.clone();
        empty_surplus.surplus_proof.clear();
        assert!(empty_surplus.try_to_bytes().is_err());

        let mut zero_entries = valid_report;
        zero_entries.entry_count = 0;
        assert!(zero_entries.try_to_bytes().is_err());

        // 3. `ReservesEntryWire`: 64-byte label accepted; 65-byte label rejected by `from_code`
        //    and `try_to_code`; `customer_id in 1..=128` and `siblings in 1..=40` enforced.
        let mut sib_hash = [0u8; 32];
        sib_hash[0..8].copy_from_slice(&7u64.to_le_bytes());
        let sib = ReservesSiblingWire {
            hash_bytes: sib_hash,
            sum_bits: 1_000,
        };
        let valid_entry = ReservesEntryWire {
            label: "b".repeat(MAX_RESERVES_LABEL_BYTES),
            as_of_unix: 1_800_000_000,
            index: 1,
            customer_id: "c".repeat(MAX_CUSTOMER_ID_BYTES),
            salt: [0x22; 16],
            balance: Amount::from_bits(500),
            siblings: vec![sib],
        };
        let checked_code = valid_entry.try_to_code().expect("valid entry try_to_code");
        assert_eq!(checked_code, valid_entry.to_code());
        assert_eq!(
            ReservesEntryWire::from_code(&checked_code),
            Ok(valid_entry.clone())
        );

        let mut over_label_entry = valid_entry.clone();
        over_label_entry.label = "b".repeat(MAX_RESERVES_LABEL_BYTES + 1);
        assert!(over_label_entry.try_to_code().is_err());
        assert!(ReservesEntryWire::from_code(&over_label_entry.to_code()).is_err());

        let mut empty_cid = valid_entry.clone();
        empty_cid.customer_id.clear();
        assert!(empty_cid.try_to_code().is_err());

        let mut over_cid = valid_entry.clone();
        over_cid.customer_id = "c".repeat(MAX_CUSTOMER_ID_BYTES + 1);
        assert!(over_cid.try_to_code().is_err());

        let mut empty_sibs = valid_entry.clone();
        empty_sibs.siblings.clear();
        assert!(empty_sibs.try_to_code().is_err());

        let mut too_many_sibs = valid_entry.clone();
        too_many_sibs.siblings = vec![sib; MAX_RESERVES_TREE_DEPTH + 1];
        assert!(too_many_sibs.try_to_code().is_err());

        let mut bad_goldilocks = valid_entry;
        bad_goldilocks.siblings[0].hash_bytes[0..8]
            .copy_from_slice(&GOLDILOCKS_MODULUS.to_le_bytes());
        assert!(bad_goldilocks.try_to_code().is_err());
    }

    #[test]
    fn sponsored_fee_voucher_wire_roundtrips_verifies_and_rejects_tampering() {
        let chain = ChainDomain::new("xcr-mainnet-2027", Hash32([1; 32]));
        let other_chain = ChainDomain::new("xcr-testnet-beta-2027", Hash32([2; 32]));
        let mut sponsor_kp =
            xcr_crypto::Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x41; 32]);
        let beneficiary = Address::from_bytes([0x99; 32]);
        let now_unix = 1_800_000_000u64;

        let voucher = SponsoredFeeVoucherWire::sign(
            &chain,
            &mut sponsor_kp,
            beneficiary,
            5_000_000,
            now_unix + 3_600,
            [0x7A; 16],
        )
        .expect("sign voucher");
        assert!(voucher.verify(&chain, now_unix));
        assert!(!voucher.verify(&other_chain, now_unix));
        assert!(!voucher.verify(&chain, now_unix + 3_601));

        let wire = voucher.try_encode().expect("encode voucher");
        assert_eq!(
            SponsoredFeeVoucherWire::decode(&wire),
            Some(voucher.clone())
        );
        let uri = voucher.to_uri();
        assert!(uri.starts_with(SPONSOR_VOUCHER_PREFIX));
        assert_eq!(
            SponsoredFeeVoucherWire::from_uri(&uri),
            Some(voucher.clone())
        );

        // Tampering with beneficiary, max_fee_bits, or signature bytes fails verification.
        let mut bad_beneficiary = voucher.clone();
        bad_beneficiary.beneficiary = Address::from_bytes([0x88; 32]);
        assert!(!bad_beneficiary.verify(&chain, now_unix));

        let mut bad_cap = voucher.clone();
        bad_cap.max_fee_bits += 1;
        assert!(!bad_cap.verify(&chain, now_unix));

        let mut bad_sig = voucher;
        let last = bad_sig.signature_bytes.len() - 1;
        bad_sig.signature_bytes[last] ^= 0x01;
        assert!(!bad_sig.verify(&chain, now_unix));
    }

    #[test]
    fn cold_transfer_request_redacts_debug_and_zeroizes_on_drop() {
        let recipient = xcr_crypto::StealthKeypair::from_seed(&[0x33; 32]).meta_address();
        let req = ColdTransferRequest {
            transfer: UnsignedColdTransfer {
                from: Address::from_bytes([0x11; 32]),
                to_stealth: Address::from_bytes([0x22; 32]),
                stealth_view_tag: 0x42,
                amount: Amount::from_credits(5).unwrap(),
                fee: Amount::from_bits(1_000),
                nonce: 7,
                value_commitment: [0x55; 32],
            },
            recipient,
            entropy: [0xAB; 32],
            memo: "top-secret-payroll-memo-999".to_owned(),
        };
        let dbg = format!("{req:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("top-secret-payroll-memo-999"));
        assert!(!dbg.contains("171, 171, 171"));
        // Drop executes zeroize path cleanly without panicking.
        drop(req);
    }
}
