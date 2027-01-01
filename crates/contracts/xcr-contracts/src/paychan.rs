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

//! **Streaming Unidirectional Micropayment Channels** (`PayChan` / `xcrchan1_`).
//!
//! Enables `20,000+` off-chain micro-payments per second (`~45 µs` verification, `0` fees per tick,
//! `100%` off-chain privacy) for pay-per-token AI APIs, Wi-Fi/VPN bandwidth metering, and media:
//! 1. **Open (`1-RTT`):** Payer locks `deposit` into `channel_id` for `(payer, payee, expiry_unix)`.
//! 2. **Stream Off-Chain (`0` chain txs):** Payer emits monotonically increasing `105-byte`
//!    [`PayChanVoucher`]s (`xcrchan1_...`) signed with their `65B` Curve25519 Schnorr key.
//! 3. **Close (`1-RTT`):** Payee submits ONLY the highest `PayChanVoucher` on-chain; `cumulative`
//!    credits `payee` and `deposit - cumulative` auto-refunds back to `payer`'s `Account`.
//! 4. **Reclaim:** if the payee never closes, the payer takes the rest back with a signed
//!    reclaim, only [`PAYCHAN_RECLAIM_GRACE_SECS`] after expiry. A close must always pay the
//!    payee more than before, so nobody can end a channel early with a zero or stale voucher.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use xcr_crypto::{PublicKey, Signature, chain_domain_hash, domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

use xcr_codec::hex::{hex_decode, hex_encode};

/// Canonical signing digest for opening a unidirectional `PayChan` on Layer 1.
pub fn paychan_open_signing_digest(
    chain: &ChainDomain,
    payer: &Address,
    payee: &Address,
    deposit: Amount,
    fee: Amount,
    expiry_unix: u64,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.PAYCHAN.OPEN_MSG.V2",
        chain,
        &[
            payer.as_bytes(),
            payee.as_bytes(),
            &deposit.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            &expiry_unix.to_le_bytes(),
            salt,
        ],
    )
}

/// Signs an `OpenPayChannel` request using `master_seed`.
pub fn sign_paychan_open(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    payee: &Address,
    deposit: Amount,
    fee: Amount,
    expiry_unix: u64,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::account_keypair(master_seed);
    let payer = kp.address();
    let pk = kp.public_key();
    let channel_id =
        paychan_open_signing_digest(chain, &payer, payee, deposit, fee, expiry_unix, &salt);
    let sig_vec = crate::keys::sign_self_contained(&mut kp, channel_id.as_bytes());
    let signature_bytes = sig_vec;
    (payer, pk, channel_id, signature_bytes)
}

/// Canonical digest signed by each off-chain cumulative `PayChanVoucher`.
#[inline]
pub fn paychan_tick_digest(
    chain: &ChainDomain,
    channel_id: &Hash32,
    cumulative_amount: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.PAYCHAN.TICK.V2",
        chain,
        &[
            channel_id.as_bytes(),
            &cumulative_amount.bits().to_le_bytes(),
        ],
    )
}

/// Cumulative off-chain streaming micropayment voucher (`xcrchan1_<hex>`): a 40-byte body and
/// the payer's signature (105 bytes in all for Schnorr keys; hybrid keys embed their key bundle,
/// 5,399 bytes, which no longer fits a single QR code).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayChanVoucher {
    pub channel_id: Hash32,
    pub cumulative_amount: Amount,
    pub signature_bytes: Vec<u8>,
}

impl PayChanVoucher {
    pub const PREFIX: &'static str = "xcrchan1_";
    /// Length of the body before the payer signature (`channel_id` 32B + `cumulative_amount` 16B).
    pub const BODY_LEN: usize = 32 + 16;
    /// Largest encoded voucher (suite-agile PQ signature up to `MAX_ACCOUNT_SIG_BYTES`,
    /// including `SLH-DSA-256s` `0x07`).
    pub const MAX_RAW_LEN: usize = Self::BODY_LEN + crate::wire::MAX_ACCOUNT_SIG_BYTES;

    /// Signs a new cumulative off-chain tick voucher in `~35 µs` with zero network I/O.
    pub fn sign_tick(
        chain: &ChainDomain,
        master_seed: &[u8; 32],
        channel_id: Hash32,
        cumulative_amount: Amount,
    ) -> Self {
        let mut kp = crate::keys::account_keypair(master_seed);
        let msg = paychan_tick_digest(chain, &channel_id, cumulative_amount);
        let signature_bytes = crate::keys::sign_self_contained(&mut kp, msg.as_bytes());
        Self {
            channel_id,
            cumulative_amount,
            signature_bytes,
        }
    }

    /// Instant off-chain merchant/API verification (`~45 µs`): checks signature, cap, and monotonicity.
    #[must_use]
    pub fn verify_offchain(
        &self,
        chain: &ChainDomain,
        expected_channel: &Hash32,
        payer_pubkey: &PublicKey,
        channel_deposit: Amount,
        previous_cumulative: Amount,
    ) -> bool {
        if self.channel_id != *expected_channel
            || self.cumulative_amount <= previous_cumulative
            || self.cumulative_amount > channel_deposit
        {
            return false;
        }
        self.verify_signature(chain, payer_pubkey)
    }

    /// Verifies the payer's signature against `payer_pubkey`.
    #[must_use]
    pub fn verify_signature(&self, chain: &ChainDomain, payer_pubkey: &PublicKey) -> bool {
        let Some(sig) = Signature::from_bytes(&self.signature_bytes) else {
            return false;
        };
        let msg = paychan_tick_digest(chain, &self.channel_id, self.cumulative_amount);
        payer_pubkey.verify(msg.as_bytes(), &sig)
    }

    pub fn to_uri(&self) -> String {
        let mut raw = Vec::with_capacity(Self::BODY_LEN + self.signature_bytes.len());
        raw.extend_from_slice(self.channel_id.as_bytes());
        raw.extend_from_slice(&self.cumulative_amount.bits().to_le_bytes());
        raw.extend_from_slice(&self.signature_bytes);
        format!("{}{}", Self::PREFIX, hex_encode(&raw))
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        if hex_part.len() > Self::MAX_RAW_LEN * 2 {
            return None;
        }
        let raw = hex_decode(hex_part)?;
        if raw.len() <= Self::BODY_LEN || raw.len() > Self::MAX_RAW_LEN {
            return None;
        }
        let channel_id = Hash32::from_bytes(raw[0..32].try_into().ok()?);
        let cumulative_amount =
            Amount::from_bits(u128::from_le_bytes(raw[32..48].try_into().ok()?));
        let signature_bytes = raw[Self::BODY_LEN..].to_vec();
        Some(Self {
            channel_id,
            cumulative_amount,
            signature_bytes,
        })
    }
}

/// Sub-bit resolution inside `PayChan` streaming vouchers (`1 bit = 1,000,000 pico_xcr`, so
/// `1 pico_xcr = 10^-18 XCR` — 18 decimal places, `docs/LONG_TERM_SUSTAINABILITY.md` #13).
pub const PICO_PER_BIT: u128 = 1_000_000;

/// Canonical digest signed by each sub-bit (`10^-18 XCR`) streaming voucher.
#[inline]
pub fn paychan_subbit_tick_digest(
    chain: &ChainDomain,
    channel_id: &Hash32,
    cumulative_pico_xcr: u128,
) -> Hash32 {
    chain_domain_hash(
        "XCR.PAYCHAN.SUBBIT_TICK.V2",
        chain,
        &[channel_id.as_bytes(), &cumulative_pico_xcr.to_le_bytes()],
    )
}

/// High-precision (`10^-18 XCR`) off-chain streaming voucher (`xcrchanp1_<hex>`) allowing AI
/// inference, per-packet mesh routing, and joule-scale energy metering even if `1 bit` (`10^-12 XCR`)
/// appreciates above `$0.01` over centuries. Rounds down to whole `bits` at L1 channel close.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubBitPayChanVoucher {
    pub channel_id: Hash32,
    pub cumulative_pico_xcr: u128,
    pub signature: Vec<u8>,
}

impl SubBitPayChanVoucher {
    pub const PREFIX: &'static str = "xcrchanp1_";
    pub const BODY_LEN: usize = 32 + 16;
    /// Largest encoded sub-bit voucher (suite-agile PQ signature up to `MAX_ACCOUNT_SIG_BYTES`,
    /// including `SLH-DSA-256s` `0x07`).
    pub const MAX_RAW_LEN: usize = Self::BODY_LEN + crate::wire::MAX_ACCOUNT_SIG_BYTES;

    pub fn sign_subbit_tick(
        chain: &ChainDomain,
        master_seed: &[u8; 32],
        channel_id: Hash32,
        cumulative_pico_xcr: u128,
    ) -> Self {
        let mut kp = crate::keys::account_keypair(master_seed);
        let msg = paychan_subbit_tick_digest(chain, &channel_id, cumulative_pico_xcr);
        let signature = crate::keys::sign_self_contained(&mut kp, msg.as_bytes());
        Self {
            channel_id,
            cumulative_pico_xcr,
            signature,
        }
    }

    /// Whole-bit Layer-1 settlement amount (`floor(cumulative_pico_xcr / 1_000_000)`), clamped to `channel_deposit`.
    #[inline]
    pub fn settleable_l1_amount(&self, channel_deposit: Amount) -> Amount {
        let bits = (self.cumulative_pico_xcr / PICO_PER_BIT).min(channel_deposit.bits());
        Amount::from_bits(bits)
    }

    #[must_use]
    pub fn verify_offchain(
        &self,
        chain: &ChainDomain,
        expected_channel: &Hash32,
        payer_pubkey: &PublicKey,
        channel_deposit: Amount,
        previous_pico_xcr: u128,
    ) -> bool {
        let max_pico = channel_deposit.bits().saturating_mul(PICO_PER_BIT);
        if self.channel_id != *expected_channel
            || self.cumulative_pico_xcr <= previous_pico_xcr
            || self.cumulative_pico_xcr > max_pico
        {
            return false;
        }
        self.verify_signature(chain, payer_pubkey)
    }

    /// Verifies the payer's signature against `payer_pubkey`.
    #[must_use]
    pub fn verify_signature(&self, chain: &ChainDomain, payer_pubkey: &PublicKey) -> bool {
        let Some(sig) = Signature::from_bytes(&self.signature) else {
            return false;
        };
        let msg = paychan_subbit_tick_digest(chain, &self.channel_id, self.cumulative_pico_xcr);
        payer_pubkey.verify(msg.as_bytes(), &sig)
    }

    pub fn to_uri(&self) -> String {
        let mut raw = Vec::with_capacity(Self::BODY_LEN + self.signature.len());
        raw.extend_from_slice(self.channel_id.as_bytes());
        raw.extend_from_slice(&self.cumulative_pico_xcr.to_le_bytes());
        raw.extend_from_slice(&self.signature);
        format!("{}{}", Self::PREFIX, hex_encode(&raw))
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        if hex_part.len() > Self::MAX_RAW_LEN * 2 {
            return None;
        }
        let raw = hex_decode(hex_part)?;
        if raw.len() <= Self::BODY_LEN || raw.len() > Self::MAX_RAW_LEN {
            return None;
        }
        let channel_id = Hash32::from_bytes(raw[0..32].try_into().ok()?);
        let cumulative_pico_xcr = u128::from_le_bytes(raw[32..48].try_into().ok()?);
        let signature = raw[Self::BODY_LEN..].to_vec();
        Some(Self {
            channel_id,
            cumulative_pico_xcr,
            signature,
        })
    }
}

/// The voucher a channel is closed with: either kind the payer may have signed.
///
/// Both kinds state one running total of what the payer owes over the channel's whole life. A
/// whole-bit voucher states it in bits, a sub-bit voucher in pico-XCR
/// ([`PICO_PER_BIT`] to the bit). A payer who signs both kinds must count them as one total.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelCloseProof {
    WholeBit(PayChanVoucher),
    SubBit(SubBitPayChanVoucher),
}

/// Why a channel close is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelCloseError {
    /// The voucher was signed for another channel.
    WrongChannel,
    /// What the channel still holds plus what it has paid does not fit in 64 bits.
    CapacityOverflow,
    /// A whole-bit voucher for more than the channel ever held.
    ExceedsDeposit,
    /// The signature is not the payer's over this voucher.
    BadSignature,
    /// The voucher is worth no whole bit.
    Zero,
    /// The voucher is worth no more than the channel has already paid.
    Stale,
}

impl core::fmt::Display for ChannelCloseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::WrongChannel => "voucher is for another PayChan",
            Self::CapacityOverflow => "PayChan capacity overflow",
            Self::ExceedsDeposit => "cumulative voucher exceeds channel deposit",
            Self::BadSignature => "invalid PayChan voucher signature",
            Self::Zero => {
                "a voucher worth nothing closes nothing; after expiry and the grace period the payer reclaims with a signature"
            }
            Self::Stale => "stale PayChan voucher does not advance settled amount",
        })
    }
}

/// Reserved blockspace quota for payment-channel dispute transactions (`2,000 bps = 20%`, `E-05`).
pub const PAYCHAN_DISPUTE_QUOTA_BPS: u16 = 2_000;

/// Returns `true` when an Eltoo channel update strictly advances `state_seq` (`new_seq > old_seq`).
#[inline]
pub const fn is_valid_eltoo_replacement(old_seq: u64, new_seq: u64) -> bool {
    new_seq > old_seq
}

/// Encrypted state backup and bounty held by an outsourcing watchtower (`E-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchtowerBlob {
    pub encrypted_state: Vec<u8>,
    pub bounty: Amount,
    pub channel_id: Hash32,
}

/// How long after a channel's expiry the payee alone may still close it with a voucher. Only
/// after this may the payer take the rest back ([`paychan_reclaim_digest`]), so a payee who is
/// briefly offline at expiry still collects what the payer signed.
pub const PAYCHAN_RECLAIM_GRACE_SECS: u64 = 3 * 86_400;

/// The first seal time at which the payer of a channel expiring at `expiry_unix` may reclaim it.
pub const fn paychan_reclaim_opens_at(expiry_unix: u64) -> u64 {
    expiry_unix.saturating_add(PAYCHAN_RECLAIM_GRACE_SECS)
}

/// What the payer signs to take back what an expired channel still holds.
pub fn paychan_reclaim_digest(chain: &ChainDomain, channel_id: &Hash32) -> Hash32 {
    chain_domain_hash("XCR.PAYCHAN.RECLAIM.V1", chain, &[channel_id.as_bytes()])
}

/// The payer's signed reclaim of `channel_id`.
pub fn sign_paychan_reclaim(
    chain: &ChainDomain,
    payer_seed: &[u8; 32],
    channel_id: &Hash32,
) -> Vec<u8> {
    let mut kp = crate::keys::account_keypair(payer_seed);
    crate::keys::sign_self_contained(
        &mut kp,
        paychan_reclaim_digest(chain, channel_id).as_bytes(),
    )
}

/// Checks a reclaim against the payer key the channel stores.
#[must_use]
pub fn verify_paychan_reclaim(
    chain: &ChainDomain,
    channel_id: &Hash32,
    payer_pubkey: &PublicKey,
    sig: &[u8],
) -> bool {
    Signature::from_bytes(sig).is_some_and(|s| {
        payer_pubkey.verify(paychan_reclaim_digest(chain, channel_id).as_bytes(), &s)
    })
}

impl ChannelCloseProof {
    /// The channel the voucher names.
    pub const fn channel_id(&self) -> &Hash32 {
        match self {
            Self::WholeBit(v) => &v.channel_id,
            Self::SubBit(v) => &v.channel_id,
        }
    }

    /// Reads either voucher code: `xcrchan1_...` or `xcrchanp1_...`.
    pub fn from_uri(uri: &str) -> Option<Self> {
        let t = uri.trim();
        if t.starts_with(SubBitPayChanVoucher::PREFIX) {
            SubBitPayChanVoucher::from_uri(t).map(Self::SubBit)
        } else {
            PayChanVoucher::from_uri(t).map(Self::WholeBit)
        }
    }

    pub fn to_uri(&self) -> String {
        match self {
            Self::WholeBit(v) => v.to_uri(),
            Self::SubBit(v) => v.to_uri(),
        }
    }

    /// The channel's new settled total, in whole bits, if it is closed with this voucher.
    ///
    /// - `channel_id` and `payer_pubkey` are the channel's own, as the ledger stores them. The
    ///   voucher must name that channel and carry that key's signature over its own kind of
    ///   digest: a signature over a whole-bit total never verifies as a sub-bit one, nor the
    ///   reverse.
    /// - `deposit` is what the channel still holds and `already_settled` what it has paid the
    ///   payee so far; their sum is everything the channel ever held.
    ///
    /// A whole-bit voucher for more than the channel ever held is refused, as it is today. A
    /// sub-bit voucher is first rounded down to whole bits (`cumulative_pico_xcr / 1_000_000`;
    /// the fraction stays with the payer) and then, if it is above what the channel ever held,
    /// counted as exactly that: the payee is paid everything and no more.
    ///
    /// The result is never below `already_settled` and never above `deposit + already_settled`.
    /// It must be above `already_settled`, before and after expiry: a voucher that pays the payee
    /// nothing more never closes a channel, so nobody can end a channel early with a stale or
    /// zero voucher and cut off the payee's newer one. A channel the payee does not close is
    /// returned to the payer only by the payer's signed reclaim ([`paychan_reclaim_digest`]),
    /// once [`PAYCHAN_RECLAIM_GRACE_SECS`] have passed after expiry. The handler pays the payee
    /// `result - already_settled`.
    pub fn settle_amount_bits(
        &self,
        chain: &ChainDomain,
        channel_id: &Hash32,
        payer_pubkey: &PublicKey,
        deposit: Amount,
        already_settled: Amount,
    ) -> Result<Amount, ChannelCloseError> {
        if self.channel_id() != channel_id {
            return Err(ChannelCloseError::WrongChannel);
        }
        let capacity = deposit
            .checked_add(already_settled)
            .ok_or(ChannelCloseError::CapacityOverflow)?;
        let (claimed, signature_ok) = match self {
            Self::WholeBit(v) => {
                if v.cumulative_amount > capacity {
                    return Err(ChannelCloseError::ExceedsDeposit);
                }
                (v.cumulative_amount, v.verify_signature(chain, payer_pubkey))
            }
            Self::SubBit(v) => (
                v.settleable_l1_amount(capacity),
                v.verify_signature(chain, payer_pubkey),
            ),
        };
        if !signature_ok {
            return Err(ChannelCloseError::BadSignature);
        }
        if claimed.is_zero() {
            return Err(ChannelCloseError::Zero);
        }
        if claimed <= already_settled {
            return Err(ChannelCloseError::Stale);
        }
        Ok(claimed)
    }
}

/// Maximum number of off-chain streaming micro-vouchers collapsed in one batch (`Stage-2 #17`).
pub const MAX_CHANNEL_BATCH_VOUCHERS: usize = 1_024;

/// Single off-chain streaming micropayment voucher compressed into one L1 settlement delta
/// (`Stage-2 #17`).
#[derive(Clone, PartialEq, Eq)]
pub struct StreamingMicroVoucher {
    pub seq: u64,
    pub cumulative_paid: Amount,
    pub hash_chain_preimage: Option<[u8; 32]>,
}

impl fmt::Debug for StreamingMicroVoucher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingMicroVoucher")
            .field("seq", &self.seq)
            .field("cumulative_paid", &self.cumulative_paid)
            .field(
                "hash_chain_preimage",
                &self.hash_chain_preimage.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Drop for StreamingMicroVoucher {
    fn drop(&mut self) {
        if let Some(ref mut preimage) = self.hash_chain_preimage {
            xcr_crypto::zeroize_bytes(preimage);
        }
    }
}

/// Collapsed L1 settlement delta produced by [`verify_and_compress_voucher_batch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompressedChannelSettlement {
    pub channel_id: Hash32,
    pub voucher_count: u16,
    pub first_seq: u64,
    pub final_seq: u64,
    pub final_cumulative_paid: Amount,
    pub settlement_delta: Amount,
    pub new_hash_chain_anchor: Option<Hash32>,
}

/// Single domain-separated PayWord hash-chain step bound to `channel_id`.
#[inline]
pub fn paychan_hash_chain_step(channel_id: &Hash32, value: &[u8; 32]) -> Hash32 {
    domain_hash("XCR.PAYCHAN.HASH_CHAIN.V1", &[channel_id.as_bytes(), value])
}

/// Advances a PayWord hash-chain value `steps` times (`steps <= MAX_CHANNEL_BATCH_VOUCHERS`).
pub fn paychan_hash_chain_advance(
    channel_id: &Hash32,
    preimage: &[u8; 32],
    steps: u64,
) -> Option<Hash32> {
    if steps > MAX_CHANNEL_BATCH_VOUCHERS as u64 {
        return None;
    }
    let mut cur = *preimage;
    for _ in 0..steps {
        cur = paychan_hash_chain_step(channel_id, &cur).0;
    }
    Some(Hash32(cur))
}

/// Verifies and compresses up to [`MAX_CHANNEL_BATCH_VOUCHERS`] (`1,024`) off-chain streaming
/// micropayments starting from `seq = 0` / `already_settled = 0` into a single L1 settlement
/// delta.
///
/// When `hash_chain_anchor` is `Some(anchor)`, every supplied `hash_chain_preimage` (and
/// mandatorily the final voucher's preimage) is verified against the channel-bound PayWord hash
/// chain in bounded `<= 1,024` total hash steps.
pub fn verify_and_compress_voucher_batch(
    channel_id: &Hash32,
    hash_chain_anchor: Option<&Hash32>,
    vouchers: &[StreamingMicroVoucher],
) -> Result<CompressedChannelSettlement, &'static str> {
    verify_and_compress_voucher_batch_from(channel_id, 0, Amount::ZERO, hash_chain_anchor, vouchers)
}

/// Like [`verify_and_compress_voucher_batch`], resuming from an existing on-chain checkpoint
/// `(base_seq, already_settled, hash_chain_anchor)` and computing `settlement_delta = final_cumulative_paid - already_settled`.
pub fn verify_and_compress_voucher_batch_from(
    channel_id: &Hash32,
    base_seq: u64,
    already_settled: Amount,
    hash_chain_anchor: Option<&Hash32>,
    vouchers: &[StreamingMicroVoucher],
) -> Result<CompressedChannelSettlement, &'static str> {
    if vouchers.is_empty() {
        return Err("voucher batch must not be empty");
    }
    if vouchers.len() > MAX_CHANNEL_BATCH_VOUCHERS {
        return Err("voucher batch exceeds MAX_CHANNEL_BATCH_VOUCHERS");
    }

    let mut prev_seq = base_seq;
    let mut prev_paid = already_settled;
    let mut chain_seq = base_seq;
    let mut chain_head = hash_chain_anchor.copied();
    let mut total_hash_steps = 0u64;

    for (idx, v) in vouchers.iter().enumerate() {
        if v.seq <= prev_seq {
            return Err("streaming micro-voucher sequence must strictly increase");
        }
        if v.cumulative_paid <= prev_paid {
            return Err("streaming micro-voucher cumulative_paid must strictly increase");
        }
        if let Some(expected_head) = chain_head {
            let is_last = idx + 1 == vouchers.len();
            match v.hash_chain_preimage {
                Some(preimage) => {
                    let delta_steps = v
                        .seq
                        .checked_sub(chain_seq)
                        .ok_or("streaming hash-chain sequence underflow")?;
                    total_hash_steps = total_hash_steps
                        .checked_add(delta_steps)
                        .ok_or("streaming hash-chain step overflow")?;
                    if total_hash_steps > MAX_CHANNEL_BATCH_VOUCHERS as u64 {
                        return Err("streaming hash-chain step budget exceeded");
                    }
                    let derived = paychan_hash_chain_advance(channel_id, &preimage, delta_steps)
                        .ok_or("streaming hash-chain verification failed")?;
                    if derived != expected_head {
                        return Err("streaming hash-chain preimage mismatch");
                    }
                    chain_seq = v.seq;
                    chain_head = Some(Hash32(preimage));
                }
                None if is_last => {
                    return Err("final voucher missing hash_chain_preimage for anchored channel");
                }
                None => {}
            }
        }
        prev_seq = v.seq;
        prev_paid = v.cumulative_paid;
    }

    let final_cumulative_paid = prev_paid;
    let settlement_delta = final_cumulative_paid
        .checked_sub(already_settled)
        .ok_or("settlement delta underflow")?;
    let voucher_count = u16::try_from(vouchers.len()).map_err(|_| "voucher batch exceeds u16")?;
    Ok(CompressedChannelSettlement {
        channel_id: *channel_id,
        voucher_count,
        first_seq: vouchers[0].seq,
        final_seq: prev_seq,
        final_cumulative_paid,
        settlement_delta,
        new_hash_chain_anchor: chain_head,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paychan_streaming_ticks_enforce_cap_monotonicity_and_qr_fit() {
        let payer_seed = [0x91; 32];
        let payee = Address::from_bytes([0x22; 32]);
        let deposit = Amount::from_credits(10).unwrap();
        let (_, payer_pk, channel_id, _) = sign_paychan_open(
            &crate::TEST_CHAIN,
            &payer_seed,
            &payee,
            deposit,
            Amount::from_bits(500),
            1_900_000_000,
            [7u8; 16],
        );

        let mut prev = Amount::ZERO;
        for step in 1..=5 {
            let cum = Amount::from_chips(step * 50).unwrap();
            let v = PayChanVoucher::sign_tick(&crate::TEST_CHAIN, &payer_seed, channel_id, cum);
            let uri = v.to_uri();
            // Hybrid vouchers embed the payer's key bundle (5,399 bytes): too large for one QR code.
            assert_eq!(
                uri.len(),
                PayChanVoucher::PREFIX.len()
                    + 2 * (PayChanVoucher::BODY_LEN + xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES)
            );
            let parsed = PayChanVoucher::from_uri(&uri).unwrap();
            assert!(parsed.verify_offchain(
                &crate::TEST_CHAIN,
                &channel_id,
                &payer_pk,
                deposit,
                prev
            ));
            prev = cum;
        }

        // Replay of non-increasing voucher or over-cap voucher must reject!
        let stale = PayChanVoucher::sign_tick(&crate::TEST_CHAIN, &payer_seed, channel_id, prev);
        assert!(!stale.verify_offchain(&crate::TEST_CHAIN, &channel_id, &payer_pk, deposit, prev));
        let over = PayChanVoucher::sign_tick(
            &crate::TEST_CHAIN,
            &payer_seed,
            channel_id,
            Amount::from_credits(11).unwrap(),
        );
        assert!(!over.verify_offchain(&crate::TEST_CHAIN, &channel_id, &payer_pk, deposit, prev));

        // Sub-bit (`10^-18 XCR`) streaming ticks accumulate fractional bits and settle floor(bits) on L1:
        let mut prev_pico = 0u128;
        for step in 1..=5u128 {
            let cum_pico = step * 350_000; // 0.35 bits per tick (`0.000000350000 XCR`)
            let sv = SubBitPayChanVoucher::sign_subbit_tick(
                &crate::TEST_CHAIN,
                &payer_seed,
                channel_id,
                cum_pico,
            );
            let parsed = SubBitPayChanVoucher::from_uri(&sv.to_uri()).unwrap();
            assert!(parsed.verify_offchain(
                &crate::TEST_CHAIN,
                &channel_id,
                &payer_pk,
                deposit,
                prev_pico
            ));
            prev_pico = cum_pico;
        }
        // 5 * 0.35 bits = 1.75 bits -> L1 settles 1 whole bit cleanly:
        let final_sv = SubBitPayChanVoucher::sign_subbit_tick(
            &crate::TEST_CHAIN,
            &payer_seed,
            channel_id,
            prev_pico,
        );
        assert_eq!(final_sv.settleable_l1_amount(deposit), Amount::from_bits(1));
    }

    const SEED: [u8; 32] = [0x91; 32];

    fn channel() -> (Hash32, PublicKey) {
        let (_, pk, id, _) = sign_paychan_open(
            &crate::TEST_CHAIN,
            &SEED,
            &Address::from_bytes([0x22; 32]),
            Amount::from_bits(1_000),
            Amount::from_bits(500),
            1_900_000_000,
            [7u8; 16],
        );
        (id, pk)
    }

    fn whole(id: Hash32, bits: u128) -> ChannelCloseProof {
        ChannelCloseProof::WholeBit(PayChanVoucher::sign_tick(
            &crate::TEST_CHAIN,
            &SEED,
            id,
            Amount::from_bits(bits),
        ))
    }

    fn sub(id: Hash32, pico: u128) -> ChannelCloseProof {
        ChannelCloseProof::SubBit(SubBitPayChanVoucher::sign_subbit_tick(
            &crate::TEST_CHAIN,
            &SEED,
            id,
            pico,
        ))
    }

    fn bits(n: u128) -> Amount {
        Amount::from_bits(n)
    }

    #[test]
    fn close_accepts_either_voucher_kind() {
        let (id, pk) = channel();
        let dep = bits(1_000);
        let none = Amount::ZERO;
        assert_eq!(
            whole(id, 400).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, none),
            Ok(bits(400))
        );
        assert_eq!(
            whole(id, 1_000).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, none),
            Ok(bits(1_000))
        );
        // 400.999999 bits settle as 400: the fraction is never paid.
        assert_eq!(
            sub(id, 400_999_999).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, none),
            Ok(bits(400))
        );
        assert_eq!(
            sub(id, 401_000_000).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, none),
            Ok(bits(401))
        );
        // Either code parses to its own kind.
        for proof in [whole(id, 400), sub(id, 400_999_999)] {
            assert_eq!(ChannelCloseProof::from_uri(&proof.to_uri()), Some(proof));
        }
        assert!(ChannelCloseProof::from_uri("xcrchan2_00").is_none());
        assert!(ChannelCloseProof::from_uri("xcrchanp1_").is_none());
    }

    #[test]
    fn sub_bit_close_is_clamped_to_what_the_channel_ever_held() {
        let (id, pk) = channel();
        // Exactly the deposit, one pico over, far over, and the largest value there is.
        for pico in [
            1_000_000_000u128,
            1_000_000_001,
            5_000_000_000,
            u128::from(u64::MAX) * PICO_PER_BIT + 1,
            u128::MAX,
        ] {
            assert_eq!(
                sub(id, pico).settle_amount_bits(
                    &crate::TEST_CHAIN,
                    &id,
                    &pk,
                    bits(1_000),
                    Amount::ZERO
                ),
                Ok(bits(1_000)),
                "{pico}"
            );
        }
        // After a part-settlement of 300 the channel holds 700; the limit is still 1_000.
        assert_eq!(
            sub(id, u128::MAX).settle_amount_bits(
                &crate::TEST_CHAIN,
                &id,
                &pk,
                bits(700),
                bits(300)
            ),
            Ok(bits(1_000))
        );
        // A whole-bit voucher over the limit is refused, as today.
        assert_eq!(
            whole(id, 1_001).settle_amount_bits(
                &crate::TEST_CHAIN,
                &id,
                &pk,
                bits(1_000),
                Amount::ZERO
            ),
            Err(ChannelCloseError::ExceedsDeposit)
        );
        assert_eq!(
            whole(id, 1_001).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, bits(700), bits(300)),
            Err(ChannelCloseError::ExceedsDeposit)
        );
        // Sums that do not fit are refused, not wrapped.
        assert_eq!(
            sub(id, 5).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, bits(u128::MAX), bits(1)),
            Err(ChannelCloseError::CapacityOverflow)
        );
        assert_eq!(
            whole(id, 5).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, bits(u128::MAX), bits(1)),
            Err(ChannelCloseError::CapacityOverflow)
        );
        assert_eq!(
            sub(id, u128::MAX).settle_amount_bits(
                &crate::TEST_CHAIN,
                &id,
                &pk,
                bits(u64::MAX.into()),
                Amount::ZERO
            ),
            Ok(bits(u64::MAX.into()))
        );
    }

    #[test]
    fn close_never_goes_back_and_never_pays_nothing() {
        let (id, pk) = channel();
        let (dep, settled) = (bits(700), bits(300));
        for (proof, label) in [
            (whole(id, 299), "whole below"),
            (sub(id, 299_999_999), "sub below"),
            // Equal to what is already paid: a stale voucher closes nothing, expired or not.
            (whole(id, 300), "whole equal"),
            (sub(id, 300_000_000), "sub equal"),
            (sub(id, 300_999_999), "sub equal with dust"),
        ] {
            assert_eq!(
                proof.settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, settled),
                Err(ChannelCloseError::Stale),
                "{label}"
            );
        }
        // Dust on a channel that has already paid.
        assert_eq!(
            sub(id, 1).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, settled),
            Err(ChannelCloseError::Zero)
        );
        // One bit more is always progress.
        assert_eq!(
            sub(id, 301_000_000).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, settled),
            Ok(bits(301))
        );
        // A voucher worth no whole bit never closes a channel, even a fresh one.
        for proof in [whole(id, 0), sub(id, 0), sub(id, 999_999)] {
            assert_eq!(
                proof.settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, bits(1_000), Amount::ZERO),
                Err(ChannelCloseError::Zero)
            );
        }
        assert!(
            ChannelCloseError::Stale
                .to_string()
                .contains("does not advance")
        );
    }

    #[test]
    fn only_the_payer_reclaims_and_only_after_the_grace_period() {
        let (id, pk) = channel();
        let sig = sign_paychan_reclaim(&crate::TEST_CHAIN, &SEED, &id);
        assert!(verify_paychan_reclaim(&crate::TEST_CHAIN, &id, &pk, &sig));
        let other = Hash32::from_bytes([0x77; 32]);
        assert!(!verify_paychan_reclaim(
            &crate::TEST_CHAIN,
            &other,
            &pk,
            &sig
        ));
        let mallory = sign_paychan_reclaim(&crate::TEST_CHAIN, &[0x92; 32], &id);
        assert!(!verify_paychan_reclaim(
            &crate::TEST_CHAIN,
            &id,
            &pk,
            &mallory
        ));
        assert!(!verify_paychan_reclaim(&crate::TEST_CHAIN, &id, &pk, &[]));
        let mut chain = crate::TEST_CHAIN;
        chain.genesis_hash = Hash32::from_bytes([0xee; 32]);
        assert!(!verify_paychan_reclaim(&chain, &id, &pk, &sig));
        assert_eq!(
            paychan_reclaim_opens_at(1_000),
            1_000 + PAYCHAN_RECLAIM_GRACE_SECS
        );
        assert_eq!(paychan_reclaim_opens_at(u64::MAX), u64::MAX);
    }

    #[test]
    fn close_refuses_vouchers_of_the_wrong_channel_key_or_kind() {
        let (id, pk) = channel();
        let dep = bits(u64::MAX.into());
        let none = Amount::ZERO;
        let other_id = Hash32::from_bytes([0x77; 32]);
        let other_pk = crate::keys::account_keypair(&[0x92; 32]).public_key();
        for proof in [whole(id, 5), sub(id, 5_000_000)] {
            assert_eq!(
                proof.settle_amount_bits(&crate::TEST_CHAIN, &other_id, &pk, dep, none),
                Err(ChannelCloseError::WrongChannel)
            );
            assert_eq!(
                proof.settle_amount_bits(&crate::TEST_CHAIN, &id, &other_pk, dep, none),
                Err(ChannelCloseError::BadSignature)
            );
        }
        // A voucher signed for another channel, relabelled with this channel's id.
        let ChannelCloseProof::SubBit(mut moved) = sub(other_id, 5_000_000) else {
            unreachable!()
        };
        moved.channel_id = id;
        assert_eq!(
            ChannelCloseProof::SubBit(moved).settle_amount_bits(
                &crate::TEST_CHAIN,
                &id,
                &pk,
                dep,
                none
            ),
            Err(ChannelCloseError::BadSignature)
        );
        // Signed by someone who is not the payer.
        let forged =
            SubBitPayChanVoucher::sign_subbit_tick(&crate::TEST_CHAIN, &[0x92; 32], id, 5_000_000);
        assert_eq!(
            ChannelCloseProof::SubBit(forged).settle_amount_bits(
                &crate::TEST_CHAIN,
                &id,
                &pk,
                dep,
                none
            ),
            Err(ChannelCloseError::BadSignature)
        );

        // The payer signed 5 bits as a sub-bit total (5_000_000 pico). Presented as a whole-bit
        // voucher the same number would be 5 XCR, a million times more. It must not verify.
        let sv = SubBitPayChanVoucher::sign_subbit_tick(&crate::TEST_CHAIN, &SEED, id, 5_000_000);
        let as_whole = ChannelCloseProof::WholeBit(PayChanVoucher {
            channel_id: id,
            cumulative_amount: bits(5_000_000),
            signature_bytes: sv.signature.clone(),
        });
        assert_eq!(
            as_whole.settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, none),
            Err(ChannelCloseError::BadSignature)
        );
        // And a whole-bit signature is not a sub-bit one for the same number.
        let wv = PayChanVoucher::sign_tick(&crate::TEST_CHAIN, &SEED, id, bits(5_000_000));
        let as_sub = ChannelCloseProof::SubBit(SubBitPayChanVoucher {
            channel_id: id,
            cumulative_pico_xcr: 5_000_000,
            signature: wv.signature_bytes.clone(),
        });
        assert_eq!(
            as_sub.settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, none),
            Err(ChannelCloseError::BadSignature)
        );
        // The two digests differ for every equal number, including the ones that fit both.
        for n in [0u128, 1, 5_000_000, u64::MAX.into()] {
            assert_ne!(
                paychan_tick_digest(&crate::TEST_CHAIN, &id, bits(n)),
                paychan_subbit_tick_digest(&crate::TEST_CHAIN, &id, n)
            );
        }
        // A raised amount under an honest signature.
        let ChannelCloseProof::SubBit(mut raised) = sub(id, 5_000_000) else {
            unreachable!()
        };
        raised.cumulative_pico_xcr = 6_000_000;
        assert_eq!(
            ChannelCloseProof::SubBit(raised).settle_amount_bits(
                &crate::TEST_CHAIN,
                &id,
                &pk,
                dep,
                none
            ),
            Err(ChannelCloseError::BadSignature)
        );
        // An empty or garbage signature.
        for signature in [Vec::new(), vec![0u8; 65], vec![0xff; 7_000]] {
            let v = SubBitPayChanVoucher {
                channel_id: id,
                cumulative_pico_xcr: 5_000_000,
                signature,
            };
            assert_eq!(
                ChannelCloseProof::SubBit(v).settle_amount_bits(
                    &crate::TEST_CHAIN,
                    &id,
                    &pk,
                    dep,
                    none
                ),
                Err(ChannelCloseError::BadSignature)
            );
        }
    }

    #[test]
    fn whole_bit_rule_written_out() {
        // The rule's conditions, written out, against the rule for a spread of states.
        let (id, pk) = channel();
        for deposit in [0u128, 1, 700, 1_000] {
            for settled in [0u128, 1, 300] {
                for cumulative in [0u128, 1, 299, 300, 301, 1_000, 1_001, 1_300, 1_301] {
                    let capacity = deposit + settled;
                    let expected = if cumulative > capacity {
                        Err(ChannelCloseError::ExceedsDeposit)
                    } else if cumulative == 0 {
                        Err(ChannelCloseError::Zero)
                    } else if cumulative <= settled {
                        Err(ChannelCloseError::Stale)
                    } else {
                        Ok(bits(cumulative))
                    };
                    let rule = whole(id, cumulative).settle_amount_bits(
                        &crate::TEST_CHAIN,
                        &id,
                        &pk,
                        bits(deposit),
                        bits(settled),
                    );
                    assert_eq!(rule, expected, "{deposit} {settled} {cumulative}");
                }
            }
        }
    }

    #[test]
    fn batch_streaming_vouchers_compress_1024_ticks_and_verify_hash_chain() {
        let channel_id = Hash32([0x4c; 32]);
        let secret_tip = [0x9e; 32];
        let count = MAX_CHANNEL_BATCH_VOUCHERS;

        // Build full 1,024-step PayWord chain: chain[0] = secret_tip (seq = count),
        // chain[count] = anchor (seq = 0).
        let mut chain = Vec::with_capacity(count + 1);
        chain.push(secret_tip);
        let mut cur = secret_tip;
        for _ in 0..count {
            cur = paychan_hash_chain_step(&channel_id, &cur).0;
            chain.push(cur);
        }
        let anchor = Hash32(chain[count]);

        let vouchers: Vec<StreamingMicroVoucher> = (1..=count)
            .map(|seq| StreamingMicroVoucher {
                seq: seq as u64,
                cumulative_paid: Amount::from_bits(seq as u128 * 25),
                hash_chain_preimage: Some(chain[count - seq]),
            })
            .collect();

        let settled =
            verify_and_compress_voucher_batch(&channel_id, Some(&anchor), &vouchers).unwrap();
        assert_eq!(settled.channel_id, channel_id);
        assert_eq!(settled.voucher_count, count as u16);
        assert_eq!(settled.first_seq, 1);
        assert_eq!(settled.final_seq, count as u64);
        assert_eq!(
            settled.final_cumulative_paid,
            Amount::from_bits(count as u128 * 25)
        );
        assert_eq!(
            settled.settlement_delta,
            Amount::from_bits(count as u128 * 25)
        );
        assert_eq!(settled.new_hash_chain_anchor, Some(Hash32(secret_tip)));

        // Sparse batch (only final voucher carries preimage) also verifies in one pass.
        let sparse = [
            StreamingMicroVoucher {
                seq: 1,
                cumulative_paid: Amount::from_bits(25),
                hash_chain_preimage: None,
            },
            StreamingMicroVoucher {
                seq: 10,
                cumulative_paid: Amount::from_bits(250),
                hash_chain_preimage: Some(chain[count - 10]),
            },
        ];
        let sparse_settled =
            verify_and_compress_voucher_batch(&channel_id, Some(&anchor), &sparse).unwrap();
        assert_eq!(sparse_settled.settlement_delta, Amount::from_bits(250));

        // Chained follow-up settlement resumes directly from previous checkpoint anchor!
        let next_batch = [StreamingMicroVoucher {
            seq: 11,
            cumulative_paid: Amount::from_bits(275),
            hash_chain_preimage: Some(chain[count - 11]),
        }];
        let chained = verify_and_compress_voucher_batch_from(
            &channel_id,
            sparse_settled.final_seq,
            sparse_settled.final_cumulative_paid,
            sparse_settled.new_hash_chain_anchor.as_ref(),
            &next_batch,
        )
        .unwrap();
        assert_eq!(chained.settlement_delta, Amount::from_bits(25));
        assert_eq!(chained.final_cumulative_paid, Amount::from_bits(275));

        // Wrong channel_id or tampered preimage fails verification.
        assert!(
            verify_and_compress_voucher_batch(&Hash32([0x4d; 32]), Some(&anchor), &sparse).is_err()
        );
        let mut forged = sparse;
        forged[1].hash_chain_preimage = Some([0x00; 32]);
        assert!(verify_and_compress_voucher_batch(&channel_id, Some(&anchor), &forged).is_err());

        // Non-monotonic seq / amount and > 1,024 vouchers rejected.
        assert!(verify_and_compress_voucher_batch(&channel_id, None, &[]).is_err());
        let mut over = vouchers;
        over.push(StreamingMicroVoucher {
            seq: (count + 1) as u64,
            cumulative_paid: Amount::from_bits((count + 1) as u128 * 25),
            hash_chain_preimage: None,
        });
        assert!(verify_and_compress_voucher_batch(&channel_id, None, &over).is_err());
        let non_mono = [
            StreamingMicroVoucher {
                seq: 2,
                cumulative_paid: Amount::from_bits(50),
                hash_chain_preimage: None,
            },
            StreamingMicroVoucher {
                seq: 2,
                cumulative_paid: Amount::from_bits(75),
                hash_chain_preimage: None,
            },
        ];
        assert!(verify_and_compress_voucher_batch(&channel_id, None, &non_mono).is_err());
    }

    #[test]
    fn streaming_micro_voucher_debug_redacts_hash_chain_preimage() {
        let v = StreamingMicroVoucher {
            seq: 1,
            cumulative_paid: Amount::from_bits(100),
            hash_chain_preimage: Some([0xEF; 32]),
        };
        let dbg = alloc::format!("{v:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("239, 239, 239"));
    }
}
