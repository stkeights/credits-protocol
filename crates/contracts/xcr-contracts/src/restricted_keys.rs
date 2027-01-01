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

//! **Restricted keys.**
//!
//! A restricted key is a second key the owner of an Account binds to it for one narrow job. It can
//! never move the owner's money to anyone: a poll-only key casts advisory votes, and a
//! trade-only key places orders on the built-in order book, where whatever is bought or sold
//! stays the owner's.
//!
//! **Trade-only keys with a price band.** A key that can place any order can still lose the
//! owner's money: whoever holds it can sell the owner's tokens to themselves for almost nothing,
//! or buy a worthless token from themselves at any price, or burn the balance in fees. So the
//! owner binds a trade-only key together with a [`TradeKeyBand`]:
//!
//! - the one token the key may trade,
//! - the lowest price it may sell at and the highest price it may buy at,
//! - how many units it may put in one order and in one day,
//! - the highest fee it may attach to an order, and the most fees it may spend in one day.
//!
//! The band is the owner's own statement. No price feed is consulted: the on-chain feed can be
//! moved by whoever reports to it, and a rule that trusted it would hand the key's limits to
//! them.
//!
//! **What a thief holding the key can still take.** Call the token's real price `p`, the band's
//! lowest sell price `S` and its highest buy price `B`. A unit sold at `S` loses the owner
//! `p - S` when `p` is above `S`. A unit bought at `B` loses the owner `B - p` when `p` is below
//! `B`. The band must have `B <= S` ([`TradeKeyBand::validate`]), so at any one price at most
//! one of the two loses, and buying then selling the same units can never take XCR out: the
//! owner pays at most `B` and receives at least `S`. Without that condition a thief could buy
//! at `B` and sell back at `S < B` over and over, moving `B - S` per unit per round to
//! themselves with the owner's token balance unchanged, until the Account was empty. With it,
//! the loss in one day is at most
//!
//! ```text
//! max_units_per_day * max(p - S, B - p, 0)  +  max_fee_bits_per_day
//! ```
//!
//! and never more than the owner holds. A band the market has left behind (`p` far above `S` or
//! far below `B`) is as dangerous as no band, up to the daily caps: the owner must move the band
//! or revoke the key. Units count against the day when the order is placed, filled or not.

use alloc::vec::Vec;
use xcr_crypto::{PublicKey, Signature, SignatureScheme, chain_domain_hash, domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};

/// Maximum number of [`AgentQuotaPolicy`] entries bound to a single owner account (`Stage-2 #17`).
pub const MAX_AGENT_POLICIES_PER_ACCOUNT: usize = 16;

/// Maximum number of explicit recipient addresses allowed in [`AgentQuotaPolicy::allowed_recipients`].
pub const MAX_AGENT_ALLOWLIST: usize = 16;

/// Autonomous AI-agent spend-guardrail policy bound to an owner account (`Stage-2 #17`).
///
/// Enforces immediate owner kill-switch (`revoked_by_owner`), optional on-chain expiration epoch
/// (`expiry_epoch`; once `current_epoch >= expiry_epoch`, all spends are refused), per-transaction
/// cap (`max_bits_per_tx`), per-epoch cumulative cap (`max_bits_per_epoch`), and an optional
/// recipient allowlist (`allowed_recipients`; when non-empty, only listed recipients are allowed;
/// capped at [`MAX_AGENT_ALLOWLIST`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentQuotaPolicy {
    pub agent_key: PublicKey,
    pub max_bits_per_epoch: u128,
    pub max_bits_per_tx: u128,
    pub allowed_recipients: Vec<Address>,
    pub revoked_by_owner: bool,
    pub expiry_epoch: Option<u64>,
}

impl AgentQuotaPolicy {
    /// Immediately trips the owner kill-switch, blocking all future agent spends.
    #[inline]
    pub const fn revoke(&mut self) {
        self.revoked_by_owner = true;
    }

    /// Returns `true` iff this policy carries an `expiry_epoch` that has been reached or passed at
    /// `current_epoch` (`current_epoch >= expiry_epoch`).
    #[inline]
    pub fn is_expired_at(&self, current_epoch: u64) -> bool {
        self.expiry_epoch.is_some_and(|exp| current_epoch >= exp)
    }

    /// Validates structural bounds (`max_bits_per_tx > 0`, `max_bits_per_tx <= max_bits_per_epoch`,
    /// `allowed_recipients.len() <= MAX_AGENT_ALLOWLIST`).
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.max_bits_per_tx == 0 || self.max_bits_per_epoch == 0 {
            return Err("agent quota caps must be > 0");
        }
        if self.max_bits_per_tx > self.max_bits_per_epoch {
            return Err("agent per-tx cap cannot exceed per-epoch cap");
        }
        if self.allowed_recipients.len() > MAX_AGENT_ALLOWLIST {
            return Err("agent allowlist exceeds MAX_AGENT_ALLOWLIST");
        }
        Ok(())
    }

    /// Checks whether an AI agent may spend `amount_bits` to `recipient` at `current_epoch` given
    /// `epoch_spent_bits` already consumed in `current_epoch`, enforcing [`Self::expiry_epoch`] in
    /// addition to all checks of [`Self::check_spend`].
    pub fn check_spend_at_epoch(
        &self,
        amount_bits: u128,
        epoch_spent_bits: u128,
        recipient: &Address,
        current_epoch: u64,
    ) -> Result<u128, &'static str> {
        if self.is_expired_at(current_epoch) {
            return Err("agent quota policy expired");
        }
        self.check_spend(amount_bits, epoch_spent_bits, recipient)
    }

    /// Checks whether an AI agent may spend `amount_bits` to `recipient` given `epoch_spent_bits`
    /// already consumed in the current epoch, returning the updated cumulative epoch spend on
    /// success.
    ///
    /// Enforces:
    /// 1. Immediate owner kill-switch (`revoked_by_owner`).
    /// 2. Policy structural validity (`validate()`).
    /// 3. Positive spend amount (`amount_bits > 0`).
    /// 4. Recipient allowlist membership (when `allowed_recipients` is non-empty).
    /// 5. Per-transaction cap (`amount_bits <= max_bits_per_tx`).
    /// 6. Checked per-epoch cumulative cap (`epoch_spent_bits + amount_bits <= max_bits_per_epoch`).
    pub fn check_spend(
        &self,
        amount_bits: u128,
        epoch_spent_bits: u128,
        recipient: &Address,
    ) -> Result<u128, &'static str> {
        if self.revoked_by_owner {
            return Err("agent quota policy revoked by owner");
        }
        self.validate()?;
        if amount_bits == 0 {
            return Err("agent spend amount must be > 0");
        }
        if !self.allowed_recipients.is_empty() && !self.allowed_recipients.contains(recipient) {
            return Err("recipient not in agent allowlist");
        }
        if amount_bits > self.max_bits_per_tx {
            return Err("agent spend exceeds per-tx cap");
        }
        let new_epoch_spent = epoch_spent_bits
            .checked_add(amount_bits)
            .ok_or("agent epoch spend overflow")?;
        if new_epoch_spent > self.max_bits_per_epoch {
            return Err("agent spend exceeds per-epoch cap");
        }
        Ok(new_epoch_spent)
    }

    /// Canonical encoding:
    /// `scheme(1) || key_root(32) || max_bits_per_epoch(16) || max_bits_per_tx(16) || revoked(1) || allowlist_len(1) || allowlist(32 * len) || has_expiry(1) [|| expiry_epoch(8)]`.
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        self.validate()?;
        let allowlist_len = u8::try_from(self.allowed_recipients.len())
            .map_err(|_| "AgentQuotaPolicy allowlist exceeds u8")?;
        let expiry_len = if self.expiry_epoch.is_some() { 9 } else { 1 };
        let mut out = Vec::with_capacity(
            67usize
                .saturating_add(self.allowed_recipients.len().saturating_mul(32))
                .saturating_add(expiry_len),
        );
        out.push(self.agent_key.scheme as u8);
        out.extend_from_slice(self.agent_key.merkle_root.as_bytes());
        out.extend_from_slice(&self.max_bits_per_epoch.to_le_bytes());
        out.extend_from_slice(&self.max_bits_per_tx.to_le_bytes());
        out.push(u8::from(self.revoked_by_owner));
        out.push(allowlist_len);
        for addr in &self.allowed_recipients {
            out.extend_from_slice(addr.as_bytes());
        }
        match self.expiry_epoch {
            None => out.push(0),
            Some(exp) => {
                out.push(1);
                out.extend_from_slice(&exp.to_le_bytes());
            }
        }
        Ok(out)
    }

    /// Decodes a canonical [`AgentQuotaPolicy`], rejecting unknown schemes, invalid flags,
    /// oversized allowlists, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 68 {
            return None;
        }
        let scheme = SignatureScheme::from_u8(bytes[0])?;
        let merkle_root = Hash32::from_bytes(bytes[1..33].try_into().ok()?);
        let max_bits_per_epoch = u128::from_le_bytes(bytes[33..49].try_into().ok()?);
        let max_bits_per_tx = u128::from_le_bytes(bytes[49..65].try_into().ok()?);
        let revoked_by_owner = match bytes[65] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let n = usize::from(bytes[66]);
        if n > MAX_AGENT_ALLOWLIST {
            return None;
        }
        let allow_end = 67usize.checked_add(n.checked_mul(32)?)?;
        let has_expiry = *bytes.get(allow_end)?;
        let expiry_epoch = match has_expiry {
            0 => {
                if bytes.len() != allow_end + 1 {
                    return None;
                }
                None
            }
            1 => {
                if bytes.len() != allow_end + 9 {
                    return None;
                }
                let exp = u64::from_le_bytes(bytes[allow_end + 1..allow_end + 9].try_into().ok()?);
                Some(exp)
            }
            _ => return None,
        };
        let mut allowed_recipients = Vec::with_capacity(n);
        for i in 0..n {
            let off = 67 + i * 32;
            allowed_recipients.push(Address::from_bytes(bytes[off..off + 32].try_into().ok()?));
        }
        let policy = Self {
            agent_key: PublicKey {
                scheme,
                merkle_root,
            },
            max_bits_per_epoch,
            max_bits_per_tx,
            allowed_recipients,
            revoked_by_owner,
            expiry_epoch,
        };
        policy.validate().ok()?;
        Some(policy)
    }
}

/// Derives a deterministic non-zero 16-byte salt for `UpsertAgentQuotaPolicy` from
/// `(now_epoch, owner, agent, revoked_by_owner)` using the registered domain tag
/// `"XCR.AGENT_QUOTA.UPSERT_SALT.V1"` (`S7`).
#[must_use]
pub fn agent_quota_policy_epoch_salt(
    now_epoch: EpochId,
    owner: &Address,
    agent: &Address,
    revoked_by_owner: bool,
) -> [u8; 16] {
    let digest = domain_hash(
        "XCR.AGENT_QUOTA.UPSERT_SALT.V1",
        &[
            &now_epoch.0.to_le_bytes(),
            owner.as_bytes(),
            agent.as_bytes(),
            &[u8::from(revoked_by_owner)],
        ],
    );
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&digest.0[..16]);
    if salt == [0u8; 16] {
        salt[0] = 1;
    }
    salt
}

/// Encodes an [`AgentQuotaPolicy`] with an explicit non-zero 16-byte `salt` (`encoded || salt[16]`)
/// so repeated register/revoke cycles within the same epoch never collide on nullifiers (`S7`).
#[must_use]
pub fn encode_salted_agent_quota_policy(
    policy: &AgentQuotaPolicy,
    salt: &[u8; 16],
) -> Option<Vec<u8>> {
    if *salt == [0u8; 16] {
        return None;
    }
    let mut out = policy.encode().ok()?;
    out.extend_from_slice(salt);
    Some(out)
}

/// Decodes either a plain [`AgentQuotaPolicy`] payload or a salted
/// (`policy.encode() || non_zero_salt[16]`) payload (`S7`).
#[must_use]
pub fn decode_salted_agent_quota_policy(
    bytes: &[u8],
) -> Option<(AgentQuotaPolicy, Option<[u8; 16]>)> {
    if let Some(policy) = AgentQuotaPolicy::decode(bytes) {
        return Some((policy, None));
    }
    if bytes.len() > 16 {
        let split = bytes.len() - 16;
        let salt: [u8; 16] = bytes.get(split..)?.try_into().ok()?;
        if salt == [0u8; 16] {
            return None;
        }
        let policy = AgentQuotaPolicy::decode(bytes.get(..split)?)?;
        return Some((policy, Some(salt)));
    }
    None
}

pub const KEY_ROLE_REVOKE: u8 = 0;
pub const KEY_ROLE_POLL_ONLY: u8 = 1;
pub const KEY_ROLE_TRADE_ONLY: u8 = 2;

/// Seconds in the day the daily caps of a [`TradeKeyBand`] count over (days start at 00:00 UTC).
pub const TRADE_KEY_DAY_SECS: u64 = 86_400;

pub fn restricted_key_bind_digest(
    chain: &ChainDomain,
    owner: &Address,
    proxy_pubkey: &PublicKey,
    role: u8,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.RESTRICTED_KEY.BIND.V3",
        chain,
        &[
            owner.as_bytes(),
            &[proxy_pubkey.scheme as u8],
            proxy_pubkey.merkle_root.as_bytes(),
            &[role],
            salt,
        ],
    )
}

pub fn restricted_key_signing_digest(chain: &ChainDomain, tx_id: &Hash32, fee: Amount) -> Hash32 {
    chain_domain_hash(
        "XCR.RESTRICTED_KEY.FEE_SIGN.V3",
        chain,
        &[tx_id.as_bytes(), &fee.bits().to_le_bytes()],
    )
}

/// The id of one use of a restricted key (a vote or an order). It commits to `bind_id`, the
/// id of the bind in force when the key signed (a key's bind generation): once the owner
/// revokes or binds the key again, every use signed under the earlier bind is refused, even
/// one never sent and even one that would fit the new band.
#[allow(clippy::too_many_arguments)]
pub fn restricted_key_use_digest(
    chain: &ChainDomain,
    owner: &Address,
    bind_id: &Hash32,
    role: u8,
    target_id: &Hash32,
    vote_choice_or_side: u8,
    units: u64,
    price_bits: u128,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.RESTRICTED_KEY.USE.V3",
        chain,
        &[
            owner.as_bytes(),
            bind_id.as_bytes(),
            &[role],
            target_id.as_bytes(),
            &[vote_choice_or_side],
            &units.to_le_bytes(),
            &price_bits.to_le_bytes(),
            salt,
        ],
    )
}

#[must_use]
pub fn verify_restricted_key_sig(
    pubkey: &PublicKey,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    Signature::from_bytes(signature_bytes).is_some_and(|s| pubkey.verify(digest.as_bytes(), &s))
}

/// The limits an owner puts on one trade-only key. See the module text for what they bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TradeKeyBand {
    /// The one token the key may trade.
    pub asset_id: Hash32,
    /// The key may not sell a unit for less than this many bits. Above zero.
    pub min_sell_price_bits: u128,
    /// The key may not buy a unit for more than this many bits. Never above
    /// `min_sell_price_bits`. Zero means the key cannot buy at all.
    pub max_buy_price_bits: u128,
    /// The most units in one order, if the owner sets one.
    pub max_units_per_order: Option<u64>,
    /// The most units, bought and sold together, in orders placed in one day.
    pub max_units_per_day: u64,
    /// The highest network fee the key may attach to one order.
    pub max_fee_bits_per_order: u128,
    /// The most network fees the key may spend in one day.
    pub max_fee_bits_per_day: u128,
}

/// Why a band is refused when the owner binds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TradeKeyBandError {
    /// `min_sell_price_bits` is zero: the key could sell for nothing.
    NoSellFloor,
    /// `max_buy_price_bits` is above `min_sell_price_bits`: the key could buy high and sell low
    /// again and again.
    BuyAboveSell,
    /// `max_units_per_order` is `Some(0)`.
    ZeroUnitsPerOrder,
    /// `max_units_per_day` is zero.
    ZeroUnitsPerDay,
    /// `max_units_per_order` is above `max_units_per_day`.
    OrderAboveDay,
    /// `max_fee_bits_per_order` is zero: the key could never pay for an order.
    ZeroFeePerOrder,
    /// `max_fee_bits_per_day` is below `max_fee_bits_per_order`.
    FeeDayBelowOrder,
}

impl core::fmt::Display for TradeKeyBandError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NoSellFloor => "the lowest sell price must be above 0",
            Self::BuyAboveSell => "the highest buy price can't be above the lowest sell price",
            Self::ZeroUnitsPerOrder => "the most units in one order must be above 0",
            Self::ZeroUnitsPerDay => "the most units in one day must be above 0",
            Self::OrderAboveDay => "the most units in one order can't be above the most in one day",
            Self::ZeroFeePerOrder => "the highest fee for one order must be above 0",
            Self::FeeDayBelowOrder => {
                "the most fees in one day can't be below the highest fee for one order"
            }
        })
    }
}

impl TradeKeyBand {
    /// Bytes of an encoded band (`32 + 16 + 16 + 9 + 8 + 16 + 16 = 113`).
    pub const ENCODED_LEN: usize = 32 + 16 + 16 + 9 + 8 + 16 + 16;

    /// Whether an owner may bind this band.
    pub const fn validate(&self) -> Result<(), TradeKeyBandError> {
        if self.min_sell_price_bits == 0 {
            return Err(TradeKeyBandError::NoSellFloor);
        }
        if self.max_buy_price_bits > self.min_sell_price_bits {
            return Err(TradeKeyBandError::BuyAboveSell);
        }
        if self.max_units_per_day == 0 {
            return Err(TradeKeyBandError::ZeroUnitsPerDay);
        }
        if let Some(per_order) = self.max_units_per_order {
            if per_order == 0 {
                return Err(TradeKeyBandError::ZeroUnitsPerOrder);
            }
            if per_order > self.max_units_per_day {
                return Err(TradeKeyBandError::OrderAboveDay);
            }
        }
        if self.max_fee_bits_per_order == 0 {
            return Err(TradeKeyBandError::ZeroFeePerOrder);
        }
        if self.max_fee_bits_per_day < self.max_fee_bits_per_order {
            return Err(TradeKeyBandError::FeeDayBelowOrder);
        }
        Ok(())
    }

    /// The band's one encoding: what the bind digest commits to and what a request carries.
    /// `max_units_per_order` is a flag byte (0 or 1) and eight bytes, zero when the flag is 0.
    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..32].copy_from_slice(self.asset_id.as_bytes());
        out[32..48].copy_from_slice(&self.min_sell_price_bits.to_le_bytes());
        out[48..64].copy_from_slice(&self.max_buy_price_bits.to_le_bytes());
        if let Some(per_order) = self.max_units_per_order {
            out[64] = 1;
            out[65..73].copy_from_slice(&per_order.to_le_bytes());
        }
        out[73..81].copy_from_slice(&self.max_units_per_day.to_le_bytes());
        out[81..97].copy_from_slice(&self.max_fee_bits_per_order.to_le_bytes());
        out[97..113].copy_from_slice(&self.max_fee_bits_per_day.to_le_bytes());
        out
    }

    /// Reads [`Self::encode`]. `None` for any other length, a flag byte other than 0 or 1, or
    /// non-zero bytes behind a 0 flag, so every band has exactly one encoding.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let raw: &[u8; Self::ENCODED_LEN] = bytes.try_into().ok()?;
        let u64_at = |at: usize| -> Option<u64> {
            Some(u64::from_le_bytes(raw.get(at..at + 8)?.try_into().ok()?))
        };
        let u128_at = |at: usize| -> Option<u128> {
            Some(u128::from_le_bytes(raw.get(at..at + 16)?.try_into().ok()?))
        };
        let per_order = u64_at(65)?;
        let max_units_per_order = match raw[64] {
            0 if per_order == 0 => None,
            1 => Some(per_order),
            _ => return None,
        };
        Some(Self {
            asset_id: Hash32::from_bytes(raw[0..32].try_into().ok()?),
            min_sell_price_bits: u128_at(32)?,
            max_buy_price_bits: u128_at(48)?,
            max_units_per_order,
            max_units_per_day: u64_at(73)?,
            max_fee_bits_per_order: u128_at(81)?,
            max_fee_bits_per_day: u128_at(97)?,
        })
    }
}

/// The id of binding trade-only key `proxy_pubkey` to `owner` under `band`. The owner signs
/// [`restricted_key_signing_digest`] of this id and the bind's fee, as for the first form.
///
/// It commits to the role as well, so it can never be read as a poll-only bind, and its domain
/// differs from [`restricted_key_bind_digest`], so a bind without a band is never a bind with
/// one.
pub fn trade_key_bind_digest(
    chain: &ChainDomain,
    owner: &Address,
    proxy_pubkey: &PublicKey,
    band: &TradeKeyBand,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.RESTRICTED_KEY.BIND.V4",
        chain,
        &[
            owner.as_bytes(),
            &[proxy_pubkey.scheme as u8],
            proxy_pubkey.merkle_root.as_bytes(),
            &[KEY_ROLE_TRADE_ONLY],
            &band.encode(),
            salt,
        ],
    )
}

/// Signs binding `proxy_pubkey` as a trade-only key under `band`, paying `fee`:
/// `(owner, owner_pubkey, tx_id, signature)`. Refuses a band [`TradeKeyBand::validate`] refuses.
pub fn sign_trade_key_bind(
    chain: &ChainDomain,
    owner_seed: &[u8; 32],
    proxy_pubkey: &PublicKey,
    band: &TradeKeyBand,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), TradeKeyBandError> {
    band.validate()?;
    let mut kp = crate::keys::account_keypair(owner_seed);
    let owner = kp.address();
    let tx_id = trade_key_bind_digest(chain, &owner, proxy_pubkey, band, &salt);
    let sign_msg = restricted_key_signing_digest(chain, &tx_id, fee);
    let sig = crate::keys::sign_self_contained(&mut kp, sign_msg.as_bytes());
    Ok((owner, kp.public_key(), tx_id, sig))
}

/// Checks the owner's signature on a banded bind: `owner_pubkey` is the owner's key, `tx_id` is
/// the bind's id for exactly these fields, the signature covers the id and the fee, and the
/// band is one an owner may bind.
///
/// Stateless: valid if the owner has not rotated its key. A node checks through the ledger
/// with [`verify_trade_key_bind_in`].
#[allow(clippy::too_many_arguments)]
pub fn verify_trade_key_bind(
    chain: &ChainDomain,
    owner: &Address,
    owner_pubkey: &PublicKey,
    proxy_pubkey: &PublicKey,
    band: &TradeKeyBand,
    fee: Amount,
    salt: &[u8; 16],
    tx_id: &Hash32,
    sig: &[u8],
) -> Result<(), TradeKeyBindError> {
    verify_trade_key_bind_in(
        &crate::key_rotation::NotRotated,
        chain,
        owner,
        owner_pubkey,
        proxy_pubkey,
        band,
        fee,
        salt,
        tx_id,
        sig,
    )
}

/// [`verify_trade_key_bind`] as the ledger `keys` says: `owner_pubkey` must be the key that may
/// act for `owner` now, and the key to bind may be neither that key nor the address's first key.
#[allow(clippy::too_many_arguments)]
pub fn verify_trade_key_bind_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    chain: &ChainDomain,
    owner: &Address,
    owner_pubkey: &PublicKey,
    proxy_pubkey: &PublicKey,
    band: &TradeKeyBand,
    fee: Amount,
    salt: &[u8; 16],
    tx_id: &Hash32,
    sig: &[u8],
) -> Result<(), TradeKeyBindError> {
    band.validate().map_err(TradeKeyBindError::Band)?;
    if !crate::key_rotation::may_act(keys, owner, owner_pubkey)
        || trade_key_bind_digest(chain, owner, proxy_pubkey, band, salt) != *tx_id
        || !verify_restricted_key_sig(
            owner_pubkey,
            &restricted_key_signing_digest(chain, tx_id, fee),
            sig,
        )
    {
        return Err(TradeKeyBindError::BadSignature);
    }
    if proxy_pubkey.to_address() == *owner
        || crate::key_rotation::may_act(keys, owner, proxy_pubkey)
    {
        return Err(TradeKeyBindError::OwnKey);
    }
    Ok(())
}

/// Why a banded bind is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TradeKeyBindError {
    Band(TradeKeyBandError),
    /// The id, the owner's key or the signature does not match the request.
    BadSignature,
    /// The key to bind is the owner's own key.
    OwnKey,
}

impl core::fmt::Display for TradeKeyBindError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Band(e) => write!(f, "invalid trade-only key limits: {e}"),
            Self::BadSignature => f.write_str("invalid RestrictedKey bind signature"),
            Self::OwnKey => f.write_str("a restricted key can't be the owner's own key"),
        }
    }
}

/// What a trade-only key has used of its daily caps. The ledger keeps one per bound key; a key
/// that has placed no order yet starts from [`TradeKeyUsage::NONE`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TradeKeyUsage {
    /// The day the counts below belong to: seal time divided by [`TRADE_KEY_DAY_SECS`].
    pub day: u64,
    /// Units in orders placed that day, bought and sold together.
    pub units: u64,
    /// Fees attached to orders placed that day, in bits.
    pub fee_bits: u128,
}

impl TradeKeyUsage {
    pub const NONE: Self = Self {
        day: 0,
        units: 0,
        fee_bits: 0,
    };
}

/// Why an order from a trade-only key is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TradeKeyOrderError {
    /// The order is for a token other than the band's.
    WrongAsset,
    /// Zero units or a zero price.
    EmptyOrder,
    /// `units * price_bits` does not fit in 128 bits.
    QuoteOverflow,
    /// A sell below the band's lowest sell price.
    SellBelowBand {
        price_bits: u128,
        min_sell_price_bits: u128,
    },
    /// A buy above the band's highest buy price.
    BuyAboveBand {
        price_bits: u128,
        max_buy_price_bits: u128,
    },
    /// More units than the band allows in one order.
    OrderTooLarge {
        units: u64,
        max_units_per_order: u64,
    },
    /// The order would take the day's units past the band's daily cap.
    DailyUnitsExceeded {
        used: u64,
        units: u64,
        max_units_per_day: u64,
    },
    /// A fee above the band's highest fee for one order.
    FeeTooHigh {
        fee_bits: u128,
        max_fee_bits_per_order: u128,
    },
    /// The fee would take the day's fees past the band's daily cap.
    DailyFeesExceeded {
        used: u128,
        fee_bits: u128,
        max_fee_bits_per_day: u128,
    },
}

impl core::fmt::Display for TradeKeyOrderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongAsset => f.write_str("this trade-only key may not trade that token"),
            Self::EmptyOrder => f.write_str("invalid restricted-key order"),
            Self::QuoteOverflow => f.write_str("order quote overflow"),
            Self::SellBelowBand {
                price_bits,
                min_sell_price_bits,
            } => write!(
                f,
                "this trade-only key may not sell below {min_sell_price_bits} bits a unit \
                 (order: {price_bits})"
            ),
            Self::BuyAboveBand {
                price_bits,
                max_buy_price_bits,
            } => write!(
                f,
                "this trade-only key may not buy above {max_buy_price_bits} bits a unit \
                 (order: {price_bits})"
            ),
            Self::OrderTooLarge {
                units,
                max_units_per_order,
            } => write!(
                f,
                "this trade-only key may place at most {max_units_per_order} units in one order \
                 (order: {units})"
            ),
            Self::DailyUnitsExceeded {
                used,
                units,
                max_units_per_day,
            } => write!(
                f,
                "this trade-only key may trade {max_units_per_day} units a day: {used} used, \
                 {units} asked"
            ),
            Self::FeeTooHigh {
                fee_bits,
                max_fee_bits_per_order,
            } => write!(
                f,
                "this trade-only key may pay at most {max_fee_bits_per_order} bits in fees for \
                 one order (order: {fee_bits})"
            ),
            Self::DailyFeesExceeded {
                used,
                fee_bits,
                max_fee_bits_per_day,
            } => write!(
                f,
                "this trade-only key may pay {max_fee_bits_per_day} bits in fees a day: {used} \
                 used, {fee_bits} asked"
            ),
        }
    }
}

/// Whether one order fits the band, looking at the order alone: the token, the side's price
/// edge and the size of one order. The daily caps and the fee are checked by
/// [`check_trade_key_order_with_caps`], which a handler calls instead.
///
/// `price_bits` is the price per unit in bits, as `LimitOrder::price_bits_per_unit`. A resting
/// order trades at exactly its own price, so the price checked here is the price paid.
pub fn check_trade_key_order(
    band: &TradeKeyBand,
    target_id: &Hash32,
    is_sell: bool,
    units: u64,
    price_bits: u128,
) -> Result<(), TradeKeyOrderError> {
    if *target_id != band.asset_id {
        return Err(TradeKeyOrderError::WrongAsset);
    }
    if units == 0 || price_bits == 0 {
        return Err(TradeKeyOrderError::EmptyOrder);
    }
    if crate::order_book::LimitOrder::checked_quote_bits(units, price_bits).is_none() {
        return Err(TradeKeyOrderError::QuoteOverflow);
    }
    if is_sell {
        if price_bits < band.min_sell_price_bits {
            return Err(TradeKeyOrderError::SellBelowBand {
                price_bits,
                min_sell_price_bits: band.min_sell_price_bits,
            });
        }
    } else if price_bits > band.max_buy_price_bits {
        return Err(TradeKeyOrderError::BuyAboveBand {
            price_bits,
            max_buy_price_bits: band.max_buy_price_bits,
        });
    }
    if let Some(max_units_per_order) = band.max_units_per_order
        && units > max_units_per_order
    {
        return Err(TradeKeyOrderError::OrderTooLarge {
            units,
            max_units_per_order,
        });
    }
    Ok(())
}

/// The whole rule for an order from a trade-only key: [`check_trade_key_order`], then the fee
/// and the day's caps. Returns the usage to store if the order is placed.
///
/// `usage` is what the ledger holds for the key and `seal_time_unix` is the time of the seal
/// that runs the order. A new day starts the counts again. If the seal's time were ever before
/// the stored day, the stored day's counts stay in force, so the caps cannot be reset by time
/// going backwards.
#[allow(clippy::too_many_arguments)]
pub fn check_trade_key_order_with_caps(
    band: &TradeKeyBand,
    usage: &TradeKeyUsage,
    target_id: &Hash32,
    is_sell: bool,
    units: u64,
    price_bits: u128,
    fee: Amount,
    seal_time_unix: u64,
) -> Result<TradeKeyUsage, TradeKeyOrderError> {
    check_trade_key_order(band, target_id, is_sell, units, price_bits)?;
    let fee_bits = fee.bits();
    if fee_bits > band.max_fee_bits_per_order {
        return Err(TradeKeyOrderError::FeeTooHigh {
            fee_bits,
            max_fee_bits_per_order: band.max_fee_bits_per_order,
        });
    }
    let today = seal_time_unix / TRADE_KEY_DAY_SECS;
    let (day, used_units, used_fee_bits) = if today > usage.day {
        (today, 0, 0)
    } else {
        (usage.day, usage.units, usage.fee_bits)
    };
    let new_units = used_units
        .checked_add(units)
        .filter(|total| *total <= band.max_units_per_day)
        .ok_or(TradeKeyOrderError::DailyUnitsExceeded {
            used: used_units,
            units,
            max_units_per_day: band.max_units_per_day,
        })?;
    let new_fee_bits = used_fee_bits
        .checked_add(fee_bits)
        .filter(|total| *total <= band.max_fee_bits_per_day)
        .ok_or(TradeKeyOrderError::DailyFeesExceeded {
            used: used_fee_bits,
            fee_bits,
            max_fee_bits_per_day: band.max_fee_bits_per_day,
        })?;
    Ok(TradeKeyUsage {
        day,
        units: new_units,
        fee_bits: new_fee_bits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset() -> Hash32 {
        Hash32::from_bytes([0xA5; 32])
    }

    fn band() -> TradeKeyBand {
        TradeKeyBand {
            asset_id: asset(),
            min_sell_price_bits: 1_100,
            max_buy_price_bits: 900,
            max_units_per_order: Some(50),
            max_units_per_day: 120,
            max_fee_bits_per_order: 1_000,
            max_fee_bits_per_day: 2_500,
        }
    }

    const DAY: u64 = TRADE_KEY_DAY_SECS;
    const T0: u64 = 20_000 * DAY + 7;

    fn place(
        b: &TradeKeyBand,
        u: &TradeKeyUsage,
        is_sell: bool,
        units: u64,
        price: u128,
        fee: u128,
        t: u64,
    ) -> Result<TradeKeyUsage, TradeKeyOrderError> {
        check_trade_key_order_with_caps(
            b,
            u,
            &asset(),
            is_sell,
            units,
            price,
            Amount::from_bits(fee),
            t,
        )
    }

    #[test]
    fn band_rules_at_bind() {
        assert_eq!(band().validate(), Ok(()));
        let bad = |f: &dyn Fn(&mut TradeKeyBand)| {
            let mut b = band();
            f(&mut b);
            b.validate()
        };
        assert_eq!(
            bad(&|b| b.min_sell_price_bits = 0),
            Err(TradeKeyBandError::NoSellFloor)
        );
        // A zero floor is refused even when buying is off.
        assert_eq!(
            bad(&|b| {
                b.min_sell_price_bits = 0;
                b.max_buy_price_bits = 0;
            }),
            Err(TradeKeyBandError::NoSellFloor)
        );
        assert_eq!(
            bad(&|b| b.max_buy_price_bits = 1_101),
            Err(TradeKeyBandError::BuyAboveSell)
        );
        assert_eq!(
            bad(&|b| b.max_buy_price_bits = u128::MAX),
            Err(TradeKeyBandError::BuyAboveSell)
        );
        // Equal edges are the tightest band that still lets the key do both.
        assert_eq!(bad(&|b| b.max_buy_price_bits = 1_100), Ok(()));
        assert_eq!(bad(&|b| b.max_buy_price_bits = 0), Ok(()));
        assert_eq!(bad(&|b| b.min_sell_price_bits = u128::MAX), Ok(()));
        assert_eq!(
            bad(&|b| b.max_units_per_order = Some(0)),
            Err(TradeKeyBandError::ZeroUnitsPerOrder)
        );
        assert_eq!(
            bad(&|b| b.max_units_per_order = Some(121)),
            Err(TradeKeyBandError::OrderAboveDay)
        );
        assert_eq!(bad(&|b| b.max_units_per_order = None), Ok(()));
        assert_eq!(
            bad(&|b| b.max_units_per_day = 0),
            Err(TradeKeyBandError::ZeroUnitsPerDay)
        );
        assert_eq!(
            bad(&|b| b.max_fee_bits_per_order = 0),
            Err(TradeKeyBandError::ZeroFeePerOrder)
        );
        assert_eq!(
            bad(&|b| b.max_fee_bits_per_day = 999),
            Err(TradeKeyBandError::FeeDayBelowOrder)
        );
        assert!(
            TradeKeyBandError::BuyAboveSell
                .to_string()
                .contains("highest buy price")
        );
    }

    #[test]
    fn band_encoding_is_canonical() {
        let b = band();
        let raw = b.encode();
        assert_eq!(raw.len(), 113);
        assert_eq!(TradeKeyBand::decode(&raw), Some(b));
        let mut none = b;
        none.max_units_per_order = None;
        assert_eq!(TradeKeyBand::decode(&none.encode()), Some(none));
        assert_ne!(none.encode(), b.encode());
        // No order cap and "a cap of zero" are different bytes, and only one of them decodes.
        let mut zero = b;
        zero.max_units_per_order = Some(0);
        assert_ne!(zero.encode(), none.encode());
        // Wrong lengths, a flag that is not 0 or 1, and bytes behind a 0 flag are refused.
        assert!(TradeKeyBand::decode(&raw[..112]).is_none());
        let mut long = raw.to_vec();
        long.push(0);
        assert!(TradeKeyBand::decode(&long).is_none());
        let mut flag = raw;
        flag[64] = 2;
        assert!(TradeKeyBand::decode(&flag).is_none());
        let mut junk = none.encode();
        junk[66] = 1;
        assert!(TradeKeyBand::decode(&junk).is_none());
    }

    #[test]
    fn bind_digest_commits_to_every_limit_and_never_aliases_the_first_form() {
        let owner = Address::from_bytes([1; 32]);
        let proxy = crate::keys::account_keypair(&[2; 32]).public_key();
        let salt = [7u8; 16];
        let base = trade_key_bind_digest(&crate::TEST_CHAIN, &owner, &proxy, &band(), &salt);
        assert_ne!(
            base,
            restricted_key_bind_digest(
                &crate::TEST_CHAIN,
                &owner,
                &proxy,
                KEY_ROLE_TRADE_ONLY,
                &salt
            )
        );
        let mut seen = vec![base];
        let edits: [&dyn Fn(&mut TradeKeyBand); 9] = [
            &|b| b.asset_id = Hash32::from_bytes([0xA6; 32]),
            &|b| b.min_sell_price_bits = 1_099,
            &|b| b.max_buy_price_bits = 901,
            &|b| b.max_units_per_order = None,
            &|b| b.max_units_per_order = Some(51),
            &|b| b.max_units_per_day = 121,
            &|b| b.max_fee_bits_per_order = 1_001,
            &|b| b.max_fee_bits_per_day = 2_501,
            // The two prices swapped.
            &|b| {
                b.min_sell_price_bits = 900;
                b.max_buy_price_bits = 1_100;
            },
        ];
        for edit in edits {
            let mut b = band();
            edit(&mut b);
            let d = trade_key_bind_digest(&crate::TEST_CHAIN, &owner, &proxy, &b, &salt);
            assert!(!seen.contains(&d));
            seen.push(d);
        }
        let other_proxy = crate::keys::account_keypair(&[3; 32]).public_key();
        for d in [
            trade_key_bind_digest(
                &crate::TEST_CHAIN,
                &Address::from_bytes([9; 32]),
                &proxy,
                &band(),
                &salt,
            ),
            trade_key_bind_digest(&crate::TEST_CHAIN, &owner, &other_proxy, &band(), &salt),
            trade_key_bind_digest(&crate::TEST_CHAIN, &owner, &proxy, &band(), &[8u8; 16]),
        ] {
            assert!(!seen.contains(&d));
            seen.push(d);
        }
    }

    #[test]
    fn bind_signature_is_the_owners_and_covers_band_and_fee() {
        let owner_seed = [0x31; 32];
        let proxy = crate::keys::account_keypair(&[0x32; 32]).public_key();
        let fee = Amount::from_bits(500);
        let salt = [4u8; 16];
        let (owner, owner_pk, tx_id, sig) =
            sign_trade_key_bind(&crate::TEST_CHAIN, &owner_seed, &proxy, &band(), fee, salt)
                .unwrap();
        let ok = |b: &TradeKeyBand, f: Amount, id: &Hash32, s: &[u8]| {
            verify_trade_key_bind(
                &crate::TEST_CHAIN,
                &owner,
                &owner_pk,
                &proxy,
                b,
                f,
                &salt,
                id,
                s,
            )
        };
        assert_eq!(ok(&band(), fee, &tx_id, &sig), Ok(()));
        // A wider band under the same signature: the id no longer matches.
        let mut wide = band();
        wide.min_sell_price_bits = 1;
        wide.max_buy_price_bits = 1;
        assert_eq!(
            ok(&wide, fee, &tx_id, &sig),
            Err(TradeKeyBindError::BadSignature)
        );
        // The wider band with its own correct id but the old signature.
        let wide_id = trade_key_bind_digest(&crate::TEST_CHAIN, &owner, &proxy, &wide, &salt);
        assert_eq!(
            ok(&wide, fee, &wide_id, &sig),
            Err(TradeKeyBindError::BadSignature)
        );
        // Another fee.
        assert_eq!(
            ok(&band(), Amount::from_bits(501), &tx_id, &sig),
            Err(TradeKeyBindError::BadSignature)
        );
        // The proxy cannot bind itself: its own signature over the same message is not the owner's.
        let mut proxy_kp = crate::keys::account_keypair(&[0x32; 32]);
        let forged = crate::keys::sign_self_contained(
            &mut proxy_kp,
            restricted_key_signing_digest(&crate::TEST_CHAIN, &tx_id, fee).as_bytes(),
        );
        assert_eq!(
            ok(&band(), fee, &tx_id, &forged),
            Err(TradeKeyBindError::BadSignature)
        );
        assert_eq!(
            verify_trade_key_bind(
                &crate::TEST_CHAIN,
                &owner,
                &proxy,
                &proxy,
                &band(),
                fee,
                &salt,
                &tx_id,
                &forged
            ),
            Err(TradeKeyBindError::BadSignature)
        );
        // A signature over the bare id, without the fee, is not accepted.
        let mut owner_kp = crate::keys::account_keypair(&owner_seed);
        let bare = crate::keys::sign_self_contained(&mut owner_kp, tx_id.as_bytes());
        assert_eq!(
            ok(&band(), fee, &tx_id, &bare),
            Err(TradeKeyBindError::BadSignature)
        );
        // A first-form bind signature for the same key is not a banded bind.
        let v1 = restricted_key_bind_digest(
            &crate::TEST_CHAIN,
            &owner,
            &proxy,
            KEY_ROLE_TRADE_ONLY,
            &salt,
        );
        let v1_sig = crate::keys::sign_self_contained(
            &mut owner_kp,
            restricted_key_signing_digest(&crate::TEST_CHAIN, &v1, fee).as_bytes(),
        );
        assert_eq!(
            ok(&band(), fee, &tx_id, &v1_sig),
            Err(TradeKeyBindError::BadSignature)
        );
        // A band the rules refuse is refused before anything is signed or verified.
        let mut inverted = band();
        inverted.max_buy_price_bits = 2_000;
        assert_eq!(
            sign_trade_key_bind(
                &crate::TEST_CHAIN,
                &owner_seed,
                &proxy,
                &inverted,
                fee,
                salt
            )
            .unwrap_err(),
            TradeKeyBandError::BuyAboveSell
        );
        assert_eq!(
            ok(&inverted, fee, &tx_id, &sig),
            Err(TradeKeyBindError::Band(TradeKeyBandError::BuyAboveSell))
        );
        // The owner's own key as the restricted key.
        let (o2, o2_pk, id2, sig2) = sign_trade_key_bind(
            &crate::TEST_CHAIN,
            &owner_seed,
            &owner_pk,
            &band(),
            fee,
            salt,
        )
        .unwrap();
        assert_eq!(
            verify_trade_key_bind(
                &crate::TEST_CHAIN,
                &o2,
                &o2_pk,
                &owner_pk,
                &band(),
                fee,
                &salt,
                &id2,
                &sig2
            ),
            Err(TradeKeyBindError::OwnKey)
        );
    }

    #[test]
    fn orders_outside_the_band_are_refused() {
        let b = band();
        let a = asset();
        assert_eq!(check_trade_key_order(&b, &a, true, 10, 1_100), Ok(()));
        assert_eq!(
            check_trade_key_order(&b, &a, true, 10, u128::MAX / 10),
            Ok(())
        );
        assert_eq!(check_trade_key_order(&b, &a, false, 10, 900), Ok(()));
        assert_eq!(check_trade_key_order(&b, &a, false, 10, 1), Ok(()));
        // One bit under the floor, one bit over the ceiling.
        assert_eq!(
            check_trade_key_order(&b, &a, true, 10, 1_099),
            Err(TradeKeyOrderError::SellBelowBand {
                price_bits: 1_099,
                min_sell_price_bits: 1_100
            })
        );
        assert_eq!(
            check_trade_key_order(&b, &a, false, 10, 901),
            Err(TradeKeyOrderError::BuyAboveBand {
                price_bits: 901,
                max_buy_price_bits: 900
            })
        );
        // A sell at the buy edge and a buy at the sell edge: the sides are not interchangeable.
        assert!(check_trade_key_order(&b, &a, true, 10, 900).is_err());
        assert!(check_trade_key_order(&b, &a, false, 10, 1_100).is_err());
        // The thief's own worthless token.
        assert_eq!(
            check_trade_key_order(&b, &Hash32::from_bytes([0xEE; 32]), false, 1, 1),
            Err(TradeKeyOrderError::WrongAsset)
        );
        assert_eq!(
            check_trade_key_order(&b, &a, true, 0, 1_100),
            Err(TradeKeyOrderError::EmptyOrder)
        );
        assert_eq!(
            check_trade_key_order(&b, &a, false, 10, 0),
            Err(TradeKeyOrderError::EmptyOrder)
        );
        assert_eq!(
            check_trade_key_order(&b, &a, true, 51, 1_100),
            Err(TradeKeyOrderError::OrderTooLarge {
                units: 51,
                max_units_per_order: 50
            })
        );
        assert_eq!(
            check_trade_key_order(&b, &a, true, 3, u128::MAX / 2),
            Err(TradeKeyOrderError::QuoteOverflow)
        );
        assert_eq!(
            check_trade_key_order(&b, &a, true, u64::MAX, u128::MAX),
            Err(TradeKeyOrderError::QuoteOverflow)
        );
        // A band with buying off refuses every buy, whatever the price.
        let mut sell_only = b;
        sell_only.max_buy_price_bits = 0;
        assert!(check_trade_key_order(&sell_only, &a, false, 1, 1).is_err());
        assert!(check_trade_key_order(&sell_only, &a, true, 1, 1_100).is_ok());
    }

    #[test]
    fn daily_caps_add_buys_and_sells_and_survive_overflow() {
        let b = band();
        let u = place(&b, &TradeKeyUsage::NONE, true, 50, 1_100, 1_000, T0).unwrap();
        assert_eq!(
            u,
            TradeKeyUsage {
                day: 20_000,
                units: 50,
                fee_bits: 1_000
            }
        );
        let u = place(&b, &u, false, 50, 900, 1_000, T0 + 60).unwrap();
        assert_eq!((u.units, u.fee_bits), (100, 2_000));
        // 20 units left: 21 is refused, on either side, and nothing is counted for it.
        for is_sell in [true, false] {
            let price = if is_sell { 1_100 } else { 900 };
            assert_eq!(
                place(&b, &u, is_sell, 21, price, 100, T0 + 120),
                Err(TradeKeyOrderError::DailyUnitsExceeded {
                    used: 100,
                    units: 21,
                    max_units_per_day: 120
                })
            );
        }
        // 500 bits of fees left: 501 is refused.
        assert_eq!(
            place(&b, &u, true, 1, 1_100, 501, T0 + 120),
            Err(TradeKeyOrderError::DailyFeesExceeded {
                used: 2_000,
                fee_bits: 501,
                max_fee_bits_per_day: 2_500
            })
        );
        let u = place(&b, &u, true, 20, 1_100, 500, T0 + 120).unwrap();
        assert_eq!((u.units, u.fee_bits), (120, 2_500));
        // Full: even one unit at no fee is refused until the next day.
        assert!(place(&b, &u, true, 1, 1_100, 0, T0 + 180).is_err());
        let last_second = 20_001 * DAY - 1;
        assert!(place(&b, &u, true, 1, 1_100, 0, last_second).is_err());
        let next = place(&b, &u, true, 1, 1_100, 7, 20_001 * DAY).unwrap();
        assert_eq!(
            next,
            TradeKeyUsage {
                day: 20_001,
                units: 1,
                fee_bits: 7
            }
        );
        // Time going backwards does not hand yesterday's allowance back.
        assert!(place(&b, &u, true, 1, 1_100, 0, 19_999 * DAY).is_err());
        assert!(place(&b, &u, true, 1, 1_100, 0, 0).is_err());
        let back = place(&b, &next, true, 1, 1_100, 0, 19_000 * DAY).unwrap();
        assert_eq!((back.day, back.units), (20_001, 2));

        // A fee above the per-order limit, such as the whole balance, is refused outright.
        assert_eq!(
            place(&b, &TradeKeyUsage::NONE, true, 1, 1_100, 1_001, T0),
            Err(TradeKeyOrderError::FeeTooHigh {
                fee_bits: 1_001,
                max_fee_bits_per_order: 1_000
            })
        );
        assert!(place(&b, &TradeKeyUsage::NONE, true, 1, 1_100, u128::MAX, T0).is_err());

        // Counters at the top of the range: adding must fail, not wrap to a small number.
        let mut huge = b;
        huge.max_units_per_order = None;
        huge.max_units_per_day = u64::MAX;
        huge.max_fee_bits_per_order = u128::MAX;
        huge.max_fee_bits_per_day = u128::MAX;
        let full = TradeKeyUsage {
            day: 20_000,
            units: u64::MAX - 1,
            fee_bits: u128::MAX - 1,
        };
        assert!(matches!(
            place(&huge, &full, false, 2, 1, 0, T0),
            Err(TradeKeyOrderError::DailyUnitsExceeded { .. })
        ));
        assert!(matches!(
            place(&huge, &full, false, 1, 1, 2, T0),
            Err(TradeKeyOrderError::DailyFeesExceeded { .. })
        ));
        assert_eq!(
            place(&huge, &full, false, 1, 1, 1, T0),
            Ok(TradeKeyUsage {
                day: 20_000,
                units: u64::MAX,
                fee_bits: u128::MAX
            })
        );
        // The per-order checks still come first under the caps.
        assert_eq!(
            place(&b, &TradeKeyUsage::NONE, true, 10, 1_099, 10, T0).unwrap_err(),
            TradeKeyOrderError::SellBelowBand {
                price_bits: 1_099,
                min_sell_price_bits: 1_100
            }
        );
    }

    /// A thief holds the key and is also the other side of every trade. They place whatever
    /// the band allows, for a day, at the worst prices for the owner. The owner's loss against
    /// the real price must stay inside the bound in the module text, and buying and selling in
    /// turn must never take XCR out.
    #[test]
    fn a_thief_trading_with_themselves_stays_inside_the_bound() {
        let b = band();
        for real_price in [1u128, 500, 900, 1_000, 1_100, 1_500, 100_000] {
            let mut usage = TradeKeyUsage::NONE;
            let mut xcr: i128 = 0;
            let mut tokens: i128 = 0;
            let mut fees: u128 = 0;
            let mut is_sell = true;
            // Alternate sides at the edges until the caps stop every order.
            loop {
                let price = if is_sell { 1_100 } else { 900 };
                let Ok(u) = place(&b, &usage, is_sell, 10, price, 100, T0) else {
                    break;
                };
                usage = u;
                fees += 100;
                if is_sell {
                    tokens -= 10;
                    xcr += 10 * 1_100;
                } else {
                    tokens += 10;
                    xcr -= 10 * 900;
                }
                is_sell = !is_sell;
            }
            assert_eq!(usage.units, 120);
            // The round trips left the owner with the same tokens and no less XCR.
            assert_eq!(tokens, 0);
            assert!(xcr >= 0);
            // Worst case for this price: every allowed unit on the losing side.
            let per_unit =
                (real_price.saturating_sub(1_100)).max(900u128.saturating_sub(real_price));
            let bound = 120 * per_unit + b.max_fee_bits_per_day;
            let mut one_way = TradeKeyUsage::NONE;
            let losing_sell = real_price > 1_100;
            let mut loss: u128 = 0;
            let mut one_way_fees: u128 = 0;
            while let Ok(u) = place(
                &b,
                &one_way,
                losing_sell,
                10,
                if losing_sell { 1_100 } else { 900 },
                100,
                T0,
            ) {
                one_way = u;
                one_way_fees += 100;
                loss += 10 * per_unit;
            }
            assert!(loss + one_way_fees <= bound, "price {real_price}");
            assert!(fees <= b.max_fee_bits_per_day);
            // Any price better for the thief than the edge is refused on both sides.
            assert!(place(&b, &TradeKeyUsage::NONE, true, 10, 1_099, 100, T0).is_err());
            assert!(place(&b, &TradeKeyUsage::NONE, false, 10, 901, 100, T0).is_err());
        }
        // The band the rule refuses is exactly the one that leaks on a round trip: buying at
        // 1_100 and selling back at 900 would move 200 bits a unit to the thief each time.
        let mut leaky = b;
        leaky.min_sell_price_bits = 900;
        leaky.max_buy_price_bits = 1_100;
        assert_eq!(leaky.validate(), Err(TradeKeyBandError::BuyAboveSell));
    }

    #[test]
    fn restricted_key_signatures_never_cross_roles_or_forms() {
        let owner = Address::from_bytes([1; 32]);
        let target = asset();
        let salt = [3u8; 16];
        let bind_id = Hash32::from_bytes([9; 32]);
        let use_trade = restricted_key_use_digest(
            &crate::TEST_CHAIN,
            &owner,
            &bind_id,
            KEY_ROLE_TRADE_ONLY,
            &target,
            1,
            10,
            1_100,
            &salt,
        );
        let use_poll = restricted_key_use_digest(
            &crate::TEST_CHAIN,
            &owner,
            &bind_id,
            KEY_ROLE_POLL_ONLY,
            &target,
            1,
            10,
            1_100,
            &salt,
        );
        assert_ne!(use_trade, use_poll);
        // The same order signed under another bind of the key is another id.
        let rebound = restricted_key_use_digest(
            &crate::TEST_CHAIN,
            &owner,
            &Hash32::from_bytes([8; 32]),
            KEY_ROLE_TRADE_ONLY,
            &target,
            1,
            10,
            1_100,
            &salt,
        );
        assert_ne!(use_trade, rebound);
        let proxy = crate::keys::account_keypair(&[2; 32]).public_key();
        let bind2 = trade_key_bind_digest(&crate::TEST_CHAIN, &owner, &proxy, &band(), &salt);
        assert_ne!(bind2, use_trade);
        let fee = Amount::from_bits(500);
        assert_ne!(
            restricted_key_signing_digest(&crate::TEST_CHAIN, &bind2, fee),
            restricted_key_signing_digest(&crate::TEST_CHAIN, &use_trade, fee)
        );
        assert_ne!(
            restricted_key_signing_digest(&crate::TEST_CHAIN, &bind2, fee),
            bind2
        );
    }

    #[test]
    fn agent_quota_policy_enforces_kill_switch_caps_and_allowlist() {
        let agent_pk = crate::keys::account_keypair(&[0x55; 32]).public_key();
        let api_provider = Address::from_bytes([0x11; 32]);
        let compute_vendor = Address::from_bytes([0x22; 32]);
        let attacker = Address::from_bytes([0x99; 32]);

        let mut policy = AgentQuotaPolicy {
            agent_key: agent_pk,
            max_bits_per_epoch: 1_000,
            max_bits_per_tx: 400,
            allowed_recipients: alloc::vec![api_provider, compute_vendor],
            revoked_by_owner: false,
            expiry_epoch: Some(500),
        };
        assert_eq!(MAX_AGENT_POLICIES_PER_ACCOUNT, 16);
        assert_eq!(MAX_AGENT_ALLOWLIST, 16);

        // Canonical encode/decode roundtrip (both Some and None expiry_epoch).
        let raw = policy.encode().unwrap();
        assert_eq!(AgentQuotaPolicy::decode(&raw), Some(policy.clone()));
        assert!(!policy.is_expired_at(499));
        assert!(policy.is_expired_at(500));
        assert!(policy.is_expired_at(501));
        assert_eq!(
            policy.check_spend_at_epoch(100, 0, &api_provider, 499),
            Ok(100)
        );
        assert!(
            policy
                .check_spend_at_epoch(100, 0, &api_provider, 500)
                .is_err()
        );

        let mut bad_flag = raw.clone();
        bad_flag[67 + 2 * 32] = 2;
        assert_eq!(AgentQuotaPolicy::decode(&bad_flag), None);
        assert_eq!(AgentQuotaPolicy::decode(&raw[..raw.len() - 1]), None);

        let no_expiry = AgentQuotaPolicy {
            expiry_epoch: None,
            ..policy.clone()
        };
        let raw_none = no_expiry.encode().unwrap();
        assert_eq!(AgentQuotaPolicy::decode(&raw_none), Some(no_expiry.clone()));
        assert!(!no_expiry.is_expired_at(u64::MAX));

        // Valid spends accumulate cleanly up to epoch cap.
        let s1 = policy.check_spend(400, 0, &api_provider).unwrap();
        assert_eq!(s1, 400);
        let s2 = policy.check_spend(400, s1, &compute_vendor).unwrap();
        assert_eq!(s2, 800);
        let s3 = policy.check_spend(200, s2, &api_provider).unwrap();
        assert_eq!(s3, 1_000);

        // Per-epoch cap exceeded (and overflow checked).
        assert!(policy.check_spend(1, s3, &api_provider).is_err());
        assert!(policy.check_spend(1, u128::MAX, &api_provider).is_err());

        // Per-tx cap exceeded.
        assert!(policy.check_spend(401, 0, &api_provider).is_err());

        // Zero amount rejected.
        assert!(policy.check_spend(0, 0, &api_provider).is_err());

        // Non-allowlisted recipient rejected.
        assert!(policy.check_spend(10, 0, &attacker).is_err());

        // Immediate owner kill-switch blocks even valid allowlisted spends.
        policy.revoke();
        assert!(policy.revoked_by_owner);
        assert!(policy.check_spend(10, 0, &api_provider).is_err());

        // Empty allowlist permits any recipient while still enforcing caps.
        let open_policy = AgentQuotaPolicy {
            allowed_recipients: Vec::new(),
            revoked_by_owner: false,
            ..policy.clone()
        };
        assert_eq!(open_policy.check_spend(100, 0, &attacker), Ok(100));

        // Oversized allowlist (> 16) rejected.
        let over_allowlist = AgentQuotaPolicy {
            allowed_recipients: (0..=MAX_AGENT_ALLOWLIST)
                .map(|i| Address::from_bytes([i as u8; 32]))
                .collect(),
            revoked_by_owner: false,
            ..policy
        };
        assert!(over_allowlist.check_spend(10, 0, &api_provider).is_err());
    }

    #[test]
    fn s7_agent_quota_policy_salted_codec_and_epoch_salt_roundtrip() {
        let owner = Address::from_bytes([0x11; 32]);
        let agent = Address::from_bytes([0x22; 32]);
        let s_active = agent_quota_policy_epoch_salt(EpochId(42), &owner, &agent, false);
        let s_revoked = agent_quota_policy_epoch_salt(EpochId(42), &owner, &agent, true);
        let s_next = agent_quota_policy_epoch_salt(EpochId(43), &owner, &agent, false);
        assert_ne!(s_active, [0u8; 16]);
        assert_ne!(s_active, s_revoked);
        assert_ne!(s_active, s_next);

        let agent_pk =
            xcr_crypto::Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x33; 32])
                .public_key();
        let policy = AgentQuotaPolicy {
            agent_key: agent_pk,
            max_bits_per_epoch: 10_000,
            max_bits_per_tx: 2_500,
            allowed_recipients: alloc::vec![Address::from_bytes([0x44; 32])],
            revoked_by_owner: false,
            expiry_epoch: Some(100),
        };

        // Plain payload decodes with salt = None.
        let plain = policy.encode().unwrap();
        assert_eq!(
            decode_salted_agent_quota_policy(&plain),
            Some((policy.clone(), None))
        );

        // Salted payload roundtrips and rejects all-zero salt.
        assert_eq!(encode_salted_agent_quota_policy(&policy, &[0u8; 16]), None);
        let salted = encode_salted_agent_quota_policy(&policy, &s_active).unwrap();
        assert_eq!(
            decode_salted_agent_quota_policy(&salted),
            Some((policy.clone(), Some(s_active)))
        );

        let mut zero_salted = plain;
        zero_salted.extend_from_slice(&[0u8; 16]);
        assert_eq!(decode_salted_agent_quota_policy(&zero_salted), None);
    }
}
