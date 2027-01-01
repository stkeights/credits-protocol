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

//! **Order book, converting payments and fees paid in tokens.**
//!
//! 1. **Order book (`LimitOrder`):** Makers post `Ask` (sell `asset_id` for `XCR`) or
//!    `Bid` (buy `asset_id` with escrowed `XCR`) orders matched via deterministic price-time
//!    priority at the maker's resting price (**zero EVM sandwich `MEV`**, zero `approve()` drainers).
//! 2. **Converting payments:** pay with token A while the recipient gets exact `XCR`, or token B
//!    (`A -> XCR -> B` across two order books), in one atomic step.
//! 3. **Fee paid in token:** someone holding no `XCR` can still send a token, by offering
//!    `fee_token_units` of it. The offer is sold at the best resting bids to pay the network fee.

use alloc::vec::Vec;
use core::cmp::Reverse;
use xcr_crypto::{PublicKey, Signature, SignatureScheme, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

/// Maximum number of batch-auction orders admitted per pool per epoch.
pub const MAX_BATCH_AUCTION_ORDERS_PER_POOL_EPOCH: usize = 1_024;

/// Canonical fixed byte length of an encoded [`BatchAuctionOrder`] (`32 + 32 + 1 + 16 + 16 + 16`).
pub const BATCH_AUCTION_ORDER_WIRE_BYTES: usize = 113;

/// Maximum agile signature byte length inside an encoded [`SignedBatchAuctionOrder`] (`64 KiB`,
/// accommodating post-quantum schemes including `SLH-DSA-256s`).
pub const MAX_SIGNED_BATCH_ORDER_SIG_BYTES: usize = 64 * 1024;

/// A cryptographically authenticated [`BatchAuctionOrder`] paired with the owner's public key
/// and agile signature (`S7`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedBatchAuctionOrder {
    pub order: BatchAuctionOrder,
    pub owner_pubkey: PublicKey,
    pub signature_bytes: Vec<u8>,
}

/// Computes the canonical chain-bound commit identifier for `SubmitBatchAuctionCommit` (`tag 105`),
/// domain-separated under `"XCR.DEX.AUCTION_COMMIT.V1"` over
/// `(chain, owner, asset_id, commit_wave, ciphertext_hash, bond_fee)` (`S7`).
#[must_use]
pub fn batch_auction_commit_id(
    chain: &ChainDomain,
    owner: &Address,
    asset_id: &Hash32,
    commit_wave: u64,
    ciphertext_hash: &Hash32,
    bond_fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.DEX.AUCTION_COMMIT.V1",
        chain,
        &[
            owner.as_bytes(),
            asset_id.as_bytes(),
            &commit_wave.to_le_bytes(),
            ciphertext_hash.as_bytes(),
            &bond_fee.bits().to_le_bytes(),
        ],
    )
}

/// Canonical domain-separated reveal nullifier recorded when `RevealBatchAuctionOrder` (`tag 106`)
/// reveals `commit_id` and releases its locked state bond (`S7`).
#[must_use]
pub fn batch_auction_reveal_nullifier(chain: &ChainDomain, commit_id: &Hash32) -> Hash32 {
    chain_domain_hash("XCR.DEX.AUCTION_REVEAL.V1", chain, &[commit_id.as_bytes()])
}

/// Encodes a [`BatchAuctionOrder`] canonically into [`BATCH_AUCTION_ORDER_WIRE_BYTES`] (`113`)
/// bytes: `order_id(32) || owner(32) || is_bid(1) || limit_price(16) || units(16) || fee(16)`.
#[must_use]
pub fn encode_batch_auction_order_wire(
    order: &BatchAuctionOrder,
) -> [u8; BATCH_AUCTION_ORDER_WIRE_BYTES] {
    let mut out = [0u8; BATCH_AUCTION_ORDER_WIRE_BYTES];
    out[0..32].copy_from_slice(order.order_id.as_bytes());
    out[32..64].copy_from_slice(order.owner.as_bytes());
    out[64] = u8::from(order.is_bid);
    out[65..81].copy_from_slice(&order.limit_price_bits.to_le_bytes());
    out[81..97].copy_from_slice(&order.units.to_le_bytes());
    out[97..113].copy_from_slice(&order.fee_bits.to_le_bytes());
    out
}

/// Decodes a canonical 113-byte [`BatchAuctionOrder`] produced by
/// [`encode_batch_auction_order_wire`]. Never panics on untrusted input.
#[must_use]
pub fn decode_batch_auction_order_wire(bytes: &[u8]) -> Option<BatchAuctionOrder> {
    if bytes.len() != BATCH_AUCTION_ORDER_WIRE_BYTES {
        return None;
    }
    let order_id = Hash32::from_bytes(bytes.get(0..32)?.try_into().ok()?);
    let owner = Address::from_bytes(bytes.get(32..64)?.try_into().ok()?);
    let is_bid = match *bytes.get(64)? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let limit_price_bits = u128::from_le_bytes(bytes.get(65..81)?.try_into().ok()?);
    let units = u128::from_le_bytes(bytes.get(81..97)?.try_into().ok()?);
    let fee_bits = u128::from_le_bytes(bytes.get(97..113)?.try_into().ok()?);
    Some(BatchAuctionOrder {
        order_id,
        owner,
        is_bid,
        limit_price_bits,
        units,
        fee_bits,
    })
}

/// Encodes a cryptographically signed [`SignedBatchAuctionOrder`] for `ClearBatchAuction`
/// (`tag 107`, `S7`):
/// `order_bytes (113 B) || owner_pubkey.scheme (u8) || owner_pubkey.merkle_root (32 B) ||
/// sig_len (u32 LE, 1..=65536) || signature_bytes`.
#[must_use]
pub fn encode_signed_batch_auction_order(signed: &SignedBatchAuctionOrder) -> Option<Vec<u8>> {
    if signed.signature_bytes.is_empty()
        || signed.signature_bytes.len() > MAX_SIGNED_BATCH_ORDER_SIG_BYTES
    {
        return None;
    }
    let sig_len = u32::try_from(signed.signature_bytes.len()).ok()?;
    let order_bytes = encode_batch_auction_order_wire(&signed.order);
    let mut out = Vec::with_capacity(
        BATCH_AUCTION_ORDER_WIRE_BYTES + 1 + 32 + 4 + signed.signature_bytes.len(),
    );
    out.extend_from_slice(&order_bytes);
    out.push(signed.owner_pubkey.scheme as u8);
    out.extend_from_slice(signed.owner_pubkey.merkle_root.as_bytes());
    out.extend_from_slice(&sig_len.to_le_bytes());
    out.extend_from_slice(&signed.signature_bytes);
    Some(out)
}

/// Decodes a canonical [`SignedBatchAuctionOrder`] produced by
/// [`encode_signed_batch_auction_order`], strictly rejecting raw unsigned 113-byte orders, empty
/// signatures, unknown signature schemes, oversized signatures, and trailing bytes (`S7`).
#[must_use]
pub fn decode_signed_batch_auction_order(bytes: &[u8]) -> Option<SignedBatchAuctionOrder> {
    let min_len = BATCH_AUCTION_ORDER_WIRE_BYTES + 1 + 32 + 4 + 1;
    if bytes.len() < min_len {
        return None;
    }
    let order = decode_batch_auction_order_wire(bytes.get(..BATCH_AUCTION_ORDER_WIRE_BYTES)?)?;
    let scheme = SignatureScheme::from_u8(*bytes.get(BATCH_AUCTION_ORDER_WIRE_BYTES)?)?;
    let root_start = BATCH_AUCTION_ORDER_WIRE_BYTES + 1;
    let root_end = root_start + 32;
    let merkle_root = Hash32::from_bytes(bytes.get(root_start..root_end)?.try_into().ok()?);
    let sig_len = u32::from_le_bytes(bytes.get(root_end..root_end + 4)?.try_into().ok()?) as usize;
    if sig_len == 0 || sig_len > MAX_SIGNED_BATCH_ORDER_SIG_BYTES {
        return None;
    }
    let sig_start = root_end + 4;
    let sig_end = sig_start.checked_add(sig_len)?;
    if sig_end != bytes.len() {
        return None;
    }
    let signature_bytes = bytes.get(sig_start..sig_end)?.to_vec();
    Some(SignedBatchAuctionOrder {
        order,
        owner_pubkey: PublicKey {
            scheme,
            merkle_root,
        },
        signature_bytes,
    })
}

/// Limit order submitted to a uniform-clearing-price epoch batch auction (zero front-running /
/// sandwich MEV).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchAuctionOrder {
    pub order_id: Hash32,
    pub owner: Address,
    /// `true` = bid (buy units at `<= limit_price_bits`), `false` = ask (sell units at `>= limit_price_bits`).
    pub is_bid: bool,
    pub limit_price_bits: u128,
    pub units: u128,
    pub fee_bits: u128,
}

impl BatchAuctionOrder {
    /// Checked order notional `units * limit_price_bits`, returning `None` on `u128` overflow
    /// (`[H-07]`).
    #[inline]
    pub const fn checked_notional_bits(&self) -> Option<u128> {
        self.units.checked_mul(self.limit_price_bits)
    }

    /// Validates admission bounds: `units > 0`, `limit_price_bits > 0`, and neither
    /// `units * limit_price_bits` nor `notional + fee_bits` overflows `u128` (`[H-07]`).
    pub fn validate(&self) -> Result<u128, &'static str> {
        if self.units == 0 || self.limit_price_bits == 0 {
            return Err("batch auction order units and limit_price_bits must be > 0");
        }
        let notional = self
            .checked_notional_bits()
            .ok_or("batch auction order notional units * limit_price_bits overflows u128")?;
        notional
            .checked_add(self.fee_bits)
            .ok_or("batch auction order notional + fee_bits overflows u128")?;
        Ok(notional)
    }
}

/// Deterministic fill produced by [`clear_uniform_price_batch_auction`] at the single uniform
/// clearing price.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchAuctionFill {
    pub order_id: Hash32,
    pub owner: Address,
    pub is_bid: bool,
    pub filled_units: u128,
    pub clearing_price_bits: u128,
}

impl BatchAuctionFill {
    /// Checked settlement notional `filled_units * clearing_price_bits` (`[H-07]`).
    #[inline]
    pub const fn checked_notional_bits(&self) -> Option<u128> {
        self.filled_units.checked_mul(self.clearing_price_bits)
    }
}

/// Output of [`clear_uniform_price_batch_auction`]: single uniform clearing price, exact matched
/// unit volume, and canonically ordered per-order fills.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchAuctionClearResult {
    pub clearing_price_bits: u128,
    pub total_matched_units: u128,
    pub fills: Vec<BatchAuctionFill>,
}

impl BatchAuctionClearResult {
    /// Checked total single-side cleared notional `total_matched_units * clearing_price_bits`.
    #[inline]
    pub const fn total_notional_bits(&self) -> Option<u128> {
        self.total_matched_units
            .checked_mul(self.clearing_price_bits)
    }
}

/// Allocates `target_units` across `side_orders` (already grouped in price-priority order, with
/// ties broken by `order_id` ascending) via full fill on strictly better levels and deterministic
/// pro-rata (largest-remainder, `order_id` tie-broken) allocation at the marginal price level.
fn allocate_batch_side(
    side_orders: &[BatchAuctionOrder],
    target_units: u128,
    clearing_price_bits: u128,
    out_fills: &mut Vec<BatchAuctionFill>,
) -> Result<(), &'static str> {
    let mut remaining = target_units;
    let mut cumulative_notional = 0u128;
    let mut i = 0usize;
    while i < side_orders.len() && remaining > 0 {
        let price = side_orders[i].limit_price_bits;
        let start = i;
        let mut level_total = 0u128;
        while i < side_orders.len() && side_orders[i].limit_price_bits == price {
            level_total = level_total
                .checked_add(side_orders[i].units)
                .ok_or("batch auction level volume overflow")?;
            i += 1;
        }
        let level = &side_orders[start..i];
        if remaining >= level_total {
            for ord in level {
                let fill_notional = ord
                    .units
                    .checked_mul(clearing_price_bits)
                    .ok_or("batch auction fill notional overflow")?;
                cumulative_notional = cumulative_notional
                    .checked_add(fill_notional)
                    .ok_or("batch auction cumulative side notional overflow")?;
                out_fills.push(BatchAuctionFill {
                    order_id: ord.order_id,
                    owner: ord.owner,
                    is_bid: ord.is_bid,
                    filled_units: ord.units,
                    clearing_price_bits,
                });
            }
            remaining = remaining
                .checked_sub(level_total)
                .ok_or("batch auction remaining volume underflow")?;
        } else {
            let mut shares: Vec<(usize, u128, u128)> = Vec::with_capacity(level.len());
            let mut allocated_sum = 0u128;
            for (idx, ord) in level.iter().enumerate() {
                let (base, rem_num) =
                    crate::amm_pools::mul_div_rem_u128(remaining, ord.units, level_total)
                        .ok_or("batch auction pro-rata overflow")?;
                allocated_sum = allocated_sum
                    .checked_add(base)
                    .ok_or("batch auction allocation overflow")?;
                shares.push((idx, base, rem_num));
            }
            let mut leftover = remaining
                .checked_sub(allocated_sum)
                .ok_or("batch auction remainder underflow")?;
            let mut order_indices: Vec<usize> = (0..level.len()).collect();
            order_indices.sort_by(|&a, &b| {
                Reverse(shares[a].2)
                    .cmp(&Reverse(shares[b].2))
                    .then_with(|| {
                        level[a]
                            .order_id
                            .as_bytes()
                            .cmp(level[b].order_id.as_bytes())
                    })
            });
            for idx in order_indices {
                if leftover == 0 {
                    break;
                }
                if shares[idx].1 < level[idx].units {
                    shares[idx].1 = shares[idx]
                        .1
                        .checked_add(1)
                        .ok_or("batch auction pro-rata remainder overflow")?;
                    leftover = leftover
                        .checked_sub(1)
                        .ok_or("batch auction leftover underflow")?;
                }
            }
            for (idx, filled, _) in shares {
                if filled > 0 {
                    let fill_notional = filled
                        .checked_mul(clearing_price_bits)
                        .ok_or("batch auction fill notional overflow")?;
                    cumulative_notional = cumulative_notional
                        .checked_add(fill_notional)
                        .ok_or("batch auction cumulative side notional overflow")?;
                    let ord = &level[idx];
                    out_fills.push(BatchAuctionFill {
                        order_id: ord.order_id,
                        owner: ord.owner,
                        is_bid: ord.is_bid,
                        filled_units: filled,
                        clearing_price_bits,
                    });
                }
            }
            remaining = 0;
        }
    }
    if remaining != 0 {
        return Err("batch auction allocation failed to match cleared volume");
    }
    Ok(())
}

/// Clears a pool-epoch batch auction at the exact single volume-maximizing uniform clearing price
/// with deterministic tie-breaking (minimum order imbalance, then exact integer midpoint, then
/// `order_id` ascending) and pro-rata fills at the marginal price level.
///
/// Order-permutation invariant: any permutation of `orders` produces bit-for-bit identical output,
/// eliminating intra-epoch front-running and sandwich MEV. Enforces checked `u128` notional
/// arithmetic across order admission, clearing, and per-fill settlement (`[H-07]`).
pub fn clear_uniform_price_batch_auction(
    orders: &[BatchAuctionOrder],
) -> Result<BatchAuctionClearResult, &'static str> {
    if orders.len() > MAX_BATCH_AUCTION_ORDERS_PER_POOL_EPOCH {
        return Err("batch auction exceeds MAX_BATCH_AUCTION_ORDERS_PER_POOL_EPOCH");
    }
    if orders.is_empty() {
        return Ok(BatchAuctionClearResult {
            clearing_price_bits: 0,
            total_matched_units: 0,
            fills: Vec::new(),
        });
    }

    let mut canonical: Vec<BatchAuctionOrder> = orders.to_vec();
    for ord in &canonical {
        ord.validate()?;
    }
    canonical.sort_by(|a, b| a.order_id.as_bytes().cmp(b.order_id.as_bytes()));
    if canonical.windows(2).any(|w| w[0].order_id == w[1].order_id) {
        return Err("duplicate order_id in batch auction");
    }

    let mut bids: Vec<BatchAuctionOrder> = Vec::new();
    let mut asks: Vec<BatchAuctionOrder> = Vec::new();
    let mut candidate_prices: Vec<u128> = Vec::with_capacity(canonical.len());
    let mut total_bid_check = 0u128;
    let mut total_ask_check = 0u128;
    for ord in canonical {
        candidate_prices.push(ord.limit_price_bits);
        if ord.is_bid {
            total_bid_check = total_bid_check
                .checked_add(ord.units)
                .ok_or("batch auction total bid volume overflow")?;
            bids.push(ord);
        } else {
            total_ask_check = total_ask_check
                .checked_add(ord.units)
                .ok_or("batch auction total ask volume overflow")?;
            asks.push(ord);
        }
    }
    if bids.is_empty() || asks.is_empty() {
        return Ok(BatchAuctionClearResult {
            clearing_price_bits: 0,
            total_matched_units: 0,
            fills: Vec::new(),
        });
    }

    candidate_prices.sort_unstable();
    candidate_prices.dedup();
    bids.sort_by(|a, b| {
        Reverse(a.limit_price_bits)
            .cmp(&Reverse(b.limit_price_bits))
            .then_with(|| a.order_id.as_bytes().cmp(b.order_id.as_bytes()))
    });
    asks.sort_by(|a, b| {
        a.limit_price_bits
            .cmp(&b.limit_price_bits)
            .then_with(|| a.order_id.as_bytes().cmp(b.order_id.as_bytes()))
    });

    // Evaluate executable volume V(p) = min(B(p), S(p)) and imbalance |B(p) - S(p)| at each price.
    let mut best_volume = 0u128;
    let mut best_imbalance = u128::MAX;
    let mut p_lo = 0u128;
    let mut p_hi = 0u128;

    for &p in &candidate_prices {
        let mut b_vol = 0u128;
        for b in &bids {
            if b.limit_price_bits >= p {
                b_vol = b_vol
                    .checked_add(b.units)
                    .ok_or("batch auction bid cumulative volume overflow")?;
            } else {
                break;
            }
        }
        let mut s_vol = 0u128;
        for a in &asks {
            if a.limit_price_bits <= p {
                s_vol = s_vol
                    .checked_add(a.units)
                    .ok_or("batch auction ask cumulative volume overflow")?;
            } else {
                break;
            }
        }
        let matched = b_vol.min(s_vol);
        if matched == 0 {
            continue;
        }
        let imbalance = b_vol.abs_diff(s_vol);
        if matched > best_volume || (matched == best_volume && imbalance < best_imbalance) {
            best_volume = matched;
            best_imbalance = imbalance;
            p_lo = p;
            p_hi = p;
        } else if matched == best_volume && imbalance == best_imbalance {
            p_hi = p;
        }
    }

    if best_volume == 0 {
        return Ok(BatchAuctionClearResult {
            clearing_price_bits: 0,
            total_matched_units: 0,
            fills: Vec::new(),
        });
    }

    let clearing_price_bits = p_lo
        .checked_add((p_hi - p_lo) / 2)
        .ok_or("batch auction clearing price overflow")?;
    // Guarantee total cleared settlement notional (`best_volume * clearing_price_bits`) fits u128
    // before emitting fills so downstream bid/ask settlement can never overflow (`[H-07]`).
    best_volume.checked_mul(clearing_price_bits).ok_or(
        "batch auction cleared notional total_matched_units * clearing_price_bits overflows u128",
    )?;

    let eligible_bids: Vec<BatchAuctionOrder> = bids
        .into_iter()
        .filter(|b| b.limit_price_bits >= clearing_price_bits)
        .collect();
    let eligible_asks: Vec<BatchAuctionOrder> = asks
        .into_iter()
        .filter(|a| a.limit_price_bits <= clearing_price_bits)
        .collect();

    let mut fills = Vec::with_capacity(eligible_bids.len() + eligible_asks.len());
    allocate_batch_side(&eligible_bids, best_volume, clearing_price_bits, &mut fills)?;
    allocate_batch_side(&eligible_asks, best_volume, clearing_price_bits, &mut fills)?;
    fills.sort_by(|a, b| a.order_id.as_bytes().cmp(b.order_id.as_bytes()));

    Ok(BatchAuctionClearResult {
        clearing_price_bits,
        total_matched_units: best_volume,
        fills,
    })
}

/// Signed Layer-1 limit order on the `(asset_id / XCR)` native orderbook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitOrder {
    pub order_id: Hash32,
    pub maker: Address,
    pub maker_pubkey: PublicKey,
    pub asset_id: Hash32,
    /// `true` = Ask (selling `asset_units` for `XCR`), `false` = Bid (buying `asset_units` with `XCR`).
    pub is_sell_asset: bool,
    pub asset_units: u64,
    /// Price per `1` asset unit expressed in `XCR` bits (`1 XCR = 1_000_000_000_000 bits`).
    pub price_bits_per_unit: u128,
    pub immediate_or_cancel: bool,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub signature_bytes: Vec<u8>,
}

impl LimitOrder {
    #[allow(clippy::too_many_arguments)]
    pub fn compute_id(
        chain: &ChainDomain,
        maker: &Address,
        asset_id: &Hash32,
        is_sell_asset: bool,
        asset_units: u64,
        price_bits_per_unit: u128,
        immediate_or_cancel: bool,
        fee: Amount,
        salt: &[u8; 16],
    ) -> Hash32 {
        chain_domain_hash(
            "XCR.ORDER_BOOK.ORDER_ID.V2",
            chain,
            &[
                maker.as_bytes(),
                asset_id.as_bytes(),
                &[is_sell_asset as u8],
                &asset_units.to_le_bytes(),
                &price_bits_per_unit.to_le_bytes(),
                &[immediate_or_cancel as u8],
                &fee.bits().to_le_bytes(),
                salt,
            ],
        )
    }

    /// Computes exact total `XCR` bits required for `units * price_bits_per_unit` using `u128` overflow checks.
    pub fn checked_quote_bits(units: u64, price_bits_per_unit: u128) -> Option<u128> {
        u128::from(units).checked_mul(price_bits_per_unit)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(
        chain: &ChainDomain,
        master_seed: &[u8; 32],
        asset_id: Hash32,
        is_sell_asset: bool,
        asset_units: u64,
        price_bits_per_unit: u128,
        immediate_or_cancel: bool,
        fee: Amount,
        salt: [u8; 16],
    ) -> Result<Self, &'static str> {
        if asset_units == 0 || price_bits_per_unit == 0 {
            return Err("asset_units and price_bits_per_unit must be > 0");
        }
        if Self::checked_quote_bits(asset_units, price_bits_per_unit).is_none() {
            return Err("order quote overflows u128 XCR bits");
        }
        let mut kp = crate::keys::account_keypair(master_seed);
        let maker = kp.address();
        let maker_pubkey = kp.public_key();
        let order_id = Self::compute_id(
            chain,
            &maker,
            &asset_id,
            is_sell_asset,
            asset_units,
            price_bits_per_unit,
            immediate_or_cancel,
            fee,
            &salt,
        );
        let signature_bytes = crate::keys::sign_self_contained(&mut kp, order_id.as_bytes());
        Ok(Self {
            order_id,
            maker,
            maker_pubkey,
            asset_id,
            is_sell_asset,
            asset_units,
            price_bits_per_unit,
            immediate_or_cancel,
            fee,
            salt,
            signature_bytes,
        })
    }

    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    #[must_use]
    pub fn verify(&self, chain: &ChainDomain) -> bool {
        self.verify_in(&crate::key_rotation::NotRotated, chain)
    }

    /// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
    #[must_use]
    pub fn verify_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
    ) -> bool {
        if self.asset_units == 0
            || self.price_bits_per_unit == 0
            || Self::checked_quote_bits(self.asset_units, self.price_bits_per_unit).is_none()
            || !crate::key_rotation::may_act(keys, &self.maker, &self.maker_pubkey)
        {
            return false;
        }
        let expected = Self::compute_id(
            chain,
            &self.maker,
            &self.asset_id,
            self.is_sell_asset,
            self.asset_units,
            self.price_bits_per_unit,
            self.immediate_or_cancel,
            self.fee,
            &self.salt,
        );
        if expected != self.order_id {
            return false;
        }
        let Some(sig) = Signature::from_bytes(&self.signature_bytes) else {
            return false;
        };
        self.maker_pubkey.verify(self.order_id.as_bytes(), &sig)
    }
}

pub fn order_cancel_digest(chain: &ChainDomain, maker: &Address, order_id: &Hash32) -> Hash32 {
    chain_domain_hash(
        "XCR.ORDER_BOOK.CANCEL.V2",
        chain,
        &[maker.as_bytes(), order_id.as_bytes()],
    )
}

pub fn sign_order_cancel(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    order_id: &Hash32,
) -> (Address, PublicKey, Vec<u8>) {
    let mut kp = crate::keys::account_keypair(master_seed);
    let maker = kp.address();
    let digest = order_cancel_digest(chain, &maker, order_id);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
    (maker, kp.public_key(), signature_bytes)
}

pub use crate::token_payments::{
    converting_payment_digest, sign_converting_payment, sign_token_fee_transfer,
    token_fee_transfer_digest,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dex_limit_order_signature_and_quote_verify() {
        let asset = Hash32::from_bytes([0x44; 32]);
        let ord = LimitOrder::sign_new(
            &crate::TEST_CHAIN,
            &[0x11; 32],
            asset,
            false,
            100,
            25_000,
            false,
            Amount::from_bits(500),
            [1u8; 16],
        )
        .unwrap();
        assert!(ord.verify(&crate::TEST_CHAIN));
        assert_eq!(LimitOrder::checked_quote_bits(100, 25_000), Some(2_500_000));

        // Prices and quotes above u64::MAX succeed in u128 without truncation.
        let wide_price = u128::from(u64::MAX) + 1_000;
        let wide_ord = LimitOrder::sign_new(
            &crate::TEST_CHAIN,
            &[0x11; 32],
            asset,
            false,
            10,
            wide_price,
            false,
            Amount::from_bits(500),
            [2u8; 16],
        )
        .unwrap();
        assert!(wide_ord.verify(&crate::TEST_CHAIN));
        assert_eq!(
            LimitOrder::checked_quote_bits(10, wide_price),
            Some(10 * wide_price)
        );
        assert_eq!(LimitOrder::checked_quote_bits(2, u128::MAX), None);
    }

    #[test]
    fn uniform_price_batch_auction_clears_deterministically_and_enforces_cap() {
        let mk = |id_byte: u8, is_bid: bool, price: u128, units: u128| BatchAuctionOrder {
            order_id: Hash32([id_byte; 32]),
            owner: Address::from_bytes([id_byte; 32]),
            is_bid,
            limit_price_bits: price,
            units,
            fee_bits: 10,
        };

        // 1. Midpoint clearing when bid & ask cross with equal volume:
        let cross = [mk(1, true, 120, 50), mk(2, false, 100, 50)];
        let res_cross = clear_uniform_price_batch_auction(&cross).unwrap();
        assert_eq!(res_cross.clearing_price_bits, 110);
        assert_eq!(res_cross.total_matched_units, 50);
        assert_eq!(res_cross.fills.len(), 2);
        assert!(res_cross.fills.iter().all(|f| f.clearing_price_bits == 110));

        // 2. Pro-rata allocation at marginal price + full fills on strictly better prices:
        //    Bids: 10 @ 120 (strict), 6 @ 100 (marginal), 4 @ 100 (marginal)
        //    Asks: 15 @ 100
        //    Clearing price = 100, total matched = 15 (strict bid gets 10; marginal bids split 5 as 3 & 2).
        let book = [
            mk(0x01, true, 120, 10),
            mk(0x02, true, 100, 6),
            mk(0x03, true, 100, 4),
            mk(0x04, false, 100, 15),
            mk(0x05, true, 90, 20),   // below clearing -> unfilled
            mk(0x06, false, 110, 20), // above clearing -> unfilled
        ];
        let baseline = clear_uniform_price_batch_auction(&book).unwrap();
        assert_eq!(baseline.clearing_price_bits, 100);
        assert_eq!(baseline.total_matched_units, 15);
        assert_eq!(baseline.fills.len(), 4);
        assert_eq!(baseline.fills[0].filled_units, 10); // 0x01
        assert_eq!(baseline.fills[1].filled_units, 3); // 0x02 (60% of 5)
        assert_eq!(baseline.fills[2].filled_units, 2); // 0x03 (40% of 5)
        assert_eq!(baseline.fills[3].filled_units, 15); // 0x04
        let bid_sum: u128 = baseline
            .fills
            .iter()
            .filter(|f| f.is_bid)
            .map(|f| f.filled_units)
            .sum();
        let ask_sum: u128 = baseline
            .fills
            .iter()
            .filter(|f| !f.is_bid)
            .map(|f| f.filled_units)
            .sum();
        assert_eq!(bid_sum, baseline.total_matched_units);
        assert_eq!(ask_sum, baseline.total_matched_units);

        // 3. Permutation invariance: reversing / rotating / shuffling input order produces bit-identical fills!
        let mut perm1 = book;
        perm1.reverse();
        assert_eq!(clear_uniform_price_batch_auction(&perm1).unwrap(), baseline);
        let perm2 = [book[3], book[5], book[2], book[0], book[4], book[1]];
        assert_eq!(clear_uniform_price_batch_auction(&perm2).unwrap(), baseline);
        let perm3 = [book[2], book[1], book[4], book[3], book[5], book[0]];
        assert_eq!(clear_uniform_price_batch_auction(&perm3).unwrap(), baseline);

        // 4. Non-crossing book clears 0 units cleanly.
        let no_cross = [mk(10, true, 99, 10), mk(11, false, 100, 10)];
        let empty_res = clear_uniform_price_batch_auction(&no_cross).unwrap();
        assert_eq!(empty_res.total_matched_units, 0);
        assert_eq!(empty_res.clearing_price_bits, 0);
        assert!(empty_res.fills.is_empty());

        // 5. Enforce 1,024-order per-pool-epoch cap (1,024 succeeds, 1,025 rejects).
        let mut max_orders = Vec::with_capacity(MAX_BATCH_AUCTION_ORDERS_PER_POOL_EPOCH);
        for i in 0..MAX_BATCH_AUCTION_ORDERS_PER_POOL_EPOCH {
            let mut id = [0u8; 32];
            id[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            max_orders.push(BatchAuctionOrder {
                order_id: Hash32(id),
                owner: Address::from_bytes(id),
                is_bid: i % 2 == 0,
                limit_price_bits: 1_000,
                units: 2,
                fee_bits: 1,
            });
        }
        let max_res = clear_uniform_price_batch_auction(&max_orders).unwrap();
        assert_eq!(max_res.clearing_price_bits, 1_000);
        assert_eq!(
            max_res.total_matched_units,
            (MAX_BATCH_AUCTION_ORDERS_PER_POOL_EPOCH as u128 / 2) * 2
        );

        let mut too_many = max_orders;
        too_many.push(BatchAuctionOrder {
            order_id: Hash32([0xff; 32]),
            owner: Address::from_bytes([0xff; 32]),
            is_bid: true,
            limit_price_bits: 1_000,
            units: 1,
            fee_bits: 1,
        });
        assert!(clear_uniform_price_batch_auction(&too_many).is_err());

        // Duplicate order_id rejected.
        assert!(
            clear_uniform_price_batch_auction(&[mk(1, true, 100, 10), mk(1, false, 100, 10)])
                .is_err()
        );
    }

    #[test]
    fn batch_auction_rejects_u128_notional_overflows_without_panicking() {
        let mk =
            |id_byte: u8, is_bid: bool, price: u128, units: u128, fee: u128| BatchAuctionOrder {
                order_id: Hash32([id_byte; 32]),
                owner: Address::from_bytes([id_byte; 32]),
                is_bid,
                limit_price_bits: price,
                units,
                fee_bits: fee,
            };

        // 1. Direct `units * limit_price_bits` overflow on `u128::MAX` rejects cleanly.
        let huge_bid = mk(1, true, u128::MAX, 2, 0);
        assert!(huge_bid.validate().is_err());
        let normal_ask = mk(2, false, 1, 2, 0);
        assert!(clear_uniform_price_batch_auction(&[huge_bid, normal_ask]).is_err());

        // 2. `2^70 * 2^70` overflows `u128` -> rejected cleanly without panic or wrap.
        let big_bid = mk(3, true, 1u128 << 70, 1u128 << 70, 0);
        let big_ask = mk(4, false, 1, 1u128 << 70, 0);
        assert!(clear_uniform_price_batch_auction(&[big_bid, big_ask]).is_err());

        // 3. `notional + fee_bits` overflow rejected at admission.
        let fee_overflow = mk(5, true, u128::MAX, 1, 1);
        assert!(fee_overflow.validate().is_err());
        assert!(clear_uniform_price_batch_auction(&[fee_overflow, mk(6, false, 1, 1, 0)]).is_err());

        // 4. Multi-order aggregate clearing notional overflow:
        //    Each order individually satisfies `units * limit_price_bits <= u128::MAX` (`2e38 <= 3.4e38`),
        //    yet cleared `total_matched_units * clearing_price_bits` = `4e38 > u128::MAX`!
        let bid_a = mk(
            10,
            true,
            10_000_000_000_000_000_000,
            20_000_000_000_000_000_000,
            0,
        );
        let bid_b = mk(
            11,
            true,
            10_000_000_000_000_000_000,
            20_000_000_000_000_000_000,
            0,
        );
        let ask_c = mk(
            12,
            false,
            10_000_000_000_000_000_000,
            20_000_000_000_000_000_000,
            0,
        );
        let ask_d = mk(
            13,
            false,
            10_000_000_000_000_000_000,
            20_000_000_000_000_000_000,
            0,
        );
        assert!(bid_a.validate().is_ok());
        assert!(bid_b.validate().is_ok());
        assert!(ask_c.validate().is_ok());
        assert!(ask_d.validate().is_ok());
        assert!(clear_uniform_price_batch_auction(&[bid_a, bid_b, ask_c, ask_d]).is_err());

        // 5. Large valid non-overflowing auction succeeds and reports exact checked notionals.
        let safe_bid = mk(
            20,
            true,
            1_000_000_000_000_000_000,
            100_000_000_000_000_000_000,
            5,
        );
        let safe_ask = mk(
            21,
            false,
            1_000_000_000_000_000_000,
            100_000_000_000_000_000_000,
            5,
        );
        let res = clear_uniform_price_batch_auction(&[safe_bid, safe_ask]).unwrap();
        assert_eq!(
            res.total_notional_bits(),
            Some(100_000_000_000_000_000_000_000_000_000_000_000_000)
        );
        for fill in &res.fills {
            assert_eq!(fill.checked_notional_bits(), res.total_notional_bits());
        }
    }

    #[test]
    fn s7_batch_auction_commit_reveal_digests_and_signed_wire_roundtrip() {
        let owner = Address::from_bytes([0xA1; 32]);
        let asset_id = Hash32([0xB2; 32]);
        let ct_hash = Hash32([0xC3; 32]);
        let bond = Amount::from_bits(5_000);
        let commit_id =
            batch_auction_commit_id(&crate::TEST_CHAIN, &owner, &asset_id, 12, &ct_hash, bond);
        let other_wave =
            batch_auction_commit_id(&crate::TEST_CHAIN, &owner, &asset_id, 13, &ct_hash, bond);
        assert_ne!(commit_id, other_wave);
        let other_chain = ChainDomain::new("xcr-other", crate::TEST_CHAIN.genesis_hash);
        assert_ne!(
            commit_id,
            batch_auction_commit_id(&other_chain, &owner, &asset_id, 12, &ct_hash, bond)
        );

        let rev_nf = batch_auction_reveal_nullifier(&crate::TEST_CHAIN, &commit_id);
        assert_ne!(rev_nf, commit_id);
        assert_ne!(
            rev_nf,
            batch_auction_reveal_nullifier(&other_chain, &commit_id)
        );

        let order = BatchAuctionOrder {
            order_id: Hash32([0x11; 32]),
            owner,
            is_bid: true,
            limit_price_bits: 1_000,
            units: 50,
            fee_bits: 25,
        };
        let raw_order = encode_batch_auction_order_wire(&order);
        assert_eq!(decode_batch_auction_order_wire(&raw_order), Some(order));
        // Raw unsigned 113-byte order MUST be rejected by `decode_signed_batch_auction_order`.
        assert_eq!(decode_signed_batch_auction_order(&raw_order), None);
        // Invalid bool byte rejected.
        let mut bad_bool = raw_order;
        bad_bool[64] = 2;
        assert_eq!(decode_batch_auction_order_wire(&bad_bool), None);

        let owner_pubkey =
            xcr_crypto::Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x99; 32])
                .public_key();
        let signed = SignedBatchAuctionOrder {
            order,
            owner_pubkey,
            signature_bytes: alloc::vec![0x5A; 128],
        };
        let wire = encode_signed_batch_auction_order(&signed).unwrap();
        assert_eq!(
            decode_signed_batch_auction_order(&wire),
            Some(signed.clone())
        );

        // Trailing bytes, empty signature, and oversized signature all fail closed.
        let mut trailing = wire.clone();
        trailing.push(0);
        assert_eq!(decode_signed_batch_auction_order(&trailing), None);
        let empty_sig = SignedBatchAuctionOrder {
            signature_bytes: Vec::new(),
            ..signed
        };
        assert_eq!(encode_signed_batch_auction_order(&empty_sig), None);
    }
}
