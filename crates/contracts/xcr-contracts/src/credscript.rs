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

//! **`CredScript` — Bounded Deterministic Smart Vault Predicates (`MAST` / Pay-to-Script-Hash)**.
//!
//! A script's result is known before it is sent, and it settles in one round trip:
//! - **Guaranteed termination (`O(1)`, `< 20 µs`):** Strictly loop-free, `<= 64` instructions,
//!   `<= 32` boolean stack depth — zero halting bugs, zero re-entrancy, zero failed-tx gas drain.
//! - **Private until spent (`P2SH`):** On-chain locking commits only to the 32-byte `script_hash`
//!   (`Address(script_hash.0)`), hiding heirs, co-signers, and timelocks until spent.
//! - **Composable multi-output splits:** Spending a `CredScript` vault can atomically distribute
//!   exact payouts across multiple recipients (e.g. `60% / 40%` revenue split or arbiter release).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use xcr_crypto::{
    PublicKey, Signature, SignatureScheme, chain_domain_hash, domain_hash, sha256, zeroize_bytes,
};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

use xcr_codec::hex::{hex_decode, hex_encode};

pub const MAX_CREDSCRIPT_OPS: usize = 64;
pub const MAX_CREDSCRIPT_STACK: usize = 32;
pub const MAX_CREDSCRIPT_COST: u32 = 2_000;
pub const MAX_CREDSCRIPT_SIGOPS: u32 = 16;
pub const COST_CHECKSIG: u32 = 100;
pub const COST_SHA256: u32 = 10;
pub const COST_P2SH_VERIFY: u32 = 50;
pub const COST_BASE_OP: u32 = 1;
pub const MAX_REPEAT_COUNT: u8 = 32;
pub const MAX_REPEAT_DEPTH: u8 = 2;
pub const MAX_REDEEM_SCRIPT_BYTES: usize = 16_384;
/// Bounded covenant opcode tag: verifies `covenant_ctx.recipient == expected`.
pub const OP_CHECK_RECIPIENT: u8 = 22;
/// Bounded covenant opcode tag: verifies `covenant_ctx.amount_bits >= min_amount_bits`.
pub const OP_CHECK_MIN_AMOUNT: u8 = 23;
/// Bounded covenant opcode tag: verifies `covenant_ctx.current_epoch >= unlock_epoch`.
pub const OP_CHECK_LOCK_EPOCHS: u8 = 24;
/// Bounded covenant opcode tag: verifies `oracle_price_bits` is present and within `[min, max]`.
pub const OP_CHECK_ORACLE_PRICE: u8 = 25;
/// Maximum canonical encoded length in bytes of a [`CredScript`] (`MAX_CREDSCRIPT_OPS` worst-case ops).
const MAX_CREDSCRIPT_RAW_BYTES: usize = 1 + MAX_CREDSCRIPT_OPS * (3 + 16 * 33);

/// Static worst-case resource budget returned by [`analyze_script`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScriptCost {
    pub cost: u32,
    pub sigops: u32,
}

/// Error returned by [`analyze_script`], [`CredScript::try_to_bytes`], or
/// [`try_encode_witness_stack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredScriptError {
    Empty,
    TooManyOps,
    InvalidThreshold,
    InvalidRepeat,
    RepeatDepthExceeded,
    SigopsExceeded { sigops: u32, max: u32 },
    CostExceeded { cost: u32, max: u32 },
    EncodingOverflow,
}

impl fmt::Display for CredScriptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("CredScript must contain at least 1 instruction"),
            Self::TooManyOps => write!(f, "CredScript exceeds {MAX_CREDSCRIPT_OPS} instructions"),
            Self::InvalidThreshold => {
                f.write_str("CheckThreshold requires 1 <= k <= keys.len() <= 16")
            }
            Self::InvalidRepeat => f.write_str(
                "Repeat requires 1 <= count <= 32, body_len >= 1, and in-bounds body slice",
            ),
            Self::RepeatDepthExceeded => {
                write!(f, "Repeat nesting depth exceeds {MAX_REPEAT_DEPTH}")
            }
            Self::SigopsExceeded { sigops, max } => {
                write!(f, "CredScript sigops {sigops} exceeds maximum {max}")
            }
            Self::CostExceeded { cost, max } => {
                write!(f, "CredScript cost {cost} exceeds maximum {max}")
            }
            Self::EncodingOverflow => f.write_str("CredScript or witness item exceeds wire limit"),
        }
    }
}

impl core::error::Error for CredScriptError {}

/// Pure, statically bounded predicate instruction set (`CredScript v2`, `E-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredOp {
    PushTrue,
    PushFalse,
    /// Consumes `SignatureBytes` witness item and pushes `pk.verify(spend_digest, sig)`.
    CheckSig(PublicKey),
    /// Consumes `k` distinct `(key_idx, signature_bytes)` witness items and pushes `true` iff `>= k` verify.
    CheckThreshold {
        k: u8,
        keys: Vec<PublicKey>,
    },
    /// Consumes `Preimage32` witness item and pushes `SHA-256(preimage) == expected_hash`.
    Sha256Eq(Hash32),
    /// Pushes `ctx.now_unix >= unlock_unix` (inheritance / dead-man's switch).
    AfterUnix(u64),
    /// Pushes `ctx.now_unix <= deadline_unix` (refund / expiry window).
    BeforeUnix(u64),
    /// Covenant check: pushes `ctx.primary_recipient == expected`.
    RequireRecipient(Address),
    Not,
    And,
    Or,
    // --- CredScript v2 introspection (`E-02`) ---
    /// Pushes `tx.epoch >= min_epoch`.
    TxEpoch(u64),
    /// Pushes `tx.in_amount >= min_amount`.
    MinInAmount(Amount),
    /// Pushes `tx.in_asset == asset`.
    RequireInAsset(Hash32),
    /// Pushes `tx.outputs.len() >= min_count`.
    MinOutCount(u8),
    /// Pushes `tx.outputs.len() <= max_count`.
    MaxOutCount(u8),
    /// Pushes `tx.outputs[index].amount >= min` (or `false` if out of bounds).
    OutAmountAtLeast {
        index: u8,
        min: Amount,
    },
    /// Pushes `tx.outputs[index].asset == asset` (or `false` if out of bounds).
    OutAssetEq {
        index: u8,
        asset: Hash32,
    },
    /// Pushes `tx.outputs[index].script_hash == hash` (or `false` if out of bounds).
    OutScriptHashEq {
        index: u8,
        hash: Hash32,
    },
    /// Statically bounded repetition of the immediately following `body_len` instructions `count`
    /// times (`1 <= count <= 32`, `body_len >= 1`, nesting depth `<= 2`).
    Repeat {
        count: u8,
        body_len: u8,
    },
    /// P2SH sub-script reuse: consumes [`CredWitnessItem::RedeemScript`], checks its
    /// [`CredScript::script_hash`] equals the expected hash, and evaluates it (no nested
    /// `P2shVerify`).
    P2shVerify(Hash32),
    // --- Native bounded covenant opcodes (Stage-2 #8, loop-free, <= 64 ops) ---
    /// Covenant check (`OP_CHECK_RECIPIENT`): pushes `covenant.recipient == expected` (fails closed without [`CovenantEvalCtx`]).
    CheckRecipient(Address),
    /// Covenant check (`OP_CHECK_MIN_AMOUNT`): pushes `covenant.amount_bits >= min_bits` (fails closed without [`CovenantEvalCtx`]).
    CheckMinAmount(u128),
    /// Covenant check (`OP_CHECK_LOCK_EPOCHS`): pushes `covenant.current_epoch >= unlock_epoch` (fails closed without [`CovenantEvalCtx`]).
    CheckLockEpochs(u64),
    /// Covenant check (`OP_CHECK_ORACLE_PRICE`): fails closed if [`CovenantEvalCtx`] or
    /// `oracle_price_bits` is absent or `min_price_bits > max_price_bits`; otherwise pushes
    /// `min_price_bits <= price <= max_price_bits`.
    CheckOraclePrice {
        min_price_bits: u128,
        max_price_bits: u128,
    },
}

/// Witness items consumed sequentially by `CheckSig`, `CheckThreshold`, `Sha256Eq`, and `P2shVerify`.
#[derive(Clone, PartialEq, Eq)]
pub enum CredWitnessItem {
    SignatureBytes(Vec<u8>),
    ThresholdSigs(Vec<(u8, Vec<u8>)>),
    Preimage32([u8; 32]),
    /// Canonical encoded redeem script consumed by [`CredOp::P2shVerify`].
    RedeemScript(Vec<u8>),
}

impl fmt::Debug for CredWitnessItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SignatureBytes(sig) => f.debug_tuple("SignatureBytes").field(sig).finish(),
            Self::ThresholdSigs(sigs) => f.debug_tuple("ThresholdSigs").field(sigs).finish(),
            Self::Preimage32(_) => f.debug_tuple("Preimage32").field(&"<redacted>").finish(),
            Self::RedeemScript(script) => f.debug_tuple("RedeemScript").field(script).finish(),
        }
    }
}

impl Drop for CredWitnessItem {
    fn drop(&mut self) {
        if let Self::Preimage32(ref mut preimage) = *self {
            zeroize_bytes(preimage);
        }
    }
}

/// Output descriptor exposed to `CredScript v2` introspection opcodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredScriptOutput {
    pub recipient: Address,
    pub amount: Amount,
    pub asset: Hash32,
    pub script_hash: Hash32,
}

impl CredScriptOutput {
    /// Builds canonical [`CredScriptOutput`] descriptors for a `SpendScriptVault` payout slice.
    pub fn vec_from_payouts(payouts: &[(Address, Amount)], asset: Hash32) -> Vec<Self> {
        payouts
            .iter()
            .map(|&(recipient, amount)| Self {
                recipient,
                amount,
                asset,
                script_hash: Hash32::ZERO,
            })
            .collect()
    }
}

/// Optional transaction introspection context for `CredScript v2` (`E-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredScriptTxContext<'a> {
    pub epoch: u64,
    pub in_amount: Amount,
    pub in_asset: Hash32,
    pub outputs: &'a [CredScriptOutput],
}

/// Computes the exact worst-case cost and sigop count of `script` in `O(|script|)` time.
///
/// Charges `CheckThreshold` for all `keys.len()` sigops, multiplies each `Repeat` body by `count`,
/// enforces `Repeat` nesting depth `<= MAX_REPEAT_DEPTH`, and rejects scripts exceeding
/// [`MAX_CREDSCRIPT_SIGOPS`] or [`MAX_CREDSCRIPT_COST`].
///
/// # Examples
///
/// ```
/// use xcr_contracts::credscript::{CredOp, CredScript, analyze_script};
///
/// let script = CredScript::new(vec![CredOp::AfterUnix(1_900_000_000)]).unwrap();
/// let cost = analyze_script(&script).unwrap();
/// assert_eq!(cost.sigops, 0);
/// assert!(cost.cost > 0);
/// ```
pub fn analyze_script(script: &CredScript) -> Result<ScriptCost, CredScriptError> {
    if script.ops.is_empty() {
        return Err(CredScriptError::Empty);
    }
    if script.ops.len() > MAX_CREDSCRIPT_OPS {
        return Err(CredScriptError::TooManyOps);
    }
    analyze_slice(&script.ops, 0)
}

#[inline]
fn has_duplicate_keys(keys: &[PublicKey]) -> bool {
    for i in 0..keys.len() {
        if keys[i + 1..].contains(&keys[i]) {
            return true;
        }
    }
    false
}

fn analyze_slice(ops: &[CredOp], depth: u8) -> Result<ScriptCost, CredScriptError> {
    let mut total_cost = 0u32;
    let mut total_sigops = 0u32;
    let mut i = 0usize;
    while i < ops.len() {
        let (op_cost, op_sigops, advance) = match &ops[i] {
            CredOp::CheckSig(_) => (COST_CHECKSIG, 1u32, 1usize),
            CredOp::CheckThreshold { k, keys } => {
                if *k == 0
                    || (*k as usize) > keys.len()
                    || keys.len() > 16
                    || has_duplicate_keys(keys)
                {
                    return Err(CredScriptError::InvalidThreshold);
                }
                let n = u32::try_from(keys.len()).map_err(|_| CredScriptError::InvalidThreshold)?;
                let cost = n
                    .checked_mul(COST_CHECKSIG)
                    .ok_or(CredScriptError::CostExceeded {
                        cost: u32::MAX,
                        max: MAX_CREDSCRIPT_COST,
                    })?;
                (cost, n, 1)
            }
            CredOp::Sha256Eq(_) => (COST_SHA256, 0, 1),
            CredOp::P2shVerify(_) => (COST_P2SH_VERIFY, 0, 1),
            CredOp::Repeat { count, body_len } => {
                if depth >= MAX_REPEAT_DEPTH {
                    return Err(CredScriptError::RepeatDepthExceeded);
                }
                if *count == 0 || *count > MAX_REPEAT_COUNT || *body_len == 0 {
                    return Err(CredScriptError::InvalidRepeat);
                }
                let blen = *body_len as usize;
                let body_start = i + 1;
                let body_end = body_start
                    .checked_add(blen)
                    .ok_or(CredScriptError::InvalidRepeat)?;
                if body_end > ops.len() {
                    return Err(CredScriptError::InvalidRepeat);
                }
                let inner = analyze_slice(&ops[body_start..body_end], depth + 1)?;
                let c = u32::from(*count);
                let cost = inner
                    .cost
                    .checked_mul(c)
                    .and_then(|v| v.checked_add(COST_BASE_OP))
                    .ok_or(CredScriptError::CostExceeded {
                        cost: u32::MAX,
                        max: MAX_CREDSCRIPT_COST,
                    })?;
                let sigops =
                    inner
                        .sigops
                        .checked_mul(c)
                        .ok_or(CredScriptError::SigopsExceeded {
                            sigops: u32::MAX,
                            max: MAX_CREDSCRIPT_SIGOPS,
                        })?;
                (cost, sigops, 1 + blen)
            }
            CredOp::PushTrue
            | CredOp::PushFalse
            | CredOp::AfterUnix(_)
            | CredOp::BeforeUnix(_)
            | CredOp::RequireRecipient(_)
            | CredOp::Not
            | CredOp::And
            | CredOp::Or
            | CredOp::TxEpoch(_)
            | CredOp::MinInAmount(_)
            | CredOp::RequireInAsset(_)
            | CredOp::MinOutCount(_)
            | CredOp::MaxOutCount(_)
            | CredOp::OutAmountAtLeast { .. }
            | CredOp::OutAssetEq { .. }
            | CredOp::OutScriptHashEq { .. }
            | CredOp::CheckRecipient(_)
            | CredOp::CheckMinAmount(_)
            | CredOp::CheckLockEpochs(_)
            | CredOp::CheckOraclePrice { .. } => (COST_BASE_OP, 0, 1),
        };
        total_sigops =
            total_sigops
                .checked_add(op_sigops)
                .ok_or(CredScriptError::SigopsExceeded {
                    sigops: u32::MAX,
                    max: MAX_CREDSCRIPT_SIGOPS,
                })?;
        if total_sigops > MAX_CREDSCRIPT_SIGOPS {
            return Err(CredScriptError::SigopsExceeded {
                sigops: total_sigops,
                max: MAX_CREDSCRIPT_SIGOPS,
            });
        }
        total_cost = total_cost
            .checked_add(op_cost)
            .ok_or(CredScriptError::CostExceeded {
                cost: u32::MAX,
                max: MAX_CREDSCRIPT_COST,
            })?;
        if total_cost > MAX_CREDSCRIPT_COST {
            return Err(CredScriptError::CostExceeded {
                cost: total_cost,
                max: MAX_CREDSCRIPT_COST,
            });
        }
        i += advance;
    }
    Ok(ScriptCost {
        cost: total_cost,
        sigops: total_sigops,
    })
}

/// Deterministic evaluation context passed into `CredScript::evaluate`.
#[derive(Clone, Copy, Debug)]
pub struct CredEvalContext {
    pub spend_digest: Hash32,
    pub now_unix: u64,
    pub primary_recipient: Address,
}

/// Deterministic covenant evaluation context passed into [`CredScript::evaluate_with_covenant`]
/// or [`CredScript::evaluate_payouts_with_context`] for [`OP_CHECK_RECIPIENT`],
/// [`OP_CHECK_MIN_AMOUNT`], [`OP_CHECK_LOCK_EPOCHS`], and [`OP_CHECK_ORACLE_PRICE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CovenantEvalCtx {
    pub recipient: Address,
    pub amount_bits: u128,
    pub current_epoch: u64,
    pub oracle_price_bits: Option<u128>,
}

impl CovenantEvalCtx {
    /// Constructs a deterministic [`CovenantEvalCtx`] from a live `SpendScriptVault` payout
    /// slice, current consensus epoch, and optional on-chain median oracle price (`[S2-CRIT-3]`).
    ///
    /// Returns `None` if `payouts` is empty or the total payout sum overflows `u128`.
    pub fn from_payouts(
        payouts: &[(Address, Amount)],
        current_epoch: u64,
        oracle_price_bits: Option<u128>,
    ) -> Option<Self> {
        let first_recipient = payouts.first()?.0;
        let mut total_bits = 0u128;
        for (_, amt) in payouts {
            total_bits = total_bits.checked_add(amt.bits())?;
        }
        Some(Self {
            recipient: first_recipient,
            amount_bits: total_bits,
            current_epoch,
            oracle_price_bits,
        })
    }
}

/// Bounded deterministic smart-vault predicate program (`xcrscript1_<hex>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredScript {
    pub ops: Vec<CredOp>,
}

impl CredScript {
    pub const PREFIX: &'static str = "xcrscript1_";

    pub fn new(ops: Vec<CredOp>) -> Result<Self, &'static str> {
        let script = Self { ops };
        match analyze_script(&script) {
            Ok(_) => Ok(script),
            Err(CredScriptError::Empty | CredScriptError::TooManyOps) => {
                Err("CredScript must contain 1..=64 instructions")
            }
            Err(CredScriptError::InvalidThreshold) => {
                Err("CheckThreshold requires 1 <= k <= keys.len() <= 16")
            }
            Err(CredScriptError::InvalidRepeat) => {
                Err("Repeat requires 1 <= count <= 32, body_len >= 1, and in-bounds body")
            }
            Err(CredScriptError::RepeatDepthExceeded) => Err("Repeat nesting depth exceeds 2"),
            Err(CredScriptError::SigopsExceeded { .. }) => {
                Err("CredScript exceeds maximum 16 sigops")
            }
            Err(CredScriptError::CostExceeded { .. }) => {
                Err("CredScript exceeds maximum cost budget")
            }
            Err(CredScriptError::EncodingOverflow) => Err("CredScript encoding overflow"),
        }
    }

    /// Ready-made **Dead-Man's Switch / Inheritance Vault**:
    /// Owner can spend anytime (`branch 1`), OR Heir can spend once `now_unix >= unlock_unix` (`branch 2`).
    /// Witness layout: `[SignatureBytes(owner_or_empty), SignatureBytes(heir_or_empty)]`.
    pub fn inheritance_vault(owner: PublicKey, heir: PublicKey, unlock_unix: u64) -> Self {
        Self {
            ops: vec![
                CredOp::CheckSig(owner),
                CredOp::CheckSig(heir),
                CredOp::AfterUnix(unlock_unix),
                CredOp::And,
                CredOp::Or,
            ],
        }
    }

    /// Ready-made **2-of-3 Commercial Escrow Vault** (`buyer`, `seller`, `arbiter`).
    pub fn two_of_three_escrow(buyer: PublicKey, seller: PublicKey, arbiter: PublicKey) -> Self {
        Self {
            ops: vec![CredOp::CheckThreshold {
                k: 2,
                keys: vec![buyer, seller, arbiter],
            }],
        }
    }

    /// Ready-made **2-of-3 Commercial Escrow Vault with timeout refund** (`B-22`): any two of
    /// (`buyer`, `seller`, `arbiter`) can release at any time (mediated dispute resolution), OR the
    /// `refund_to` party alone may reclaim once `now_unix >= refund_after_unix` so funds can never
    /// be stranded by an unresponsive counterparty or arbiter.
    ///
    /// Witness layout: `[threshold shares (3 slots, empty for absent signers)..., SignatureBytes(refund_to_or_empty)]`.
    pub fn two_of_three_escrow_with_timeout(
        buyer: PublicKey,
        seller: PublicKey,
        arbiter: PublicKey,
        refund_to: PublicKey,
        refund_after_unix: u64,
    ) -> Self {
        Self {
            ops: vec![
                CredOp::CheckThreshold {
                    k: 2,
                    keys: vec![buyer, seller, arbiter],
                },
                CredOp::CheckSig(refund_to),
                CredOp::AfterUnix(refund_after_unix),
                CredOp::And,
                CredOp::Or,
            ],
        }
    }

    /// Fallible canonical 32-byte `Pay-to-Script-Hash` (`P2SH`) commitment failing closed on
    /// encoding overflow.
    pub fn try_script_hash(&self) -> Result<Hash32, CredScriptError> {
        let encoded = self.try_to_bytes()?;
        Ok(domain_hash("XCR.CREDSCRIPT.HASH.V1", &[&encoded]))
    }

    /// Canonical 32-byte `Pay-to-Script-Hash` (`P2SH`) commitment hiding the script until spent.
    pub fn script_hash(&self) -> Hash32 {
        let encoded = self.try_to_bytes().unwrap_or_default();
        domain_hash("XCR.CREDSCRIPT.HASH.V1", &[&encoded])
    }

    /// Deterministically evaluates `self` in bounded time using [`analyze_script`] AOT checks.
    pub fn evaluate(&self, witness: &[CredWitnessItem], ctx: &CredEvalContext) -> bool {
        self.evaluate_inner(
            witness,
            &ctx.spend_digest,
            ctx.now_unix,
            None,
            None,
            |expected| ctx.primary_recipient == *expected,
        )
    }

    /// Deterministically evaluates `self` with native covenant context ([`CovenantEvalCtx`]) in
    /// bounded `O(1)` time (`<= MAX_CREDSCRIPT_OPS`, zero loops).
    pub fn evaluate_with_covenant(
        &self,
        witness: &[CredWitnessItem],
        ctx: &CredEvalContext,
        covenant: &CovenantEvalCtx,
    ) -> bool {
        self.evaluate_inner(
            witness,
            &ctx.spend_digest,
            ctx.now_unix,
            None,
            Some(covenant),
            |expected| ctx.primary_recipient == *expected,
        )
    }

    /// Evaluates `self` against the full payout slice (`STATE-07`), requiring `!payouts.is_empty()`
    /// and that every payout recipient equals `expected` when `CredOp::RequireRecipient` runs.
    pub fn evaluate_payouts(
        &self,
        witness: &[CredWitnessItem],
        spend_digest: &Hash32,
        now_unix: u64,
        payouts: &[(Address, Amount)],
    ) -> bool {
        if payouts.is_empty() {
            return false;
        }
        self.evaluate_inner(witness, spend_digest, now_unix, None, None, |expected| {
            payouts.iter().all(|(dest, _)| dest == expected)
        })
    }

    /// Evaluates `self` with optional `CredScript v2` transaction introspection context (`E-02`).
    pub fn evaluate_payouts_v2(
        &self,
        witness: &[CredWitnessItem],
        spend_digest: &Hash32,
        now_unix: u64,
        payouts: &[(Address, Amount)],
        tx_ctx: Option<&CredScriptTxContext<'_>>,
    ) -> bool {
        self.evaluate_payouts_with_context(witness, spend_digest, now_unix, payouts, tx_ctx, None)
    }

    /// Evaluates `self` against the full `payouts` slice (`STATE-07`) with BOTH optional
    /// `CredScript v2` transaction introspection (`tx_ctx`) AND native bounded covenant context
    /// (`covenant_ctx`), ready for direct live wiring in `xcr-state-transition/src/script_vaults.rs`
    /// (`[S2-CRIT-3]`).
    ///
    /// Security invariant: when `covenant_ctx` is provided, [`CredOp::CheckRecipient`] enforces
    /// BOTH `covenant_ctx.recipient == expected` AND that EVERY payout in `payouts` goes to
    /// `expected`, preventing multi-output siphon bypasses (`STATE-07`).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_payouts_with_context(
        &self,
        witness: &[CredWitnessItem],
        spend_digest: &Hash32,
        now_unix: u64,
        payouts: &[(Address, Amount)],
        tx_ctx: Option<&CredScriptTxContext<'_>>,
        covenant_ctx: Option<&CovenantEvalCtx>,
    ) -> bool {
        if payouts.is_empty() {
            return false;
        }
        self.evaluate_inner(
            witness,
            spend_digest,
            now_unix,
            tx_ctx,
            covenant_ctx,
            |expected| payouts.iter().all(|(dest, _)| dest == expected),
        )
    }

    fn evaluate_inner(
        &self,
        witness: &[CredWitnessItem],
        spend_digest: &Hash32,
        now_unix: u64,
        tx_ctx: Option<&CredScriptTxContext<'_>>,
        covenant_ctx: Option<&CovenantEvalCtx>,
        recipient_matches: impl Fn(&Address) -> bool,
    ) -> bool {
        let Ok(base_cost) = analyze_script(self) else {
            return false;
        };
        let mut remaining_cost = MAX_CREDSCRIPT_COST.saturating_sub(base_cost.cost);
        let mut remaining_sigops = MAX_CREDSCRIPT_SIGOPS.saturating_sub(base_cost.sigops);
        let mut stack: Vec<bool> = Vec::with_capacity(16);
        let mut wit_idx = 0usize;
        if !eval_slice(
            &self.ops,
            witness,
            &mut wit_idx,
            &mut stack,
            spend_digest,
            now_unix,
            tx_ctx,
            covenant_ctx,
            &recipient_matches,
            0,
            true,
            &mut remaining_cost,
            &mut remaining_sigops,
        ) {
            return false;
        }
        wit_idx == witness.len() && stack.len() == 1 && stack[0]
    }

    /// Checked canonical encoding rejecting oversized op or key counts instead of truncating.
    pub fn try_to_bytes(&self) -> Result<Vec<u8>, CredScriptError> {
        if self.ops.is_empty() {
            return Err(CredScriptError::Empty);
        }
        if self.ops.len() > MAX_CREDSCRIPT_OPS {
            return Err(CredScriptError::TooManyOps);
        }
        let op_count =
            u8::try_from(self.ops.len()).map_err(|_| CredScriptError::EncodingOverflow)?;
        let mut out = Vec::with_capacity(1 + self.ops.len() * 16);
        out.push(op_count);
        for op in &self.ops {
            match op {
                CredOp::PushTrue => out.push(1),
                CredOp::PushFalse => out.push(2),
                CredOp::CheckSig(pk) => {
                    out.push(3);
                    out.push(pk.scheme as u8);
                    out.extend_from_slice(pk.merkle_root.as_bytes());
                }
                CredOp::CheckThreshold { k, keys } => {
                    if *k == 0 || usize::from(*k) > keys.len() || keys.len() > 16 {
                        return Err(CredScriptError::InvalidThreshold);
                    }
                    let n =
                        u8::try_from(keys.len()).map_err(|_| CredScriptError::EncodingOverflow)?;
                    out.push(4);
                    out.push(*k);
                    out.push(n);
                    for pk in keys {
                        out.push(pk.scheme as u8);
                        out.extend_from_slice(pk.merkle_root.as_bytes());
                    }
                }
                CredOp::Sha256Eq(h) => {
                    out.push(5);
                    out.extend_from_slice(h.as_bytes());
                }
                CredOp::AfterUnix(ts) => {
                    out.push(6);
                    out.extend_from_slice(&ts.to_le_bytes());
                }
                CredOp::BeforeUnix(ts) => {
                    out.push(7);
                    out.extend_from_slice(&ts.to_le_bytes());
                }
                CredOp::RequireRecipient(a) => {
                    out.push(8);
                    out.extend_from_slice(a.as_bytes());
                }
                CredOp::Not => out.push(9),
                CredOp::And => out.push(10),
                CredOp::Or => out.push(11),
                CredOp::TxEpoch(ep) => {
                    out.push(12);
                    out.extend_from_slice(&ep.to_le_bytes());
                }
                CredOp::MinInAmount(amt) => {
                    out.push(13);
                    out.extend_from_slice(&amt.bits().to_le_bytes());
                }
                CredOp::RequireInAsset(asset) => {
                    out.push(14);
                    out.extend_from_slice(asset.as_bytes());
                }
                CredOp::MinOutCount(n) => {
                    out.push(15);
                    out.push(*n);
                }
                CredOp::MaxOutCount(n) => {
                    out.push(16);
                    out.push(*n);
                }
                CredOp::OutAmountAtLeast { index, min } => {
                    out.push(17);
                    out.push(*index);
                    out.extend_from_slice(&min.bits().to_le_bytes());
                }
                CredOp::OutAssetEq { index, asset } => {
                    out.push(18);
                    out.push(*index);
                    out.extend_from_slice(asset.as_bytes());
                }
                CredOp::OutScriptHashEq { index, hash } => {
                    out.push(19);
                    out.push(*index);
                    out.extend_from_slice(hash.as_bytes());
                }
                CredOp::Repeat { count, body_len } => {
                    out.push(20);
                    out.push(*count);
                    out.push(*body_len);
                }
                CredOp::P2shVerify(h) => {
                    out.push(21);
                    out.extend_from_slice(h.as_bytes());
                }
                CredOp::CheckRecipient(addr) => {
                    out.push(OP_CHECK_RECIPIENT);
                    out.extend_from_slice(addr.as_bytes());
                }
                CredOp::CheckMinAmount(min_bits) => {
                    out.push(OP_CHECK_MIN_AMOUNT);
                    out.extend_from_slice(&min_bits.to_le_bytes());
                }
                CredOp::CheckLockEpochs(unlock_epoch) => {
                    out.push(OP_CHECK_LOCK_EPOCHS);
                    out.extend_from_slice(&unlock_epoch.to_le_bytes());
                }
                CredOp::CheckOraclePrice {
                    min_price_bits,
                    max_price_bits,
                } => {
                    out.push(OP_CHECK_ORACLE_PRICE);
                    out.extend_from_slice(&min_price_bits.to_le_bytes());
                    out.extend_from_slice(&max_price_bits.to_le_bytes());
                }
            }
        }
        Ok(out)
    }

    #[cfg(test)]
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.try_to_bytes().unwrap_or_default()
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        let count = *raw.first()? as usize;
        if count == 0 || count > MAX_CREDSCRIPT_OPS {
            return None;
        }
        let mut pos = 1usize;
        let mut ops = Vec::with_capacity(count);
        for _ in 0..count {
            let tag = *raw.get(pos)?;
            pos += 1;
            let op = match tag {
                1 => CredOp::PushTrue,
                2 => CredOp::PushFalse,
                3 => {
                    let scheme = SignatureScheme::from_u8(*raw.get(pos)?)?;
                    pos += 1;
                    let root: [u8; 32] = raw.get(pos..pos + 32)?.try_into().ok()?;
                    pos += 32;
                    CredOp::CheckSig(PublicKey {
                        scheme,
                        merkle_root: Hash32::from_bytes(root),
                    })
                }
                4 => {
                    let k = *raw.get(pos)?;
                    let n = *raw.get(pos + 1)? as usize;
                    pos += 2;
                    if k == 0 || (k as usize) > n || n > 16 {
                        return None;
                    }
                    let mut keys = Vec::with_capacity(n);
                    for _ in 0..n {
                        let scheme = SignatureScheme::from_u8(*raw.get(pos)?)?;
                        pos += 1;
                        let root: [u8; 32] = raw.get(pos..pos + 32)?.try_into().ok()?;
                        pos += 32;
                        keys.push(PublicKey {
                            scheme,
                            merkle_root: Hash32::from_bytes(root),
                        });
                    }
                    if has_duplicate_keys(&keys) {
                        return None;
                    }
                    CredOp::CheckThreshold { k, keys }
                }
                5 => {
                    let h: [u8; 32] = raw.get(pos..pos + 32)?.try_into().ok()?;
                    pos += 32;
                    CredOp::Sha256Eq(Hash32::from_bytes(h))
                }
                6 => {
                    let ts = u64::from_le_bytes(raw.get(pos..pos + 8)?.try_into().ok()?);
                    pos += 8;
                    CredOp::AfterUnix(ts)
                }
                7 => {
                    let ts = u64::from_le_bytes(raw.get(pos..pos + 8)?.try_into().ok()?);
                    pos += 8;
                    CredOp::BeforeUnix(ts)
                }
                8 => {
                    let a: [u8; 32] = raw.get(pos..pos + 32)?.try_into().ok()?;
                    pos += 32;
                    CredOp::RequireRecipient(Address::from_bytes(a))
                }
                9 => CredOp::Not,
                10 => CredOp::And,
                11 => CredOp::Or,
                12 => {
                    let ep = u64::from_le_bytes(raw.get(pos..pos + 8)?.try_into().ok()?);
                    pos += 8;
                    CredOp::TxEpoch(ep)
                }
                13 => {
                    let bits = u128::from_le_bytes(raw.get(pos..pos + 16)?.try_into().ok()?);
                    pos += 16;
                    CredOp::MinInAmount(Amount::from_bits(bits))
                }
                14 => {
                    let a: [u8; 32] = raw.get(pos..pos + 32)?.try_into().ok()?;
                    pos += 32;
                    CredOp::RequireInAsset(Hash32::from_bytes(a))
                }
                15 => {
                    let n = *raw.get(pos)?;
                    pos += 1;
                    CredOp::MinOutCount(n)
                }
                16 => {
                    let n = *raw.get(pos)?;
                    pos += 1;
                    CredOp::MaxOutCount(n)
                }
                17 => {
                    let index = *raw.get(pos)?;
                    pos += 1;
                    let bits = u128::from_le_bytes(raw.get(pos..pos + 16)?.try_into().ok()?);
                    pos += 16;
                    CredOp::OutAmountAtLeast {
                        index,
                        min: Amount::from_bits(bits),
                    }
                }
                18 => {
                    let index = *raw.get(pos)?;
                    pos += 1;
                    let a: [u8; 32] = raw.get(pos..pos + 32)?.try_into().ok()?;
                    pos += 32;
                    CredOp::OutAssetEq {
                        index,
                        asset: Hash32::from_bytes(a),
                    }
                }
                19 => {
                    let index = *raw.get(pos)?;
                    pos += 1;
                    let h: [u8; 32] = raw.get(pos..pos + 32)?.try_into().ok()?;
                    pos += 32;
                    CredOp::OutScriptHashEq {
                        index,
                        hash: Hash32::from_bytes(h),
                    }
                }
                20 => {
                    let count = *raw.get(pos)?;
                    let body_len = *raw.get(pos + 1)?;
                    pos += 2;
                    if count == 0 || count > MAX_REPEAT_COUNT || body_len == 0 {
                        return None;
                    }
                    CredOp::Repeat { count, body_len }
                }
                21 => {
                    let h: [u8; 32] = raw.get(pos..pos + 32)?.try_into().ok()?;
                    pos += 32;
                    CredOp::P2shVerify(Hash32::from_bytes(h))
                }
                OP_CHECK_RECIPIENT => {
                    let a: [u8; 32] = raw.get(pos..pos + 32)?.try_into().ok()?;
                    pos += 32;
                    CredOp::CheckRecipient(Address::from_bytes(a))
                }
                OP_CHECK_MIN_AMOUNT => {
                    let bits = u128::from_le_bytes(raw.get(pos..pos + 16)?.try_into().ok()?);
                    pos += 16;
                    CredOp::CheckMinAmount(bits)
                }
                OP_CHECK_LOCK_EPOCHS => {
                    let ep = u64::from_le_bytes(raw.get(pos..pos + 8)?.try_into().ok()?);
                    pos += 8;
                    CredOp::CheckLockEpochs(ep)
                }
                OP_CHECK_ORACLE_PRICE => {
                    let min_price_bits =
                        u128::from_le_bytes(raw.get(pos..pos + 16)?.try_into().ok()?);
                    pos += 16;
                    let max_price_bits =
                        u128::from_le_bytes(raw.get(pos..pos + 16)?.try_into().ok()?);
                    pos += 16;
                    CredOp::CheckOraclePrice {
                        min_price_bits,
                        max_price_bits,
                    }
                }
                _ => return None,
            };
            ops.push(op);
        }
        (pos == raw.len()).then_some(Self { ops })
    }

    pub fn try_to_uri(&self) -> Result<String, CredScriptError> {
        Ok(format!(
            "{}{}",
            Self::PREFIX,
            hex_encode(&self.try_to_bytes()?)
        ))
    }

    pub fn to_uri(&self) -> String {
        format!(
            "{}{}",
            Self::PREFIX,
            hex_encode(&self.try_to_bytes().unwrap_or_default())
        )
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        if hex_part.len() > MAX_CREDSCRIPT_RAW_BYTES * 2 {
            return None;
        }
        Self::from_bytes(&hex_decode(hex_part)?)
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_slice(
    ops: &[CredOp],
    witness: &[CredWitnessItem],
    wit_idx: &mut usize,
    stack: &mut Vec<bool>,
    spend_digest: &Hash32,
    now_unix: u64,
    tx_ctx: Option<&CredScriptTxContext<'_>>,
    covenant_ctx: Option<&CovenantEvalCtx>,
    recipient_matches: &dyn Fn(&Address) -> bool,
    depth: u8,
    allow_p2sh: bool,
    remaining_cost: &mut u32,
    remaining_sigops: &mut u32,
) -> bool {
    let mut i = 0usize;
    while i < ops.len() {
        let mut advance = 1usize;
        let push_val = match &ops[i] {
            CredOp::PushTrue => Some(true),
            CredOp::PushFalse => Some(false),
            CredOp::CheckSig(pk) => {
                let Some(CredWitnessItem::SignatureBytes(sig_bytes)) = witness.get(*wit_idx) else {
                    return false;
                };
                *wit_idx += 1;
                let ok = Signature::from_bytes(sig_bytes)
                    .is_some_and(|sig| pk.verify(spend_digest.as_bytes(), &sig));
                Some(ok)
            }
            CredOp::CheckThreshold { k, keys } => {
                if *k == 0
                    || (*k as usize) > keys.len()
                    || keys.len() > 16
                    || has_duplicate_keys(keys)
                {
                    return false;
                }
                let Some(CredWitnessItem::ThresholdSigs(pairs)) = witness.get(*wit_idx) else {
                    return false;
                };
                *wit_idx += 1;
                // First validate indices are in bounds and distinct (O(pairs.len()), zero crypto).
                let mut used_mask = 0u16;
                for (idx, _) in pairs {
                    let key_i = *idx as usize;
                    if key_i >= keys.len() || (used_mask & (1u16 << key_i)) != 0 {
                        return false;
                    }
                    used_mask |= 1u16 << key_i;
                }
                // Short-circuit as soon as quorum is met or mathematically unreachable.
                let needed = *k as usize;
                let mut valid_count = 0usize;
                for (pos, (idx, sig_bytes)) in pairs.iter().enumerate() {
                    let remaining = pairs.len() - pos;
                    if valid_count >= needed || valid_count + remaining < needed {
                        break;
                    }
                    if let Some(sig) = Signature::from_bytes(sig_bytes)
                        && keys[*idx as usize].verify(spend_digest.as_bytes(), &sig)
                    {
                        valid_count += 1;
                    }
                }
                Some(valid_count >= needed)
            }
            CredOp::Sha256Eq(expected) => {
                let Some(CredWitnessItem::Preimage32(pre)) = witness.get(*wit_idx) else {
                    return false;
                };
                *wit_idx += 1;
                Some(Hash32(sha256(pre)) == *expected)
            }
            CredOp::AfterUnix(ts) => Some(now_unix >= *ts),
            CredOp::BeforeUnix(ts) => Some(now_unix <= *ts),
            CredOp::RequireRecipient(addr) => Some(recipient_matches(addr)),
            CredOp::Not => {
                let Some(a) = stack.pop() else {
                    return false;
                };
                Some(!a)
            }
            CredOp::And => {
                let (Some(b), Some(a)) = (stack.pop(), stack.pop()) else {
                    return false;
                };
                Some(a && b)
            }
            CredOp::Or => {
                let (Some(b), Some(a)) = (stack.pop(), stack.pop()) else {
                    return false;
                };
                Some(a || b)
            }
            CredOp::TxEpoch(min_epoch) => {
                let Some(ctx) = tx_ctx else {
                    return false;
                };
                Some(ctx.epoch >= *min_epoch)
            }
            CredOp::MinInAmount(min) => {
                let Some(ctx) = tx_ctx else {
                    return false;
                };
                Some(ctx.in_amount >= *min)
            }
            CredOp::RequireInAsset(asset) => {
                let Some(ctx) = tx_ctx else {
                    return false;
                };
                Some(ctx.in_asset == *asset)
            }
            CredOp::MinOutCount(min) => {
                let Some(ctx) = tx_ctx else {
                    return false;
                };
                Some(ctx.outputs.len() >= *min as usize)
            }
            CredOp::MaxOutCount(max) => {
                let Some(ctx) = tx_ctx else {
                    return false;
                };
                Some(ctx.outputs.len() <= *max as usize)
            }
            CredOp::OutAmountAtLeast { index, min } => {
                let Some(ctx) = tx_ctx else {
                    return false;
                };
                Some(
                    ctx.outputs
                        .get(*index as usize)
                        .is_some_and(|o| o.amount >= *min),
                )
            }
            CredOp::OutAssetEq { index, asset } => {
                let Some(ctx) = tx_ctx else {
                    return false;
                };
                Some(
                    ctx.outputs
                        .get(*index as usize)
                        .is_some_and(|o| o.asset == *asset),
                )
            }
            CredOp::OutScriptHashEq { index, hash } => {
                let Some(ctx) = tx_ctx else {
                    return false;
                };
                Some(
                    ctx.outputs
                        .get(*index as usize)
                        .is_some_and(|o| o.script_hash == *hash),
                )
            }
            CredOp::Repeat { count, body_len } => {
                if depth >= MAX_REPEAT_DEPTH
                    || *count == 0
                    || *count > MAX_REPEAT_COUNT
                    || *body_len == 0
                {
                    return false;
                }
                let blen = *body_len as usize;
                let Some(body_end) = (i + 1).checked_add(blen) else {
                    return false;
                };
                let Some(body) = ops.get(i + 1..body_end) else {
                    return false;
                };
                for _ in 0..*count {
                    if !eval_slice(
                        body,
                        witness,
                        wit_idx,
                        stack,
                        spend_digest,
                        now_unix,
                        tx_ctx,
                        covenant_ctx,
                        recipient_matches,
                        depth + 1,
                        allow_p2sh,
                        remaining_cost,
                        remaining_sigops,
                    ) {
                        return false;
                    }
                }
                advance = 1 + blen;
                None
            }
            CredOp::P2shVerify(expected_hash) => {
                if !allow_p2sh {
                    return false;
                }
                let Some(CredWitnessItem::RedeemScript(raw)) = witness.get(*wit_idx) else {
                    return false;
                };
                *wit_idx += 1;
                if raw.len() > MAX_REDEEM_SCRIPT_BYTES {
                    return false;
                }
                if domain_hash("XCR.CREDSCRIPT.HASH.V1", &[raw]) != *expected_hash {
                    return false;
                }
                let Some(sub_script) = CredScript::from_bytes(raw) else {
                    return false;
                };
                let Ok(sub_cost) = analyze_script(&sub_script) else {
                    return false;
                };
                let Some(next_cost) = remaining_cost.checked_sub(sub_cost.cost) else {
                    return false;
                };
                let Some(next_sigops) = remaining_sigops.checked_sub(sub_cost.sigops) else {
                    return false;
                };
                *remaining_cost = next_cost;
                *remaining_sigops = next_sigops;
                let mut sub_stack = Vec::with_capacity(8);
                if !eval_slice(
                    &sub_script.ops,
                    witness,
                    wit_idx,
                    &mut sub_stack,
                    spend_digest,
                    now_unix,
                    tx_ctx,
                    covenant_ctx,
                    recipient_matches,
                    depth,
                    false,
                    remaining_cost,
                    remaining_sigops,
                ) || sub_stack.len() != 1
                {
                    return false;
                }
                Some(sub_stack[0])
            }
            CredOp::CheckRecipient(expected) => {
                let Some(cov) = covenant_ctx else {
                    return false;
                };
                Some(cov.recipient == *expected && recipient_matches(expected))
            }
            CredOp::CheckMinAmount(min_bits) => {
                let Some(cov) = covenant_ctx else {
                    return false;
                };
                Some(cov.amount_bits >= *min_bits)
            }
            CredOp::CheckLockEpochs(unlock_epoch) => {
                let Some(cov) = covenant_ctx else {
                    return false;
                };
                Some(cov.current_epoch >= *unlock_epoch)
            }
            CredOp::CheckOraclePrice {
                min_price_bits,
                max_price_bits,
            } => {
                let Some(cov) = covenant_ctx else {
                    return false;
                };
                let Some(price) = cov.oracle_price_bits else {
                    return false;
                };
                if *min_price_bits > *max_price_bits {
                    return false;
                }
                Some(price >= *min_price_bits && price <= *max_price_bits)
            }
        };
        if let Some(v) = push_val {
            if stack.len() >= MAX_CREDSCRIPT_STACK {
                return false;
            }
            stack.push(v);
        }
        i += advance;
    }
    true
}

/// Witness signatures are length-prefixed (`u16` LE): 65 bytes for Schnorr keys, up to 5,359 for
/// hybrid keys with an embedded key bundle.
fn try_push_witness_sig(out: &mut Vec<u8>, sig: &[u8]) -> Result<(), CredScriptError> {
    if sig.len() > crate::wire::MAX_ACCOUNT_SIG_BYTES {
        return Err(CredScriptError::EncodingOverflow);
    }
    let len = u16::try_from(sig.len()).map_err(|_| CredScriptError::EncodingOverflow)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(sig);
    Ok(())
}

fn take_witness_sig(raw: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = u16::from_le_bytes(raw.get(*pos..*pos + 2)?.try_into().ok()?) as usize;
    *pos += 2;
    if len > crate::wire::MAX_ACCOUNT_SIG_BYTES {
        return None;
    }
    let sig = raw.get(*pos..*pos + len)?.to_vec();
    *pos += len;
    Some(sig)
}

/// Checked witness-stack encoding rejecting oversized item counts or signature lengths.
pub fn try_encode_witness_stack(items: &[CredWitnessItem]) -> Result<Vec<u8>, CredScriptError> {
    if items.len() > MAX_CREDSCRIPT_OPS {
        return Err(CredScriptError::EncodingOverflow);
    }
    let count = u8::try_from(items.len()).map_err(|_| CredScriptError::EncodingOverflow)?;
    let mut out = Vec::new();
    out.push(count);
    for item in items {
        match item {
            CredWitnessItem::SignatureBytes(s) => {
                out.push(1);
                try_push_witness_sig(&mut out, s)?;
            }
            CredWitnessItem::ThresholdSigs(pairs) => {
                if pairs.len() > 16 {
                    return Err(CredScriptError::EncodingOverflow);
                }
                let n = u8::try_from(pairs.len()).map_err(|_| CredScriptError::EncodingOverflow)?;
                out.push(2);
                out.push(n);
                for (idx, s) in pairs {
                    out.push(*idx);
                    try_push_witness_sig(&mut out, s)?;
                }
            }
            CredWitnessItem::Preimage32(p) => {
                out.push(3);
                out.extend_from_slice(p);
            }
            CredWitnessItem::RedeemScript(script_bytes) => {
                if script_bytes.len() > MAX_REDEEM_SCRIPT_BYTES {
                    return Err(CredScriptError::EncodingOverflow);
                }
                let len = u16::try_from(script_bytes.len())
                    .map_err(|_| CredScriptError::EncodingOverflow)?;
                out.push(4);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(script_bytes);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
#[must_use]
pub fn encode_witness_stack(items: &[CredWitnessItem]) -> Vec<u8> {
    try_encode_witness_stack(items).unwrap_or_default()
}

pub fn decode_witness_stack(raw: &[u8]) -> Option<Vec<CredWitnessItem>> {
    let count = *raw.first()? as usize;
    if count > MAX_CREDSCRIPT_OPS {
        return None;
    }
    let mut pos = 1usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tag = *raw.get(pos)?;
        pos += 1;
        match tag {
            1 => {
                let s = take_witness_sig(raw, &mut pos)?;
                out.push(CredWitnessItem::SignatureBytes(s));
            }
            2 => {
                let n = *raw.get(pos)? as usize;
                pos += 1;
                if n > 16 {
                    return None;
                }
                let mut pairs = Vec::with_capacity(n);
                for _ in 0..n {
                    let idx = *raw.get(pos)?;
                    pos += 1;
                    let s = take_witness_sig(raw, &mut pos)?;
                    pairs.push((idx, s));
                }
                out.push(CredWitnessItem::ThresholdSigs(pairs));
            }
            3 => {
                let end = pos.checked_add(32)?;
                let p: [u8; 32] = raw.get(pos..end)?.try_into().ok()?;
                pos = end;
                out.push(CredWitnessItem::Preimage32(p));
            }
            4 => {
                let len_end = pos.checked_add(2)?;
                let len = u16::from_le_bytes(raw.get(pos..len_end)?.try_into().ok()?) as usize;
                pos = len_end;
                if len > MAX_REDEEM_SCRIPT_BYTES {
                    return None;
                }
                let end = pos.checked_add(len)?;
                let s = raw.get(pos..end)?.to_vec();
                pos = end;
                out.push(CredWitnessItem::RedeemScript(s));
            }
            _ => return None,
        }
    }
    (pos == raw.len()).then_some(out)
}

/// Canonical digest signed when locking funds into a `CredScript` P2SH vault.
pub fn script_vault_lock_digest(
    chain: &ChainDomain,
    depositor: &Address,
    script_hash: &Hash32,
    amount: Amount,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.CREDSCRIPT.LOCK.V2",
        chain,
        &[
            depositor.as_bytes(),
            script_hash.as_bytes(),
            &amount.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// Canonical digest signed by `CredWitnessItem` signatures when spending `vault_id` into `payouts`.
pub fn script_vault_spend_digest(
    chain: &ChainDomain,
    vault_id: &Hash32,
    payouts: &[(Address, Amount)],
) -> Hash32 {
    let mut flat = Vec::with_capacity(payouts.len() * 48);
    for (addr, amt) in payouts {
        flat.extend_from_slice(addr.as_bytes());
        flat.extend_from_slice(&amt.bits().to_le_bytes());
    }
    chain_domain_hash(
        "XCR.CREDSCRIPT.SPEND.V2",
        chain,
        &[vault_id.as_bytes(), &flat],
    )
}

/// Signs a `LockScriptVault` funding request using `master_seed`.
pub fn sign_script_vault_lock(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    script_hash: &Hash32,
    amount: Amount,
    fee: Amount,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::account_keypair(master_seed);
    let depositor = kp.address();
    let pk = kp.public_key();
    let vault_id = script_vault_lock_digest(chain, &depositor, script_hash, amount, fee, &salt);
    let sig_vec = crate::keys::sign_self_contained(&mut kp, vault_id.as_bytes());
    let signature_bytes = sig_vec;
    (depositor, pk, vault_id, signature_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{Keypair, SignatureScheme};

    #[test]
    fn credscript_inheritance_and_2of3_escrow_evaluate_deterministically() {
        let mut mom = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x11; 32]);
        let mut heir = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x22; 32]);
        let script = CredScript::inheritance_vault(mom.public_key(), heir.public_key(), 2_000_000);
        let parsed = CredScript::from_uri(&script.to_uri()).unwrap();
        assert_eq!(parsed, script);

        let vault_id = Hash32::from_bytes([0x99; 32]);
        let payouts = vec![(heir.address(), Amount::from_credits(50).unwrap())];
        let digest = script_vault_spend_digest(&crate::TEST_CHAIN, &vault_id, &payouts);
        let heir_sig = heir.sign(digest.as_bytes()).to_bytes();

        let wit = vec![
            CredWitnessItem::SignatureBytes(vec![0u8; 65]),
            CredWitnessItem::SignatureBytes(heir_sig),
        ];
        // Heir CANNOT spend before unlock_unix (1_999_999 < 2_000_000):
        assert!(!parsed.evaluate(
            &wit,
            &CredEvalContext {
                spend_digest: digest,
                now_unix: 1_999_999,
                primary_recipient: heir.address(),
            }
        ));
        // Heir CAN spend once unlock_unix arrives!
        assert!(parsed.evaluate(
            &wit,
            &CredEvalContext {
                spend_digest: digest,
                now_unix: 2_000_000,
                primary_recipient: heir.address(),
            }
        ));

        // Mom CAN spend immediately at t = 1_000!
        let mom_sig = mom.sign(digest.as_bytes()).to_bytes();
        let mom_wit = vec![
            CredWitnessItem::SignatureBytes(mom_sig),
            CredWitnessItem::SignatureBytes(vec![0u8; 65]),
        ];
        assert!(parsed.evaluate(
            &mom_wit,
            &CredEvalContext {
                spend_digest: digest,
                now_unix: 1_000,
                primary_recipient: heir.address(),
            }
        ));
    }

    #[test]
    fn credscript_v2_introspection_repeat_p2sh_and_aot_cost() {
        let mut kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x44; 32]);
        let pk = kp.public_key();
        let asset = Hash32([0xab; 32]);
        let out_hash = Hash32([0xcd; 32]);
        let out_addr = kp.address();
        let sub = CredScript::new(vec![
            CredOp::TxEpoch(100),
            CredOp::MinInAmount(Amount::from_bits(50)),
            CredOp::And,
        ])
        .unwrap();
        let script = CredScript::new(vec![
            CredOp::P2shVerify(sub.script_hash()),
            CredOp::RequireInAsset(asset),
            CredOp::And,
            CredOp::MinOutCount(1),
            CredOp::MaxOutCount(2),
            CredOp::And,
            CredOp::And,
            CredOp::OutAmountAtLeast {
                index: 0,
                min: Amount::from_bits(25),
            },
            CredOp::OutAssetEq { index: 0, asset },
            CredOp::OutScriptHashEq {
                index: 0,
                hash: out_hash,
            },
            CredOp::And,
            CredOp::And,
            CredOp::And,
            CredOp::Repeat {
                count: 2,
                body_len: 1,
            },
            CredOp::Not,
        ])
        .unwrap();
        let roundtrip = CredScript::from_bytes(&script.try_to_bytes().unwrap()).unwrap();
        assert_eq!(roundtrip, script);
        let cost = analyze_script(&script).unwrap();
        assert!(cost.cost <= MAX_CREDSCRIPT_COST);
        assert_eq!(cost.sigops, 0);

        let outputs = [CredScriptOutput {
            recipient: out_addr,
            amount: Amount::from_bits(30),
            asset,
            script_hash: out_hash,
        }];
        let tx_ctx = CredScriptTxContext {
            epoch: 100,
            in_amount: Amount::from_bits(50),
            in_asset: asset,
            outputs: &outputs,
        };
        let wit = vec![CredWitnessItem::RedeemScript(sub.to_bytes())];
        let enc_wit = try_encode_witness_stack(&wit).unwrap();
        assert_eq!(decode_witness_stack(&enc_wit).unwrap(), wit);
        let digest = Hash32([0x77; 32]);
        assert!(script.evaluate_payouts_v2(
            &wit,
            &digest,
            1_000,
            &[(out_addr, Amount::from_bits(30))],
            Some(&tx_ctx),
        ));
        // Without tx_ctx, v2 introspection rejects cleanly.
        assert!(!script.evaluate_payouts(
            &wit,
            &digest,
            1_000,
            &[(out_addr, Amount::from_bits(30))],
        ));

        // Repeat multiplying CheckSig past MAX_CREDSCRIPT_SIGOPS (16) is rejected statically.
        let over_sigops = CredScript {
            ops: vec![
                CredOp::Repeat {
                    count: 17,
                    body_len: 1,
                },
                CredOp::CheckSig(pk),
            ],
        };
        assert!(matches!(
            analyze_script(&over_sigops),
            Err(CredScriptError::SigopsExceeded {
                sigops: 17,
                max: 16
            })
        ));

        // Repeat depth > 2 rejected statically.
        let deep = CredScript {
            ops: vec![
                CredOp::Repeat {
                    count: 1,
                    body_len: 3,
                },
                CredOp::Repeat {
                    count: 1,
                    body_len: 2,
                },
                CredOp::Repeat {
                    count: 1,
                    body_len: 1,
                },
                CredOp::PushTrue,
            ],
        };
        assert_eq!(
            analyze_script(&deep),
            Err(CredScriptError::RepeatDepthExceeded)
        );

        // Short-circuiting CheckThreshold works with k valid sigs and rejects duplicate indices.
        let mut kp2 = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x45; 32]);
        let thr = CredScript::new(vec![CredOp::CheckThreshold {
            k: 1,
            keys: vec![pk, kp2.public_key()],
        }])
        .unwrap();
        assert_eq!(analyze_script(&thr).unwrap().sigops, 2);
        let s1 = kp.sign(digest.as_bytes()).to_bytes();
        let _ = kp2.sign(digest.as_bytes());
        assert!(thr.evaluate(
            &[CredWitnessItem::ThresholdSigs(vec![
                (0, s1.clone()),
                (1, vec![0u8; 3])
            ])],
            &CredEvalContext {
                spend_digest: digest,
                now_unix: 0,
                primary_recipient: out_addr
            },
        ));
        assert!(!thr.evaluate(
            &[CredWitnessItem::ThresholdSigs(vec![
                (0, s1.clone()),
                (0, s1)
            ])],
            &CredEvalContext {
                spend_digest: digest,
                now_unix: 0,
                primary_recipient: out_addr
            },
        ));
    }

    #[test]
    fn credscript_covenants_enforce_recipient_amount_lock_and_oracle_fail_closed() {
        let recipient = Address::from_bytes([0x31; 32]);
        let wrong_recipient = Address::from_bytes([0x32; 32]);
        let script = CredScript::new(vec![
            CredOp::CheckRecipient(recipient),
            CredOp::CheckMinAmount(1_000_000),
            CredOp::And,
            CredOp::CheckLockEpochs(500),
            CredOp::And,
            CredOp::CheckOraclePrice {
                min_price_bits: 95_000,
                max_price_bits: 105_000,
            },
            CredOp::And,
        ])
        .unwrap();

        // Canonical encode/decode roundtrip preserves all 4 covenant opcodes.
        let encoded = script.try_to_bytes().unwrap();
        assert_eq!(CredScript::from_bytes(&encoded), Some(script.clone()));

        let eval_ctx = CredEvalContext {
            spend_digest: Hash32([0x55; 32]),
            now_unix: 1_700_000_000,
            primary_recipient: recipient,
        };
        let valid_cov = CovenantEvalCtx {
            recipient,
            amount_bits: 1_000_000,
            current_epoch: 500,
            oracle_price_bits: Some(100_000),
        };

        // All four covenant checks pass when satisfied.
        assert!(script.evaluate_with_covenant(&[], &eval_ctx, &valid_cov));

        // Legacy `evaluate` without CovenantEvalCtx fails closed.
        assert!(!script.evaluate(&[], &eval_ctx));

        // Wrong recipient fails closed.
        assert!(!script.evaluate_with_covenant(
            &[],
            &eval_ctx,
            &CovenantEvalCtx {
                recipient: wrong_recipient,
                ..valid_cov
            }
        ));

        // Amount below minimum fails closed.
        assert!(!script.evaluate_with_covenant(
            &[],
            &eval_ctx,
            &CovenantEvalCtx {
                amount_bits: 999_999,
                ..valid_cov
            }
        ));

        // Epoch before lock expiry fails closed.
        assert!(!script.evaluate_with_covenant(
            &[],
            &eval_ctx,
            &CovenantEvalCtx {
                current_epoch: 499,
                ..valid_cov
            }
        ));

        // Oracle price below band, above band, or absent (None) fails closed.
        assert!(!script.evaluate_with_covenant(
            &[],
            &eval_ctx,
            &CovenantEvalCtx {
                oracle_price_bits: Some(94_999),
                ..valid_cov
            }
        ));
        assert!(!script.evaluate_with_covenant(
            &[],
            &eval_ctx,
            &CovenantEvalCtx {
                oracle_price_bits: Some(105_001),
                ..valid_cov
            }
        ));
        assert!(!script.evaluate_with_covenant(
            &[],
            &eval_ctx,
            &CovenantEvalCtx {
                oracle_price_bits: None,
                ..valid_cov
            }
        ));

        // Even wrapped in `Not`, missing oracle price still fails closed!
        let negated_oracle = CredScript::new(vec![
            CredOp::CheckOraclePrice {
                min_price_bits: 100,
                max_price_bits: 200,
            },
            CredOp::Not,
        ])
        .unwrap();
        assert!(!negated_oracle.evaluate_with_covenant(
            &[],
            &eval_ctx,
            &CovenantEvalCtx {
                oracle_price_bits: None,
                ..valid_cov
            }
        ));

        // Inverted oracle price band (min > max) fails closed.
        let inverted = CredScript::new(vec![CredOp::CheckOraclePrice {
            min_price_bits: 200,
            max_price_bits: 100,
        }])
        .unwrap();
        assert!(!inverted.evaluate_with_covenant(&[], &eval_ctx, &valid_cov));
    }

    #[test]
    fn evaluate_payouts_with_context_wires_covenants_v2_siphon_guard_and_slh_dsa_256s() {
        let mut slh256_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x61; 32]);
        let alice = slh256_kp.address();
        let attacker = Address::from_bytes([0xde; 32]);
        let native_asset = Hash32::ZERO;

        let script = CredScript::new(vec![
            CredOp::CheckSig(slh256_kp.public_key()),
            CredOp::CheckRecipient(alice),
            CredOp::And,
            CredOp::CheckMinAmount(1_000_000),
            CredOp::And,
            CredOp::CheckLockEpochs(500),
            CredOp::And,
            CredOp::CheckOraclePrice {
                min_price_bits: 90_000,
                max_price_bits: 110_000,
            },
            CredOp::And,
            CredOp::TxEpoch(500),
            CredOp::And,
            CredOp::MinOutCount(1),
            CredOp::And,
            CredOp::MaxOutCount(1),
            CredOp::And,
        ])
        .unwrap();

        // Roundtrip script with SLH-DSA-256s pubkey + covenant + v2 introspection opcodes.
        assert_eq!(
            CredScript::from_bytes(&script.try_to_bytes().unwrap()),
            Some(script.clone())
        );

        let vault_id = Hash32([0x88; 32]);
        let payouts = vec![(alice, Amount::from_bits(1_500_000))];
        let digest = script_vault_spend_digest(&crate::TEST_CHAIN, &vault_id, &payouts);
        let sig_256s = crate::keys::sign_self_contained(&mut slh256_kp, digest.as_bytes());
        assert_eq!(sig_256s.len(), xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES);

        // SLH-DSA-256s (`29,857 B`) witness encodes & decodes cleanly inside CredScript!
        let wit = vec![CredWitnessItem::SignatureBytes(sig_256s)];
        let enc_wit = try_encode_witness_stack(&wit).unwrap();
        let dec_wit = decode_witness_stack(&enc_wit).unwrap();
        assert_eq!(dec_wit, wit);

        let outputs = CredScriptOutput::vec_from_payouts(&payouts, native_asset);
        let tx_ctx = CredScriptTxContext {
            epoch: 500,
            in_amount: Amount::from_bits(1_510_000),
            in_asset: native_asset,
            outputs: &outputs,
        };
        let cov_ctx = CovenantEvalCtx::from_payouts(&payouts, 500, Some(100_000)).unwrap();

        assert!(script.evaluate_payouts_with_context(
            &dec_wit,
            &digest,
            1_800_000_000,
            &payouts,
            Some(&tx_ctx),
            Some(&cov_ctx),
        ));

        // Legacy `evaluate_payouts` without context still fails closed.
        assert!(!script.evaluate_payouts(&dec_wit, &digest, 1_800_000_000, &payouts));

        // Multi-output siphon guard (`STATE-07` extended to `CheckRecipient`):
        // Paying 1 bit to Alice + 999_999 bits to attacker MUST fail even if `cov.recipient == alice`!
        let recipient_only = CredScript::new(vec![CredOp::CheckRecipient(alice)]).unwrap();
        let siphon_payouts = vec![
            (alice, Amount::from_bits(1)),
            (attacker, Amount::from_bits(999_999)),
        ];
        let siphon_cov = CovenantEvalCtx::from_payouts(&siphon_payouts, 500, None).unwrap();
        assert_eq!(siphon_cov.recipient, alice);
        assert!(!recipient_only.evaluate_payouts_with_context(
            &[],
            &digest,
            1_800_000_000,
            &siphon_payouts,
            None,
            Some(&siphon_cov),
        ));
    }

    #[test]
    fn check_threshold_rejects_duplicate_public_keys_in_analyze_decode_and_eval() {
        let mut kp_a = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xA1; 32]);
        let kp_b = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xB2; 32]);
        let pk_a = kp_a.public_key();
        let pk_b = kp_b.public_key();

        // Duplicate keys `[pk_a, pk_a]` with k = 2 MUST fail `analyze_script` and `CredScript::new`.
        let dup_script = CredScript {
            ops: vec![CredOp::CheckThreshold {
                k: 2,
                keys: vec![pk_a, pk_a],
            }],
        };
        assert_eq!(
            analyze_script(&dup_script),
            Err(CredScriptError::InvalidThreshold)
        );
        assert!(CredScript::new(dup_script.ops.clone()).is_err());

        // Wire decoding `CredScript::from_bytes` MUST reject `[pk_a, pk_a]` and `[pk_a, pk_b, pk_a]`.
        let dup_raw = dup_script.to_bytes();
        assert_eq!(CredScript::from_bytes(&dup_raw), None);
        let dup3 = CredScript {
            ops: vec![CredOp::CheckThreshold {
                k: 2,
                keys: vec![pk_a, pk_b, pk_a],
            }],
        };
        assert_eq!(CredScript::from_bytes(&dup3.to_bytes()), None);

        // Even if constructed directly in memory with valid signatures for BOTH indices (0, 1),
        // `eval_slice` MUST reject duplicate keys so a single key `pk_a` can never satisfy `k = 2`!
        let digest = Hash32([0x55; 32]);
        let sig_a = crate::keys::sign_self_contained(&mut kp_a, digest.as_bytes());
        let witness = vec![CredWitnessItem::ThresholdSigs(vec![
            (0, sig_a.clone()),
            (1, sig_a),
        ])];
        let eval_ctx = CredEvalContext {
            spend_digest: digest,
            now_unix: 1_900_000_000,
            primary_recipient: kp_a.address(),
        };
        assert!(!dup_script.evaluate(&witness, &eval_ctx));

        // Distinct keys `[pk_a, pk_b]` with k = 1 still pass analyze, decode, and evaluate cleanly.
        let valid_script = CredScript::new(vec![CredOp::CheckThreshold {
            k: 1,
            keys: vec![pk_a, pk_b],
        }])
        .unwrap();
        assert_eq!(
            CredScript::from_bytes(&valid_script.to_bytes()),
            Some(valid_script.clone())
        );
        let sig_valid = crate::keys::sign_self_contained(&mut kp_a, digest.as_bytes());
        assert!(valid_script.evaluate(
            &[CredWitnessItem::ThresholdSigs(vec![(0, sig_valid)])],
            &eval_ctx,
        ));
    }

    #[test]
    fn cred_witness_item_debug_redacts_preimage() {
        let item = CredWitnessItem::Preimage32([0xCA; 32]);
        let dbg = format!("{item:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("202, 202, 202"));
    }
}
