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
//! **Bundles.**
//!
//! A composable `Bundle` with post-condition guards. Bundles `1..=16` heterogeneous actions
//! (`TransferXcr`, `TransferAsset`, `BuyToken`, `SellToken`) into one all-or-nothing frame
//! guarded by caller-signed `max_xcr_debit`, `min_asset_out`, and `deadline_unix` assertions.
use alloc::vec::Vec;
use core::fmt;
use xcr_crypto::{
    Keypair, PublicKey, chain_domain_hash, is_agile_pq_scheme, sign_agile_envelope,
    verify_agile_account_signature_bytes,
};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

/// Hard upper bound on operations in a single [`AtomicOpBundle`].
pub const MAX_ATOMIC_BUNDLE_OPS: usize = 8;

/// Maximum per-operation payload size in bytes inside an [`AtomicBundleOp`].
pub const MAX_ATOMIC_BUNDLE_OP_PAYLOAD_BYTES: usize = 65_536;

/// Protocol opcode identifier for bounded atomic multi-op bundles (strictly forbidden from
/// appearing inside [`AtomicOpBundle::ops`] to prevent recursive bundle nesting).
pub const OP_ATOMIC_BUNDLE: u16 = 0x0103;

/// Errors returned when validating, encoding, or decoding an [`AtomicOpBundle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicBundleError {
    /// Bundle contains zero operations.
    Empty,
    /// Bundle contains more than [`MAX_ATOMIC_BUNDLE_OPS`] operations.
    TooManyOps { count: usize, max: usize },
    /// An inner operation attempts to nest a bundle opcode (`OP_ATOMIC_BUNDLE` or `OP_BUNDLES`).
    NestedBundleOpcode(u16),
    /// An inner operation payload exceeds [`MAX_ATOMIC_BUNDLE_OP_PAYLOAD_BYTES`].
    PayloadTooLarge { len: usize, max: usize },
    /// Wire bytes are truncated, malformed, or contain trailing garbage.
    MalformedEncoding,
}

impl fmt::Display for AtomicBundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("AtomicOpBundle must contain at least 1 operation"),
            Self::TooManyOps { count, max } => {
                write!(f, "AtomicOpBundle has {count} ops, exceeding cap {max}")
            }
            Self::NestedBundleOpcode(op) => {
                write!(
                    f,
                    "nested bundle opcode 0x{op:04x} is forbidden inside AtomicOpBundle"
                )
            }
            Self::PayloadTooLarge { len, max } => {
                write!(f, "AtomicBundleOp payload {len} bytes exceeds max {max}")
            }
            Self::MalformedEncoding => f.write_str("malformed AtomicOpBundle encoding"),
        }
    }
}

impl core::error::Error for AtomicBundleError {}

/// Single typed operation inside a bounded [`AtomicOpBundle`] (`Stage-2 #12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicBundleOp {
    pub opcode: u16,
    pub payload: Vec<u8>,
}

/// Bounded (`1..=8` ops, strictly non-nested) atomic multi-operation bundle executed all-or-nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicOpBundle {
    pub sender: Address,
    pub nonce: u64,
    pub expiry_epoch: u64,
    pub max_fee_bits: u128,
    pub ops: Vec<AtomicBundleOp>,
}

impl AtomicOpBundle {
    /// Validates structural bounds: `1 <= ops.len() <= MAX_ATOMIC_BUNDLE_OPS`, no nested bundle
    /// opcodes (`OP_ATOMIC_BUNDLE` or `OP_BUNDLES`), and every payload within size cap.
    pub fn validate(&self) -> Result<(), AtomicBundleError> {
        if self.ops.is_empty() {
            return Err(AtomicBundleError::Empty);
        }
        if self.ops.len() > MAX_ATOMIC_BUNDLE_OPS {
            return Err(AtomicBundleError::TooManyOps {
                count: self.ops.len(),
                max: MAX_ATOMIC_BUNDLE_OPS,
            });
        }
        for op in &self.ops {
            if op.opcode == OP_ATOMIC_BUNDLE
                || op.opcode == crate::consensus_tx::opcodes::OP_BUNDLES
            {
                return Err(AtomicBundleError::NestedBundleOpcode(op.opcode));
            }
            if op.payload.len() > MAX_ATOMIC_BUNDLE_OP_PAYLOAD_BYTES {
                return Err(AtomicBundleError::PayloadTooLarge {
                    len: op.payload.len(),
                    max: MAX_ATOMIC_BUNDLE_OP_PAYLOAD_BYTES,
                });
            }
        }
        Ok(())
    }

    /// Canonical encoding:
    /// `sender(32) || nonce(8) || expiry_epoch(8) || max_fee_bits(16) || ops_len(1) || [opcode(2) || payload_len(4) || payload]*`.
    pub fn encode(&self) -> Result<Vec<u8>, AtomicBundleError> {
        self.validate()?;
        let ops_len = u8::try_from(self.ops.len()).map_err(|_| AtomicBundleError::TooManyOps {
            count: self.ops.len(),
            max: MAX_ATOMIC_BUNDLE_OPS,
        })?;
        let payload_total: usize = self.ops.iter().fold(0usize, |acc, o| {
            acc.saturating_add(6usize.saturating_add(o.payload.len()))
        });
        let mut out = Vec::with_capacity(65usize.saturating_add(payload_total));
        out.extend_from_slice(self.sender.as_bytes());
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&self.expiry_epoch.to_le_bytes());
        out.extend_from_slice(&self.max_fee_bits.to_le_bytes());
        out.push(ops_len);
        for op in &self.ops {
            let plen = u32::try_from(op.payload.len()).map_err(|_| {
                AtomicBundleError::PayloadTooLarge {
                    len: op.payload.len(),
                    max: MAX_ATOMIC_BUNDLE_OP_PAYLOAD_BYTES,
                }
            })?;
            out.extend_from_slice(&op.opcode.to_le_bytes());
            out.extend_from_slice(&plen.to_le_bytes());
            out.extend_from_slice(&op.payload);
        }
        Ok(out)
    }

    /// Decodes a canonical [`AtomicOpBundle`], enforcing empty-bundle rejection, the `<= 8` ops
    /// cap, nested-bundle rejection, payload bounds, and exact trailing-byte rejection.
    pub fn decode(bytes: &[u8]) -> Result<Self, AtomicBundleError> {
        if bytes.len() < 65 {
            return Err(AtomicBundleError::MalformedEncoding);
        }
        let sender = Address::from_bytes(
            bytes[0..32]
                .try_into()
                .map_err(|_| AtomicBundleError::MalformedEncoding)?,
        );
        let nonce = u64::from_le_bytes(
            bytes[32..40]
                .try_into()
                .map_err(|_| AtomicBundleError::MalformedEncoding)?,
        );
        let expiry_epoch = u64::from_le_bytes(
            bytes[40..48]
                .try_into()
                .map_err(|_| AtomicBundleError::MalformedEncoding)?,
        );
        let max_fee_bits = u128::from_le_bytes(
            bytes[48..64]
                .try_into()
                .map_err(|_| AtomicBundleError::MalformedEncoding)?,
        );
        let count = usize::from(bytes[64]);
        if count == 0 {
            return Err(AtomicBundleError::Empty);
        }
        if count > MAX_ATOMIC_BUNDLE_OPS {
            return Err(AtomicBundleError::TooManyOps {
                count,
                max: MAX_ATOMIC_BUNDLE_OPS,
            });
        }
        let mut pos = 65usize;
        let mut ops = Vec::with_capacity(count);
        for _ in 0..count {
            let opcode_slice = bytes
                .get(pos..pos + 2)
                .ok_or(AtomicBundleError::MalformedEncoding)?;
            let opcode = u16::from_le_bytes(
                opcode_slice
                    .try_into()
                    .map_err(|_| AtomicBundleError::MalformedEncoding)?,
            );
            pos += 2;
            if opcode == OP_ATOMIC_BUNDLE || opcode == crate::consensus_tx::opcodes::OP_BUNDLES {
                return Err(AtomicBundleError::NestedBundleOpcode(opcode));
            }
            let len_slice = bytes
                .get(pos..pos + 4)
                .ok_or(AtomicBundleError::MalformedEncoding)?;
            let plen = u32::from_le_bytes(
                len_slice
                    .try_into()
                    .map_err(|_| AtomicBundleError::MalformedEncoding)?,
            ) as usize;
            pos += 4;
            if plen > MAX_ATOMIC_BUNDLE_OP_PAYLOAD_BYTES {
                return Err(AtomicBundleError::PayloadTooLarge {
                    len: plen,
                    max: MAX_ATOMIC_BUNDLE_OP_PAYLOAD_BYTES,
                });
            }
            let end = pos
                .checked_add(plen)
                .ok_or(AtomicBundleError::MalformedEncoding)?;
            let payload = bytes
                .get(pos..end)
                .ok_or(AtomicBundleError::MalformedEncoding)?
                .to_vec();
            pos = end;
            ops.push(AtomicBundleOp { opcode, payload });
        }
        if pos != bytes.len() {
            return Err(AtomicBundleError::MalformedEncoding);
        }
        Ok(Self {
            sender,
            nonce,
            expiry_epoch,
            max_fee_bits,
            ops,
        })
    }

    /// Canonical chain-domain signing digest committing to every header field and length-delimited
    /// inner operation.
    pub fn signing_digest(&self, chain: &ChainDomain) -> Hash32 {
        let ops_len = u32::try_from(self.ops.len()).unwrap_or(u32::MAX);
        let payload_total: usize = self
            .ops
            .iter()
            .take(ops_len as usize)
            .fold(0usize, |acc, o| {
                acc.saturating_add(6usize.saturating_add(o.payload.len()))
            });
        let mut flat_ops = Vec::with_capacity(4usize.saturating_add(payload_total));
        flat_ops.extend_from_slice(&ops_len.to_le_bytes());
        for op in self.ops.iter().take(ops_len as usize) {
            let plen = u32::try_from(op.payload.len()).unwrap_or(u32::MAX);
            flat_ops.extend_from_slice(&op.opcode.to_le_bytes());
            flat_ops.extend_from_slice(&plen.to_le_bytes());
            flat_ops.extend_from_slice(&op.payload[..plen as usize]);
        }
        chain_domain_hash(
            "XCR.ATOMIC_BUNDLE.V1",
            chain,
            &[
                self.sender.as_bytes(),
                &self.nonce.to_le_bytes(),
                &self.expiry_epoch.to_le_bytes(),
                &self.max_fee_bits.to_le_bytes(),
                &flat_ops,
            ],
        )
    }

    /// Signs `self` with any suite-agile stateless PQ `Keypair` (including `SLH-DSA-256s` `0x07`).
    pub fn sign(&self, chain: &ChainDomain, kp: &mut Keypair) -> Result<Vec<u8>, &'static str> {
        self.validate().map_err(|_| "invalid AtomicOpBundle")?;
        if !is_agile_pq_scheme(kp.public_key().scheme) {
            return Err("AtomicOpBundle signer must use a stateless agile PQ scheme");
        }
        let digest = self.signing_digest(chain);
        sign_agile_envelope(kp, digest.as_bytes()).map_err(|_| "failed to sign AtomicOpBundle")
    }

    /// Verifies `sig_bytes` over `self.signing_digest(chain)` against the ledger's
    /// [`crate::key_rotation::AccountKeys`] view (accepting `SLH-DSA-256s`, `SlhDsa`,
    /// `HybridMlDsa87`, `HybridSchnorr25519MlDsa65`, and `HybridMultisig`).
    #[must_use]
    pub fn verify_sig_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
        sender_pubkey: &PublicKey,
        sig_bytes: &[u8],
    ) -> bool {
        if self.validate().is_err()
            || !crate::key_rotation::may_act(keys, &self.sender, sender_pubkey)
        {
            return false;
        }
        let digest = self.signing_digest(chain);
        verify_agile_account_signature_bytes(
            sender_pubkey,
            digest.as_bytes(),
            sig_bytes,
            None,
            None,
        )
        .is_ok()
    }
}

/// Wide-price (`u128`) successor to [`BundleOp`] eliminating the `u64::MAX` (`~18.44M XCR`)
/// per-unit price cap so high-denomination assets on the `u128` order book trade cleanly inside
/// atomic bundles (`[M-03]`).
///
/// Wire tags are 100% backwards-compatible with [`BundleOp`]:
/// - `1` = `TransferXcr`
/// - `2` = `TransferAsset`
/// - `3` = `BuyToken` with `u64` price (`max_price_bits <= u64::MAX`)
/// - `4` = `SellToken` with `u64` price (`min_price_bits <= u64::MAX`)
/// - `5` = `BuyToken` with `u128` price (`max_price_bits > u64::MAX`)
/// - `6` = `SellToken` with `u128` price (`min_price_bits > u64::MAX`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleOpV2 {
    TransferXcr {
        to: Address,
        amount: Amount,
    },
    TransferAsset {
        asset_id: Hash32,
        to: Address,
        units: u64,
    },
    BuyToken {
        asset_id: Hash32,
        units: u64,
        max_price_bits: u128,
    },
    SellToken {
        asset_id: Hash32,
        units: u64,
        min_price_bits: u128,
    },
}

impl From<BundleOp> for BundleOpV2 {
    fn from(op: BundleOp) -> Self {
        match op {
            BundleOp::TransferXcr { to, amount } => Self::TransferXcr { to, amount },
            BundleOp::TransferAsset {
                asset_id,
                to,
                units,
            } => Self::TransferAsset {
                asset_id,
                to,
                units,
            },
            BundleOp::BuyToken {
                asset_id,
                units,
                max_price_bits,
            } => Self::BuyToken {
                asset_id,
                units,
                max_price_bits: u128::from(max_price_bits),
            },
            BundleOp::SellToken {
                asset_id,
                units,
                min_price_bits,
            } => Self::SellToken {
                asset_id,
                units,
                min_price_bits: u128::from(min_price_bits),
            },
        }
    }
}

impl BundleOpV2 {
    /// Canonical encoding: emits compact legacy tags `3`/`4` when price fits in `u64` (byte-identical
    /// to [`BundleOp`]) and wide tags `5`/`6` when price exceeds `u64::MAX`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::TransferXcr { to, amount } => {
                out.push(1);
                out.extend_from_slice(to.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
            }
            Self::TransferAsset {
                asset_id,
                to,
                units,
            } => {
                out.push(2);
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(to.as_bytes());
                out.extend_from_slice(&units.to_le_bytes());
            }
            Self::BuyToken {
                asset_id,
                units,
                max_price_bits,
            } => {
                if let Ok(mp64) = u64::try_from(*max_price_bits) {
                    out.push(3);
                    out.extend_from_slice(asset_id.as_bytes());
                    out.extend_from_slice(&units.to_le_bytes());
                    out.extend_from_slice(&mp64.to_le_bytes());
                } else {
                    out.push(5);
                    out.extend_from_slice(asset_id.as_bytes());
                    out.extend_from_slice(&units.to_le_bytes());
                    out.extend_from_slice(&max_price_bits.to_le_bytes());
                }
            }
            Self::SellToken {
                asset_id,
                units,
                min_price_bits,
            } => {
                if let Ok(mp64) = u64::try_from(*min_price_bits) {
                    out.push(4);
                    out.extend_from_slice(asset_id.as_bytes());
                    out.extend_from_slice(&units.to_le_bytes());
                    out.extend_from_slice(&mp64.to_le_bytes());
                } else {
                    out.push(6);
                    out.extend_from_slice(asset_id.as_bytes());
                    out.extend_from_slice(&units.to_le_bytes());
                    out.extend_from_slice(&min_price_bits.to_le_bytes());
                }
            }
        }
    }

    /// Decodes a canonical [`BundleOpV2`] (tags `1..=6`), rejecting non-canonical wide tags whose
    /// price fits in `u64`.
    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let tag = *bytes.get(*pos)?;
        *pos += 1;
        match tag {
            1..=4 => {
                *pos -= 1;
                BundleOp::decode_at(bytes, pos).map(Self::from)
            }
            5 => {
                let aid = Hash32::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let units = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                let mp = u128::from_le_bytes(bytes.get(*pos..*pos + 16)?.try_into().ok()?);
                *pos += 16;
                if mp <= u128::from(u64::MAX) {
                    return None;
                }
                Some(Self::BuyToken {
                    asset_id: aid,
                    units,
                    max_price_bits: mp,
                })
            }
            6 => {
                let aid = Hash32::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let units = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                let mp = u128::from_le_bytes(bytes.get(*pos..*pos + 16)?.try_into().ok()?);
                *pos += 16;
                if mp <= u128::from(u64::MAX) {
                    return None;
                }
                Some(Self::SellToken {
                    asset_id: aid,
                    units,
                    min_price_bits: mp,
                })
            }
            _ => None,
        }
    }
}

/// Encodes `1..=16` [`BundleOpV2`] operations canonically (byte-identical to [`encode_bundle_ops`]
/// when all prices fit in `u64`).
pub fn encode_bundle_ops_v2(ops: &[BundleOpV2]) -> Vec<u8> {
    let count = u8::try_from(ops.len()).unwrap_or(u8::MAX);
    let mut out = Vec::with_capacity(1usize.saturating_add(usize::from(count).saturating_mul(56)));
    out.push(count);
    for op in ops.iter().take(usize::from(count)) {
        op.encode_into(&mut out);
    }
    out
}

/// Decodes `1..=16` [`BundleOpV2`] operations, accepting both legacy V1 ops (tags `1..=4`) and
/// wide `u128`-price V2 ops (tags `5..=6`).
pub fn decode_bundle_ops_v2(bytes: &[u8]) -> Option<Vec<BundleOpV2>> {
    let count = *bytes.first()? as usize;
    if !(1..=16).contains(&count) {
        return None;
    }
    let mut pos = 1usize;
    let mut ops = Vec::with_capacity(count);
    for _ in 0..count {
        ops.push(BundleOpV2::decode_at(bytes, &mut pos)?);
    }
    (pos == bytes.len()).then_some(ops)
}

/// Signs a wide-price [`BundleOpV2`] bundle using an explicit `Keypair` (supporting rotated
/// accounts and `SLH-DSA-256s` `0x07`).
pub fn sign_bundle_v2_with_keypair(
    chain: &ChainDomain,
    sender: Address,
    kp: &mut Keypair,
    ops: &[BundleOpV2],
    max_xcr_debit: Amount,
    fee: Amount,
    salt: [u8; 16],
) -> Result<SignedBundle, &'static str> {
    if ops.is_empty() || ops.len() > 16 {
        return Err("Bundle requires 1..=16 operations");
    }
    let ops_bytes = encode_bundle_ops_v2(ops);
    let batch_id = bundle_digest(chain, &sender, &ops_bytes, max_xcr_debit, fee, &salt);
    let signature_bytes = crate::keys::sign_self_contained(kp, batch_id.as_bytes());
    Ok((
        sender,
        kp.public_key(),
        ops_bytes,
        batch_id,
        signature_bytes,
    ))
}
/// Single step inside an all-or-nothing composable `Bundle`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleOp {
    TransferXcr {
        to: Address,
        amount: Amount,
    },
    TransferAsset {
        asset_id: Hash32,
        to: Address,
        units: u64,
    },
    BuyToken {
        asset_id: Hash32,
        units: u64,
        max_price_bits: u64,
    },
    SellToken {
        asset_id: Hash32,
        units: u64,
        min_price_bits: u64,
    },
}

impl BundleOp {
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::TransferXcr { to, amount } => {
                out.push(1);
                out.extend_from_slice(to.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
            }
            Self::TransferAsset {
                asset_id,
                to,
                units,
            } => {
                out.push(2);
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(to.as_bytes());
                out.extend_from_slice(&units.to_le_bytes());
            }
            Self::BuyToken {
                asset_id,
                units,
                max_price_bits,
            } => {
                out.push(3);
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(&units.to_le_bytes());
                out.extend_from_slice(&max_price_bits.to_le_bytes());
            }
            Self::SellToken {
                asset_id,
                units,
                min_price_bits,
            } => {
                out.push(4);
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(&units.to_le_bytes());
                out.extend_from_slice(&min_price_bits.to_le_bytes());
            }
        }
    }

    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let tag = *bytes.get(*pos)?;
        *pos += 1;
        match tag {
            1 => {
                let to = Address::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let amt = u128::from_le_bytes(bytes.get(*pos..*pos + 16)?.try_into().ok()?);
                *pos += 16;
                Some(Self::TransferXcr {
                    to,
                    amount: Amount::from_bits(amt),
                })
            }
            2 => {
                let aid = Hash32::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let to = Address::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let units = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                Some(Self::TransferAsset {
                    asset_id: aid,
                    to,
                    units,
                })
            }
            3 => {
                let aid = Hash32::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let units = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                let mp = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                Some(Self::BuyToken {
                    asset_id: aid,
                    units,
                    max_price_bits: mp,
                })
            }
            4 => {
                let aid = Hash32::from_bytes(bytes.get(*pos..*pos + 32)?.try_into().ok()?);
                *pos += 32;
                let units = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                let mp = u64::from_le_bytes(bytes.get(*pos..*pos + 8)?.try_into().ok()?);
                *pos += 8;
                Some(Self::SellToken {
                    asset_id: aid,
                    units,
                    min_price_bits: mp,
                })
            }
            _ => None,
        }
    }
}

pub fn encode_bundle_ops(ops: &[BundleOp]) -> Vec<u8> {
    let count = u8::try_from(ops.len()).unwrap_or(u8::MAX);
    let mut out = Vec::with_capacity(1usize.saturating_add(usize::from(count).saturating_mul(48)));
    out.push(count);
    for op in ops.iter().take(usize::from(count)) {
        op.encode_into(&mut out);
    }
    out
}

pub fn decode_bundle_ops(bytes: &[u8]) -> Option<Vec<BundleOp>> {
    let count = *bytes.first()? as usize;
    if !(1..=16).contains(&count) {
        return None;
    }
    let mut pos = 1usize;
    let mut ops = Vec::with_capacity(count);
    for _ in 0..count {
        ops.push(BundleOp::decode_at(bytes, &mut pos)?);
    }
    (pos == bytes.len()).then_some(ops)
}

pub fn bundle_digest(
    chain: &ChainDomain,
    sender: &Address,
    ops_bytes: &[u8],
    max_xcr_debit: Amount,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.BUNDLE.V2",
        chain,
        &[
            sender.as_bytes(),
            ops_bytes,
            &max_xcr_debit.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

/// Returns `true` if the bundle deadline has not expired at `now_unix`.
#[inline]
#[must_use]
pub const fn check_bundle_deadline(deadline_unix: u64, now_unix: u64) -> bool {
    now_unix <= deadline_unix
}

/// V3 bundle digest binding `min_asset_out` post-conditions and `deadline_unix`.
#[allow(clippy::too_many_arguments)]
pub fn bundle_digest_v2(
    chain: &ChainDomain,
    sender: &Address,
    ops_bytes: &[u8],
    max_xcr_debit: Amount,
    min_asset_out: &[(Hash32, u64)],
    deadline_unix: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    let guard_count = u32::try_from(min_asset_out.len()).unwrap_or(u32::MAX);
    let mut guards =
        Vec::with_capacity(4usize.saturating_add((guard_count as usize).saturating_mul(40)));
    guards.extend_from_slice(&guard_count.to_le_bytes());
    for (asset_id, min_units) in min_asset_out.iter().take(guard_count as usize) {
        guards.extend_from_slice(asset_id.as_bytes());
        guards.extend_from_slice(&min_units.to_le_bytes());
    }
    chain_domain_hash(
        "XCR.BUNDLE.V3",
        chain,
        &[
            sender.as_bytes(),
            ops_bytes,
            &max_xcr_debit.bits().to_le_bytes(),
            &guards,
            &deadline_unix.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub type SignedBundle = (Address, PublicKey, Vec<u8>, Hash32, Vec<u8>);

pub fn sign_bundle(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    ops: &[BundleOp],
    max_xcr_debit: Amount,
    fee: Amount,
    salt: [u8; 16],
) -> Result<SignedBundle, &'static str> {
    if ops.is_empty() || ops.len() > 16 {
        return Err("Bundle requires 1..=16 operations");
    }
    let ops_bytes = encode_bundle_ops(ops);
    let mut kp = crate::keys::account_keypair(master_seed);
    let sender = kp.address();
    let batch_id = bundle_digest(chain, &sender, &ops_bytes, max_xcr_debit, fee, &salt);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, batch_id.as_bytes());
    Ok((
        sender,
        kp.public_key(),
        ops_bytes,
        batch_id,
        signature_bytes,
    ))
}
/// Checks an account's own signature `signature_bytes` over `digest`: `pubkey` may act for `sender` and
/// signed it.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_bundle_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).
#[must_use]
pub fn verify_bundle_sig(
    pubkey: &PublicKey,
    sender: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    verify_bundle_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        sender,
        digest,
        signature_bytes,
    )
}

/// [`verify_bundle_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `sender` now ([`crate::key_rotation::authorised_spend_key`]).
#[must_use]
pub fn verify_bundle_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    sender: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, sender, pubkey, digest, signature_bytes)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_codec_roundtrip() {
        let r1 = Address::from_bytes([0x10; 32]);
        let r2 = Address::from_bytes([0x20; 32]);
        let ops = vec![
            BundleOp::TransferXcr {
                to: r1,
                amount: Amount::from_credits(1).unwrap(),
            },
            BundleOp::TransferAsset {
                asset_id: Hash32::from_bytes([0xAA; 32]),
                to: r2,
                units: 25,
            },
        ];
        let (bsnd, bpk, raw, bid, bsig) = sign_bundle(
            &crate::TEST_CHAIN,
            &[0x42; 32],
            &ops,
            Amount::from_credits(2).unwrap(),
            Amount::from_bits(500),
            [5u8; 16],
        )
        .unwrap();
        assert_eq!(decode_bundle_ops(&raw).unwrap(), ops);
        assert!(verify_bundle_sig(&bpk, &bsnd, &bid, &bsig));
    }

    #[test]
    fn atomic_op_bundle_roundtrip_bounds_and_nested_rejection() {
        let sender = Address::from_bytes([0x33; 32]);
        let bundle = AtomicOpBundle {
            sender,
            nonce: 7,
            expiry_epoch: 1_200,
            max_fee_bits: 50_000,
            ops: vec![
                AtomicBundleOp {
                    opcode: crate::consensus_tx::opcodes::OP_AMM_POOLS,
                    payload: vec![1, 2, 3, 4],
                },
                AtomicBundleOp {
                    opcode: crate::consensus_tx::opcodes::OP_TOKENS,
                    payload: vec![9, 8, 7],
                },
            ],
        };

        // Roundtrip + signing digest sensitivity.
        let encoded = bundle.encode().unwrap();
        let decoded = AtomicOpBundle::decode(&encoded).unwrap();
        assert_eq!(decoded, bundle);
        let d1 = bundle.signing_digest(&crate::TEST_CHAIN);
        let mut modified = bundle.clone();
        modified.nonce += 1;
        assert_ne!(d1, modified.signing_digest(&crate::TEST_CHAIN));

        // Trailing byte rejected.
        let mut trailing = encoded;
        trailing.push(0);
        assert_eq!(
            AtomicOpBundle::decode(&trailing),
            Err(AtomicBundleError::MalformedEncoding)
        );

        // Empty bundle rejected on encode & decode.
        let empty = AtomicOpBundle {
            ops: Vec::new(),
            ..bundle.clone()
        };
        assert_eq!(empty.encode(), Err(AtomicBundleError::Empty));
        let mut raw_empty = vec![0u8; 65];
        raw_empty[64] = 0;
        assert_eq!(
            AtomicOpBundle::decode(&raw_empty),
            Err(AtomicBundleError::Empty)
        );

        // Exactly 8 ops succeed; 9 ops rejected.
        let eight_ops: Vec<AtomicBundleOp> = (0..MAX_ATOMIC_BUNDLE_OPS)
            .map(|i| AtomicBundleOp {
                opcode: crate::consensus_tx::opcodes::OP_TOKENS,
                payload: vec![i as u8],
            })
            .collect();
        let at_cap = AtomicOpBundle {
            ops: eight_ops.clone(),
            ..bundle.clone()
        };
        assert_eq!(
            AtomicOpBundle::decode(&at_cap.encode().unwrap()).unwrap(),
            at_cap
        );

        let mut nine_ops = eight_ops;
        nine_ops.push(AtomicBundleOp {
            opcode: crate::consensus_tx::opcodes::OP_TOKENS,
            payload: vec![0xff],
        });
        let over_cap = AtomicOpBundle {
            ops: nine_ops,
            ..bundle.clone()
        };
        assert_eq!(
            over_cap.encode(),
            Err(AtomicBundleError::TooManyOps {
                count: 9,
                max: MAX_ATOMIC_BUNDLE_OPS
            })
        );

        // Nested bundle opcodes (`OP_ATOMIC_BUNDLE` and legacy `OP_BUNDLES`) strictly rejected.
        for nested_op in [OP_ATOMIC_BUNDLE, crate::consensus_tx::opcodes::OP_BUNDLES] {
            let nested = AtomicOpBundle {
                ops: vec![AtomicBundleOp {
                    opcode: nested_op,
                    payload: vec![1, 2],
                }],
                ..bundle.clone()
            };
            assert_eq!(
                nested.encode(),
                Err(AtomicBundleError::NestedBundleOpcode(nested_op))
            );
            // Also rejected if crafted directly on the wire.
            let mut crafted = Vec::new();
            crafted.extend_from_slice(sender.as_bytes());
            crafted.extend_from_slice(&1u64.to_le_bytes());
            crafted.extend_from_slice(&100u64.to_le_bytes());
            crafted.extend_from_slice(&500u128.to_le_bytes());
            crafted.push(1);
            crafted.extend_from_slice(&nested_op.to_le_bytes());
            crafted.extend_from_slice(&2u32.to_le_bytes());
            crafted.extend_from_slice(&[1, 2]);
            assert_eq!(
                AtomicOpBundle::decode(&crafted),
                Err(AtomicBundleError::NestedBundleOpcode(nested_op))
            );
        }
    }

    #[test]
    fn bundle_op_v2_supports_u128_prices_and_atomic_bundle_verifies_slh_dsa_256s() {
        let asset = Hash32([0xaa; 32]);
        let wide_buy_price = u128::from(u64::MAX) + 1_000_000_000_000;
        let wide_sell_price = u128::from(u64::MAX) + 2_000_000_000_000;

        // 1. Wide u128 prices (> u64::MAX) roundtrip cleanly in BundleOpV2 (`[M-03]`).
        let v2_ops = alloc::vec![
            BundleOpV2::BuyToken {
                asset_id: asset,
                units: 3,
                max_price_bits: wide_buy_price,
            },
            BundleOpV2::SellToken {
                asset_id: asset,
                units: 2,
                min_price_bits: wide_sell_price,
            },
        ];
        let encoded_v2 = encode_bundle_ops_v2(&v2_ops);
        assert_eq!(decode_bundle_ops_v2(&encoded_v2), Some(v2_ops.clone()));

        // 2. Small prices (<= u64::MAX) emit byte-identical V1 wire encoding and decode seamlessly.
        let legacy_ops = alloc::vec![
            BundleOp::BuyToken {
                asset_id: asset,
                units: 5,
                max_price_bits: 42_000,
            },
            BundleOp::SellToken {
                asset_id: asset,
                units: 4,
                min_price_bits: 41_000,
            },
        ];
        let converted: Vec<BundleOpV2> = legacy_ops.iter().cloned().map(BundleOpV2::from).collect();
        let raw_v1 = encode_bundle_ops(&legacy_ops);
        assert_eq!(encode_bundle_ops_v2(&converted), raw_v1);
        assert_eq!(decode_bundle_ops_v2(&raw_v1), Some(converted));

        // 3. Non-canonical wide tag (tag 5/6 carrying a price that fits in u64) is refused!
        let mut non_canonical = alloc::vec![1u8, 5u8];
        non_canonical.extend_from_slice(asset.as_bytes());
        non_canonical.extend_from_slice(&1u64.to_le_bytes());
        non_canonical.extend_from_slice(&100u128.to_le_bytes());
        assert!(decode_bundle_ops_v2(&non_canonical).is_none());

        // 4. Sign & verify BundleOpV2 and AtomicOpBundle with SLH-DSA-256s (`0x07`, 29,857 B)!
        let mut slh256 = Keypair::from_seed(xcr_crypto::SignatureScheme::SlhDsa256s, [0x51; 32]);
        let sender = slh256.address();
        let (s_addr, s_pk, ops_bytes, batch_id, sig) = sign_bundle_v2_with_keypair(
            &crate::TEST_CHAIN,
            sender,
            &mut slh256,
            &v2_ops,
            Amount::from_credits(1_000).unwrap(),
            Amount::from_bits(1_000_000),
            [0x11; 16],
        )
        .unwrap();
        assert_eq!(sig.len(), xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES);
        assert_eq!(decode_bundle_ops_v2(&ops_bytes), Some(v2_ops));
        assert!(verify_bundle_sig(&s_pk, &s_addr, &batch_id, &sig));

        let atomic = AtomicOpBundle {
            sender,
            nonce: 1,
            expiry_epoch: 500,
            max_fee_bits: 10_000_000,
            ops: alloc::vec![AtomicBundleOp {
                opcode: crate::consensus_tx::opcodes::OP_ORDER_BOOK,
                payload: ops_bytes,
            }],
        };
        let atomic_sig = atomic.sign(&crate::TEST_CHAIN, &mut slh256).unwrap();
        assert_eq!(atomic_sig.len(), xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES);
        assert!(atomic.verify_sig_in(
            &crate::key_rotation::NotRotated,
            &crate::TEST_CHAIN,
            &s_pk,
            &atomic_sig
        ));
    }
}
