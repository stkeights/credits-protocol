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

// Frozen. A change here breaks the network.
//! Canonical `ConsensusTx` transaction envelope decoupled from `NodeRpcRequest`.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Unilateral edits to `ConsensusTx` v1 framing, active opcodes, or
//!   `MODE_COMMIT_REVEAL` fork mainnet; post-launch evolution is safe ONLY via governed activation
//!   of `extensions`, reserved opcodes (`0x0100..=0x0102`), or `MODE_THRESHOLD_LWE_RESERVED`.
//!
//! Includes:
//! - `E-01` [`AccessList`] with strictly ascending unique read/write keys (`MAX_ACCESS_LIST_KEYS`).
//! - `G-02` [`BuilderTip`] using compact [`AccountRef`] and `VarU128` amount encoding.
//! - `F-03` optional [`PaymasterVoucher`].
//! - `Q-04` [`EncryptedEnvelope`] for commit-reveal and reserved threshold-LWE encrypted mempools.
//! - [`opcodes`] covering all 38 contract families plus `OP_VERIFY_EXTENSION_BATCH`,
//!   `OP_ORACLE_CURSE`, and `OP_CENSORSHIP_VETO`.

use alloc::vec::Vec;
use xcr_codec::account_ref::{AccountRef, AccountRefCodec};
use xcr_codec::wire::{Bytes, Codec, Flag, U8, U16, UniqueSorted32, VarU64, VarU128, WireError};
use xcr_crypto::{Keypair, PublicKey, chain_domain_hash, sha256};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32, ShardId};

use crate::fee_sponsorship::PaymasterVoucher;
use crate::wire::{Hash, MultisigSig, Pubkey};

/// Current canonical [`ConsensusTx`] envelope version.
pub const CONSENSUS_TX_VERSION_V1: u16 = 1;

/// Maximum number of keys in either `read_keys` or `write_keys` of an [`AccessList`].
pub const MAX_ACCESS_LIST_KEYS: usize = 64;

/// Maximum payload length in bytes inside a [`ConsensusTx`].
pub const MAX_CONSENSUS_PAYLOAD_BYTES: usize = 262_144;

/// Maximum trailing extension bytes inside a [`ConsensusTx`], sized to carry a full suite-agile
/// `HybridMultisig` outer sender signature (up to [`crate::wire::MAX_MULTISIG_AGILE_SIG_BYTES`])
/// alongside auxiliary user extensions (`C-21`).
pub const MAX_CONSENSUS_EXTENSIONS_BYTES: usize =
    crate::wire::MAX_MULTISIG_AGILE_SIG_BYTES + 16_384;

/// Maximum ciphertext length in bytes inside an [`EncryptedEnvelope`].
pub const MAX_ENCRYPTED_CIPHERTEXT_BYTES: usize = 262_144;

/// Domain tag for [`ConsensusTx::tx_id`], completely decoupled from `NodeRpcRequest`.
pub const CONSENSUS_TX_ID_DOMAIN: &str = "XCR.CONSENSUS_TX.V1";

/// Domain tag for [`ConsensusTx::try_consensus_tx_outer_digest`], binding the inner transaction
/// payload hash and all outer envelope fields (`builder_tip`, `access_list`, `paymaster_voucher`,
/// `fee_cap`, `expiry_epoch`, and user `extensions`) to the payer's outer signature (`C-21`).
pub const CONSENSUS_TX_OUTER_AUTH_DOMAIN: &str = "XCR.CONSENSUS_TX.ENVELOPE.V1";

/// 4-byte framing prefix identifying a canonical [`ConsensusTxOuterAuth`] record carried inside
/// [`ConsensusTx::extensions`].
pub const CONSENSUS_TX_OUTER_AUTH_MAGIC: [u8; 4] = *b"XCOA";

/// Current canonical wire version for [`ConsensusTxOuterAuth`].
pub const CONSENSUS_TX_OUTER_AUTH_VERSION_V1: u8 = 1;

/// Canonical `chain_id_hash` for [`ConsensusTx::chain_id_hash`], bound to `chain`.
pub fn consensus_chain_id_hash(chain: &ChainDomain) -> Hash32 {
    chain_domain_hash("XCR.CONSENSUS_TX.CHAIN_ID.V1", chain, &[])
}

/// Encrypted-mempool mode `0x01`: hash-committed commit-reveal (`Q-04`).
pub const MODE_COMMIT_REVEAL: u8 = 0x01;

/// Encrypted-mempool mode `0x02`: reserved for future threshold-LWE encryption (`Q-04`).
pub const MODE_THRESHOLD_LWE_RESERVED: u8 = 0x02;

/// Canonical `u16` opcodes covering all 38 contract families and protocol hooks.
pub mod opcodes {
    pub const OP_ACCOUNT_REGISTRATION: u16 = 0x0001;
    pub const OP_AMM_POOLS: u16 = 0x0002;
    pub const OP_ATOMIC_SWAP_OFFERS: u16 = 0x0003;
    pub const OP_BUNDLES: u16 = 0x0004;
    pub const OP_BURN_RECEIPTS: u16 = 0x0005;
    pub const OP_CANCELLABLE_SENDS: u16 = 0x0006;
    pub const OP_CHEQUES: u16 = 0x0007;
    pub const OP_COSIGNER_CANCEL: u16 = 0x0008;
    pub const OP_CREDSCRIPT: u16 = 0x0009;
    pub const OP_DEEDS: u16 = 0x000A;
    pub const OP_DEPOSIT_FILTER: u16 = 0x000B;
    pub const OP_DROPS: u16 = 0x000C;
    pub const OP_ENDORSEMENTS: u16 = 0x000D;
    pub const OP_FEE_SPONSORSHIP: u16 = 0x000E;
    pub const OP_FIAT_INDEXED_PAY: u16 = 0x000F;
    pub const OP_FREE_TRANSFERS: u16 = 0x0010;
    pub const OP_GROUP_PLEDGES: u16 = 0x0011;
    pub const OP_GUARDIAN_KEYS: u16 = 0x0012;
    pub const OP_HANDLES: u16 = 0x0013;
    pub const OP_HELD_PAYMENTS: u16 = 0x0014;
    pub const OP_HTLC: u16 = 0x0015;
    pub const OP_INHERITANCE: u16 = 0x0016;
    pub const OP_KEY_ROTATION: u16 = 0x0017;
    pub const OP_LANES: u16 = 0x0018;
    pub const OP_METERED_CHEQUES: u16 = 0x0019;
    pub const OP_MILESTONE_PLEDGES: u16 = 0x001A;
    pub const OP_OFFLINE_ALLOWANCE: u16 = 0x001B;
    pub const OP_ORACLE_FEEDS: u16 = 0x001C;
    pub const OP_ORDER_BOOK: u16 = 0x001D;
    pub const OP_PAYCHAN: u16 = 0x001E;
    pub const OP_POLLS: u16 = 0x001F;
    pub const OP_RECURRING_MANDATES: u16 = 0x0020;
    pub const OP_RESTRICTED_KEYS: u16 = 0x0021;
    pub const OP_SESSION_KEYS: u16 = 0x0022;
    pub const OP_SMART_ORDER_ROUTER: u16 = 0x0023;
    pub const OP_TOKEN_PAYMENTS: u16 = 0x0024;
    pub const OP_TOKENS: u16 = 0x0025;
    pub const OP_VAULT: u16 = 0x0026;

    /// `S-05` hard-turnstile extension-rollup batch verification hook.
    pub const OP_VERIFY_EXTENSION_BATCH: u16 = 0x0100;
    /// `E-04` oracle emergency curse / pause hook.
    pub const OP_ORACLE_CURSE: u16 = 0x0101;
    /// `C-05` censorship-resistance veto hook.
    pub const OP_CENSORSHIP_VETO: u16 = 0x0102;
}

/// Optional deterministic state access list (`E-01`) enabling conflict-free parallel execution.
///
/// Both `read_keys` and `write_keys` MUST be strictly ascending with no duplicates and contain at
/// most [`MAX_ACCESS_LIST_KEYS`] entries each.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccessList {
    pub read_keys: Vec<Hash32>,
    pub write_keys: Vec<Hash32>,
}

impl AccessList {
    /// Checks length bounds and strict ascending uniqueness of both key lists.
    pub fn validate(&self) -> Result<(), WireError> {
        check_sorted_unique(&self.read_keys, MAX_ACCESS_LIST_KEYS)?;
        check_sorted_unique(&self.write_keys, MAX_ACCESS_LIST_KEYS)?;
        Ok(())
    }

    /// Encodes canonically using [`UniqueSorted32`], leaving `out` unchanged on error.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        self.validate()?;
        let codec = UniqueSorted32(0..=MAX_ACCESS_LIST_KEYS, Hash);
        codec.try_put(&self.read_keys, out)?;
        codec.try_put(&self.write_keys, out)?;
        Ok(())
    }

    /// Decodes a canonical [`AccessList`] at `*pos`, leaving `*pos` unchanged on failure.
    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let mut cur = *pos;
        let codec = UniqueSorted32(0..=MAX_ACCESS_LIST_KEYS, Hash);
        let read_keys = codec.take(bytes, &mut cur)?;
        let write_keys = codec.take(bytes, &mut cur)?;
        *pos = cur;
        Some(Self {
            read_keys,
            write_keys,
        })
    }
}

fn check_sorted_unique(keys: &[Hash32], max: usize) -> Result<(), WireError> {
    if keys.len() > max {
        return Err(WireError::LengthOverflow {
            len: keys.len(),
            max,
        });
    }
    if keys.windows(2).any(|w| w[0] >= w[1]) {
        return Err(WireError::NotStrictlySorted);
    }
    Ok(())
}

/// Optional direct priority tip to a block builder (`G-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuilderTip {
    pub recipient: AccountRef,
    pub amount: Amount,
}

impl BuilderTip {
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        AccountRefCodec.try_put(&self.recipient, out)?;
        VarU128.try_put(&self.amount.bits(), out)?;
        Ok(())
    }

    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let mut cur = *pos;
        let recipient = AccountRefCodec.take(bytes, &mut cur)?;
        let amount = Amount::from_bits(VarU128.take(bytes, &mut cur)?);
        *pos = cur;
        Some(Self { recipient, amount })
    }
}

/// Outer sender authentication over a [`ConsensusTx`] envelope (`C-21`).
///
/// Proves that `inner_payer` explicitly authorized `builder_tip`, `access_list`,
/// `paymaster_voucher`, `fee_cap`, `expiry_epoch`, and user `extensions` over
/// [`ConsensusTx::try_consensus_tx_outer_digest`], preventing mempool relayers from wrapping an
/// inner signed RPC request with an attacker-chosen `builder_tip` to drain funds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsensusTxOuterAuth {
    pub signer_pubkey: PublicKey,
    pub signature_bytes: Vec<u8>,
}

impl ConsensusTxOuterAuth {
    /// Encodes `self` together with trailing `user_extensions` into the canonical `XCOA` framing
    /// stored in [`ConsensusTx::extensions`].
    pub fn encode_framed_extensions(&self, user_extensions: &[u8]) -> Result<Vec<u8>, WireError> {
        if self.signature_bytes.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        if self.signature_bytes.len() > crate::wire::MAX_MULTISIG_AGILE_SIG_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.signature_bytes.len(),
                max: crate::wire::MAX_MULTISIG_AGILE_SIG_BYTES,
            });
        }
        if user_extensions.len() > MAX_CONSENSUS_EXTENSIONS_BYTES {
            return Err(WireError::LengthOverflow {
                len: user_extensions.len(),
                max: MAX_CONSENSUS_EXTENSIONS_BYTES,
            });
        }
        let mut out = Vec::with_capacity(
            4 + 1 + 33 + 4 + self.signature_bytes.len() + 4 + user_extensions.len(),
        );
        out.extend_from_slice(&CONSENSUS_TX_OUTER_AUTH_MAGIC);
        U8.try_put(&CONSENSUS_TX_OUTER_AUTH_VERSION_V1, &mut out)?;
        Pubkey.try_put(&self.signer_pubkey, &mut out)?;
        MultisigSig.try_put(&self.signature_bytes, &mut out)?;
        let ext_len =
            u32::try_from(user_extensions.len()).map_err(|_| WireError::LengthOverflow {
                len: user_extensions.len(),
                max: MAX_CONSENSUS_EXTENSIONS_BYTES,
            })?;
        xcr_codec::wire::U32.try_put(&ext_len, &mut out)?;
        out.extend_from_slice(user_extensions);
        if out.len() > MAX_CONSENSUS_EXTENSIONS_BYTES {
            return Err(WireError::LengthOverflow {
                len: out.len(),
                max: MAX_CONSENSUS_EXTENSIONS_BYTES,
            });
        }
        Ok(out)
    }

    /// Splits a [`ConsensusTx::extensions`] byte slice into `(Option<Self>, user_extensions)`.
    ///
    /// - Returns `Ok((None, extensions))` when `extensions` does not start with
    ///   [`CONSENSUS_TX_OUTER_AUTH_MAGIC`].
    /// - Returns `Err(WireError)` (fail-closed) when `extensions` starts with the magic prefix
    ///   but has an unsupported version, empty/oversize signature, invalid key, truncation, or
    ///   trailing garbage.
    pub fn decode_framed_extensions(extensions: &[u8]) -> Result<(Option<Self>, &[u8]), WireError> {
        if extensions.len() > MAX_CONSENSUS_EXTENSIONS_BYTES {
            return Err(WireError::LengthOverflow {
                len: extensions.len(),
                max: MAX_CONSENSUS_EXTENSIONS_BYTES,
            });
        }
        if !extensions.starts_with(&CONSENSUS_TX_OUTER_AUTH_MAGIC) {
            return Ok((None, extensions));
        }
        let mut cur = CONSENSUS_TX_OUTER_AUTH_MAGIC.len();
        let version = U8
            .take(extensions, &mut cur)
            .ok_or(WireError::LengthUnderflow {
                len: extensions.len(),
                min: cur.saturating_add(1),
            })?;
        if version != CONSENSUS_TX_OUTER_AUTH_VERSION_V1 {
            return Err(WireError::InvalidDiscriminant(version));
        }
        let signer_pubkey =
            Pubkey
                .take(extensions, &mut cur)
                .ok_or(WireError::LengthUnderflow {
                    len: extensions.len(),
                    min: cur.saturating_add(1),
                })?;
        let signature_bytes =
            MultisigSig
                .take(extensions, &mut cur)
                .ok_or(WireError::LengthUnderflow {
                    len: extensions.len(),
                    min: cur.saturating_add(1),
                })?;
        if signature_bytes.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        let ext_len =
            xcr_codec::wire::U32
                .take(extensions, &mut cur)
                .ok_or(WireError::LengthUnderflow {
                    len: extensions.len(),
                    min: cur.saturating_add(4),
                })? as usize;
        let end = cur.checked_add(ext_len).ok_or(WireError::LengthOverflow {
            len: ext_len,
            max: MAX_CONSENSUS_EXTENSIONS_BYTES,
        })?;
        if end > extensions.len() {
            return Err(WireError::LengthUnderflow {
                len: extensions.len(),
                min: end,
            });
        }
        if end < extensions.len() {
            return Err(WireError::LengthOverflow {
                len: extensions.len(),
                max: end,
            });
        }
        Ok((
            Some(Self {
                signer_pubkey,
                signature_bytes,
            }),
            &extensions[cur..end],
        ))
    }
}

/// Canonical consensus transaction envelope decoupled from `NodeRpcRequest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsensusTx {
    pub version: u16,
    pub opcode: u16,
    pub shard_id: ShardId,
    pub chain_id_hash: Hash32,
    pub expiry_epoch: EpochId,
    pub fee_cap: Amount,
    pub payload: Vec<u8>,
    pub access_list: Option<AccessList>,
    pub builder_tip: Option<BuilderTip>,
    pub paymaster_voucher: Option<PaymasterVoucher>,
    pub extensions: Vec<u8>,
}

impl ConsensusTx {
    /// Encodes `self` into canonical wire bytes using `xcr-codec`, failing with [`WireError`] if
    /// any field exceeds its bound or if `access_list` is not strictly sorted and unique.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if let Some(al) = &self.access_list {
            al.validate()?;
        }
        if self.payload.len() > MAX_CONSENSUS_PAYLOAD_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.payload.len(),
                max: MAX_CONSENSUS_PAYLOAD_BYTES,
            });
        }
        if self.extensions.len() > MAX_CONSENSUS_EXTENSIONS_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.extensions.len(),
                max: MAX_CONSENSUS_EXTENSIONS_BYTES,
            });
        }
        let mut out = Vec::with_capacity(64 + self.payload.len() + self.extensions.len());
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Appends canonical wire bytes for `self` into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        let start_len = out.len();
        let res = (|| {
            U16.try_put(&self.version, out)?;
            U16.try_put(&self.opcode, out)?;
            U16.try_put(&self.shard_id, out)?;
            Hash.try_put(&self.chain_id_hash, out)?;
            VarU64.try_put(&self.expiry_epoch.0, out)?;
            VarU128.try_put(&self.fee_cap.bits(), out)?;
            Bytes(MAX_CONSENSUS_PAYLOAD_BYTES).try_put(&self.payload, out)?;
            match &self.access_list {
                None => Flag.try_put(&false, out)?,
                Some(al) => {
                    Flag.try_put(&true, out)?;
                    al.encode_into(out)?;
                }
            }
            match &self.builder_tip {
                None => Flag.try_put(&false, out)?,
                Some(tip) => {
                    Flag.try_put(&true, out)?;
                    tip.encode_into(out)?;
                }
            }
            match &self.paymaster_voucher {
                None => Flag.try_put(&false, out)?,
                Some(v) => {
                    Flag.try_put(&true, out)?;
                    v.encode_into(out)?;
                }
            }
            Bytes(MAX_CONSENSUS_EXTENSIONS_BYTES).try_put(&self.extensions, out)?;
            Ok(())
        })();
        if res.is_err() {
            out.truncate(start_len);
        }
        res
    }

    /// Decodes a canonical [`ConsensusTx`], rejecting truncated data, non-canonical varints or
    /// option tags, unsorted/duplicate access lists, oversize fields, and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let tx = Self::decode_at(bytes, &mut pos)?;
        (pos == bytes.len()).then_some(tx)
    }

    /// Decodes a canonical [`ConsensusTx`] at `*pos`, leaving `*pos` unchanged on failure.
    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let mut cur = *pos;
        let version = U16.take(bytes, &mut cur)?;
        let opcode = U16.take(bytes, &mut cur)?;
        let shard_id = U16.take(bytes, &mut cur)?;
        let chain_id_hash = Hash.take(bytes, &mut cur)?;
        let expiry_epoch = EpochId(VarU64.take(bytes, &mut cur)?);
        let fee_cap = Amount::from_bits(VarU128.take(bytes, &mut cur)?);
        let payload = Bytes(MAX_CONSENSUS_PAYLOAD_BYTES).take(bytes, &mut cur)?;
        let access_list = if Flag.take(bytes, &mut cur)? {
            Some(AccessList::decode_at(bytes, &mut cur)?)
        } else {
            None
        };
        let builder_tip = if Flag.take(bytes, &mut cur)? {
            Some(BuilderTip::decode_at(bytes, &mut cur)?)
        } else {
            None
        };
        let paymaster_voucher = if Flag.take(bytes, &mut cur)? {
            Some(PaymasterVoucher::decode_at(bytes, &mut cur)?)
        } else {
            None
        };
        let extensions = Bytes(MAX_CONSENSUS_EXTENSIONS_BYTES).take(bytes, &mut cur)?;
        *pos = cur;
        Some(Self {
            version,
            opcode,
            shard_id,
            chain_id_hash,
            expiry_epoch,
            fee_cap,
            payload,
            access_list,
            builder_tip,
            paymaster_voucher,
            extensions,
        })
    }

    /// Canonical transaction identifier bound to `chain` under `"XCR.CONSENSUS_TX.V1"`.
    ///
    /// Completely decoupled from `NodeRpcRequest`. Prefer [`Self::try_tx_id`] on untrusted inputs
    /// so canonical encoding failures return [`WireError`] explicitly.
    ///
    /// # Examples
    ///
    /// ```
    /// use xcr_contracts::consensus_tx::{
    ///     CONSENSUS_TX_VERSION_V1, ConsensusTx, consensus_chain_id_hash, opcodes,
    /// };
    /// use xcr_primitives::{Amount, ChainDomain, EpochId, Hash32};
    ///
    /// let chain = ChainDomain::new("xcr-doc-test", Hash32([0x42; 32]));
    /// let tx = ConsensusTx {
    ///     version: CONSENSUS_TX_VERSION_V1,
    ///     opcode: opcodes::OP_ACCOUNT_REGISTRATION,
    ///     shard_id: 0,
    ///     chain_id_hash: consensus_chain_id_hash(&chain),
    ///     expiry_epoch: EpochId(10),
    ///     fee_cap: Amount::from_bits(1_000),
    ///     payload: vec![1, 2, 3],
    ///     access_list: None,
    ///     builder_tip: None,
    ///     paymaster_voucher: None,
    ///     extensions: Vec::new(),
    /// };
    /// let id = tx.try_tx_id(&chain).expect("canonical ConsensusTx");
    /// assert_eq!(id, tx.tx_id(&chain));
    /// ```
    #[must_use]
    pub fn tx_id(&self, chain: &ChainDomain) -> Hash32 {
        self.try_tx_id(chain).unwrap_or(Hash32::ZERO)
    }

    /// Fallible form of [`Self::tx_id`].
    pub fn try_tx_id(&self, chain: &ChainDomain) -> Result<Hash32, WireError> {
        let encoded = self.encode()?;
        Ok(chain_domain_hash(
            CONSENSUS_TX_ID_DOMAIN,
            chain,
            &[&encoded],
        ))
    }

    /// Canonical transaction identifier of `self` with `paymaster_voucher: None` and any outer
    /// sender auth stripped from `extensions`, used to bind [`PaymasterVoucher::tx_id`] to every
    /// field of the envelope (`version`, `opcode`, `shard_id`, `chain_id_hash`, `expiry_epoch`,
    /// `fee_cap`, `payload`, `access_list`, `builder_tip`, user `extensions`) without a circular
    /// hash dependency on either the paymaster voucher or the payer's outer envelope signature.
    pub fn try_paymaster_tx_id(&self, chain: &ChainDomain) -> Result<Hash32, WireError> {
        let (_, user_ext) = ConsensusTxOuterAuth::decode_framed_extensions(&self.extensions)?;
        let mut unsigned = self.clone();
        unsigned.paymaster_voucher = None;
        unsigned.extensions = user_ext.to_vec();
        unsigned.try_tx_id(chain)
    }

    /// Returns `true` when this envelope carries any outer field (`builder_tip`, `access_list`,
    /// or `paymaster_voucher`) that requires explicit outer sender authorization (`C-21`).
    #[inline]
    pub const fn requires_outer_auth(&self) -> bool {
        self.builder_tip.is_some() || self.access_list.is_some() || self.paymaster_voucher.is_some()
    }

    /// Extracts the optional [`ConsensusTxOuterAuth`] carried inside `self.extensions`.
    pub fn outer_auth(&self) -> Result<Option<ConsensusTxOuterAuth>, WireError> {
        ConsensusTxOuterAuth::decode_framed_extensions(&self.extensions).map(|(auth, _)| auth)
    }

    /// Returns the raw user extension bytes, excluding any [`ConsensusTxOuterAuth`] wrapper.
    pub fn user_extensions(&self) -> Result<&[u8], WireError> {
        ConsensusTxOuterAuth::decode_framed_extensions(&self.extensions).map(|(_, ext)| ext)
    }

    /// Fallible outer sender-authentication digest under [`CONSENSUS_TX_OUTER_AUTH_DOMAIN`]
    /// (`"XCR.CONSENSUS_TX.ENVELOPE.V1"`), committing to `(version, opcode, shard_id,
    /// chain_id_hash, expiry_epoch, fee_cap, inner_rpc_hash, access_list, builder_tip,
    /// paymaster_voucher, user_extensions)` while excluding the outer signature itself (`C-21`).
    pub fn try_consensus_tx_outer_digest(&self, chain: &ChainDomain) -> Result<Hash32, WireError> {
        if let Some(al) = &self.access_list {
            al.validate()?;
        }
        if self.payload.len() > MAX_CONSENSUS_PAYLOAD_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.payload.len(),
                max: MAX_CONSENSUS_PAYLOAD_BYTES,
            });
        }
        if self.extensions.len() > MAX_CONSENSUS_EXTENSIONS_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.extensions.len(),
                max: MAX_CONSENSUS_EXTENSIONS_BYTES,
            });
        }
        let (_, user_ext) = ConsensusTxOuterAuth::decode_framed_extensions(&self.extensions)?;
        let inner_rpc_hash = sha256(&self.payload);

        let mut al_bytes = Vec::new();
        match &self.access_list {
            None => Flag.try_put(&false, &mut al_bytes)?,
            Some(al) => {
                Flag.try_put(&true, &mut al_bytes)?;
                al.encode_into(&mut al_bytes)?;
            }
        }
        let mut tip_bytes = Vec::new();
        match &self.builder_tip {
            None => Flag.try_put(&false, &mut tip_bytes)?,
            Some(tip) => {
                Flag.try_put(&true, &mut tip_bytes)?;
                tip.encode_into(&mut tip_bytes)?;
            }
        }
        let mut pm_bytes = Vec::new();
        match &self.paymaster_voucher {
            None => Flag.try_put(&false, &mut pm_bytes)?,
            Some(v) => {
                Flag.try_put(&true, &mut pm_bytes)?;
                v.encode_into(&mut pm_bytes)?;
            }
        }

        Ok(chain_domain_hash(
            CONSENSUS_TX_OUTER_AUTH_DOMAIN,
            chain,
            &[
                &self.version.to_le_bytes(),
                &self.opcode.to_le_bytes(),
                &self.shard_id.to_le_bytes(),
                self.chain_id_hash.as_bytes(),
                &self.expiry_epoch.0.to_le_bytes(),
                &self.fee_cap.bits().to_le_bytes(),
                &inner_rpc_hash,
                &al_bytes,
                &tip_bytes,
                &pm_bytes,
                user_ext,
            ],
        ))
    }

    /// Attaches (or replaces) `auth` inside `self.extensions` while preserving `user_extensions`.
    pub fn attach_outer_auth(&mut self, auth: &ConsensusTxOuterAuth) -> Result<(), WireError> {
        let (_, user_ext) = ConsensusTxOuterAuth::decode_framed_extensions(&self.extensions)?;
        let framed = auth.encode_framed_extensions(user_ext)?;
        self.extensions = framed;
        Ok(())
    }

    /// Signs [`Self::try_consensus_tx_outer_digest`] with `signer` (supporting default hybrid and
    /// post-lattice agile keypairs including `SLH-DSA-256s`) and attaches the resulting
    /// [`ConsensusTxOuterAuth`] to `self.extensions`.
    pub fn sign_outer_auth(
        &mut self,
        chain: &ChainDomain,
        signer: &mut Keypair,
    ) -> Result<ConsensusTxOuterAuth, WireError> {
        let digest = self.try_consensus_tx_outer_digest(chain)?;
        let signature_bytes = crate::keys::sign_self_contained(signer, digest.as_bytes());
        let auth = ConsensusTxOuterAuth {
            signer_pubkey: signer.public_key(),
            signature_bytes,
        };
        self.attach_outer_auth(&auth)?;
        Ok(auth)
    }

    /// Verifies that `self` carries a valid outer sender signature from an authorized key of
    /// `expected_payer` (against `keys`) over [`Self::try_consensus_tx_outer_digest`] (`C-21`).
    ///
    /// Never panics on malformed or untrusted inputs.
    #[must_use]
    pub fn verify_outer_auth_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
        expected_payer: &Address,
    ) -> bool {
        let Ok(Some(auth)) = self.outer_auth() else {
            return false;
        };
        let Ok(digest) = self.try_consensus_tx_outer_digest(chain) else {
            return false;
        };
        crate::key_rotation::verify_agile_account_sig_in(
            keys,
            expected_payer,
            &auth.signer_pubkey,
            &digest,
            &auth.signature_bytes,
        )
    }
}

/// Encrypted transaction envelope for MEV-resistant mempool submission (`Q-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedEnvelope {
    pub mode: u8,
    pub commit_hash: Hash32,
    pub ciphertext: Vec<u8>,
    pub bond_fee: Amount,
}

impl EncryptedEnvelope {
    /// Returns `true` for recognized encryption modes (`MODE_COMMIT_REVEAL` or reserved
    /// `MODE_THRESHOLD_LWE_RESERVED`).
    pub const fn is_valid_mode(mode: u8) -> bool {
        matches!(mode, MODE_COMMIT_REVEAL | MODE_THRESHOLD_LWE_RESERVED)
    }

    /// Canonical wire encoding, rejecting unrecognized encryption modes and oversize ciphertexts.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if !Self::is_valid_mode(self.mode) {
            return Err(WireError::InvalidDiscriminant(self.mode));
        }
        if self.ciphertext.len() > MAX_ENCRYPTED_CIPHERTEXT_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.ciphertext.len(),
                max: MAX_ENCRYPTED_CIPHERTEXT_BYTES,
            });
        }
        let mut out = Vec::with_capacity(40 + self.ciphertext.len());
        U8.try_put(&self.mode, &mut out)?;
        Hash.try_put(&self.commit_hash, &mut out)?;
        Bytes(MAX_ENCRYPTED_CIPHERTEXT_BYTES).try_put(&self.ciphertext, &mut out)?;
        VarU128.try_put(&self.bond_fee.bits(), &mut out)?;
        Ok(out)
    }

    /// Canonical wire decoding (rejects unknown modes, oversize ciphertexts, and trailing bytes).
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let mode = U8.take(bytes, &mut pos)?;
        if !Self::is_valid_mode(mode) {
            return None;
        }
        let commit_hash = Hash.take(bytes, &mut pos)?;
        let ciphertext = Bytes(MAX_ENCRYPTED_CIPHERTEXT_BYTES).take(bytes, &mut pos)?;
        let bond_fee = Amount::from_bits(VarU128.take(bytes, &mut pos)?);
        (pos == bytes.len()).then_some(Self {
            mode,
            commit_hash,
            ciphertext,
            bond_fee,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_primitives::Address;

    fn sample_tx() -> ConsensusTx {
        ConsensusTx {
            version: CONSENSUS_TX_VERSION_V1,
            opcode: opcodes::OP_CHEQUES,
            shard_id: 3,
            chain_id_hash: Hash32([0x11; 32]),
            expiry_epoch: EpochId(12_345),
            fee_cap: Amount::from_credits(2).unwrap(),
            payload: vec![1, 2, 3, 4],
            access_list: Some(AccessList {
                read_keys: vec![Hash32([0x01; 32]), Hash32([0x02; 32])],
                write_keys: vec![Hash32([0x10; 32])],
            }),
            builder_tip: Some(BuilderTip {
                recipient: AccountRef::Index(42),
                amount: Amount::from_bits(50_000_000),
            }),
            paymaster_voucher: Some(PaymasterVoucher {
                sponsor: Address::from_bytes([0xaa; 32]),
                payer: Address::from_bytes([0x12; 32]),
                nonce: 7,
                tx_id: Hash32([0x34; 32]),
                token_id: Hash32([0xbb; 32]),
                max_token_fee: Amount::from_bits(1_000_000_000),
                max_xcr_fee: Amount::from_bits(10_000_000),
                expiry_epoch: EpochId(12_500),
                sponsor_sig: vec![0x55; 65],
            }),
            extensions: vec![0xde, 0xad],
        }
    }

    #[test]
    fn consensus_tx_roundtrip_and_tx_id_uniqueness() {
        let tx = sample_tx();
        let encoded = tx.encode().unwrap();
        assert_eq!(ConsensusTx::decode(&encoded), Some(tx.clone()));

        // Trailing byte rejected.
        let mut with_tail = encoded.clone();
        with_tail.push(0);
        assert!(ConsensusTx::decode(&with_tail).is_none());

        // tx_id changes with chain domain and with any field.
        let id1 = tx.tx_id(&crate::TEST_CHAIN);
        let mut other_chain = crate::TEST_CHAIN;
        other_chain.genesis_hash = Hash32([0x01; 32]);
        assert_ne!(id1, tx.tx_id(&other_chain));

        let mut tx2 = tx.clone();
        tx2.shard_id = 4;
        assert_ne!(id1, tx2.tx_id(&crate::TEST_CHAIN));
    }

    #[test]
    fn access_list_rejects_unsorted_and_duplicate_keys() {
        let mut tx = sample_tx();
        tx.access_list = Some(AccessList {
            read_keys: vec![Hash32([0x02; 32]), Hash32([0x01; 32])],
            write_keys: vec![],
        });
        assert_eq!(tx.encode(), Err(WireError::NotStrictlySorted));

        tx.access_list = Some(AccessList {
            read_keys: vec![Hash32([0x02; 32]), Hash32([0x02; 32])],
            write_keys: vec![],
        });
        assert_eq!(tx.encode(), Err(WireError::NotStrictlySorted));
    }

    #[test]
    fn encrypted_envelope_roundtrip_and_mode_check() {
        let env = EncryptedEnvelope {
            mode: MODE_COMMIT_REVEAL,
            commit_hash: Hash32([0x33; 32]),
            ciphertext: vec![9, 8, 7],
            bond_fee: Amount::from_bits(10_000_000),
        };
        let mut raw = env.encode().unwrap();
        assert_eq!(EncryptedEnvelope::decode(&raw), Some(env));
        raw[0] = 0x99;
        assert!(EncryptedEnvelope::decode(&raw).is_none());
    }

    #[test]
    fn outer_envelope_auth_binds_builder_tip_access_list_paymaster_and_blocks_relayer_theft() {
        let mut alice_kp = crate::keys::account_keypair(&[0x41; 32]);
        let alice = alice_kp.address();
        let mut attacker_kp = crate::keys::account_keypair(&[0x99; 32]);
        let builder = Address::from_bytes([0xbb; 32]);

        let mut tx = sample_tx();
        tx.builder_tip = Some(BuilderTip {
            recipient: AccountRef::Hash32(*builder.as_bytes()),
            amount: Amount::from_bits(50_000_000),
        });
        assert!(tx.requires_outer_auth());

        // Unsigned wrapper (C-21 relayer builder_tip theft exploit) MUST fail verification.
        assert!(!tx.verify_outer_auth_in(
            &crate::key_rotation::NotRotated,
            &crate::TEST_CHAIN,
            &alice
        ));
        assert_eq!(tx.outer_auth(), Ok(None));
        assert_eq!(tx.user_extensions(), Ok(&[0xde, 0xad][..]));

        // Paymaster tx_id computed before outer auth remains identical after Alice attaches outer auth!
        let pm_id_before = tx.try_paymaster_tx_id(&crate::TEST_CHAIN).unwrap();
        let auth = tx
            .sign_outer_auth(&crate::TEST_CHAIN, &mut alice_kp)
            .unwrap();
        let pm_id_after = tx.try_paymaster_tx_id(&crate::TEST_CHAIN).unwrap();
        assert_eq!(pm_id_before, pm_id_after);
        assert_eq!(tx.outer_auth(), Ok(Some(auth)));
        assert_eq!(tx.user_extensions(), Ok(&[0xde, 0xad][..]));

        // Wire roundtrip preserves outer auth and verifies cleanly.
        let encoded = tx.encode().unwrap();
        let decoded = ConsensusTx::decode(&encoded).unwrap();
        assert_eq!(decoded, tx);
        assert!(decoded.verify_outer_auth_in(
            &crate::key_rotation::NotRotated,
            &crate::TEST_CHAIN,
            &alice
        ));

        // Relayer tampering builder_tip, access_list, paymaster_voucher, or payload invalidates auth!
        let mut stolen_tip = decoded.clone();
        stolen_tip.builder_tip = Some(BuilderTip {
            recipient: AccountRef::Hash32(*attacker_kp.address().as_bytes()),
            amount: Amount::from_credits(100).unwrap(),
        });
        assert!(!stolen_tip.verify_outer_auth_in(
            &crate::key_rotation::NotRotated,
            &crate::TEST_CHAIN,
            &alice
        ));

        let mut tampered_al = decoded.clone();
        tampered_al.access_list = None;
        assert!(!tampered_al.verify_outer_auth_in(
            &crate::key_rotation::NotRotated,
            &crate::TEST_CHAIN,
            &alice
        ));

        let mut tampered_pm = decoded.clone();
        tampered_pm.paymaster_voucher = None;
        assert!(!tampered_pm.verify_outer_auth_in(
            &crate::key_rotation::NotRotated,
            &crate::TEST_CHAIN,
            &alice
        ));

        let mut tampered_payload = decoded.clone();
        tampered_payload.payload.push(0xff);
        assert!(!tampered_payload.verify_outer_auth_in(
            &crate::key_rotation::NotRotated,
            &crate::TEST_CHAIN,
            &alice
        ));

        // Attacker signing outer auth with their own key fails against Alice's address.
        let mut forged = sample_tx();
        forged
            .sign_outer_auth(&crate::TEST_CHAIN, &mut attacker_kp)
            .unwrap();
        assert!(!forged.verify_outer_auth_in(
            &crate::key_rotation::NotRotated,
            &crate::TEST_CHAIN,
            &alice
        ));

        // Malformed XCOA extension framing fails closed without panicking.
        let mut corrupt = sample_tx();
        corrupt.extensions = b"XCOA\x01bad".to_vec();
        assert!(corrupt.outer_auth().is_err());
        assert!(!corrupt.verify_outer_auth_in(
            &crate::key_rotation::NotRotated,
            &crate::TEST_CHAIN,
            &alice
        ));

        // Post-lattice SLH-DSA-256s outer signature (~29.9 KB) fits cleanly and verifies via rotated KeyRecord!
        let mut slh_kp = Keypair::from_seed(xcr_crypto::SignatureScheme::SlhDsa256s, [0x7c; 32]);
        let rotated_record = crate::key_rotation::KeyRecord {
            generation: 1,
            active_pubkey: slh_kp.public_key(),
            escape_root: None,
            escape_signed_only: false,
        };
        let mut slh_tx = sample_tx();
        slh_tx
            .sign_outer_auth(&crate::TEST_CHAIN, &mut slh_kp)
            .unwrap();
        let slh_decoded = ConsensusTx::decode(&slh_tx.encode().unwrap()).unwrap();
        assert!(slh_decoded.verify_outer_auth_in(
            &(alice, Some(rotated_record)),
            &crate::TEST_CHAIN,
            &alice
        ));
    }
}
