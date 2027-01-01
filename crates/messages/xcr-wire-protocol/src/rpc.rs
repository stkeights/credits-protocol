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

//! Binary Client <-> Daemon RPC codec: every request and reply a node and a wallet exchange.
//! The client that sends them over UDP is `xcr_p2p::rpc`.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Mutating `NodeRpcRequest` tags and encoded wire sizes are consensus-critical
//!   (`consensus_dispatch.rs`, `contract_op_id`, and `weight_min_fee` via `encoded_size_hint()`).
//! - `[INTEROP-FROZEN]`: Read-only and local-admin tags (`Get*`, `InspectQuery`, `ShutdownDaemon`);
//!   safe to add new tags, never mutate existing ones.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::SocketAddr;

use xcr_crypto::PublicKey;
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32, Transaction};

pub(crate) mod fields;
mod offline_wire;
mod request_special;
mod request_table;
mod response_special;
mod response_table;
#[cfg(test)]
mod tests;
mod wire;
#[cfg(any(test, feature = "release-suite"))]
mod wire_tests;

#[cfg(any(test, feature = "release-suite"))]
#[allow(dead_code)]
pub(crate) fn check_pinned_vectors() -> Result<usize, String> {
    wire_tests::check_pinned_vectors()
}

pub use offline_wire::{MAX_OFFLINE_ALLOWANCE_QUERY, OfflineAllowanceWire, OfflineClaimWire};
pub use wire::*;

/// Canonical 8-byte magic header (`"XCROMR01"`) of the compact deterministic OMR digest reply
/// record (`b"XCROMR01" || hint_id(32) || from_epoch(8) || to_epoch(8) || match_count(4) ||
/// matched_seq(8)*`).
pub const OMR_DIGEST_REPLY_MAGIC: [u8; 8] = *b"XCROMR01";
/// Fixed 60-byte header preceding the `u64` matched sequence list in an `XCROMR01` OMR reply.
pub const OMR_DIGEST_REPLY_HEADER_LEN: usize = 8 + 32 + 8 + 8 + 4;

/// Decoded `XCROMR01` OMR digest reply payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmrDigestReply {
    pub hint_id: Hash32,
    pub covered_from_epoch: u64,
    pub covered_to_epoch: u64,
    pub matched_seqs: Vec<u64>,
}

/// Encodes a bounded `XCROMR01` OMR digest reply payload (truncating `matched_seqs` to fit within
/// [`MAX_OMR_DIGEST_BYTES`]).
#[must_use]
pub fn encode_omr_digest_reply(
    hint_id: &Hash32,
    covered_from_epoch: u64,
    covered_to_epoch: u64,
    matched_seqs: &[u64],
) -> Vec<u8> {
    let max_seqs = MAX_OMR_DIGEST_BYTES.saturating_sub(OMR_DIGEST_REPLY_HEADER_LEN) / 8;
    let take = matched_seqs.len().min(max_seqs);
    let mut out = Vec::with_capacity(OMR_DIGEST_REPLY_HEADER_LEN + take * 8);
    out.extend_from_slice(&OMR_DIGEST_REPLY_MAGIC);
    out.extend_from_slice(hint_id.as_bytes());
    out.extend_from_slice(&covered_from_epoch.to_le_bytes());
    out.extend_from_slice(&covered_to_epoch.to_le_bytes());
    out.extend_from_slice(&(take as u32).to_le_bytes());
    for &seq in &matched_seqs[..take] {
        out.extend_from_slice(&seq.to_le_bytes());
    }
    out
}

/// Decodes a canonical `XCROMR01` OMR digest reply payload, failing closed on bad magic, length
/// mismatch, or oversized payloads.
#[must_use]
pub fn decode_omr_digest_reply(bytes: &[u8]) -> Option<OmrDigestReply> {
    if bytes.len() < OMR_DIGEST_REPLY_HEADER_LEN
        || bytes.len() > MAX_OMR_DIGEST_BYTES
        || bytes[0..8] != OMR_DIGEST_REPLY_MAGIC
    {
        return None;
    }
    let hint_id = Hash32::from_bytes(bytes[8..40].try_into().ok()?);
    let covered_from_epoch = u64::from_le_bytes(bytes[40..48].try_into().ok()?);
    let covered_to_epoch = u64::from_le_bytes(bytes[48..56].try_into().ok()?);
    let count = u32::from_le_bytes(bytes[56..60].try_into().ok()?) as usize;
    let expected_len = OMR_DIGEST_REPLY_HEADER_LEN.checked_add(count.checked_mul(8)?)?;
    if expected_len != bytes.len() {
        return None;
    }
    let mut matched_seqs = Vec::with_capacity(count);
    for i in 0..count {
        let off = OMR_DIGEST_REPLY_HEADER_LEN + i * 8;
        matched_seqs.push(u64::from_le_bytes(bytes[off..off + 8].try_into().ok()?));
    }
    Some(OmrDigestReply {
        hint_id,
        covered_from_epoch,
        covered_to_epoch,
        matched_seqs,
    })
}

/// Embedded OMR item envelope magic carried inside shielded-pool note payloads (`b"XOMI"`, `S7`).
pub const POOL_NOTE_OMR_ITEM_MAGIC: [u8; 4] = *b"XOMI";
/// Maximum serialized [`xcr_crypto::omr::OmrClue`] bytes accepted inside a `b"XOMI"` pool note
/// OMR item envelope (`16 KiB`).
pub const MAX_POOL_NOTE_OMR_CLUE_BYTES: usize = 16 * 1024;

/// Decoded canonical `b"XOMI"` shielded-pool note OMR item envelope (`S7`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolNoteOmrItemWire {
    pub params: xcr_crypto::omr::OmrParams,
    pub item: xcr_crypto::omr::OmrItem,
}

/// Fallible canonical encoder for a `b"XOMI"` shielded-pool note OMR item envelope (`S7`).
///
/// Strictly enforces [`xcr_crypto::omr::OmrParams::validate_production_security`] (rejecting toy
/// or weak BFV/PVW parameters), canonical high-order X25519 ephemeral keys, and exact ML-KEM-768
/// ciphertext and payload bounds.
pub fn encode_pool_note_omr_item(
    params: &xcr_crypto::omr::OmrParams,
    item: &xcr_crypto::omr::OmrItem,
) -> Result<Vec<u8>, xcr_codec::wire::WireError> {
    if params.validate_production_security().is_err() {
        return Err(xcr_codec::wire::WireError::InvalidDiscriminant(0));
    }
    encode_pool_note_omr_item_checked(params, item)
}

fn encode_pool_note_omr_item_checked(
    params: &xcr_crypto::omr::OmrParams,
    item: &xcr_crypto::omr::OmrItem,
) -> Result<Vec<u8>, xcr_codec::wire::WireError> {
    use xcr_codec::wire::WireError;
    use xcr_crypto::omr::{
        MAX_PAYLOAD_BYTES, OMR_TAG_BYTES, OMR_TAG_EPHEMERAL_PK_BYTES, OMR_TAG_KEM_CT_BYTES,
    };

    if params.validate().is_err() {
        return Err(WireError::InvalidDiscriminant(0));
    }
    if item.clue.a.len() != params.pvw_n || item.clue.b.len() != params.pvw_ell {
        return Err(WireError::LengthOverflow {
            len: item.clue.a.len().saturating_add(item.clue.b.len()),
            max: params.pvw_n.saturating_add(params.pvw_ell),
        });
    }
    let t_bound = params.bfv.t;
    if item.clue.a.iter().any(|&v| u64::from(v) >= t_bound)
        || item.clue.b.iter().any(|&v| u64::from(v) >= t_bound)
    {
        return Err(WireError::InvalidDiscriminant(1));
    }
    if item.payload.is_empty() {
        return Err(WireError::LengthUnderflow { len: 0, min: 1 });
    }
    if item.payload.len() > MAX_PAYLOAD_BYTES {
        return Err(WireError::LengthOverflow {
            len: item.payload.len(),
            max: MAX_PAYLOAD_BYTES,
        });
    }
    if !xcr_crypto::is_canonical_high_order_x25519_point(&item.tag.ephemeral_pk) {
        return Err(WireError::InvalidDiscriminant(2));
    }
    if item.tag.kem_ct.len() != OMR_TAG_KEM_CT_BYTES {
        return Err(if item.tag.kem_ct.len() < OMR_TAG_KEM_CT_BYTES {
            WireError::LengthUnderflow {
                len: item.tag.kem_ct.len(),
                min: OMR_TAG_KEM_CT_BYTES,
            }
        } else {
            WireError::LengthOverflow {
                len: item.tag.kem_ct.len(),
                max: OMR_TAG_KEM_CT_BYTES,
            }
        });
    }

    let clue_bytes = item.clue.to_bytes(params);
    if clue_bytes.len() > MAX_POOL_NOTE_OMR_CLUE_BYTES {
        return Err(WireError::LengthOverflow {
            len: clue_bytes.len(),
            max: MAX_POOL_NOTE_OMR_CLUE_BYTES,
        });
    }
    let clue_len = u32::try_from(clue_bytes.len()).map_err(|_| WireError::LengthOverflow {
        len: clue_bytes.len(),
        max: MAX_POOL_NOTE_OMR_CLUE_BYTES,
    })?;
    let payload_len = u32::try_from(item.payload.len()).map_err(|_| WireError::LengthOverflow {
        len: item.payload.len(),
        max: MAX_PAYLOAD_BYTES,
    })?;
    let kem_len = u32::try_from(item.tag.kem_ct.len()).map_err(|_| WireError::LengthOverflow {
        len: item.tag.kem_ct.len(),
        max: OMR_TAG_KEM_CT_BYTES,
    })?;

    let mut out = Vec::with_capacity(
        4 + 4
            + clue_bytes.len()
            + 4
            + item.payload.len()
            + OMR_TAG_EPHEMERAL_PK_BYTES
            + 4
            + item.tag.kem_ct.len()
            + OMR_TAG_BYTES,
    );
    out.extend_from_slice(&POOL_NOTE_OMR_ITEM_MAGIC);
    out.extend_from_slice(&clue_len.to_le_bytes());
    out.extend_from_slice(&clue_bytes);
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&item.payload);
    out.extend_from_slice(&item.tag.ephemeral_pk);
    out.extend_from_slice(&kem_len.to_le_bytes());
    out.extend_from_slice(&item.tag.kem_ct);
    out.extend_from_slice(&item.tag.mac);
    Ok(out)
}

/// Decodes a canonical `b"XOMI"` shielded-pool note OMR item envelope (`S7`).
///
/// Strictly enforces [`xcr_crypto::omr::OmrParams::validate_production_security`] via
/// [`xcr_crypto::omr::OmrClue::from_bytes`] and rejects toy/weak parameters, non-canonical
/// low-order X25519 ephemeral keys, oversized clues/payloads, invalid ML-KEM-768 ciphertexts,
/// and trailing bytes.
#[must_use]
pub fn decode_pool_note_omr_item(bytes: &[u8]) -> Option<PoolNoteOmrItemWire> {
    use xcr_crypto::omr::{
        MAX_PAYLOAD_BYTES, OMR_TAG_BYTES, OMR_TAG_EPHEMERAL_PK_BYTES, OMR_TAG_KEM_CT_BYTES,
        OmrClue, OmrItem, OmrPayloadTag,
    };

    let rest = bytes.strip_prefix(&POOL_NOTE_OMR_ITEM_MAGIC)?;
    let mut pos = 0usize;
    let clue_len = usize::try_from(u32::from_le_bytes(
        rest.get(pos..pos.checked_add(4)?)?.try_into().ok()?,
    ))
    .ok()?;
    pos = pos.checked_add(4)?;
    if clue_len == 0 || clue_len > MAX_POOL_NOTE_OMR_CLUE_BYTES {
        return None;
    }
    let clue_end = pos.checked_add(clue_len)?;
    let clue_bytes = rest.get(pos..clue_end)?;
    pos = clue_end;

    // `OmrClue::from_bytes` enforces `OmrParams::validate_production_security()`.
    let (params, clue) = OmrClue::from_bytes(clue_bytes).ok()?;
    params.validate_production_security().ok()?;

    let payload_len = usize::try_from(u32::from_le_bytes(
        rest.get(pos..pos.checked_add(4)?)?.try_into().ok()?,
    ))
    .ok()?;
    pos = pos.checked_add(4)?;
    if payload_len == 0 || payload_len > MAX_PAYLOAD_BYTES {
        return None;
    }
    let payload_end = pos.checked_add(payload_len)?;
    let payload = rest.get(pos..payload_end)?.to_vec();
    pos = payload_end;

    let eph_end = pos.checked_add(OMR_TAG_EPHEMERAL_PK_BYTES)?;
    let ephemeral_pk: [u8; OMR_TAG_EPHEMERAL_PK_BYTES] = rest.get(pos..eph_end)?.try_into().ok()?;
    if !xcr_crypto::is_canonical_high_order_x25519_point(&ephemeral_pk) {
        return None;
    }
    pos = eph_end;

    let kem_len = usize::try_from(u32::from_le_bytes(
        rest.get(pos..pos.checked_add(4)?)?.try_into().ok()?,
    ))
    .ok()?;
    pos = pos.checked_add(4)?;
    if kem_len != OMR_TAG_KEM_CT_BYTES {
        return None;
    }
    let kem_end = pos.checked_add(kem_len)?;
    let kem_ct = rest.get(pos..kem_end)?.to_vec();
    pos = kem_end;

    let mac_end = pos.checked_add(OMR_TAG_BYTES)?;
    let mac: [u8; OMR_TAG_BYTES] = rest.get(pos..mac_end)?.try_into().ok()?;
    pos = mac_end;
    if pos != rest.len() {
        return None;
    }
    Some(PoolNoteOmrItemWire {
        params,
        item: OmrItem {
            clue,
            payload,
            tag: OmrPayloadTag {
                ephemeral_pk,
                kem_ct,
                mac,
            },
        },
    })
}

/// Unclaimed stealth outputs a node lists per page.
pub const STEALTH_OUTPUTS_PER_PAGE: usize = 64;

/// Active V1 P2P gossip/op-id wire path for `NodeRpcRequest` contract ops alongside V2
/// `ConsensusTxOp` (tag 76) / [`consensus_tx_op_id`].
pub fn contract_op_id(encoded_rpc: &[u8]) -> Hash32 {
    xcr_crypto::domain_hash("XCR.CONTRACT.OP.V1", &[encoded_rpc])
}

/// Canonical id of a consensus transaction carried in `P2pMessage::ConsensusTxOp`, delegating to
/// `xcr_contracts::consensus_tx::ConsensusTx::try_tx_id` (`XCR.CONSENSUS_TX.V1`).
///
/// Returns `None` if `tx_bytes` is not a canonically encoded `ConsensusTx`.
pub fn consensus_tx_op_id(chain: &ChainDomain, tx_bytes: &[u8]) -> Option<Hash32> {
    let tx = xcr_contracts::consensus_tx::ConsensusTx::decode(tx_bytes)?;
    tx.try_tx_id(chain).ok()
}

/// Requests sent from `xcr-cli` (or wallet SDKs) to a running `xcr-headless-node daemon`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeRpcRequest {
    GetStatus,
    /// Opens the Account of `public_key`, signed by that key over the address, the daily limit,
    /// the starting grant and the network (`xcr_contracts::account_registration`).
    RegisterAccount {
        address: Address,
        public_key: PublicKey,
        grant_from_miner: Amount,
        daily_limit: Amount,
        signature: Vec<u8>,
    },
    GetAccount {
        address: Address,
    },
    SubmitBulletproofFastPay {
        tx: Transaction,
        value_commitment: [u8; 32],
        bulletproof_672: Vec<u8>,
    },
    GetLightAccountProof {
        address: Address,
    },
    ShutdownDaemon,
    AnnounceStealthOutput {
        one_time_address: Address,
        ephemeral_pub: [u8; 32],
        view_tag: u8,
        /// ML-KEM-768 ciphertext of the hybrid stealth output (`docs/QUANTUM_READINESS.md` item 9).
        kem_ciphertext: Vec<u8>,
    },
    GetStealthOutputs,
    ClaimStealthUtxo {
        one_time_address: Address,
        claimant_account: Address,
        claimant_pubkey: PublicKey,
        spend_pub: [u8; 32],
        stealth_tweak: [u8; 32],
        /// Hybrid spend-key signature with its key bundle (5,359 bytes).
        claim_signature: Vec<u8>,
    },
    GetNetworkTelemetry,
    AnnounceStealthOutputV2 {
        one_time_address: Address,
        ephemeral_pub: [u8; 32],
        view_tag: u8,
        encrypted_memo: Vec<u8>,
        kem_ciphertext: Vec<u8>,
    },
    GetStealthOutputsV2,
    /// The next page of unclaimed stealth outputs: those after `after`, in address order.
    /// `GetStealthOutputsV2` returns the first page.
    GetStealthOutputsAfter {
        after: Address,
    },
    /// Publishes a hybrid stealth address to the node's content-addressed directory, so payers
    /// can fetch it from its short code (`xcrsid1_`). Needs no signature: the id is its hash.
    PublishStealthAddress {
        meta_bytes: Vec<u8>,
    },
    /// Fetches a published stealth address by its short-code id.
    LookupStealthAddress {
        id: Hash32,
    },
    /// Submits a quantum-safe shielded pool transaction (an encoded `xcr_stark_circuits::pool_tx::PoolTx`).
    PqPoolTransact {
        tx_bytes: Vec<u8>,
    },
    /// Lists the quantum-safe pool's encrypted notes from `start_index` (one page).
    GetPqPoolNotes {
        start_index: u64,
    },
    /// Asks which of these pool nullifiers are already spent.
    CheckPqNullifiers {
        nullifiers: Vec<[u8; 32]>,
    },
    /// Asks where a pool spend stands (`docs/CONSENSUS_PONC.md` §4.3.1). Answered with
    /// [`NodeRpcResponse::PoolSpendStatus`].
    GetPoolSpendStatus {
        tx_id: Hash32,
    },
    InspectQuery {
        query: String,
    },
    LockHtlc {
        escrow_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        amount: Amount,
        fee: Amount,
        hashlock: Hash32,
        expiry_unix: u64,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    ClaimHtlc {
        escrow_id: Hash32,
        preimage: [u8; 32],
    },
    RefundHtlc {
        escrow_id: Hash32,
    },
    GetHtlcs,
    /// Looks up a single HTLC escrow by `escrow_id` in `O(1)` (read-only). Answered with
    /// [`NodeRpcResponse::HtlcList`] holding at most one record.
    GetHtlcById {
        escrow_id: Hash32,
    },
    OpenPayChannel {
        channel_id: Hash32,
        payer: Address,
        payer_pubkey: PublicKey,
        payee: Address,
        deposit: Amount,
        fee: Amount,
        expiry_unix: u64,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    ClosePayChannel {
        channel_id: Hash32,
        cumulative_amount: Amount,
        voucher_signature_bytes: Vec<u8>,
    },
    GetPayChannels,
    CashOrCancelCheck {
        is_cancel: bool,
        check_bytes: Vec<u8>,
        check_id: Hash32,
        actor_pubkey: PublicKey,
        actual_amount: Amount,
        actor_signature_bytes: Vec<u8>,
    },
    PostSwapOffer {
        offer_bytes: Vec<u8>,
    },
    GetSwapOffers,
    LockScriptVault {
        vault_id: Hash32,
        depositor: Address,
        depositor_pubkey: PublicKey,
        script_hash: Hash32,
        amount: Amount,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    SpendScriptVault {
        vault_id: Hash32,
        script_bytes: Vec<u8>,
        witness_bytes: Vec<u8>,
        payouts: Vec<(Address, Amount)>,
    },
    ExecuteLimitedKey {
        is_revoke: bool,
        grant_bytes: Vec<u8>,
        session_id: Hash32,
        spend_id: Hash32,
        recipient: Address,
        amount: Amount,
        fee: Amount,
        spend_salt: [u8; 16],
        actor_pubkey: PublicKey,
        actor_signature_bytes: Vec<u8>,
        sponsor: Option<(Address, PublicKey, Vec<u8>)>,
    },
    IssueToken {
        asset_id: Hash32,
        issuer: Address,
        issuer_pubkey: PublicKey,
        ticker: String,
        total_supply: u64,
        decimals: u8,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    SendToken {
        xfer_id: Hash32,
        asset_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        units: u64,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    GetTokenBalances {
        owner: Option<Address>,
    },
    CreateGroupPledge {
        group_pledge_id: Hash32,
        creator: Address,
        creator_pubkey: PublicKey,
        beneficiary: Address,
        title: String,
        goal_amount: Amount,
        deadline_unix: u64,
        /// Paid by the creator, at least the network's minimum.
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    JoinGroupPledge {
        pledge_id: Hash32,
        group_pledge_id: Hash32,
        backer: Address,
        backer_pubkey: PublicKey,
        amount: Amount,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    FinalizeGroupPledge {
        group_pledge_id: Hash32,
    },
    GetSupplyAndContractsSummary,
    PlaceOrder {
        order_id: Hash32,
        maker: Address,
        maker_pubkey: PublicKey,
        asset_id: Hash32,
        is_sell_asset: bool,
        asset_units: u64,
        price_bits_per_unit: u128,
        immediate_or_cancel: bool,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    CancelOrder {
        order_id: Hash32,
        maker: Address,
        maker_pubkey: PublicKey,
        signature_bytes: Vec<u8>,
    },
    ConvertingPayment {
        tx_id: Hash32,
        payer: Address,
        payer_pubkey: PublicKey,
        recipient: Address,
        in_asset_id: Hash32,
        max_in_units: u64,
        out_asset_id: Option<Hash32>,
        min_out_amount_or_units: u128,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    TokenFeeTransfer {
        xfer_id: Hash32,
        asset_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        units: u64,
        fee_token_units: u64,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    GetOrderBook {
        asset_id: Option<Hash32>,
    },
    RegisterOrTransferHandle {
        is_transfer: bool,
        tx_id: Hash32,
        normalized_name: String,
        actor: Address,
        actor_pubkey: PublicKey,
        target_owner: Address,
        stealth_uri: String,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    ResolveHandle {
        name: String,
    },
    /// The owner gives `@name.xcr` back to the open namespace
    /// (`xcr_contracts::handles::handle_release_digest`).
    ReleaseHandle {
        tx_id: Hash32,
        normalized_name: String,
        owner: Address,
        owner_pubkey: PublicKey,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    ParallelLanePay {
        tx_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        lane_id: u32,
        lane_seq: u64,
        amount: Amount,
        fee: Amount,
        signature_bytes: Vec<u8>,
    },
    GetDeedsAndEndorsements {
        owner_or_subject: Option<Address>,
        lane_id: u32,
    },
    ExecuteBundle {
        batch_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        ops_bytes: Vec<u8>,
        max_xcr_debit: Amount,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    IssueOrTransferDeed {
        is_transfer: bool,
        tx_id: Hash32,
        deed_id: Hash32,
        actor: Address,
        actor_pubkey: PublicKey,
        recipient: Address,
        collection: String,
        title: String,
        content_hash: Hash32,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    IssueOrRevokeEndorsement {
        is_revoke: bool,
        tx_id: Hash32,
        endorsement_id: Hash32,
        endorser: Address,
        endorser_pubkey: PublicKey,
        subject: Address,
        schema: String,
        claim_commitment: Hash32,
        expiry_unix: u64,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    PollAction {
        /// `0 = CreateProposal`, `1 = DelegateVote`, `2 = CastVote`.
        kind: u8,
        tx_id: Hash32,
        actor: Address,
        actor_pubkey: PublicKey,
        target_id: Hash32,
        title: String,
        param_key: String,
        param_value: u64,
        deadline_unix: u64,
        choice: u8,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    SetDepositFilter {
        tx_id: Hash32,
        owner: Address,
        owner_pubkey: PublicKey,
        min_deposit: Amount,
        strict_allowlist_only: bool,
        allowlist: Vec<Address>,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    GetPollSummary,
    /// Looks up one deed or one endorsement by its id (read-only). Answered with
    /// [`NodeRpcResponse::LaneAndDeedSnapshot`] holding at most one of each.
    LookupDeedOrEndorsement {
        id: Hash32,
    },
    /// Reads an account's deposit filter (read-only). Answered with
    /// [`NodeRpcResponse::DepositFilterRecord`].
    GetDepositFilter {
        owner: Address,
    },
    PoolLiquidity {
        is_remove: bool,
        tx_id: Hash32,
        provider: Address,
        provider_pubkey: PublicKey,
        asset_id: Hash32,
        xcr_amount: Amount,
        asset_units_or_lp_shares: u64,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    BestPriceSwap {
        tx_id: Hash32,
        trader: Address,
        trader_pubkey: PublicKey,
        asset_id: Hash32,
        is_buy_asset: bool,
        amount_in_bits_or_units: u128,
        min_out_units_or_bits: u128,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    GetPoolsAndPrices,
    SubmitPriceReport {
        tx_id: Hash32,
        reporter: Address,
        reporter_pubkey: PublicKey,
        feed_id: String,
        price_micros: u64,
        timestamp_unix: u64,
        signature_bytes: Vec<u8>,
    },
    LocalCurrencyPayment {
        tx_id: Hash32,
        payer: Address,
        payer_pubkey: PublicKey,
        recipient: Address,
        feed_id: String,
        fiat_cents: u64,
        max_xcr_spend: Amount,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    FreeDailyTransfer {
        tx_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        utc_day: u64,
        slot_index: u8,
        amount: Amount,
        signature_bytes: Vec<u8>,
    },
    CreateHeldPayment {
        claim_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        amount: Amount,
        expiry_unix: u64,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    ClaimOrReclaimHeldPayment {
        claim_id: Hash32,
        actor: Address,
        actor_pubkey: PublicKey,
        signature_bytes: Vec<u8>,
    },
    CreateDrop {
        drop_id: Hash32,
        creator: Address,
        creator_pubkey: PublicKey,
        each_amount: Amount,
        max_claims: u16,
        /// Hash of the claim public key the drop secret derives
        /// (`held_payments_and_drops::drop_claim_key_root`).
        claim_key_root: Hash32,
        expiry_unix: u64,
        fee: Amount,
        signature_bytes: Vec<u8>,
    },
    /// One share of a drop for `claimant`, signed over (drop, claimant, chain) by the claim key
    /// the link's secret derives and by the claimant. The secret never leaves the claimant's
    /// device.
    ClaimDrop {
        drop_id: Hash32,
        claimant: Address,
        claimant_pubkey: PublicKey,
        claimant_sig: Vec<u8>,
        claim_pubkey: PublicKey,
        claim_sig: Vec<u8>,
    },
    /// The creator takes back an expired drop's unclaimed shares, signed by the creator.
    ReclaimDrop {
        drop_id: Hash32,
        creator: Address,
        creator_pubkey: PublicKey,
        signature_bytes: Vec<u8>,
    },
    BurnWithReceipt {
        burn_id: Hash32,
        burner: Address,
        burner_pubkey: PublicKey,
        asset_id: Option<Hash32>,
        amount_bits_or_units: u128,
        memo: String,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    BindOrUseRestrictedKey {
        is_execute: bool,
        tx_id: Hash32,
        owner: Address,
        actor_pubkey: PublicKey,
        proxy_pubkey: PublicKey,
        role: u8,
        target_id: Hash32,
        vote_choice_or_side: u8,
        units: u64,
        price_bits: u128,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    /// A lane payment that no seal runs before `not_before_unix` (`tag 194`). `tx_id` is
    /// `xcr_contracts::lanes_and_bundles::parallel_lane_pay_v2_digest`, which commits to that
    /// time. A payment sent too early is refused and can be sent again later.
    ParallelLanePayV2 {
        tx_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        lane_id: u32,
        lane_seq: u64,
        amount: Amount,
        fee: Amount,
        not_before_unix: u64,
        signature_bytes: Vec<u8>,
    },
    /// The owner moves payment lane `lane_id` forward to `new_seq` without paying anyone
    /// (`tag 195`): every payment signed on that lane with a lower sequence number can then
    /// never be made. `tx_id` is `xcr_contracts::lanes::lane_advance_digest`.
    LaneAdvance {
        tx_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        lane_id: u32,
        new_seq: u64,
        fee: Amount,
        signature_bytes: Vec<u8>,
    },
    /// The owner binds `proxy_pubkey` as a trade-only restricted key with its limits
    /// (`tag 196`). `band_bytes` is an encoded `xcr_contracts::restricted_keys::TradeKeyBand`
    /// and `tx_id` is `trade_key_bind_digest`, which commits to it.
    BindTradeKey {
        tx_id: Hash32,
        owner: Address,
        owner_pubkey: PublicKey,
        proxy_pubkey: PublicKey,
        band_bytes: Vec<u8>,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    /// How much of each limited key has been spent and whether it was revoked (read-only).
    GetLimitedKeyStates {
        session_ids: Vec<Hash32>,
    },
    /// Sets aside an offline allowance (`docs/OFFLINE.md`). The owner signs `allowance_id`, which
    /// commits to every term.
    OpenOfflineAllowance {
        allowance_id: Hash32,
        owner: Address,
        owner_pubkey: PublicKey,
        amount: Amount,
        pay_until_unix: u64,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    /// Hands in a payment signed offline against an allowance (an encoded
    /// `xcr_sdk::offline_allowance::OfflinePayment`). Anyone may hand it in: it can only pay its
    /// recipient. `recipient_pubkey` lets the network open an account for a recipient who has
    /// none yet.
    ClaimOfflinePayment {
        payment_bytes: Vec<u8>,
        recipient_pubkey: Option<PublicKey>,
    },
    /// Closes an allowance after its claim window: pays what it still owes and returns the rest
    /// to its owner. Anyone may ask.
    CloseOfflineAllowance {
        allowance_id: Hash32,
    },
    /// Where these allowances and their payments stand (read-only).
    GetOfflineAllowances {
        allowance_ids: Vec<Hash32>,
    },
    /// The allowances `owner` has open, and any that closed recently (read-only, at most
    /// `MAX_OFFLINE_ALLOWANCE_QUERY`, newest last-day first). A wallet restored from its backup
    /// words finds its allowances this way.
    ListOfflineAllowances {
        owner: Address,
    },
    /// Registers a fresh vault guardian key, signed by the account's hybrid key (tag 120,
    /// `docs/QUANTUM_READINESS.md` item 12).
    RegisterGuardianKey(crate::rpc_guardian::GuardianRegistrationWire),
    /// Reads an account's guardian key record (read-only, tag 121). Answered with
    /// [`NodeRpcResponse::GuardianKeyRecord`].
    GetGuardianKey {
        owner: Address,
    },
    /// Changes a limited key's spending cap and end date, signed by its owner (tag 122). Family
    /// Accounts use it to raise or lower a child's cap without a new key.
    AdjustLimitedKey(crate::rpc_family::LimitedKeyAdjustWire),
    /// What the network knows about one limited key, with its latest payments (read-only, tag
    /// 123). Answered with [`NodeRpcResponse::FamilyAccountRecord`].
    GetFamilyAccount {
        session_id: Hash32,
    },
    /// Up to `limit` peers this node knows on its network and run, for a wallet's introductions
    /// (read-only). The answer is a varied sample: a few peers per network range, shuffled, and only
    /// public addresses when the asker is on the public internet. Answered with
    /// [`NodeRpcResponse::Peers`].
    GetPeers {
        limit: u16,
    },
    /// Sends `amount` to `recipient` with a cancel window: the sender may cancel until
    /// `cancel_until_unix`, and the payment settles by itself a grace period later
    /// (`xcr_sdk::cancellable_sends`). `send_id` is the signed id.
    CreateCancellableSend {
        send_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        recipient: Address,
        amount: Amount,
        cancel_until_unix: u64,
        fee: Amount,
        salt: [u8; 16],
        sig: Vec<u8>,
    },
    /// The sender cancels a cancellable send inside its window. Only the sender's signature
    /// over the cancel id counts.
    CancelCancellableSend {
        send_id: Hash32,
        sender: Address,
        sender_pubkey: PublicKey,
        sig: Vec<u8>,
    },
    /// Pending cancellable sends from or to `address` (read-only), answered with
    /// [`NodeRpcResponse::CancellableSends`].
    GetCancellableSends {
        address: Address,
    },
    /// Asks for the result of a contract operation this client sent and was told is pending
    /// ([`NodeRpcResponse::ContractPending`]). Answered with the operation's own answer once
    /// the seal that lists it has been applied, and with `ContractPending` until then
    /// (`tag 153`).
    GetContractReceipt {
        op_id: Hash32,
    },
    /// Wraps an inner request with an 8-byte stateless return-routability cookie (`tag 175`).
    WithCookie {
        cookie: [u8; 8],
        inner: Box<NodeRpcRequest>,
    },
    /// Deposits XCR from `Account` into on-chain 24-hour `Savings Vault` (`tag 180`).
    VaultDeposit(crate::rpc_vault::VaultDepositWire),
    /// Queues a time-locked withdrawal from on-chain `Savings Vault` (`tag 181`).
    VaultQueueWithdrawal(crate::rpc_vault::VaultQueueWire),
    /// Immediately cancels a queued Vault withdrawal using hybrid key or WOTS+ Guardian (`tag 182`).
    VaultEmergencyCancel(crate::rpc_vault::VaultCancelWire),
    /// Reads an account's on-chain `VaultState` and queued withdrawals (`tag 183`).
    GetVaultState {
        owner: Address,
    },
    /// Sets, updates, or clears an account's multi-recipient `LegacySplitPolicy` (`tag 184`).
    SetLegacySplitPolicy(crate::rpc_inheritance::LegacySetPolicyWire),
    /// Zero-fee signed check-in resetting `last_active_epoch` (`tag 185`).
    ProofOfLife(crate::rpc_inheritance::ProofOfLifeWire),
    /// Owner or WOTS+ Guardian 1-tap veto cancelling an active legacy claim (`tag 187`).
    /// (Beginning a claim and finalizing a distribution, tags 186 and 188, are retired: every
    /// node does both at the epoch seal.)
    CancelLegacyClaim(crate::rpc_inheritance::LegacyCancelClaimWire),
    /// A page of **strictly finalized** legacy distributions from `start_index`, so wallets
    /// never scan living plans (`tag 209`, widened to `u64` `[H-01]`).
    GetFinalizedLegacies {
        start_index: u64,
    },
    /// The status of the sender's own Legacy Split plan, signed by the owner over
    /// `(network, epoch, owner)` (`tag 210`). It replaces tag 189, which answered anyone who
    /// named an address.
    GetOwnLegacyStatus(crate::rpc_inheritance::LegacyStatusQueryWire),
    /// Unlocks Mainnet Epoch 0 with a Bitcoin header chain (`tag 190`): the consecutive 80-byte
    /// headers from the block after the release's pinned checkpoint up to at least the sixth
    /// confirmation of the first block of 2027 (`xcr_consensus::btc_genesis`). On the wire: a
    /// `u16` header count (`7..=576`) and the headers. The earlier 160-byte header pair is gone.
    UnlockGenesisWithHeaders {
        headers: Vec<[u8; 80]>,
    },
    /// Streams a `32 KiB` Merkle-verified `xcr-console` binary chunk into the node's P2P release
    /// swarm store and broadcasts `AnnounceNodeRelease` (`tag 191`).
    SeedNodeReleaseChunk(crate::rpc_node_update::SeedNodeReleaseChunkWire),
    /// Queries live P2P self-update, canary wave, and Phase B signalling status (`tag 192`).
    GetNodeUpdateStatus,
    /// Authenticates a loopback operator command with `<data_dir>/admin.cookie` (`tag 193`).
    WithAdminToken {
        token: [u8; 32],
        inner: Box<NodeRpcRequest>,
    },
    /// Closes a payment channel with the payer's latest sub-bit voucher
    /// (`xcr_sdk::SubBitPayChanVoucher`, `tag 201`). `cumulative_pico_xcr_le` is the voucher's
    /// running total in pico-XCR as 16 little-endian bytes. The payee is paid the total rounded
    /// down to whole bits and never more than the channel holds
    /// (`ChannelCloseProof::settle_amount_bits`). [`Self::ClosePayChannel`] is the same close
    /// with a whole-bit voucher.
    ClosePayChannelSubBit {
        channel_id: Hash32,
        cumulative_pico_xcr_le: [u8; 16],
        voucher_sig: Vec<u8>,
    },
    /// The restricted key `delegate` bound to `owner` (`tag 74`), answered with
    /// [`NodeRpcResponse::RestrictedKeyInfo`]: its role, its band, what it used today and the
    /// id of its bind, which every use of the key signs.
    GetRestrictedKey {
        owner: Address,
        delegate: Address,
    },
    /// The milestone pledges the node holds that `address` created, receives or backs
    /// (`tag 75`), answered with [`NodeRpcResponse::MilestonePledgeList`].
    ListMilestonePledges {
        address: Address,
    },
    /// What happened to a plain or metered cheque on chain (`tag 73`): answered with
    /// [`NodeRpcResponse::CheckStatus`].
    GetCheckStatus {
        check_id: Hash32,
    },
    /// The payer takes back what a channel still holds, signed over
    /// `paychan_reclaim_digest` (`tag 72`), only `PAYCHAN_RECLAIM_GRACE_SECS` after its expiry.
    ReclaimPayChannel {
        channel_id: Hash32,
        signature_bytes: Vec<u8>,
    },
    /// The owner registers, replaces or removes (`copilot: None`) the co-pilot of their
    /// cancellable sends (`xcr_contracts::cosigner_cancel`, `tag 202`). `tx_id` is the signed id.
    /// Removing or replacing a co-pilot in force takes effect only after the network's longest
    /// cancel window.
    RegisterCopilot {
        tx_id: Hash32,
        owner: Address,
        owner_pubkey: PublicKey,
        copilot: Option<PublicKey>,
        effective_from_unix: u64,
        fee: Amount,
        salt: [u8; 16],
        sig: Vec<u8>,
    },
    /// The sender's co-pilot cancels a cancellable send inside its window (`tag 203`). Only the
    /// key stored on the send as the sender's co-pilot when it was made counts, and the money
    /// goes back to the sender and nowhere else.
    CopilotCancelSend {
        send_id: Hash32,
        sender: Address,
        copilot_pubkey: PublicKey,
        sig: Vec<u8>,
    },
    /// An owner's registered co-pilot (read-only, `tag 204`), answered with
    /// [`NodeRpcResponse::CopilotStatus`].
    GetCopilot {
        owner: Address,
    },
    /// Cashes or cancels a metered cheque (`xcr_contracts::metered_cheques`, `tag 205`).
    ///
    /// To cash, the payee sends the cheque, the amount to take, the running total of the latest
    /// reading the payer's meter key signed (`reading_amount`, `reading_sig`) and their own
    /// signature over the cheque, the amount and that total. The amount may not be above the
    /// reading nor above the cheque's ceiling. To cancel, the drawer signs the cancel digest;
    /// the amounts are zero and `reading_sig` is empty. A cheque is cashed or cancelled once.
    /// The plain cheque's request, [`Self::CashOrCancelCheck`], refuses a metered cheque.
    CashOrCancelMeteredCheck {
        is_cancel: bool,
        check_bytes: Vec<u8>,
        check_id: Hash32,
        actor_pubkey: PublicKey,
        actual_amount: Amount,
        reading_amount: Amount,
        reading_sig: Vec<u8>,
        actor_sig: Vec<u8>,
    },
    /// Opens a milestone pledge (`xcr_contracts::milestone_pledges`, `tag 206`): a group pledge whose
    /// pot is released to the beneficiary in the 2 to 4 `tranches` the creator signs, each a
    /// `(share in basis points, unlock time)`. The shares sum to 10,000; the first tranche has
    /// unlock time 0 and is released when the pledge is funded. Backers join it with
    /// [`Self::JoinGroupPledge`]. It settles by itself at each seal: tranches are paid as they
    /// fall due, and a pledge that misses its goal by the deadline is refunded.
    CreateMilestonePledge {
        group_pledge_id: Hash32,
        creator: Address,
        creator_pubkey: PublicKey,
        beneficiary: Address,
        title: String,
        goal_amount: Amount,
        deadline_unix: u64,
        tranches: Vec<(u16, u64)>,
        /// Paid by the creator, at least the network's minimum.
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    /// A backer vetoes the unreleased tranches of a funded milestone pledge, or withdraws
    /// their veto (`withdraw`, `tag 207`). `veto_id` is the signed id. Once the backers who
    /// vetoed have pledged strictly more than half of the pot, every tranche not yet released
    /// is cancelled and the unreleased money is refunded to all backers pro rata. The backer
    /// pays `fee`.
    VetoGroupPledge {
        veto_id: Hash32,
        group_pledge_id: Hash32,
        backer: Address,
        backer_pubkey: PublicKey,
        withdraw: bool,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    /// A milestone pledge with its schedule and vetoes (read-only, `tag 208`), answered with
    /// [`NodeRpcResponse::MilestonePledgeStatus`]. With `backer`, the answer also says what
    /// that backer pledged and what a veto would refund them.
    GetMilestonePledge {
        group_pledge_id: Hash32,
        backer: Option<Address>,
    },
    /// Changes an account's key without changing its address (tag 213,
    /// `docs/KEY_ROTATION_PLAN.md`). Key rotation ships enabled at Mainnet Epoch 0.
    RotateAccountKey(crate::rpc_key_rotation::KeyRotationWire),
    /// Registers an account's hash-only escape key, once (tag 214). Key rotation ships enabled at
    /// Mainnet Epoch 0.
    RegisterEscapeKey(crate::rpc_key_rotation::EscapeKeyRegistrationWire),
    /// Reads an account's key record (read-only, tag 215). Answered with
    /// [`NodeRpcResponse::KeyRecordInfo`].
    GetKeyRecord {
        account: Address,
    },
    /// Replaces an account's escape root, signed by the current escape key (tag 216). Key rotation
    /// ships enabled at Mainnet Epoch 0.
    ReplaceEscapeKey(crate::rpc_key_rotation::EscapeKeyReplacementWire),
    /// Opens a bounded recurring pull subscription mandate (`IFR-18`, `tag 231`).
    CreateRecurringMandate {
        mandate_id: Hash32,
        payer: Address,
        payer_pubkey: PublicKey,
        payee: Address,
        max_amount_per_period: Amount,
        period_secs: u64,
        expires_unix: u64,
        undo_window_secs: u64,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    /// Payee pulls up to `max_amount_per_period` for the current billing period, or settles a
    /// matured escrowed pull when `amount` is zero (`IFR-18`, `tag 232`).
    PullRecurringMandate {
        pull_id: Hash32,
        mandate_id: Hash32,
        payee: Address,
        payee_pubkey: PublicKey,
        amount: Amount,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    /// Payer undoes an escrowed pull within `undo_window_secs` (`is_cancel = false`) or cancels
    /// the mandate outright and reclaims 100% of `deposit_bond` (`is_cancel = true`, `IFR-18`,
    /// `tag 233`).
    UndoOrCancelRecurringMandate {
        tx_id: Hash32,
        mandate_id: Hash32,
        is_cancel: bool,
        payer: Address,
        payer_pubkey: PublicKey,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    /// Lists recurring mandates where `address` is the payer or payee (read-only, `IFR-18`,
    /// `tag 234`), answered with [`NodeRpcResponse::RecurringMandateList`].
    GetRecurringMandates {
        address: Address,
    },
    /// Reads the sealed work-per-credit EMA rate and latest epoch totals (read-only,
    /// `CLAIM-SAFE-06`, `tag 235`), answered with [`NodeRpcResponse::WorkCreditRate`].
    GetWorkCreditRate,
    /// Reads the active epoch's versioned state commitment envelope (read-only, `CLAIM-SAFE-14`,
    /// `tag 236`), answered with [`NodeRpcResponse::StateCommitmentInfo`].
    GetStateCommitment,
    /// Reads the active epoch's elastic fee market lane floors (read-only, `CLAIM-SAFE-05`,
    /// `tag 237`), answered with [`NodeRpcResponse::FeeMarketInfo`].
    GetFeeMarket,
    /// Reads published signed transport locator records for `node` or all known peers (read-only,
    /// `CLAIM-SAFE-07b`, `tag 238`), answered with [`NodeRpcResponse::TransportLocators`].
    GetTransportLocators {
        node: Option<Address>,
    },
    /// Submits a cross-zone locality bridge burn/claim commitment (mutation/admin,
    /// `CLAIM-SAFE-07b`, `tag 239`), answered with [`NodeRpcResponse::LocalityBridgeStatus`].
    SubmitLocalityBridgeCommit {
        source_zone_id: u32,
        target_zone_id: u32,
        source_epoch: EpochId,
        burned_on_source: Amount,
        claimable_on_target: Amount,
        stark_state_root: Hash32,
        target_locator_bytes: Vec<u8>,
    },
    /// Queries delivery status of a locality bridge commitment by its nullifier (read-only,
    /// `CLAIM-SAFE-07b`, `tag 240`), answered with [`NodeRpcResponse::LocalityBridgeStatus`].
    GetLocalityBridgeStatus {
        nullifier: Hash32,
    },
    /// Announces a canonical V3 unlinkable [`xcr_crypto::StealthOutput`] (with PQ view tag, PQ
    /// Carrot Janus tag, and optional OVK receipt) plus optional sealed memo (`tag 241`), answered
    /// with [`NodeRpcResponse::AckStealthAnnounce`].
    AnnounceStealthOutputV3 {
        /// Canonical V3 `StealthOutput::to_bytes()` payload (`STEALTH_OUTPUT_MIN_BYTES..=MAX_STEALTH_OUTPUT_V3_BYTES`).
        output_bytes: Vec<u8>,
        /// Optional AEAD-sealed memo (`0..=MAX_STEALTH_MEMO_V3_BYTES`).
        encrypted_memo: Vec<u8>,
    },
    /// Sweeps a V3 unlinkable stealth output into `claimant_account` using a canonical
    /// [`xcr_crypto::StealthClaim`] witness without revealing any static `spend_pub` or
    /// `stealth_tweak` (`tag 242`), answered with [`NodeRpcResponse::StealthClaimReceipt`].
    ClaimStealthUtxoV3 {
        one_time_address: Address,
        claimant_account: Address,
        claimant_pubkey: PublicKey,
        /// Canonical V3 `StealthClaim::to_bytes()` payload (unlinkable `2,305` B or explicit hybrid).
        claim_bytes: Vec<u8>,
    },
    /// Lists the first page of unclaimed V3 stealth outputs (`tag 243`), answered with
    /// [`NodeRpcResponse::StealthOutputsV3`].
    GetStealthOutputsV3,
    /// Lists the next page of unclaimed V3 stealth outputs strictly after `after` in address
    /// order (`tag 244`), answered with [`NodeRpcResponse::StealthOutputsV3`].
    GetStealthOutputsV3After {
        after: Address,
    },
    /// Lists up to `limit` compact 35-byte shielded scan headers starting at `start_index`,
    /// optionally filtered by `shard_hint` (`tag 245`), answered with
    /// [`NodeRpcResponse::PqPoolCompactHeaders`].
    GetPqPoolCompactHeaders {
        start_index: u64,
        shard_hint: Option<u16>,
        limit: u16,
    },
    /// Lists up to `max_items` (clamped to [`MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE`]) unclaimed
    /// stealth outputs in chronological sequence order starting at `from_seq`, optionally filtered
    /// by `view_tag_filter` (`tag 246`), answered with [`NodeRpcResponse::StealthOutputsSince`].
    GetStealthOutputsSince {
        from_seq: u64,
        view_tag_filter: Option<u8>,
        max_items: u16,
    },
    /// Requests O(log N) Merkle authentication paths for up to [`MAX_POOL_WITNESS_POSITIONS`]
    /// (`64`) global shielded note positions (`tag 247`, `[S5-E2]`), answered with
    /// [`NodeRpcResponse::PoolWitnesses`]. Eliminates the 173.3 TB first-spend recovery cliff.
    GetPoolWitnesses {
        positions: Vec<u64>,
        era: Option<u32>,
    },
    /// Lists up to `limit` compact **16-byte** stealth scan headers starting at `since_seq` with
    /// optional wallet `birthday_epoch` skip hint (`tag 248`, `[S5-E3]`), answered with
    /// [`NodeRpcResponse::StealthHeadersSince`]. Eliminates the 125–200 TB stealth recovery cliff.
    GetStealthHeadersSince {
        since_seq: u64,
        limit: u32,
        birthday_epoch: Option<u64>,
    },
    /// Fetches full [`StealthOutputWire`] announcements ONLY for up to
    /// [`MAX_STEALTH_ANNOUNCEMENTS_BY_SEQ`] (`64`) matching sequence numbers (`tag 249`, `[S5-E3]`),
    /// answered with [`NodeRpcResponse::StealthAnnouncementsBySeq`].
    GetStealthAnnouncementsBySeq {
        seqs: Vec<u64>,
    },
    /// Queries finalized legacy estates indexed directly by `owner` with `u64` pagination
    /// (`tag 250`, `[S5-E4]`), answered with [`NodeRpcResponse::FinalizedLegacyByOwner`].
    /// Eliminates the global 4,096 finalized-estate scan brick.
    GetFinalizedLegacyByOwner {
        owner: Address,
        cursor: u64,
        limit: u32,
    },
    /// Registers an Oblivious Message Retrieval (OMR) detection clue key for encrypted shielded
    /// note detection (`tag 251`, `[S5-E2]`, `[E-07]`), answered with [`NodeRpcResponse::OmrHintAck`].
    SubmitOmrHint {
        hint_id: Hash32,
        clue_key_bytes: Vec<u8>,
        from_epoch: u64,
        max_matches: u16,
        fee: Amount,
    },
    /// Fetches the server-compressed Oblivious Message Retrieval digest for `hint_id` over
    /// `[from_epoch, to_epoch]` (`tag 252`, `[S5-E2]`, `[E-07]`), answered with
    /// [`NodeRpcResponse::OmrDigestResponse`].
    FetchOmrDigest {
        hint_id: Hash32,
        from_epoch: u64,
        to_epoch: u64,
    },
    /// Requests a verified Suite `0x04` recursive `VerifiedEpochCheckpoint` chain proof bridging
    /// `from_epoch` to `to_epoch` (or latest tip when `None`, `tag 253`, `[S5-E6]`), answered with
    /// [`NodeRpcResponse::RecursiveCheckpoint`]. Eliminates the 26–105 TB 1,000-year mobile sync cliff.
    GetRecursiveCheckpoint {
        from_epoch: u64,
        to_epoch: Option<u64>,
    },
    /// Revives an unspent shielded note from a retired archival era into the active shielded pool
    /// (`tag 254`, `[E-05]`), answered with [`NodeRpcResponse::ContractReceipt`] or `ContractPending`.
    SubmitEraMigrationRevival {
        tx_id: Hash32,
        source_era: u32,
        note_position: u64,
        nullifier: Hash32,
        archive_root: Hash32,
        revival_proof_bytes: Vec<u8>,
        new_encrypted_note: Vec<u8>,
        fee: Amount,
    },
    /// Submits a Year-200 Suite `0x03` emergency shielded-pool exit proof (`tag 228`, `[E-06]`),
    /// answered with [`NodeRpcResponse::ContractReceipt`] or `ContractPending`.
    SubmitEmergencyPoolExit {
        tx_id: Hash32,
        proof_suite_id: u8,
        era: u32,
        note_position: u64,
        nullifier: Hash32,
        recipient: Address,
        amount: Amount,
        fee: Amount,
        exit_proof_bytes: Vec<u8>,
    },
    /// Accepts an open P2P atomic swap offer (`tag 217`), matching
    /// `xcr_state_transition::atomic_swap_offers::accept`.
    AcceptSwapOffer {
        offer_id: Hash32,
        taker: Address,
        taker_pubkey: PublicKey,
        fee: Amount,
        signature_bytes: Vec<u8>,
    },
    /// Cancels an open P2P atomic swap offer by its maker (`tag 218`), matching
    /// `xcr_state_transition::atomic_swap_offers::cancel`.
    CancelSwapOffer {
        offer_id: Hash32,
        maker: Address,
        maker_pubkey: PublicKey,
        fee: Amount,
        signature_bytes: Vec<u8>,
    },
    /// Submits a canonical encoded constitutional holder-consent signal
    /// (`xcr_consensus::holder_consent::encode_holder_signal_op`, carrying `SealedHolderSignal`
    /// statement + `HolderSignalProof` bytes, `tag 219`).
    SubmitHolderSignal {
        signal_bytes: Vec<u8>,
    },
    /// Queries the current constitutional holder-consent tally for `proposal_id` (`tag 220`),
    /// answered with [`NodeRpcResponse::HolderTally`].
    GetHolderTally {
        proposal_id: Hash32,
    },
    /// Submits any canonical encoded [`xcr_contracts::consensus_tx::ConsensusTx`] envelope over
    /// RPC (`tag 102`), unlocking `OP_ATOMIC_BUNDLE`, `OP_VERIFY_EXTENSION_BATCH`, `PaymasterVoucher`,
    /// `AccessList`, and `BuilderTip`.
    SubmitConsensusTx {
        tx_bytes: Vec<u8>,
    },
    /// Adds or removes liquidity targeting an explicit `PoolCurve` (`curve_kind: 0 = ConstantProduct`,
    /// `1 = StableSwap { amp: stableswap_amp }`, `tag 103`, `HI-08`: widened to `u128` so LPs can
    /// atomically burn full `u128` LP share balances in deep pools).
    PoolLiquidityWithCurve {
        is_remove: bool,
        tx_id: Hash32,
        provider: Address,
        provider_pubkey: PublicKey,
        asset_id: Hash32,
        xcr_amount: Amount,
        asset_units_or_lp_shares: u128,
        curve_kind: u8,
        stableswap_amp: u64,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    /// Executes a direct signed swap against a `PoolCurve::StableSwap` pool (`tag 104`).
    SwapStableSwap {
        tx_id: Hash32,
        trader: Address,
        trader_pubkey: PublicKey,
        pool_key: Hash32,
        is_buy_asset: bool,
        amount_in: u128,
        min_out: u128,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
    },
    /// Submits an encrypted commit to `CommitRevealOrderPool` for batch-auction clearing (`tag 105`).
    SubmitBatchAuctionCommit {
        commit_id: Hash32,
        owner: Address,
        owner_pubkey: PublicKey,
        asset_id: Hash32,
        commit_wave: u64,
        ciphertext_hash: Hash32,
        bond_fee: Amount,
        signature_bytes: Vec<u8>,
    },
    /// Reveals a previously committed 113-byte `BatchAuctionOrder` preimage (`tag 106`).
    RevealBatchAuctionOrder {
        commit_id: Hash32,
        asset_id: Hash32,
        auction_id: Hash32,
        reveal_wave: u64,
        order_bytes: Vec<u8>,
        salt: [u8; 32],
    },
    /// Clears a uniform-price epoch batch auction over 113-byte `BatchAuctionOrder`s (`tag 107`).
    ClearBatchAuction {
        asset_id: Hash32,
        auction_id: Hash32,
        orders: Vec<Vec<u8>>,
    },
    /// Submits a signed bounded [`xcr_contracts::bundles::AtomicOpBundle`] (`tag 108`).
    SubmitAtomicOpBundle {
        bundle_bytes: Vec<u8>,
        sender_pubkey: PublicKey,
        signature_bytes: Vec<u8>,
    },
    /// Registers or updates an on-chain [`xcr_contracts::restricted_keys::AgentQuotaPolicy`] (`tag 109`).
    UpsertAgentQuotaPolicy {
        tx_id: Hash32,
        owner: Address,
        owner_pubkey: PublicKey,
        policy_bytes: Vec<u8>,
        fee: Amount,
        signature_bytes: Vec<u8>,
    },
    /// Executes an autonomous agent spend guarded by `AgentQuotaPolicy` (`tag 110`).
    ExecuteAgentQuotaSpend {
        tx_id: Hash32,
        owner: Address,
        agent_pubkey: PublicKey,
        recipient: Address,
        amount: Amount,
        fee: Amount,
        epoch: u64,
        salt: [u8; 16],
        agent_signature_bytes: Vec<u8>,
    },
    /// Claims a signed [`xcr_contracts::cheques::DtnOfflineVoucher`] (`tag 111`).
    ClaimDtnOfflineVoucher {
        voucher_bytes: Vec<u8>,
        hop_count: u8,
    },
    /// Claims an open HTLC using a [`xcr_contracts::htlc::BtcSpvClaimWitness`] (`tag 112`).
    ClaimHtlcBtcSpv {
        escrow_id: Hash32,
        preimage: [u8; 32],
        witness_bytes: Vec<u8>,
        expected_prev_block_hash_le: Option<[u8; 32]>,
        raw_btc_tx: Vec<u8>,
    },
    /// Registers an on-chain [`xcr_contracts::key_rotation::MultisigEscapePolicy`] (`tag 113`).
    RegisterMultisigEscapePolicy {
        account: Address,
        presented_pubkey: PublicKey,
        policy_bytes: Vec<u8>,
        fee: Amount,
        multisig_sig_bytes: Vec<u8>,
    },
    /// Rotates a `HybridMultisig` account authorized by its `MultisigEscapePolicy` (`tag 114`).
    RotateMultisigWithEscape {
        account: Address,
        previous_pubkey: PublicKey,
        new_pubkey: PublicKey,
        generation: u32,
        effective_epoch: EpochId,
        policy_bytes: Vec<u8>,
        escape_shares_bytes: Vec<u8>,
        new_key_pop_sig: Vec<u8>,
    },
    /// Claims a verified [`xcr_contracts::cross_shard::CrossShardReceipt`] (`tag 115`).
    ClaimCrossShardReceipt {
        dest_shard: u16,
        receipt_bytes: Vec<u8>,
        proof_bytes: Vec<u8>,
        expected_source_outbound_root: Hash32,
    },
    /// Registers a new hard-turnstile extension rollup (`tag 116`).
    RegisterExtensionRollup {
        entry_bytes: Vec<u8>,
        owner_pubkey: PublicKey,
        fee: Amount,
        signature_bytes: Vec<u8>,
    },
    /// Submits an `OP_VERIFY_EXTENSION_BATCH` proof with optional 2D Cauchy RS DA samples (`tag 117`).
    SubmitExtensionBatchWithDa {
        submission_bytes: Vec<u8>,
        da_commitment_bytes: Vec<u8>,
        matrix_k: Option<u16>,
        da_samples_bytes: Vec<u8>,
    },
    /// Queries the 4D `MultidimensionalFeeMarket` prices and state-bond balance (`tag 118`),
    /// answered with [`NodeRpcResponse::FeeMarket4DInfo`].
    GetFeeMarket4D {
        account: Option<Address>,
        object_id: Option<Hash32>,
    },
    /// Revives a `RootOnly` cold-archived account via its Merkle inclusion proof (`tag 119`).
    ReviveArchivedAccount {
        tx_id: Hash32,
        archive_root: Hash32,
        leaf_bytes: Vec<u8>,
        inclusion_proof_bytes: Vec<u8>,
        key_bundle_bytes: Vec<u8>,
        auth_signature_bytes: Vec<u8>,
        fee: Amount,
    },
    /// Opens the Account of `public_key` with onboarding fee paid by a signed
    /// [`crate::cold_sign_wire::SponsoredFeeVoucherWire`] (`tag 221`, `IFR-06`).
    SponsoredRegisterAccount {
        address: Address,
        public_key: PublicKey,
        grant_from_miner: Amount,
        daily_limit: Amount,
        signature: Vec<u8>,
        sponsor_voucher_bytes: Vec<u8>,
    },
    /// Registers or transfers an `@name.xcr` handle with fee paid by a signed
    /// [`crate::cold_sign_wire::SponsoredFeeVoucherWire`] (`tag 222`, `IFR-06`).
    SponsoredRegisterOrTransferHandle {
        is_transfer: bool,
        tx_id: Hash32,
        normalized_name: String,
        actor: Address,
        actor_pubkey: PublicKey,
        target_owner: Address,
        stealth_uri: String,
        fee: Amount,
        salt: [u8; 16],
        signature_bytes: Vec<u8>,
        sponsor_voucher_bytes: Vec<u8>,
    },
    /// Uploads one `<= 512 KiB` chunk of a PRG-compressed `XOMRK2` production OMR
    /// [`xcr_crypto::omr::DetectionKey`] (`tag 223`, `CR-12`), answered with
    /// [`NodeRpcResponse::OmrHintChunkAck`].
    SubmitOmrHintChunk {
        hint_id: Hash32,
        total_bytes: u32,
        chunk_index: u16,
        total_chunks: u16,
        k_max: u16,
        params_profile: u8,
        chunk_data: Vec<u8>,
    },
    /// Requests one `<= 512 KiB` chunk of a server-compressed `b"XOMR"` production OMR digest
    /// for `(epoch, hint_id)` (`tag 224`, `CR-12`), answered with
    /// [`NodeRpcResponse::OmrDigestChunk`].
    FetchOmrDigestChunk {
        epoch: EpochId,
        hint_id: Hash32,
        chunk_index: u16,
    },
}

/// `(mandate_id, payer, payee, max_amount_per_period, period_secs, expires_unix, undo_window_secs, deposit_bond, last_pulled_period, escrowed_pull: (pull_id, amount, pulled_at_unix), closed)`.
pub type RecurringMandateWireRecord = (
    Hash32,
    Address,
    Address,
    Amount,
    u64,
    u64,
    u64,
    Amount,
    Option<u64>,
    Option<(Hash32, Amount, u64)>,
    bool,
);

/// `(send_id, sender, recipient, amount, cancel_until_unix)` of a pending cancellable send.
pub type CancellableSendWireRecord = (Hash32, Address, Address, Amount, u64);

/// Request tags that are retired and never reused (`docs/UPGRADES.md` §8), so any old client's
/// request is refused on decode:
/// - `7` `UnlockMainnetGenesis` (replaced by `190` `UnlockGenesisWithHeaders`)
/// - `50` `ShieldDeposit`, `51` `ShieldRingTransfer`, `52` `GetShieldedNotes` (original RingCT pool)
/// - `160` `GetMiningJob`, `161` `SubmitEarnOnlyShare` (retired phone mining)
/// - `186` `BeginLegacyClaim`, `188` `FinalizeLegacyDistribution`, `189` `GetLegacyStatus` (XCR-12)
pub const RETIRED_REQUEST_TAGS: [u8; 9] = [7, 50, 51, 52, 160, 161, 186, 188, 189];
/// Response tags that are retired and never reused: `24` `ShieldedPoolSnapshot`, `95` `MiningJob`.
pub const RETIRED_RESPONSE_TAGS: [u8; 2] = [24, 95];

/// `(asset_id, ticker, reserve_xcr, reserve_asset, total_lp_shares)`.
pub type LiquidityPoolWireRecord = (Hash32, String, Amount, u64, u64);

/// `(feed_id, median_micros, reporter_count, latest_timestamp_unix)`.
pub type PriceFeedWireRecord = (String, u64, u32, u64);

/// `(order_id, maker, asset_id, is_sell_asset, remaining_units, price_bits_per_unit, escrowed_xcr)`.
pub type OrderWireRecord = (Hash32, Address, Hash32, bool, u64, u128, Amount);

/// `(deed_id, issuer, owner, collection, title, content_hash)`.
pub type DeedWireRecord = (Hash32, Address, Address, String, String, Hash32);

/// `(endorsement_id, endorser, subject, schema, claim_commitment, expiry_unix, revoked)`.
pub type EndorsementWireRecord = (Hash32, Address, Address, String, Hash32, u64, bool);

/// `(poll_id, title, param_key, param_value, yes_bits, no_bits, abstain_bits, deadline_unix)`.
pub type PollWireRecord = (Hash32, String, String, u64, u128, u128, u128, u64);

/// `(asset_id, ticker, total_supply, decimals, owner_balance)`.
pub type AssetWireRecord = (Hash32, String, u64, u8, u64);

/// `(group_pledge_id, title, total_pledged, goal_amount, deadline_unix, status)`.
pub type GroupPledgeWireRecord = (Hash32, String, Amount, Amount, u64, u8);

/// Wire tuple for an HTLC record: `(escrow_id, sender, recipient, amount, hashlock, expiry_unix, status, revealed_preimage)`.
pub type HtlcWireRecord = (
    Hash32,
    Address,
    Address,
    Amount,
    Hash32,
    u64,
    u8,
    Option<[u8; 32]>,
);

/// Wire tuple for a PayChan record: `(channel_id, payer, payer_pubkey, payee, deposit, expiry_unix, closed, settled_amount)`.
pub type PayChanWireRecord = (
    Hash32,
    Address,
    PublicKey,
    Address,
    Amount,
    u64,
    bool,
    Amount,
);

/// V2 stealth output record carrying `(one_time_address, amount, ephemeral_pub, view_tag, encrypted_memo, kem_ciphertext)`.
/// Stealth output record `(one_time_address, amount, ephemeral_pub, view_tag, kem_ciphertext)`.
pub type StealthOutputRecord = (Address, Amount, [u8; 32], u8, Vec<u8>);

pub type StealthOutputRecordV2 = (Address, Amount, [u8; 32], u8, Vec<u8>, Vec<u8>);

/// V3 stealth output record carrying
/// `(one_time_address, amount, ephemeral_pub, view_tag, encrypted_memo, kem_ciphertext, janus_tag, out_ciphertext)`.
pub type StealthOutputRecordV3 = (
    Address,
    Amount,
    [u8; 32],
    u8,
    Vec<u8>,
    Vec<u8>,
    [u8; 16],
    Vec<u8>,
);

/// Canonical stealth output wire item used by chronological sequence-indexed pagination
/// ([`NodeRpcResponse::StealthOutputsSince`]): identical to [`StealthOutputRecordV3`].
pub type StealthOutputWire = StealthOutputRecordV3;

/// One O(log N) Merkle authentication path `(position, leaf_commitment, siblings)` returned in
/// [`NodeRpcResponse::PoolWitnesses`] (`[S5-E2]`).
pub type PoolWitnessWire = (u64, Hash32, Vec<Hash32>);

/// Compact **16-byte** stealth scan header (`seq || view_tag || pq_view_tag || epoch_hint ||
/// short_digest`) returned in [`NodeRpcResponse::StealthHeadersSince`] (`[S5-E3]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactStealthHeaderWire {
    pub seq: u64,
    pub view_tag: u8,
    pub pq_view_tag: u8,
    pub epoch_hint: u32,
    pub short_digest: [u8; 2],
}

impl CompactStealthHeaderWire {
    /// Exact canonical wire byte length (`16` bytes).
    pub const ENCODED_LEN: usize = COMPACT_STEALTH_HEADER_BYTES;
}

/// Responses returned by `xcr-headless-node daemon` in 1 UDP round-trip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeRpcResponse {
    Status {
        epoch: EpochId,
        circulating_supply: Amount,
        total_burned: Amount,
        finalized_tx_count: u64,
        state_root: Hash32,
        validator_address: Address,
    },
    AccountInfo {
        found: bool,
        balance: Amount,
        nonce: u64,
        daily_limit: Amount,
    },
    FastPayReceipt {
        accepted: bool,
        tx_id: Hash32,
        finality_latency_ms: u16,
        fee_worker: Amount,
        fee_burned: Amount,
        new_state_root: Hash32,
        message: String,
    },
    /// An Account's leaf in the node's light-client state tree, with its proof. The leaf holds the
    /// Account's daily limit, what it has spent and the day it was spent on, so a wallet checks
    /// those too (`xcr_state::StateLeaf`).
    LightAccountProof {
        found: bool,
        authenticated_root: Hash32,
        balance: Amount,
        nonce: u64,
        daily_limit: Amount,
        daily_spent: Amount,
        current_day: u64,
        /// Account `aux_commitment` / key-record commitment (`Hash32::ZERO` if none).
        key_record_commitment: Hash32,
        /// Account's active signing public key (committed inside `xcr_state::StateLeaf`).
        public_key: PublicKey,
        /// Epoch the account was last touched (committed inside `xcr_state::StateLeaf`).
        last_touched_epoch: EpochId,
        inclusion_proof_bytes: Vec<u8>,
    },
    AckShutdown,
    Error(String),
    GenesisUnlocked {
        unlocked: bool,
        active_epoch: EpochId,
        epoch0_seed: Hash32,
        message: String,
    },
    AckStealthAnnounce,
    StealthOutputs {
        outputs: Vec<StealthOutputRecord>,
    },
    StealthClaimReceipt {
        accepted: bool,
        claimed_amount: Amount,
        fee_burned: Amount,
        new_account_balance: Amount,
        new_state_root: Hash32,
        message: String,
    },
    NetworkTelemetry {
        epoch: EpochId,
        circulating_supply: Amount,
        total_burned: Amount,
        finalized_tx_count: u64,
        state_root: Hash32,
        validator_address: Address,
        /// Distinct peers heard from in the last few minutes.
        connected_peers: u32,
        active_miners: u32,
        /// Distinct peers heard from in the last 24 hours. Older nodes don't send it; it then
        /// decodes as `connected_peers`.
        peers_seen_24h: u32,
    },
    StealthOutputsV2 {
        outputs: Vec<StealthOutputRecordV2>,
    },
    /// The short-code id a stealth address was published under.
    StealthAddressPublished {
        id: Hash32,
    },
    /// A stealth address lookup: the full address, or empty if this node doesn't have it (yet).
    StealthAddressLookup {
        id: Hash32,
        meta_bytes: Vec<u8>,
    },
    /// One page of the quantum-safe pool's encrypted notes, with the pool's current state.
    PqPoolNotes {
        total_notes: u64,
        start_index: u64,
        pool_balance: Amount,
        root: [u8; 32],
        notes: Vec<Vec<u8>>,
    },
    /// For each queried nullifier, whether it is spent.
    PqNullifierStatus {
        spent: Vec<bool>,
    },
    /// Where a pool spend stands: `state` is one of the `POOL_SPEND_*` values. For a final or
    /// settled spend, `epoch` is the epoch its certificate (or the seal that applied it) belongs
    /// to and `notes` are its encrypted outputs, which the recipient decrypts with its incoming
    /// viewing key.
    PoolSpendStatus {
        tx_id: Hash32,
        state: u8,
        epoch: u64,
        notes: Vec<Vec<u8>>,
    },
    InspectResult {
        kind: u8,
        target_hex: String,
        address: Address,
        balance: Amount,
        nonce: u64,
        daily_limit: Amount,
        daily_spent: Amount,
        current_day: u64,
        key_record_commitment: Hash32,
        public_key: PublicKey,
        last_touched_epoch: EpochId,
        epoch: EpochId,
        authenticated_root: Hash32,
        inclusion_proof_bytes: Vec<u8>,
    },
    ContractReceipt {
        accepted: bool,
        contract_id: Hash32,
        amount: Amount,
        new_state_root: Hash32,
        message: String,
    },
    HtlcList {
        escrows: Vec<HtlcWireRecord>,
    },
    PayChannelList {
        channels: Vec<PayChanWireRecord>,
    },
    SwapOfferList {
        offers: Vec<Vec<u8>>,
    },
    AssetPortfolio {
        assets: Vec<AssetWireRecord>,
    },
    SupplyAndContractsSummary {
        accounts_total: Amount,
        stealth_utxos_total: Amount,
        locked_contracts_total: Amount,
        circulating_supply: Amount,
        total_burned: Amount,
        delta_conserved: bool,
        open_script_vaults: u64,
        group_pledges: Vec<GroupPledgeWireRecord>,
    },
    OrderBookSnapshot {
        orders: Vec<OrderWireRecord>,
    },
    HandleResolution {
        found: bool,
        normalized_name: String,
        owner: Address,
        stealth_uri: String,
        owner_since_epoch: u64,
    },
    LaneAndDeedSnapshot {
        next_lane_seq: u64,
        deeds: Vec<DeedWireRecord>,
        endorsements: Vec<EndorsementWireRecord>,
    },
    PollSnapshot {
        polls: Vec<PollWireRecord>,
        total_delegates: u64,
    },
    PoolsAndPricesSnapshot {
        pools: Vec<LiquidityPoolWireRecord>,
        feeds: Vec<PriceFeedWireRecord>,
    },
    /// One `(session_id, spent so far, revoked)` row per queried limited key, in query order.
    /// A key the network has never seen reports nothing spent and not revoked.
    LimitedKeyStates {
        states: Vec<(Hash32, Amount, bool)>,
    },
    /// Peers for a wallet's introductions (`GetPeers`): addresses where nodes answer both the
    /// peer protocol and wallet requests.
    Peers {
        peers: Vec<SocketAddr>,
    },
    /// An account's deposit filter. `active` is false when it has none, or has cleared it.
    DepositFilterRecord {
        owner: Address,
        active: bool,
        min_deposit: Amount,
        strict_allowlist_only: bool,
        allowlist: Vec<Address>,
    },
    /// One record per queried offline allowance, in query order.
    OfflineAllowanceStates {
        states: Vec<OfflineAllowanceWire>,
    },
    /// An account's guardian key record (tag 75).
    GuardianKeyRecord(crate::rpc_guardian::GuardianKeyWire),
    /// One limited key's state, owner changes and latest payments (tag 76).
    FamilyAccountRecord(crate::rpc_family::FamilyAccountWire),
    /// Pending cancellable sends from or to the queried address, at most
    /// [`MAX_CANCELLABLE_SENDS_REPLY`], with the node's clock and the grace after each deadline
    /// before the send settles, so a wallet can show "cancellable for 12 min".
    CancellableSends {
        now_unix: u64,
        settle_grace_secs: u64,
        sends: Vec<CancellableSendWireRecord>,
    },
    /// 9-byte stateless anti-amplification challenge (`tag 105`); `rpc_call` echoes it automatically.
    RetryWithCookie {
        cookie: [u8; 8],
    },
    /// The node holds this contract operation and has passed it on, but no seal has run it yet
    /// (`tag 106`). Contract operations run only where a certified epoch seal lists them, in
    /// the seal's order and at the seal's time, so every node gets the same result. Sending the
    /// same request again returns this until the operation has run, and its receipt after
    /// that. `rpc_call` and `PersistentRpcChannel::call` do that by themselves.
    ContractPending {
        /// The operation's id: `contract_op_id` of the encoded request.
        op_id: Hash32,
        /// When it is worth asking again.
        retry_after_ms: u32,
    },
    /// On-chain `VaultState` snapshot (`tag 110`).
    VaultInfo(crate::rpc_vault::VaultInfoWire),
    /// Metadata-only Heartbeat Legacy Split status for the account owner (`tag 111`).
    LegacyOwnerStatus(crate::rpc_inheritance::LegacyOwnerStatusWire),
    /// Page of **strictly finalized** legacy distributions (`tag 112`, widened to `u64` `[H-01]`).
    FinalizedLegacyPage {
        total_finalized: u64,
        start_index: u64,
        entries: Vec<crate::rpc_inheritance::FinalizedLegacyEntryWire>,
    },
    /// Live P2P self-update, canary wave, and Phase B signalling status (`tag 113`).
    NodeUpdateStatus(crate::rpc_node_update::NodeUpdateStatusWire),
    /// An owner's co-pilot for cancellable sends (`tag 121`): the key in force by the node's
    /// clock (`in_force`), the stored key (`current`), and a change in waiting with the time
    /// it takes effect (`pending`; an inner `None` means the co-pilot is being removed).
    /// `change_delay_secs` is how long removing or replacing a co-pilot waits.
    CopilotStatus {
        now_unix: u64,
        change_delay_secs: u64,
        in_force: Option<PublicKey>,
        current: Option<PublicKey>,
        pending: Option<(Option<PublicKey>, u64)>,
    },
    /// A restricted key (`tag 124`). `found` is false, and the rest empty, when no key is in
    /// force for that owner and delegate. `role` is 1 poll-only or 2 trade-only. `bind_id` is
    /// the id of the bind in force (the key's bind generation): every vote or order the key
    /// signs commits to it. A trade-only key bound with limits has `band_bytes` (an encoded
    /// `TradeKeyBand`, empty otherwise) and its use on day `day` (seal time / 86,400):
    /// `units_today` units and `fee_bits_today` bits of fees in orders placed that day.
    RestrictedKeyInfo {
        found: bool,
        role: u8,
        proxy_pubkey: Option<PublicKey>,
        bind_id: Hash32,
        band_bytes: Vec<u8>,
        day: u64,
        units_today: u64,
        fee_bits_today: u128,
    },
    /// The milestone pledges an address takes part in (`tag 125`): `(id, title, status,
    /// relation)`, where `status` is as in [`NodeRpcResponse::MilestonePledgeStatus`] and
    /// `relation` has bit 1 set if the address created the pledge, bit 2 if it is the
    /// beneficiary and bit 4 if it backs it. At most [`MAX_MILESTONE_PLEDGE_LIST`], open and
    /// funded pledges first; `truncated` says more were left out.
    MilestonePledgeList {
        pledges: Vec<(Hash32, String, u8, u8)>,
        truncated: bool,
    },
    /// What happened to a cheque (`tag 123`): `status` is 0 neither cashed nor cancelled,
    /// 1 cashed, 2 cancelled by its drawer (`xcr_contracts::cheques::CHECK_STATUS_*`).
    CheckStatus {
        check_id: Hash32,
        status: u8,
    },
    /// A milestone pledge (`tag 122`). `found` is false, and the rest empty, when the node
    /// holds no such pledge. `status` is 0 open, 1 funded, 2 refunded below its goal,
    /// 3 vetoed, 4 completed. `tranches` are `(share in basis points, unlock time, amount)`,
    /// the amounts worked out on what is pledged so far; the first `released_tranches` of them
    /// have been paid, `released_amount` in total. `held_amount` is what the protocol still
    /// holds. `veto_weight` is what the backers who vetoed pledged; a veto passes once twice
    /// that is more than `total_pledged`. `veto_refund` is what a veto passing now would send
    /// back to the backers in total. The `backer_*` fields answer for the backer the request
    /// named: what they pledged, whether their veto stands, their share of `veto_refund`, and
    /// a refund decided for them that is still held because their Account could not take it.
    MilestonePledgeStatus {
        found: bool,
        title: String,
        creator: Address,
        beneficiary: Address,
        goal_amount: Amount,
        deadline_unix: u64,
        status: u8,
        tranches: Vec<(u16, u64, Amount)>,
        released_tranches: u8,
        total_pledged: Amount,
        released_amount: Amount,
        held_amount: Amount,
        backer_count: u16,
        veto_count: u16,
        veto_weight: Amount,
        veto_refund: Amount,
        backer_pledged: Amount,
        backer_vetoed: bool,
        backer_refund: Amount,
        backer_owed: Amount,
    },
    /// An account's key record (tag 126): `None` for an account that has never changed its key
    /// nor registered an escape key, whose key is the one that hashes to its address.
    KeyRecordInfo {
        account: Address,
        record: Option<xcr_contracts::key_rotation::KeyRecord>,
    },
    /// Recurring mandates where the queried address is payer or payee (`IFR-18`, `tag 141`).
    RecurringMandateList {
        now_unix: u64,
        mandates: Vec<RecurringMandateWireRecord>,
    },
    /// Sealed work-per-credit EMA rate and latest epoch totals (`CLAIM-SAFE-06`, `tag 142`).
    WorkCreditRate {
        epoch: EpochId,
        work_per_credit_micros_ema: u64,
        last_verified_work: u64,
        last_distributed_bits: u128,
    },
    /// Versioned cryptographic state commitment envelope (`CLAIM-SAFE-14`, `tag 143`).
    StateCommitmentInfo {
        epoch: EpochId,
        commitment_bytes: Vec<u8>,
    },
    /// Elastic fee market lane floors for the active epoch (`CLAIM-SAFE-05`, `tag 144`).
    FeeMarketInfo {
        epoch: EpochId,
        elastic_active: bool,
        fast_pay_min_fee_bits: u128,
        contract_min_fee_bits: u128,
        pool_min_fee_bits: u128,
    },
    /// Signed transport locator records published by mesh peers (`CLAIM-SAFE-07b`, `tag 145`).
    TransportLocators {
        records: Vec<Vec<u8>>,
    },
    /// Locality bridge commitment submission / delivery status (`CLAIM-SAFE-07b`, `tag 146`,
    /// widened to `u64` `[H-01]`).
    LocalityBridgeStatus {
        accepted: bool,
        nullifier: Hash32,
        pending_outbox: u64,
        delivered_count: u64,
        message: String,
    },
    /// Page of unclaimed V3 stealth outputs carrying `janus_tag` and optional `out_ciphertext`
    /// (`tag 147`), answering [`NodeRpcRequest::GetStealthOutputsV3`] and
    /// [`NodeRpcRequest::GetStealthOutputsV3After`].
    StealthOutputsV3 {
        outputs: Vec<StealthOutputRecordV3>,
    },
    /// Page of compact 35-byte shielded scan headers `(view_tag, eph_pk, shard_hint)` bounded by
    /// [`MAX_COMPACT_HEADERS_PER_REPLY`] (`tag 148`), answering
    /// [`NodeRpcRequest::GetPqPoolCompactHeaders`].
    PqPoolCompactHeaders {
        total_notes: u64,
        start_index: u64,
        headers: Vec<(u8, [u8; 32], u16)>,
    },
    /// Chronologically paginated page of unclaimed stealth outputs bounded by
    /// [`MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE`] (`tag 149`), answering
    /// [`NodeRpcRequest::GetStealthOutputsSince`].
    StealthOutputsSince {
        outputs: Vec<StealthOutputWire>,
        next_seq: u64,
        total_seq: u64,
        has_more: bool,
    },
    /// O(log N) Merkle authentication paths + current commitment root for requested shielded note
    /// positions (`tag 150`, `[S5-E2]`), answering [`NodeRpcRequest::GetPoolWitnesses`].
    PoolWitnesses {
        era: u32,
        root: [u8; 32],
        total_notes: u64,
        witnesses: Vec<PoolWitnessWire>,
    },
    /// Page of compact 16-byte stealth scan headers bounded by [`MAX_STEALTH_HEADERS_PER_PAGE`]
    /// (`tag 151`, `[S5-E3]`), answering [`NodeRpcRequest::GetStealthHeadersSince`].
    StealthHeadersSince {
        headers: Vec<CompactStealthHeaderWire>,
        next_seq: u64,
        total_seq: u64,
        has_more: bool,
    },
    /// Full [`StealthOutputWire`] announcements for requested matching sequence numbers (`tag 152`,
    /// `[S5-E3]`), answering [`NodeRpcRequest::GetStealthAnnouncementsBySeq`].
    StealthAnnouncementsBySeq {
        records: Vec<(u64, StealthOutputWire)>,
    },
    /// O(1) owner-indexed finalized legacy estates (`tag 153`, `[S5-E4]`), answering
    /// [`NodeRpcRequest::GetFinalizedLegacyByOwner`].
    FinalizedLegacyByOwner {
        owner: Address,
        total_matching: u64,
        next_cursor: u64,
        has_more: bool,
        entries: Vec<crate::rpc_inheritance::FinalizedLegacyEntryWire>,
    },
    /// Acknowledgement for an OMR detection hint submission (`tag 154`, `[S5-E2]`, `[E-07]`),
    /// answering [`NodeRpcRequest::SubmitOmrHint`].
    OmrHintAck {
        accepted: bool,
        hint_id: Hash32,
        ready_at_epoch: u64,
        message: String,
    },
    /// Server-compressed OMR digest response (`tag 155`, `[S5-E2]`, `[E-07]`), answering
    /// [`NodeRpcRequest::FetchOmrDigest`].
    OmrDigestResponse {
        found: bool,
        hint_id: Hash32,
        covered_from_epoch: u64,
        covered_to_epoch: u64,
        digest_bytes: Vec<u8>,
    },
    /// Verified Suite `0x04` recursive `VerifiedEpochCheckpoint` chain bytes (`tag 156`,
    /// `[S5-E6]`), answering [`NodeRpcRequest::GetRecursiveCheckpoint`].
    RecursiveCheckpoint {
        found: bool,
        proof_suite_id: u8,
        from_epoch: u64,
        to_epoch: u64,
        state_root: Hash32,
        committee_root: Hash32,
        checkpoint_bytes: Vec<u8>,
    },
    /// Current constitutional holder-consent tally for `proposal_id` (`tag 157`), answering
    /// [`NodeRpcRequest::GetHolderTally`].
    HolderTally {
        found: bool,
        proposal_id: Hash32,
        version: u16,
        yes_weight: u128,
        no_weight: u128,
        pool_value_at_snapshot: u128,
        transparent_yes_weight: u128,
        transparent_no_weight: u128,
        snapshot_transparent_supply: Option<u128>,
        signal_count: u64,
        refuses: bool,
    },
    /// 4D `MultidimensionalFeeMarket` resource prices and state-bond info (`tag 158`), answering
    /// [`NodeRpcRequest::GetFeeMarket4D`].
    FeeMarket4DInfo {
        epoch: EpochId,
        compute_price_bits: u128,
        bandwidth_price_bits: u128,
        state_growth_price_bits: u128,
        verify_price_bits: u128,
        state_bond_per_byte_bits: u128,
        locked_bond_bits: u128,
    },
    /// Acknowledgement for one chunked production OMR detection-key upload (`tag 159`, `CR-12`),
    /// answering [`NodeRpcRequest::SubmitOmrHintChunk`].
    OmrHintChunkAck {
        hint_id: Hash32,
        accepted: bool,
        complete: bool,
        received_chunks: u16,
        total_chunks: u16,
        message: String,
    },
    /// One `<= 512 KiB` chunk of a server-compressed `b"XOMR"` production OMR digest (`tag 160`,
    /// `CR-12`), answering [`NodeRpcRequest::FetchOmrDigestChunk`].
    OmrDigestChunk {
        epoch: EpochId,
        hint_id: Hash32,
        total_bytes: u32,
        chunk_index: u16,
        total_chunks: u16,
        payload_bytes: u32,
        chunk_data: Vec<u8>,
    },
}

impl NodeRpcResponse {
    /// Constructs [`Self::Error`] with `msg` clamped on a UTF-8 character boundary to at most
    /// [`MAX_RPC_ERROR_MESSAGE_BYTES`] (`256`) bytes so wire encoding can never overflow or panic.
    #[must_use]
    pub fn error_clamped(msg: &str) -> Self {
        let mut end = msg.len().min(MAX_RPC_ERROR_MESSAGE_BYTES);
        while end > 0 && !msg.is_char_boundary(end) {
            end -= 1;
        }
        Self::Error(String::from(&msg[..end]))
    }
}
