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

//! Size limits of the fields RPC messages are built from.

use xcr_crypto::MAX_AGILE_SIG_BYTES;

/// Largest quantum-safe pool transaction carried by RPC (`160 KiB`, accommodating STARK proofs,
/// encrypted notes, and `SLH-DSA-256s` deposit signatures, `[E-04]`).
pub const MAX_PQ_POOL_TX_BYTES: usize = 160 * 1024;
/// [`crate::rpc::NodeRpcResponse::PoolSpendStatus`] states: the node has never heard of the spend.
pub const POOL_SPEND_UNKNOWN: u8 = 0;
/// The committee is voting on it; it is not final yet.
pub const POOL_SPEND_VOTING: u8 = 1;
/// A quorum certified it: it is final, and the next seal places its outputs in the note tree.
pub const POOL_SPEND_FINAL: u8 = 2;
/// A seal applied it: its outputs are in the note tree and can be spent.
pub const POOL_SPEND_SETTLED: u8 = 3;
/// Its sender also signed a conflicting spend of the same note; it waits for a certificate.
pub const POOL_SPEND_FROZEN: u8 = 4;
/// It was refused, or a seal listed it and it failed its checks there.
pub const POOL_SPEND_REFUSED: u8 = 5;

/// Notes per `PqPoolNotes` page (about 1.6 KB each, so a page stays near 40 KB).
pub const PQ_POOL_NOTES_PER_PAGE: usize = 64;
/// Most bytes of notes in one page (a note is about 1.2 KB). Pages are fragmented by the
/// transport, which carries up to 128 KiB.
pub const PQ_POOL_PAGE_BYTES: usize = 96 * 1024;
/// Largest encrypted note on the wire.
pub const MAX_PQ_NOTE_WIRE_BYTES: usize = 4096;
/// Most nullifiers per `CheckPqNullifiers` query.
pub const MAX_PQ_NULLIFIER_QUERY: usize = 64;
/// Most limited keys per `GetLimitedKeyStates` query.
pub const MAX_LIMITED_KEY_QUERY: usize = 64;
/// Most pending cancellable sends in one `CancellableSends` reply.
pub const MAX_CANCELLABLE_SENDS_REPLY: usize = 64;
/// Most milestone pledges in one `MilestonePledgeList` reply.
pub const MAX_MILESTONE_PLEDGE_LIST: usize = 64;
/// Most recurring mandates in one `RecurringMandateList` reply (`IFR-18`).
pub const MAX_RECURRING_MANDATES_REPLY: usize = 64;
/// Most peers one [`crate::rpc::NodeRpcResponse::Peers`] carries: enough for a wallet's introductions, small
/// enough for one datagram.
pub const MAX_PEERS_IN_REPLY: usize = 32;
/// Largest encoded limited-key grant: matches [`xcr_contracts::session_keys::LimitedKeyGrant::MAX_RAW_LEN`],
/// accommodating V3 policy extensions (`2,704 B`) plus an agile signature up to
/// [`xcr_contracts::wire::MAX_ACCOUNT_SIG_BYTES`] (`36,864 B` for `SLH-DSA-256s`, `[E-04]`).
pub const MAX_LIMITED_KEY_GRANT_BYTES: usize =
    xcr_contracts::session_keys::LimitedKeyGrant::MAX_RAW_LEN;
/// Largest tagged [`xcr_primitives::StateCommitment`] envelope carried in
/// `NodeRpcResponse::StateCommitmentInfo` (`CLAIM-SAFE-14`).
pub const MAX_STATE_COMMITMENT_WIRE_BYTES: usize = 128;
/// Most signed transport locator records returned in one `NodeRpcResponse::TransportLocators`
/// reply (`CLAIM-SAFE-07b`).
pub const MAX_TRANSPORT_LOCATORS_REPLY: usize = 32;
/// Largest signed transport locator record carried in `NodeRpcResponse::TransportLocators`
/// (`CLAIM-SAFE-07b`).
pub const MAX_TRANSPORT_LOCATOR_RECORD_BYTES: usize =
    crate::p2p::MAX_TRANSPORT_LOCATOR_RECORD_BYTES;
/// Largest target-zone locator byte payload carried in
/// `NodeRpcRequest::SubmitLocalityBridgeCommit` (`CLAIM-SAFE-07b`).
pub const MAX_LOCALITY_TARGET_LOCATOR_BYTES: usize = 256;
/// Largest status message carried in `NodeRpcResponse::LocalityBridgeStatus` (`CLAIM-SAFE-07b`).
pub const MAX_LOCALITY_STATUS_MESSAGE_BYTES: usize = 256;
/// Largest canonical V3/V4 [`xcr_crypto::StealthOutput`] / [`xcr_crypto::StealthOutputV4`]
/// encoding (header + `VersionedKemEnvelope` up to `ML-KEM-1024` `1,568 B` + `1,024 B` OVK receipt,
/// `A3-HIGH-02`).
pub const MAX_STEALTH_OUTPUT_V3_BYTES: usize = 1
    + 32
    + (1 + 2 + xcr_crypto::ML_KEM_1024.ciphertext_bytes)
    + 1
    + 16
    + 2
    + xcr_crypto::MAX_STEALTH_OUT_CIPHERTEXT_BYTES
    + 32;
/// Largest optional sealed memo carried in [`crate::rpc::NodeRpcRequest::AnnounceStealthOutputV3`]
/// and V2/V3 stealth announcements (accommodating V2 24-byte nonce XChaCha20-Poly1305 memos up to
/// `108` bytes as well as V1 `<= 92`-byte memos).
pub const MAX_STEALTH_MEMO_V3_BYTES: usize = xcr_crypto::MAX_SEALED_STEALTH_MEMO_V2_BYTES;
/// Largest canonical V3 [`xcr_crypto::StealthClaim`] encoding (unlinkable or agile PQ mode, `[E-04]`).
pub const MAX_STEALTH_CLAIM_V3_BYTES: usize = 1 + 96 + MAX_AGILE_SIG_BYTES;
/// Most 35-byte compact shielded scan headers returned in one
/// [`crate::rpc::NodeRpcResponse::PqPoolCompactHeaders`] reply (`4,096 * 35 B = 143,360 B`).
pub const MAX_COMPACT_HEADERS_PER_REPLY: usize = 4_096;
/// Most stealth outputs returned in one [`crate::rpc::NodeRpcResponse::StealthOutputsSince`]
/// reply (`256 * 2,793 B = 715,008 B`, comfortably inside [`crate::MAX_FRAGMENTED_PACKET_BYTES`]).
pub const MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE: usize = 256;

/// Largest single V3/V4 stealth output wire item encoded inside
/// [`crate::rpc::NodeRpcResponse::StealthOutputsSince`] (accommodating `ML-KEM-1024` `1,568 B`,
/// `A3-HIGH-02`).
const MAX_STEALTH_OUTPUT_WIRE_ITEM_BYTES: usize = 32
    + 16
    + 32
    + 1
    + (4 + MAX_STEALTH_MEMO_V3_BYTES)
    + (4 + xcr_crypto::ML_KEM_1024.ciphertext_bytes)
    + 16
    + (4 + xcr_crypto::MAX_STEALTH_OUT_CIPHERTEXT_BYTES);
/// Largest total [`crate::rpc::NodeRpcResponse::StealthOutputsSince`] reply on the wire.
const MAX_STEALTH_OUTPUTS_SINCE_WIRE_BYTES: usize =
    1 + 2 + MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE * MAX_STEALTH_OUTPUT_WIRE_ITEM_BYTES + 8 + 8 + 1;

const _: () = assert!(MAX_STEALTH_OUTPUTS_SINCE_WIRE_BYTES <= crate::MAX_FRAGMENTED_PACKET_BYTES);

/// Clamps a client's requested `max_items` on [`crate::rpc::NodeRpcRequest::GetStealthOutputsSince`]
/// to `<=` [`MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE`].
#[inline]
pub const fn clamp_stealth_outputs_since_max_items(max_items: u16) -> usize {
    let requested = max_items as usize;
    if requested > MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE {
        MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE
    } else {
        requested
    }
}

/// Maximum global shielded note positions queried in one [`crate::rpc::NodeRpcRequest::GetPoolWitnesses`]
/// (`[S5-E2]`).
pub const MAX_POOL_WITNESS_POSITIONS: usize = 64;
/// Maximum Merkle authentication path depth returned in [`crate::rpc::NodeRpcResponse::PoolWitnesses`]
/// (`40` supports up to `2^40 ≈ 1.1 trillion` shielded notes, `[S5-E2]`).
pub const MAX_POOL_WITNESS_DEPTH: usize = 40;
/// Exact fixed wire byte length of one [`crate::rpc::CompactStealthHeaderWire`] (`16` bytes:
/// `seq (8) + view_tag (1) + pq_view_tag (1) + epoch_hint (4) + short_digest (2)`, `[S5-E3]`).
pub const COMPACT_STEALTH_HEADER_BYTES: usize = 16;
/// Maximum 16-byte compact stealth headers returned in one
/// [`crate::rpc::NodeRpcResponse::StealthHeadersSince`] page (`4,096 * 16 B = 64 KiB`, `[S5-E3]`).
pub const MAX_STEALTH_HEADERS_PER_PAGE: usize = 4_096;
/// Maximum full stealth announcements fetched by sequence in one
/// [`crate::rpc::NodeRpcRequest::GetStealthAnnouncementsBySeq`] /
/// [`crate::rpc::NodeRpcResponse::StealthAnnouncementsBySeq`] round-trip (`[S5-E3]`).
pub const MAX_STEALTH_ANNOUNCEMENTS_BY_SEQ: usize = 64;
/// Canonical 4-byte wire magic (`"XOMR"`) of `xcr_crypto::omr::OmrDigest` payloads carried in
/// [`crate::rpc::NodeRpcResponse::OmrDigestResponse`] (rejects plaintext `XCROMR01` envelopes).
pub const OMR_WIRE_MAGIC: [u8; 4] = *b"XOMR";
/// Maximum OMR clue/detection key bytes submitted in [`crate::rpc::NodeRpcRequest::SubmitOmrHint`]
/// (`64 KiB`, `[S5-E2]`, `[E-07]`).
pub const MAX_OMR_CLUE_KEY_BYTES: usize = 64 * 1024;
/// Maximum raw `b"XOMR"` [`xcr_crypto::omr::OmrDigest`] bytes returned in
/// [`crate::rpc::NodeRpcResponse::OmrDigestResponse`] (`2 MiB`, `[S5-E2]`, `[E-07]`).
pub const MAX_OMR_DIGEST_BYTES: usize = 2 * 1024 * 1024;
/// Maximum single wire chunk payload (`512 KiB`) carried by
/// [`crate::rpc::NodeRpcRequest::SubmitOmrHintChunk`] (`tag 223`) and
/// [`crate::rpc::NodeRpcResponse::OmrDigestChunk`] (`tag 160`, `CR-12`).
pub const OMR_WIRE_CHUNK_BYTES: usize = xcr_crypto::omr::OMR_WIRE_CHUNK_BYTES;
/// Maximum serialized byte length of a PRG-compressed `XOMRK2` [`xcr_crypto::omr::DetectionKey`]
/// reassembled across [`crate::rpc::NodeRpcRequest::SubmitOmrHintChunk`] frames (canonical limit
/// imported from [`xcr_crypto::omr::MAX_OMR_COMPRESSED_DK_BYTES`], bounded within `128 MiB`, `CR-12`).
pub const MAX_OMR_COMPRESSED_DK_BYTES: usize = xcr_crypto::omr::MAX_OMR_COMPRESSED_DK_BYTES;
/// Maximum serialized byte length of a chunked `b"XOMR"` [`xcr_crypto::omr::OmrDigest`] streamed
/// across [`crate::rpc::NodeRpcResponse::OmrDigestChunk`] frames (`16 MiB`, `CR-12`).
pub const MAX_OMR_DIGEST_CHUNKED_BYTES: usize = xcr_crypto::omr::MAX_OMR_DIGEST_CHUNKED_BYTES;
/// Maximum chunks accepted for one chunked OMR detection key upload (`256`, covering up to
/// `128 MiB` at `512 KiB`/chunk, `CR-12`).
pub const MAX_OMR_HINT_CHUNKS: u16 = 256;
/// Maximum chunks accepted for one chunked OMR digest download (`256`, `CR-12`).
pub const MAX_OMR_DIGEST_CHUNKS: u16 = 256;
/// Production OMR parameter profile ID for [`xcr_crypto::omr::OmrParams::PRODUCTION`].
pub const OMR_PARAMS_PROFILE_PRODUCTION: u8 = 0;
/// Production OMR parameter profile ID for [`xcr_crypto::omr::OmrParams::PRODUCTION_LOW_FP`].
pub const OMR_PARAMS_PROFILE_PRODUCTION_LOW_FP: u8 = 1;
/// Maximum valid production OMR `params_profile` discriminant on the wire (`CR-12`, `RA1-C2`).
pub const MAX_OMR_PARAMS_PROFILE: u8 = OMR_PARAMS_PROFILE_PRODUCTION_LOW_FP;

/// Maps a wire `params_profile` byte from [`crate::rpc::NodeRpcRequest::SubmitOmrHintChunk`] to
/// its canonical production [`xcr_crypto::omr::OmrParams`], rejecting toy, retired, or unknown
/// profiles (`RA1-C2`).
#[inline]
#[must_use]
pub const fn omr_params_for_profile(profile: u8) -> Option<xcr_crypto::omr::OmrParams> {
    match profile {
        OMR_PARAMS_PROFILE_PRODUCTION => Some(xcr_crypto::omr::OmrParams::PRODUCTION),
        OMR_PARAMS_PROFILE_PRODUCTION_LOW_FP => Some(xcr_crypto::omr::OmrParams::PRODUCTION_LOW_FP),
        _ => None,
    }
}

const _: () =
    assert!(1 + 32 + 4 + 2 + 2 + 2 + 1 + (4 + OMR_WIRE_CHUNK_BYTES) <= MAX_COOKIE_INNER_BYTES);
const _: () = assert!(
    1 + 8 + 32 + 4 + 2 + 2 + 4 + (4 + OMR_WIRE_CHUNK_BYTES) <= crate::MAX_FRAGMENTED_PACKET_BYTES
);
const _: () =
    assert!((MAX_OMR_HINT_CHUNKS as usize) * OMR_WIRE_CHUNK_BYTES >= MAX_OMR_COMPRESSED_DK_BYTES);
const _: () = assert!(
    (MAX_OMR_DIGEST_CHUNKS as usize) * OMR_WIRE_CHUNK_BYTES >= MAX_OMR_DIGEST_CHUNKED_BYTES
);

/// Returns `true` iff `bytes` is either empty (no digest present) or a bounded canonical
/// `b"XOMR"` [`xcr_crypto::omr::OmrDigest`] wire payload.
#[inline]
#[must_use]
pub fn is_valid_omr_digest_wire_bytes(bytes: &[u8]) -> bool {
    bytes.is_empty() || (bytes.len() <= MAX_OMR_DIGEST_BYTES && bytes.starts_with(&OMR_WIRE_MAGIC))
}

/// Largest `SpendScriptVault.witness_bytes` (`320 KiB`, accommodating multi-signer `SLH-DSA-256s`
/// `29,857 B` threshold witnesses and P2SH redeem scripts inside one `ContractOp`, `A3-MED-02`).
pub const MAX_SCRIPT_VAULT_WITNESS_BYTES: usize = 320 * 1024;
/// Largest `ExecuteBundle.ops_bytes` (`256 KiB`, matching `MAX_CONSENSUS_PAYLOAD_BYTES` for
/// wide-price `BundleOpV2` and atomic multi-op bundles inside one `ContractOp`, `A3-MED-02`).
pub const MAX_EXECUTE_BUNDLE_OPS_BYTES: usize = 256 * 1024;
/// Canonical fixed byte length of one encoded `BatchAuctionOrder` (`113` bytes).
pub const BATCH_AUCTION_ORDER_WIRE_BYTES: usize = 113;
/// Maximum byte length of one signed `SignedBatchAuctionOrder` wire payload in
/// [`crate::rpc::NodeRpcRequest::ClearBatchAuction`] (`64 KiB + 256 B`, aligning with
/// `xcr_contracts::order_book::MAX_SIGNED_BATCH_ORDER_SIG_BYTES = 64 KiB` plus `150 B` order/key
/// framing so `HybridMultisig` batch orders decode cleanly, `MD-18`).
pub const MAX_SIGNED_BATCH_AUCTION_ORDER_WIRE_BYTES: usize = 64 * 1024 + 256;
/// Maximum signed batch-auction orders submitted in one
/// [`crate::rpc::NodeRpcRequest::ClearBatchAuction`] (`20`), bounded jointly with
/// [`MAX_CLEAR_BATCH_AUCTION_ORDERS_WIRE_BYTES`] so worst-case `HybridMultisig` and `SLH-DSA-256s`
/// signed clear requests fit strictly inside `MAX_GOSSIPED_CONTRACT_RPC_BYTES` (`768 KiB`) and
/// `MAX_COOKIE_INNER_BYTES` (`1 MiB`).
pub const MAX_BATCH_AUCTION_ORDERS_PER_RPC: usize = 20;
/// Maximum aggregate wire bytes of all length-prefixed signed order entries inside one
/// [`crate::rpc::NodeRpcRequest::ClearBatchAuction`] (`768 KiB - 128 B = 786,304 B`), keeping
/// full `tag 107` requests strictly inside `MAX_GOSSIPED_CONTRACT_RPC_BYTES` (`MD-18`).
pub const MAX_CLEAR_BATCH_AUCTION_ORDERS_WIRE_BYTES: usize =
    crate::p2p::MAX_GOSSIPED_CONTRACT_RPC_BYTES - 128;
/// Maximum encoded [`xcr_contracts::bundles::AtomicOpBundle`] payload in
/// [`crate::rpc::NodeRpcRequest::SubmitAtomicOpBundle`] (`256 KiB`).
pub const MAX_ATOMIC_BUNDLE_WIRE_BYTES: usize = 256 * 1024;
/// Maximum encoded [`xcr_contracts::restricted_keys::AgentQuotaPolicy`] bytes in
/// [`crate::rpc::NodeRpcRequest::UpsertAgentQuotaPolicy`] (`4 KiB`).
pub const MAX_AGENT_QUOTA_POLICY_WIRE_BYTES: usize = 4 * 1024;
/// Maximum encoded [`xcr_contracts::cheques::DtnOfflineVoucher`] bytes in
/// [`crate::rpc::NodeRpcRequest::ClaimDtnOfflineVoucher`] (`40 KiB`, accommodating `SLH-DSA-256s`).
pub const MAX_DTN_OFFLINE_VOUCHER_WIRE_BYTES: usize = 40 * 1024;
/// Maximum encoded [`xcr_contracts::htlc::BtcSpvClaimWitness`] bytes in
/// [`crate::rpc::NodeRpcRequest::ClaimHtlcBtcSpv`] (`64 KiB`).
pub const MAX_BTC_SPV_WITNESS_WIRE_BYTES: usize = 64 * 1024;
/// Maximum optional raw Bitcoin transaction bytes in [`crate::rpc::NodeRpcRequest::ClaimHtlcBtcSpv`].
pub const MAX_BTC_SPV_RAW_TX_BYTES: usize = 64 * 1024;
/// Maximum encoded [`xcr_contracts::key_rotation::MultisigEscapePolicy`] bytes (`8 KiB`).
pub const MAX_MULTISIG_ESCAPE_POLICY_WIRE_BYTES: usize = 8 * 1024;
/// Maximum encoded `MultisigEscapeShare` vector bytes in
/// [`crate::rpc::NodeRpcRequest::RotateMultisigWithEscape`] (`256 KiB`).
pub const MAX_MULTISIG_ESCAPE_SHARES_WIRE_BYTES: usize = 256 * 1024;
/// Maximum encoded [`xcr_contracts::cross_shard::CrossShardReceipt`] bytes (`4 KiB`).
pub const MAX_CROSS_SHARD_RECEIPT_WIRE_BYTES: usize = 4 * 1024;
/// Maximum encoded [`xcr_contracts::cross_shard::CrossShardReceiptProof`] bytes (`4 KiB`).
pub const MAX_CROSS_SHARD_PROOF_WIRE_BYTES: usize = 4 * 1024;
/// Largest request a retry/admin cookie wraps (`1 MiB`, accommodating `SLH-DSA-256s` agile
/// multisig key-rotation RPCs `tags 114 & 213`, extension DA batches `tag 117`, and `768 KiB`
/// `SubmitConsensusTx` payloads, `[E-04]`, `RA2-HIGH-02`).
pub const MAX_COOKIE_INNER_BYTES: usize = 1_024 * 1024;

/// Maximum encoded [`xcr_contracts::extension_rollup::ExtensionRegistryEntry`] bytes (`2 KiB`).
pub const MAX_EXTENSION_REGISTRY_ENTRY_WIRE_BYTES: usize = 2 * 1024;
/// Maximum encoded `ExtensionBatchSubmission` bytes in
/// [`crate::rpc::NodeRpcRequest::SubmitExtensionBatchWithDa`] (`384 KiB`, leaving room alongside
/// `256 KiB` 2D DA cell samples inside [`crate::p2p::MAX_GOSSIPED_CONTRACT_RPC_BYTES`], `RA2-HIGH-02`).
pub const MAX_EXTENSION_BATCH_SUBMISSION_WIRE_BYTES: usize = 384 * 1024;
/// Maximum encoded 2D Cauchy RS [`crate::shred::Da2DCellSample`] list bytes in
/// [`crate::rpc::NodeRpcRequest::SubmitExtensionBatchWithDa`] (`256 KiB`).
pub const MAX_EXTENSION_DA_SAMPLES_WIRE_BYTES: usize = 256 * 1024;
/// Maximum encoded archived account leaf bytes in
/// [`crate::rpc::NodeRpcRequest::ReviveArchivedAccount`] (`2 KiB`).
pub const MAX_ARCHIVED_LEAF_WIRE_BYTES: usize = 2 * 1024;
/// Maximum encoded archival Merkle inclusion proof bytes in
/// [`crate::rpc::NodeRpcRequest::ReviveArchivedAccount`] (`4 KiB`).
pub const MAX_ARCHIVE_INCLUSION_PROOF_WIRE_BYTES: usize = 4 * 1024;

const _: () = assert!(
    MAX_SCRIPT_VAULT_WITNESS_BYTES + 1_024 + 16 * 48 + 128
        <= crate::p2p::MAX_GOSSIPED_CONTRACT_RPC_BYTES
);
const _: () = assert!(
    MAX_EXECUTE_BUNDLE_OPS_BYTES + xcr_contracts::wire::MAX_ACCOUNT_SIG_BYTES + 256
        <= crate::p2p::MAX_GOSSIPED_CONTRACT_RPC_BYTES
);
const _: () = assert!(MAX_OMR_DIGEST_BYTES + 128 <= crate::MAX_FRAGMENTED_PACKET_BYTES);
/// Maximum verified Suite `0x04` recursive checkpoint chain bytes returned in
/// [`crate::rpc::NodeRpcResponse::RecursiveCheckpoint`] (`2 MiB`, matching
/// `xcr_state::disk_formats::MAX_RECURSIVE_ANCHOR_BYTES` and accommodating live
/// `~552 KiB` Suite-`0x04` checkpoints inside `4 MiB` fragmented transport, `[S5-E6]`).
pub const MAX_RECURSIVE_CHECKPOINT_BYTES: usize = 2 * 1024 * 1024;
const _: () = assert!(MAX_RECURSIVE_CHECKPOINT_BYTES + 256 <= crate::MAX_FRAGMENTED_PACKET_BYTES);
/// Maximum retired-era revival proof bytes carried in
/// [`crate::rpc::NodeRpcRequest::SubmitEraMigrationRevival`] (`160 KiB`, `[E-05]`).
pub const MAX_ERA_REVIVAL_PROOF_BYTES: usize = 160 * 1024;
/// Maximum Year-200 emergency Suite `0x03` pool-exit proof bytes carried in
/// [`crate::rpc::NodeRpcRequest::SubmitEmergencyPoolExit`] (`384 KiB`, `[E-06]`, accommodating
/// Mode-B dual STARK proofs: `RpoSunsetAskAuthAir` + `EmergencyExitM31Air` + gap witness).
pub const MAX_EMERGENCY_EXIT_PROOF_BYTES: usize = 384 * 1024;
const _: () =
    assert!(MAX_EMERGENCY_EXIT_PROOF_BYTES + 256 <= crate::p2p::MAX_GOSSIPED_CONTRACT_RPC_BYTES);

// `RA2-HIGH-02`: Compile-time guarantees that full worst-case `SLH-DSA-256s` agile multisig
// rotation RPCs (`tag 114` `RotateMultisigWithEscape`, `tag 213` `RotateAccountKey`) and 2D DA
// extension batch RPCs (`tag 117` `SubmitExtensionBatchWithDa`) fit strictly inside BOTH
// `MAX_COOKIE_INNER_BYTES` (`1 MiB`) and `MAX_GOSSIPED_CONTRACT_RPC_BYTES` (`768 KiB`), and that
// `SubmitConsensusTx` (`tag 102`) fits strictly inside `MAX_COOKIE_INNER_BYTES`.
const MAX_TAG_107_CLEAR_BATCH_AUCTION_BYTES: usize =
    1 + 32 + 32 + 2 + MAX_CLEAR_BATCH_AUCTION_ORDERS_WIRE_BYTES;
const _: () = assert!(MAX_TAG_107_CLEAR_BATCH_AUCTION_BYTES <= MAX_COOKIE_INNER_BYTES);
const _: () =
    assert!(MAX_TAG_107_CLEAR_BATCH_AUCTION_BYTES <= crate::p2p::MAX_GOSSIPED_CONTRACT_RPC_BYTES);
const _: () = assert!(
    MAX_SIGNED_BATCH_AUCTION_ORDER_WIRE_BYTES
        >= xcr_contracts::order_book::BATCH_AUCTION_ORDER_WIRE_BYTES
            + 33
            + 4
            + xcr_contracts::order_book::MAX_SIGNED_BATCH_ORDER_SIG_BYTES
);
const MAX_TAG_114_ROTATE_MULTISIG_WITH_ESCAPE_BYTES: usize = 1
    + 32
    + 33
    + 33
    + 4
    + 8
    + (4 + MAX_MULTISIG_ESCAPE_POLICY_WIRE_BYTES)
    + (4 + MAX_MULTISIG_ESCAPE_SHARES_WIRE_BYTES)
    + (4 + xcr_contracts::wire::MAX_MULTISIG_AGILE_SIG_BYTES);
const MAX_TAG_117_SUBMIT_EXTENSION_BATCH_WITH_DA_BYTES: usize = 1
    + (4 + MAX_EXTENSION_BATCH_SUBMISSION_WIRE_BYTES)
    + (4 + 64)
    + (1 + 2)
    + (4 + MAX_EXTENSION_DA_SAMPLES_WIRE_BYTES);
const MAX_TAG_213_ROTATE_ACCOUNT_KEY_BYTES: usize = 1
    + 32
    + 4
    + 33
    + 33
    + 8
    + (1 + 4 + xcr_contracts::wire::MAX_MULTISIG_AGILE_SIG_BYTES)
    + 1
    + (4 + xcr_contracts::wire::MAX_MULTISIG_AGILE_SIG_BYTES);

const _: () = assert!(MAX_TAG_114_ROTATE_MULTISIG_WITH_ESCAPE_BYTES <= MAX_COOKIE_INNER_BYTES);
const _: () = assert!(
    MAX_TAG_114_ROTATE_MULTISIG_WITH_ESCAPE_BYTES <= crate::p2p::MAX_GOSSIPED_CONTRACT_RPC_BYTES
);
const _: () = assert!(MAX_TAG_117_SUBMIT_EXTENSION_BATCH_WITH_DA_BYTES <= MAX_COOKIE_INNER_BYTES);
const _: () = assert!(
    MAX_TAG_117_SUBMIT_EXTENSION_BATCH_WITH_DA_BYTES <= crate::p2p::MAX_GOSSIPED_CONTRACT_RPC_BYTES
);
const _: () = assert!(MAX_TAG_213_ROTATE_ACCOUNT_KEY_BYTES <= MAX_COOKIE_INNER_BYTES);
const _: () =
    assert!(MAX_TAG_213_ROTATE_ACCOUNT_KEY_BYTES <= crate::p2p::MAX_GOSSIPED_CONTRACT_RPC_BYTES);
const _: () = assert!(1 + 4 + crate::p2p::MAX_CONSENSUS_TX_BYTES <= MAX_COOKIE_INNER_BYTES);
const _: () = assert!(MAX_COOKIE_INNER_BYTES + 128 <= crate::MAX_FRAGMENTED_PACKET_BYTES);
/// Maximum canonical `encode_holder_signal_op` payload carried by
/// [`crate::rpc::NodeRpcRequest::SubmitHolderSignal`] and
/// [`crate::p2p::P2pMessage::GossipHolderSignal`] (`167 B` statement/header + `256 KiB` STARK proof).
pub const MAX_HOLDER_SIGNAL_WIRE_BYTES: usize =
    xcr_consensus::holder_consent::SealedHolderSignal::STATEMENT_BYTES
        + 2
        + 16
        + 4
        + xcr_consensus::holder_consent::MAX_HOLDER_SIGNAL_PROOF_BYTES;
/// Maximum canonical encoded [`crate::cold_sign_wire::SponsoredFeeVoucherWire`] bytes
/// carried by [`crate::rpc::NodeRpcRequest::SponsoredRegisterAccount`] (`tag 221`) and
/// [`crate::rpc::NodeRpcRequest::SponsoredRegisterOrTransferHandle`] (`tag 222`, `IFR-06`).
pub const MAX_SPONSOR_VOUCHER_BYTES: usize = crate::cold_sign_wire::MAX_SPONSOR_VOUCHER_BYTES;
/// Maximum UTF-8 byte length of a [`crate::rpc::NodeRpcResponse::Error`] message on the wire.
pub const MAX_RPC_ERROR_MESSAGE_BYTES: usize = 256;

/// Maximum serialized Merkle inclusion proof bytes carried inside
/// [`crate::rpc::NodeRpcResponse::InspectResult`] (`9,216` bytes, covering the full
/// `RadixAccountProof` maximum).
pub const INSPECT_RESULT_MAX_PROOF_BYTES: usize = 9_216;

const _: () = assert!(INSPECT_RESULT_MAX_PROOF_BYTES >= 9_216);

/// Permanently reserved 1-byte escape prefix (`0xFF`) for future 2-byte little-endian extended
/// [`crate::rpc::NodeRpcRequest`] tags (`[0xFF][ext_tag: u16 LE][payload...]`).
///
/// Tag `0xFF` MUST NEVER be assigned to a normal 1-byte request variant or retired tag; all
/// existing 1-byte tags `0..=254` remain bit-for-bit unchanged.
pub const RPC_REQUEST_TAG_EXTENDED: u8 = 0xFF;

const _: () = assert!(RPC_REQUEST_TAG_EXTENDED == 0xFF);

/// Parses a reserved extended-tag [`crate::rpc::NodeRpcRequest`] header
/// (`[RPC_REQUEST_TAG_EXTENDED][ext_tag: u16 LE][payload...]`), returning
/// `Some((ext_tag, payload))` when the prefix is `0xFF` and at least 3 bytes are present.
#[inline]
#[must_use]
pub fn decode_extended_rpc_request_tag(bytes: &[u8]) -> Option<(u16, &[u8])> {
    if bytes.first().copied() != Some(RPC_REQUEST_TAG_EXTENDED) {
        return None;
    }
    let tag_bytes: [u8; 2] = bytes.get(1..3)?.try_into().ok()?;
    let ext_tag = u16::from_le_bytes(tag_bytes);
    Some((ext_tag, bytes.get(3..)?))
}

const _: () = assert!(MAX_HOLDER_SIGNAL_WIRE_BYTES <= crate::MAX_FRAGMENTED_PACKET_BYTES);

const _: () = assert!(
    1 + 4 + MAX_STEALTH_HEADERS_PER_PAGE * COMPACT_STEALTH_HEADER_BYTES + 17
        <= crate::MAX_FRAGMENTED_PACKET_BYTES
);
const _: () = assert!(
    1 + 1 + MAX_STEALTH_ANNOUNCEMENTS_BY_SEQ * (8 + MAX_STEALTH_OUTPUT_WIRE_ITEM_BYTES)
        <= crate::MAX_FRAGMENTED_PACKET_BYTES
);
const _: () = assert!(
    1 + 4 + 32 + 8 + 1 + MAX_POOL_WITNESS_POSITIONS * (8 + 32 + 1 + MAX_POOL_WITNESS_DEPTH * 32)
        <= crate::MAX_FRAGMENTED_PACKET_BYTES
);
