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

//! Every P2P message: its tag and the layout of its fields, one line each.
//!
//! This table is the wire format between nodes. Tags are never reused. Retired, and decoded
//! as unknown: 6 (`GossipAccountUpsert`) and 18 (`GossipStealthClaim`), which created or
//! credited an Account on arrival; 12 (`EpochSeal`) and 28 (`CertifiedEpochSeal`), seals that
//! carried no committee decision; 20 (`GossipContractRpc`), 29 (`ContractVoteRequest`) and 30
//! (`CertifiedContractCommit`), which made a node run a contract operation when the message
//! reached it. An operation now runs only where a certified seal lists it (`ContractOp`).
//!
//! To add a message, add its variant to [`P2pMessage`] and one line here with a new tag.

use alloc::vec::Vec;
use xcr_codec::wire::WireError;
use xcr_codec::wire_table;
use xcr_contracts::wire::{
    Addr, Amt, Bundle, Bytes, Epoch, Flag, Hash, Kem, List8, List32, NonEmptyBytes, Opt, Pubkey,
    Raw, U8, U16, U32, U64, Unique32,
};
use xcr_crypto::MAX_AGILE_SIG_BYTES;

use super::fields::{
    AgileKem, BtcHeaders, DagOrderCertCodec, DagOrderVoteCodec, DagVertexCodec,
    EncryptedEnvelopeCodec, FastTx, GossipPayload, HandoverCert, HandoverVoteCodec, NonEmptyStr,
    PacketBounded, PacketBoundedBytes, Peer, PeerEndpointRecordCodec, Proof, Proposal, QuorumCert,
    RangeU32, RelayReceiptCodec, Reserves, SealCert, SealLinkItem, SealShares, Share, SockAddr,
    SwarmBitfieldCodec, SyncPageItems, SyncRangeItems, Vote, VoteV2, ZkFoldBatchProofCodec,
};
use super::*;
use crate::rpc::fields::AtMost;
use crate::rpc_node_update::{
    MAX_RELEASE_CHUNK_WIRE_BYTES, MAX_RELEASE_MANIFEST_WIRE_BYTES, MAX_RELEASE_MERKLE_PROOF_LEN,
};

wire_table! {
    P2pMessage, delegates(encode_special, decode_special, special_size_hint, try_encode: try_encode_special);
    1 => DiscoverPing { target: Addr },
    2 => DiscoverPong { observed_caller_addr: SockAddr, closest_peers: PacketBounded(Peer, 20) },
    3 => RequestHolePunch { target_peer: Addr },
    4 => HolePunchRendezvous { peer: Peer },
    5 => GossipShare { share: Share, author_pubkey: Pubkey, reward_pubkey: Pubkey },
    7 => QuorumVoteRequest {
        request_id: U64, tx: FastTx, value_commitment: Raw,
        bulletproof_672: PacketBoundedBytes(672),
    },
    8 => QuorumVoteReply {
        request_id: U64, tx_id: Hash, validator: Addr, epoch: Epoch, proof: Proof,
        vote_signature: PacketBoundedBytes(MAX_AGILE_SIG_BYTES),
    },
    9 => FinalityCommit { tx: FastTx, fee_worker: Amt, fee_burned: Amt, certificate: QuorumCert },
    10 => SyncChunkRequest { snapshot_id: U64, page: U64 },
    11 => SyncChunkResponse {
        snapshot_id: U64, page: U64, total_pages: U64,
        items: SyncPageItems,
    } if page < total_pages,
    13 => CommitSummary { recent_tx_ids: List32(0..=64, Hash) },
    14 => RequestCommits { missing_tx_ids: List32(0..=64, Hash) },
    15 => RequestSenderCommits { sender: Addr, from_nonce: U64 },
    17 => GossipStealthOutput {
        one_time_address: Addr, ephemeral_pub: Raw, view_tag: U8, kem_ciphertext: Kem,
    },
    19 => GossipStealthOutputV2 {
        one_time_address: Addr, ephemeral_pub: Raw, view_tag: U8, encrypted_memo: Bytes(crate::rpc::MAX_STEALTH_MEMO_V3_BYTES),
        kem_ciphertext: Kem,
    },
    21 => ValidatorKeyBundle { bundle: Bundle },
    23 => RequestStealthAddress { id: Hash },
    24 => ReliableGossip { id: U64, payload: GossipPayload },
    25 => GossipAck { id: U64 },
    27 => AnnounceGenesisProof { headers: BtcHeaders },
    31 => AnnounceNodeRelease { manifest_text: NonEmptyStr(MAX_RELEASE_MANIFEST_WIRE_BYTES) },
    32 => RequestReleaseChunk { build_number: U64, target: NonEmptyStr(32), chunk_index: U32 },
    33 => ReleaseChunkData {
        build_number: U64, target: NonEmptyStr(32), chunk_index: U32, total_chunks: U32,
        chunk_bytes: NonEmptyBytes(MAX_RELEASE_CHUNK_WIRE_BYTES),
        merkle_proof: List32(0..=MAX_RELEASE_MERKLE_PROOF_LEN, Hash),
    } if chunk_index < total_chunks,
    34 => RequestGenesisProof,
    40 => SealProposal {
        proposal: Proposal, time_unix: U64, settled_fees: Amt, shares: SealShares,
        ops: Unique32(0..=MAX_SEAL_OPS, Hash), reserves: Reserves,
        next_epoch_seed: Hash, next_committee_root: Hash, endurance_after: Amt,
    },
    41 => SealVote { vote: Vote },
    42 => SealCommit { certificate: SealCert },
    43 => RequestSeal { epoch: Epoch, seal_id: Hash },
    45 => ContractOp { encoded_rpc: NonEmptyBytes(MAX_GOSSIPED_CONTRACT_RPC_BYTES) },
    46 => RequestContractOps { ids: Unique32(1..=MAX_REQUESTED_CONTRACT_OPS, Hash) },
    47 => RequestStealthFunding {
        one_time_addresses: Unique32(1..=MAX_REQUESTED_STEALTH_FUNDING, Addr),
    },
    48 => SealHandoverVote { vote: HandoverVoteCodec },
    49 => SealHandover { certificate: HandoverCert },
    50 => SealLinkProof { link: SealLinkItem },
    60 => PoolSpendVoteRequest {
        request_id: U64, tx_bytes: NonEmptyBytes(crate::rpc::MAX_PQ_POOL_TX_BYTES),
    },
    61 => PoolSpendCommit { tx_id: Hash, certificate: QuorumCert },
    63 => RequestSealPoolSpends { digest: Hash },
    64 => RequestPoolSpends { ids: Unique32(1..=MAX_REQUESTED_POOL_SPENDS, Hash) },
    65 => GossipSketch {
        kind: AtMost(1), epoch: Epoch, salt_nonce: U64,
        short_ids: Unique32(0..=MAX_GOSSIP_SKETCH_IDS, U64),
    },
    66 => RequestSketchMissing {
        kind: AtMost(1), epoch: Epoch, salt_nonce: U64,
        missing_short_ids: Unique32(1..=MAX_GOSSIP_SKETCH_IDS, U64),
    },
    67 => SealVoteV2 { vote: VoteV2 },
    68 => AnnounceTransportLocators {
        record_bytes: NonEmptyBytes(MAX_TRANSPORT_LOCATOR_RECORD_BYTES),
    },
    69 => RelayAckReceipt { receipt: RelayReceiptCodec },
    70 => RelayReceiptBundle {
        epoch: Epoch, relay_node: Addr,
        receipts: List32(1..=MAX_RELAY_RECEIPTS_PER_BUNDLE, RelayReceiptCodec),
    },
    71 => RequestRelayReceipts { epoch: Epoch, receipt_bundle_digest: Hash },
    72 => BftDagVertex { vertex: DagVertexCodec },
    73 => BftDagOrderVote { vote: DagOrderVoteCodec },
    74 => BftDagOrderCommit {
        cert: DagOrderCertCodec, ordered_ops: Unique32(0..=MAX_SEAL_OPS, Hash),
    },
    75 => RequestBftDagBatch { epoch: Epoch, wave: U64, batch_digest: Hash },
    76 => ConsensusTxOp { tx: NonEmptyBytes(MAX_CONSENSUS_TX_BYTES) },
    77 => EncryptedTxEnvelope { envelope: EncryptedEnvelopeCodec },
    78 => CompactBlockAnnounce {
        epoch: Epoch, seal_id: Hash, nonce: U64,
        short_ids: Unique32(0..=MAX_COMPACT_BLOCK_SHORT_IDS, Raw),
    },
    79 => SyncRangeRequest {
        root: Hash, shard_id: U16, start_key: Hash, end_key: Hash,
        max_items: RangeU32(1..=MAX_SYNC_RANGE_ITEMS as u32),
        max_bytes: RangeU32(1..=MAX_SYNC_RANGE_BYTES as u32),
    } if start_key <= end_key,
    80 => SyncRangeResponse {
        root: Hash, items: SyncRangeItems,
        boundary_proof: Bytes(MAX_SYNC_BOUNDARY_PROOF_BYTES), has_more: Flag,
    },
    81 => FinalityCommitCompact {
        tx: FastTx, fee_worker: Amt, fee_burned: Amt, batch_id: Hash,
        merkle_proof: List8(0..=MAX_COMPACT_FINALITY_PROOF_DEPTH, Hash),
    },
    // Direct Kademlia committee resolution, signed endpoint DHT records, NAT circuit-relay,
    // and rarest-first release binary swarming (`[S3-02]`, `[S3-08]`, `[S3-09]`, `[S3-10]`).
    82 => KademliaFindNode {
        query_id: U64, target: Addr, max_results: AtMost(20),
    },
    83 => KademliaFindNodeReply {
        query_id: U64, target: Addr, closest_peers: PacketBounded(Peer, 20),
    },
    84 => PublishPeerEndpoint { record: PeerEndpointRecordCodec },
    85 => LookupPeerEndpoint { query_id: U64, target: Addr },
    86 => PeerEndpointRecordReply {
        query_id: U64, target: Addr, record: Opt(PeerEndpointRecordCodec),
        closer_peers: PacketBounded(Peer, 20),
    },
    87 => HolePunchRelay {
        session_nonce: U64, initiator: Addr, target: Addr, initiator_addr: SockAddr,
        is_circuit_data: Flag, payload: Bytes(MAX_HOLE_PUNCH_RELAY_PAYLOAD_BYTES),
    },
    88 => SwarmBitfield { bitfield: SwarmBitfieldCodec },
    89 => ReleaseChunkNotHeld {
        build_number: U64, target: NonEmptyStr(32), chunk_index: U32,
    },
    90 => GossipStealthOutputV3 {
        one_time_address: Addr,
        kem_ciphertext: AgileKem,
        ephemeral_x25519: Raw,
        view_tag: U8,
        memo_encrypted: Bytes(crate::rpc::MAX_STEALTH_MEMO_V3_BYTES),
        janus_tag: Raw,
        out_ciphertext: Bytes(xcr_crypto::MAX_STEALTH_OUT_CIPHERTEXT_BYTES),
        epoch: Epoch,
    },
    91 => GossipHolderSignal {
        signal_bytes: NonEmptyBytes(crate::rpc::MAX_HOLDER_SIGNAL_WIRE_BYTES),
    },
    92 => GossipZkFoldBatchProof {
        proof: ZkFoldBatchProofCodec,
    },
    93 => RequestZkFoldBatchProof {
        epoch: Epoch,
        proof_digest: Hash,
    },
    94 => GossipDa2DCellSample {
        commitment: Hash,
        matrix_k: U16,
        sample_bytes: NonEmptyBytes(MAX_DA_2D_CELL_SAMPLE_WIRE_BYTES),
    },
    26 | 44 | 62 => [Hello, GenesisSeal, SealPoolSpends] via super::message_special,
}

const SPECIAL_P2P_TAGS: [u8; 3] = [26, 44, 62];

const _: () = {
    let mut i = 0;
    while i < TAGS.len() {
        let tag = TAGS[i].0;
        let mut j = i + 1;
        while j < TAGS.len() {
            assert!(TAGS[j].0 != tag, "duplicate active P2pMessage tag");
            j += 1;
        }
        let mut s = 0;
        while s < SPECIAL_P2P_TAGS.len() {
            assert!(
                SPECIAL_P2P_TAGS[s] != tag,
                "active table tag overlaps special P2pMessage tag"
            );
            s += 1;
        }
        let mut r = 0;
        while r < RETIRED_P2P_TAGS.len() {
            assert!(
                RETIRED_P2P_TAGS[r] != tag,
                "active P2pMessage tag overlaps RETIRED_P2P_TAGS"
            );
            r += 1;
        }
        i += 1;
    }
    let mut s = 0;
    while s < SPECIAL_P2P_TAGS.len() {
        let tag = SPECIAL_P2P_TAGS[s];
        let mut r = 0;
        while r < RETIRED_P2P_TAGS.len() {
            assert!(
                RETIRED_P2P_TAGS[r] != tag,
                "special P2pMessage tag overlaps RETIRED_P2P_TAGS"
            );
            r += 1;
        }
        s += 1;
    }
};

impl P2pMessage {
    /// Wraps `vote` as V1 [`Self::SealVote`] (tag 41) when both optional extensions are `None`,
    /// or [`Self::SealVoteV2`] (tag 67) when `reported_unix` or `wide_state_commitment` is `Some`.
    pub fn seal_vote(vote: SealVote) -> Self {
        if vote.reported_unix.is_none() && vote.wide_state_commitment.is_none() {
            Self::SealVote { vote }
        } else {
            Self::SealVoteV2 { vote }
        }
    }

    /// Exact encoded length.
    pub fn encoded_size_hint(&self) -> usize {
        size_hint(self)
    }

    /// Fallible wire encoder appending to `out`, returning [`WireError`] instead of panicking
    /// when any field violates its wire bounds. Leaves `out` unchanged on error.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        match self {
            Self::SyncChunkResponse {
                page, total_pages, ..
            } if *page >= *total_pages => {
                return Err(WireError::InvalidDiscriminant(11));
            }
            Self::ReleaseChunkData {
                chunk_index,
                total_chunks,
                ..
            } if *chunk_index >= *total_chunks => {
                return Err(WireError::InvalidDiscriminant(33));
            }
            Self::SyncRangeRequest {
                start_key, end_key, ..
            } if *start_key > *end_key => {
                return Err(WireError::InvalidDiscriminant(79));
            }
            _ => {}
        }
        try_encode_into(self, out)
    }

    /// Fallible wire encoder returning [`WireError`] instead of panicking when any field
    /// violates its wire bounds.
    ///
    /// # Examples
    ///
    /// ```
    /// use xcr_primitives::Address;
    /// use xcr_wire_protocol::p2p::P2pMessage;
    ///
    /// let msg = P2pMessage::DiscoverPing { target: Address::from_bytes([0x11; 32]) };
    /// let wire = msg.try_encode().unwrap();
    /// assert_eq!(P2pMessage::decode(&wire), Some(msg));
    /// ```
    pub fn try_encode(&self) -> Result<Vec<u8>, WireError> {
        try_encode(self)
    }

    pub fn encode(&self) -> Vec<u8> {
        let out = self.encode_unchecked();
        // Debug builds (and so every test run) check that anything the decoder accepts comes
        // back unchanged (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §5.2). Deliberately invalid
        // values, which tests encode to check they are refused, are skipped.
        #[cfg(debug_assertions)]
        if let Some(back) = Self::decode(&out) {
            assert_eq!(&back, self, "P2pMessage encoder and decoder disagree");
        }
        out
    }

    pub(super) fn encode_unchecked(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_size_hint());
        encode_into(self, &mut out);
        out
    }

    /// Reads a message that must be all of `bytes`; `None` for anything else, an unknown or
    /// retired tag included.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        decode(bytes)
    }
}
