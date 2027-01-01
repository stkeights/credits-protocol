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

//! `P2pMessage`: every message two nodes exchange inside an encrypted session.

use super::*;
use alloc::string::String;
use alloc::vec::Vec;
use xcr_codec::wire::WireError;

/// Authenticated & encrypted peer-to-peer mesh messages carried inside `SessionCipher::seal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P2pMessage {
    DiscoverPing {
        target: Address,
    },
    DiscoverPong {
        observed_caller_addr: SocketAddr,
        closest_peers: Vec<PeerDescriptor>,
    },
    RequestHolePunch {
        target_peer: Address,
    },
    HolePunchRendezvous {
        peer: PeerDescriptor,
    },
    GossipShare {
        share: ComputeShare,
        author_pubkey: PublicKey,
        reward_pubkey: PublicKey,
    },
    QuorumVoteRequest {
        request_id: u64,
        tx: Transaction,
        value_commitment: [u8; 32],
        bulletproof_672: Vec<u8>,
    },
    /// One validator's vote for `tx_id`: a signature over the root of the batch it signed at the
    /// time (`docs/QUANTUM_READINESS.md` D6) and the proof that `tx_id` is in that batch.
    QuorumVoteReply {
        request_id: u64,
        tx_id: Hash32,
        validator: Address,
        epoch: EpochId,
        proof: InclusionProof,
        vote_signature: Vec<u8>,
    },
    /// A finalized transaction with the quorum certificate that proves it. Peers verify the
    /// certificate before applying it.
    FinalityCommit {
        tx: Transaction,
        fee_worker: Amount,
        fee_burned: Amount,
        certificate: QuorumCertificate,
    },
    /// Batch-amortized finalized transaction (`tag 81`): carries `batch_id` and a Merkle
    /// inclusion proof (~320 B) instead of duplicating the ~56 KB batch signatures per tx.
    FinalityCommitCompact {
        tx: Transaction,
        fee_worker: Amount,
        fee_burned: Amount,
        batch_id: Hash32,
        merkle_proof: Vec<Hash32>,
    },
    /// Asks for page `page` of catch-up snapshot `snapshot_id`. A `snapshot_id` of 0 asks
    /// for a new snapshot, starting at page 0 (`u64` page index, `[H-01]`).
    SyncChunkRequest {
        snapshot_id: u64,
        page: u64,
    },
    /// Page `page` of `total_pages` of snapshot `snapshot_id`. If the requested snapshot is
    /// gone, the peer answers with page 0 of a new one, and the joiner must start over (`[H-01]`).
    SyncChunkResponse {
        snapshot_id: u64,
        page: u64,
        total_pages: u64,
        items: Vec<SyncItem>,
    },
    CommitSummary {
        recent_tx_ids: Vec<Hash32>,
    },
    RequestCommits {
        missing_tx_ids: Vec<Hash32>,
    },
    RequestSenderCommits {
        sender: Address,
        from_nonce: u64,
    },
    GossipStealthOutput {
        one_time_address: Address,
        ephemeral_pub: [u8; 32],
        view_tag: u8,
        /// ML-KEM-768 ciphertext of the hybrid stealth output.
        kem_ciphertext: Vec<u8>,
    },
    GossipStealthOutputV2 {
        one_time_address: Address,
        ephemeral_pub: [u8; 32],
        view_tag: u8,
        encrypted_memo: Vec<u8>,
        kem_ciphertext: Vec<u8>,
    },
    /// Active V1 P2P gossip/op-id wire path for `NodeRpcRequest` contract ops (`tag 45`)
    /// alongside V2 [`Self::ConsensusTxOp`] (tag 76) / `consensus_tx_op_id` over canonical
    /// `ConsensusTx` bytes.
    ContractOp {
        encoded_rpc: Vec<u8>,
    },
    /// Canonical consensus transaction envelope (`tag 76`): carries encoded
    /// `xcr_contracts::consensus_tx::ConsensusTx` bytes (bounded by [`MAX_CONSENSUS_TX_BYTES`]),
    /// completely decoupled from `NodeRpcRequest`. Identified via `XCR.CONSENSUS_TX.V1`.
    ConsensusTxOp {
        tx: Vec<u8>,
    },
    /// `Q-04` encrypted transaction envelope (`tag 77`) for MEV-resistant commit-reveal or
    /// reserved threshold-LWE mempool submission.
    EncryptedTxEnvelope {
        envelope: EncryptedEnvelope,
    },
    /// `S-03` compact block/seal announcement (`tag 78`) carrying 6-byte salted short tx IDs.
    CompactBlockAnnounce {
        epoch: EpochId,
        seal_id: Hash32,
        nonce: u64,
        short_ids: Vec<[u8; 6]>,
    },
    /// Asks for the certified payments that paid into these stealth outputs (`tag 47`). A node
    /// sends it when a seal reserves more of an output than the node holds, which means a
    /// payment into it has not reached the node yet; a peer answers with the
    /// [`Self::FinalityCommit`]s it still keeps.
    RequestStealthFunding {
        one_time_addresses: Vec<Address>,
    },
    /// Asks a peer for the contract operations with these ids (`tag 46`), for a node that holds
    /// a seal naming operations it has not received. The peer answers with one
    /// [`P2pMessage::ContractOp`] for each it holds.
    RequestContractOps {
        ids: Vec<Hash32>,
    },
    /// A hybrid validator key bundle (`docs/QUANTUM_READINESS.md` §6.3). Peers need committee members'
    /// bundles to check their votes; a bundle determines its own address, so it can't be
    /// misattributed.
    ValidatorKeyBundle {
        bundle: HybridKeyBundle,
    },
    /// Asks peers for a stealth address this node was asked about but doesn't have.
    RequestStealthAddress {
        id: Hash32,
    },
    /// A gossip message the receiver acknowledges, so the sender can send it again if it is
    /// lost. `payload` is an encoded `P2pMessage` (never another `ReliableGossip`).
    ReliableGossip {
        id: u64,
        payload: Vec<u8>,
    },
    /// Acknowledges `ReliableGossip` number `id` from this sender.
    GossipAck {
        id: u64,
    },
    /// Protocol version announcement (`docs/UPGRADES.md`), sent once per session by each side.
    /// Peers that never send one run a release from before it existed (protocol version 1), and
    /// nothing else they send is taken: a node only listens to peers on its own network and run.
    /// Later releases may append fields: decoders ignore bytes past the ones they know, so this
    /// message alone can grow without a wire break.
    Hello {
        /// `hello_chain_id_hash(chain_id, run)`: peers on another network, or another run of the
        /// practice network, are disconnected.
        chain_id_hash: Hash32,
        /// Protocol version in force at the sender's current epoch.
        protocol_version: u16,
        /// Highest protocol version the sender's release knows, active or scheduled.
        max_known_version: u16,
        /// The sender's build number (`xcr_primitives::BUILD_NUMBER`), for operator display.
        build_number: u64,
        /// Optional capabilities; none are defined yet.
        feature_bits: u64,
    },
    /// Bitcoin header chain that unlocks Mainnet `Epoch 0` (`tag 27`): the consecutive 80-byte
    /// headers from the block after the release's pinned checkpoint up to the sixth confirmation
    /// of the first block of 2027 (`xcr_consensus::btc_genesis`). On the wire: a `u16` header
    /// count ([`MIN_GENESIS_CHAIN_HEADERS`]`..=`[`MAX_GENESIS_CHAIN_HEADERS`]) and the headers.
    AnnounceGenesisProof {
        headers: Vec<[u8; 80]>,
    },
    /// Gossips a post-quantum signed `NodeReleaseManifest` (`tag 31`) across the mesh so nodes
    /// learn of new releases without polling GitHub or any central server.
    AnnounceNodeRelease {
        manifest_text: String,
    },
    /// Requests `32 KiB` binary chunk `chunk_index` of `target` for `build_number` from a peer
    /// (`tag 32`, BitTorrent-style P2P swarm distribution).
    RequestReleaseChunk {
        build_number: u64,
        target: String,
        chunk_index: u32,
    },
    /// Delivers `32 KiB` binary chunk `chunk_index` together with its Merkle authentication path
    /// (`tag 33`) so the receiver verifies the chunk immediately before saving or re-seeding it.
    ReleaseChunkData {
        build_number: u64,
        target: String,
        chunk_index: u32,
        total_chunks: u32,
        chunk_bytes: Vec<u8>,
        merkle_proof: Vec<Hash32>,
    },
    /// Sent by a Mainnet node still in genesis standby to ask a peer for its
    /// [`Self::AnnounceGenesisProof`] (`tag 34`, no body). A peer that has unlocked answers with
    /// its proof; one that has not stays silent.
    RequestGenesisProof,
    /// A committee member's nomination of the seal for the active epoch (`tag 40`), with the
    /// seal's contents: the time the epoch closes, the fees it settles, the shares it pays,
    /// the ids of the contract operations it runs, in the order they run, and what those
    /// operations are given to spend ([`SealReserves`]), and what the proposer computed the
    /// seal leads to: the next epoch's seed and committee and the Security Endurance Pool.
    /// `proposal.seal_id` commits to all of them ([`SealHeader`]), and the committee votes on
    /// that id. A validator checks the id before the costly work of checking the shares, and
    /// computes the outcome again itself before it votes.
    SealProposal {
        proposal: SealProposal,
        time_unix: u64,
        settled_fees: Amount,
        shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
        ops: Vec<Hash32>,
        reserves: SealReserves,
        next_epoch_seed: Hash32,
        next_committee_root: Hash32,
        endurance_after: Amount,
    },
    /// One committee member's prevote or precommit on a seal (`tag 41`).
    SealVote {
        vote: SealVote,
    },
    /// The committee's decision on an epoch's seal (`tag 42`): precommits from members holding a
    /// quorum of the committee's weight. A node applies a seal only with this.
    SealCommit {
        certificate: SealCertificate,
    },
    /// Asks a peer for the [`P2pMessage::SealProposal`] whose contents hash to `seal_id`
    /// (`tag 43`), for a node that holds the decision but not what was decided.
    RequestSeal {
        epoch: EpochId,
        seal_id: Hash32,
    },
    /// The seal of Epoch 0 (`tag 44`), the one epoch that has no elected committee to certify
    /// it. Refused for any other epoch. It settles no fees: they stay unsettled until Epoch 1's
    /// committee agrees on them.
    GenesisSeal {
        time_unix: u64,
        shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
    },
    /// A checkpoint committee member's handover to the checkpoint seal just applied (`tag 48`):
    /// a member of the committee the previous checkpoint seal elected vouches for it, so
    /// joiners can skip the seals in between (`xcr_epoch_kernel::seal_chain`).
    SealHandoverVote {
        vote: HandoverVote,
    },
    /// A checkpoint committee's handover to a checkpoint seal, signed by members holding a
    /// quorum of its weight (`tag 49`), passed on to nodes that missed the votes.
    SealHandover {
        certificate: HandoverCertificate,
    },
    /// The answer to a [`P2pMessage::RequestSeal`] for a seal this node no longer keeps whole
    /// (`tag 50`): one link of its chain of certified seals, a
    /// [`SyncItem::SealLink`] or a [`SyncItem::HandoverSealLink`], which proves that the epoch
    /// asked about has been sealed. A node far behind starts catching up only on such proof.
    SealLinkProof {
        link: SyncItem,
    },
    /// Asks a committee member to vote for a shielded-pool spend (`tag 60`,
    /// `docs/CONSENSUS_PONC.md` §4.3.1): the whole pool transaction. The member answers with a
    /// [`P2pMessage::QuorumVoteReply`] whose `tx_id` is the spend's vote digest
    /// (`xcr_stark_circuits::pool_tx::pool_spend_vote_digest`). With `request_id` zero nobody is
    /// collecting votes: the spend is passed on so that every node, and the next seal's proposer,
    /// holds it.
    PoolSpendVoteRequest {
        request_id: u64,
        tx_bytes: Vec<u8>,
    },
    /// A pool spend's certificate (`tag 61`): votes worth a quorum of the committee of
    /// `certificate.epoch` over the spend's vote digest. The spend is final. A node that does not
    /// hold the transaction asks for it with [`P2pMessage::RequestPoolSpends`].
    PoolSpendCommit {
        tx_id: Hash32,
        certificate: QuorumCertificate,
    },
    /// A seal's pool-spend list (`tag 62`), which the seal's reserves name by digest.
    SealPoolSpends {
        spends: Vec<Hash32>,
        releases: Vec<Hash32>,
    },
    /// Asks for the pool-spend list with this digest (`tag 63`).
    RequestSealPoolSpends {
        digest: Hash32,
    },
    /// Asks for pool transactions by id (`tag 64`). The answer is one
    /// [`P2pMessage::PoolSpendVoteRequest`] with `request_id` zero per transaction held, and its
    /// [`P2pMessage::PoolSpendCommit`] if it is certified.
    RequestPoolSpends {
        ids: Vec<Hash32>,
    },
    /// Salted 64-bit short-ID sketch of items known to the sender for low-overhead set
    /// reconciliation (`IFR-20`, `tag 65`).
    GossipSketch {
        kind: u8,
        epoch: EpochId,
        salt_nonce: u64,
        short_ids: Vec<u64>,
    },
    /// Requests full items from a peer's `GossipSketch` whose salted short IDs are missing
    /// locally (`IFR-20`, `tag 66`).
    RequestSketchMissing {
        kind: u8,
        epoch: EpochId,
        salt_nonce: u64,
        missing_short_ids: Vec<u64>,
    },
    /// Extended committee member seal vote carrying optional median-clock sample
    /// (`CLAIM-SAFE-10b`) and/or wide (`384`/`512`-bit) state commitment (`CLAIM-SAFE-14`,
    /// `tag 67`). Plain V1 votes without optional extensions stay on [`Self::SealVote`] (tag 41).
    SealVoteV2 {
        vote: SealVote,
    },
    /// Announces a signed transport locator record (e.g. QUIC / MASQUE / obfuscated fallback
    /// endpoints) across the mesh (`CLAIM-SAFE-07b`, `tag 68`, `1..=2048` bytes).
    AnnounceTransportLocators {
        record_bytes: Vec<u8>,
    },
    /// Single signed forwarding acknowledgement receipt issued by an eligible PoNC receiver node
    /// to a relay (`CLAIM-MINE-02`, `tag 69`).
    RelayAckReceipt {
        receipt: SignedRelayReceipt,
    },
    /// Bundle of verified forwarding receipts committed for an epoch relay claim
    /// (`CLAIM-MINE-02`, `tag 70`, `1..=MAX_RELAY_RECEIPTS_PER_BUNDLE`).
    RelayReceiptBundle {
        epoch: EpochId,
        relay_node: Address,
        receipts: Vec<SignedRelayReceipt>,
    },
    /// Requests the relay receipt bundle matching `receipt_bundle_digest` for `epoch`
    /// (`CLAIM-MINE-02`, `tag 71`).
    RequestRelayReceipts {
        epoch: EpochId,
        receipt_bundle_digest: Hash32,
    },
    /// Authenticated BFT DAG vertex carrying causal parents and shared contract op IDs
    /// (`CLAIM-CONS-01`, `tag 72`).
    BftDagVertex {
        vertex: DagVertex,
    },
    /// One committee member's signed vote attesting a linearized BFT DAG wave batch
    /// (`CLAIM-CONS-01`, `tag 73`).
    BftDagOrderVote {
        vote: DagOrderVote,
    },
    /// Quorum-certified BFT DAG wave commit together with its linearized `ordered_ops`
    /// (`CLAIM-CONS-01`, `tag 74`).
    BftDagOrderCommit {
        cert: DagOrderCertificate,
        ordered_ops: Vec<Hash32>,
    },
    /// Requests a certified BFT DAG wave batch by `(epoch, wave, batch_digest)`
    /// (`CLAIM-CONS-01`, `tag 75`).
    RequestBftDagBatch {
        epoch: EpochId,
        wave: u64,
        batch_digest: Hash32,
    },
    /// Resumable Merkle-range snap-sync request (`tag 79`) for state items in
    /// `[start_key, end_key]` under `root` on `shard_id`.
    SyncRangeRequest {
        root: Hash32,
        shard_id: ShardId,
        start_key: Hash32,
        end_key: Hash32,
        max_items: u32,
        max_bytes: u32,
    },
    /// Resumable Merkle-range snap-sync response (`tag 80`) carrying state items, a Merkle
    /// boundary proof, and a continuation flag.
    SyncRangeResponse {
        root: Hash32,
        items: Vec<SyncItem>,
        boundary_proof: Vec<u8>,
        has_more: bool,
    },
    /// Direct Kademlia iterative `FIND_NODE` lookup (`tag 82`, `[S3-02]`) for locating committee
    /// members and shard peers in O(log N) hops across 1B-node meshes.
    KademliaFindNode {
        query_id: u64,
        target: Address,
        max_results: u8,
    },
    /// Kademlia `FIND_NODE` reply (`tag 83`, `[S3-02]`) returning up to 20 closest known peers.
    KademliaFindNodeReply {
        query_id: u64,
        target: Address,
        closest_peers: Vec<PeerDescriptor>,
    },
    /// Publishes a signed agile [`PeerEndpointRecord`] to the DHT (`tag 84`, `[S3-02]`, `[S3-09]`)
    /// advertising direct socket endpoints and circuit-relay fallback peers.
    PublishPeerEndpoint {
        record: PeerEndpointRecord,
    },
    /// Looks up a target node's signed [`PeerEndpointRecord`] in the DHT (`tag 85`, `[S3-02]`).
    LookupPeerEndpoint {
        query_id: u64,
        target: Address,
    },
    /// DHT response returning either the requested [`PeerEndpointRecord`] or up to 20 closer
    /// peers for iterative resolution (`tag 86`, `[S3-02]`).
    PeerEndpointRecordReply {
        query_id: u64,
        target: Address,
        record: Option<PeerEndpointRecord>,
        closer_peers: Vec<PeerDescriptor>,
    },
    /// Circuit-relay NAT traversal / hole-punch coordination frame (`tag 87`, `[S3-09]`),
    /// carrying either a rendezvous punch signal (`is_circuit_data = false`) or a bounded
    /// circuit-relayed datagram (`is_circuit_data = true`, `<= 2,048` bytes).
    HolePunchRelay {
        session_nonce: u64,
        initiator: Address,
        target: Address,
        initiator_addr: SocketAddr,
        is_circuit_data: bool,
        payload: Vec<u8>,
    },
    /// Advertises which verified `32 KiB` release chunks a peer holds for rarest-first P2P binary
    /// swarm swarming (`tag 88`, `[S3-10]`).
    SwarmBitfield {
        bitfield: SwarmBitfieldWire,
    },
    /// Explicit negative response when a peer does not currently hold a requested release chunk
    /// (`tag 89`, `[S3-10]`), letting requesters immediately pivot to another seeder without
    /// waiting for a timeout.
    ReleaseChunkNotHeld {
        build_number: u64,
        target: String,
        chunk_index: u32,
    },
    /// Gossips a full V3 unlinkable stealth output with agile ML-KEM-768 (`1,088 B`) or
    /// ML-KEM-1024 (`1,568 B`) ciphertext, PQ Carrot Janus tag, optional OVK receipt ciphertext,
    /// sealed memo, and originating epoch (`tag 90`).
    GossipStealthOutputV3 {
        one_time_address: Address,
        kem_ciphertext: Vec<u8>,
        ephemeral_x25519: [u8; 32],
        view_tag: u8,
        memo_encrypted: Vec<u8>,
        janus_tag: [u8; 16],
        out_ciphertext: Vec<u8>,
        epoch: EpochId,
    },
    /// Gossips a canonical encoded constitutional holder-consent signal
    /// (`xcr_consensus::holder_consent::encode_holder_signal_op`) across the mesh (`tag 91`).
    GossipHolderSignal {
        signal_bytes: Vec<u8>,
    },
    /// Gossips a full Suite-`0x02` STARK [`ZkFoldBatchProof`] accompanying `RecursiveZkState`
    /// shares / epoch seals (`tag 92`).
    GossipZkFoldBatchProof {
        proof: ZkFoldBatchProof,
    },
    /// Requests a missing [`ZkFoldBatchProof`] by `(epoch, proof_digest)` (`tag 93`).
    RequestZkFoldBatchProof {
        epoch: EpochId,
        proof_digest: Hash32,
    },
    /// Gossips an authenticated 2D Cauchy Reed-Solomon [`crate::shred::Da2DCellSample`] for
    /// extension-rollup data-availability sampling (`tag 94`).
    GossipDa2DCellSample {
        commitment: Hash32,
        matrix_k: u16,
        sample_bytes: Vec<u8>,
    },
}

/// First byte reserved for encrypted non-`P2pMessage` stealth-address lookup replies over an
/// established Noise P2P session (`0xfe`, never allocated as a [`P2pMessage`] tag).
pub const RESERVED_STEALTH_LOOKUP_TAG: u8 = 0xfe;

/// 6-byte non-`P2pMessage` envelope prefix (`b"\xfeXCRSL"`) used to carry encrypted
/// `NodeRpcResponse::StealthAddressLookup` replies over an established Noise P2P session.
pub const ENCRYPTED_STEALTH_LOOKUP_PREFIX: [u8; 6] = *b"\xfeXCRSL";

/// Encodes an encrypted-session stealth address lookup reply (`ENCRYPTED_STEALTH_LOOKUP_PREFIX ||
/// NodeRpcResponse::StealthAddressLookup`), checking bounds without panicking.
pub fn encode_encrypted_stealth_lookup_reply(
    id: Hash32,
    meta_bytes: &[u8],
) -> Result<Vec<u8>, WireError> {
    let reply = crate::rpc::NodeRpcResponse::StealthAddressLookup {
        id,
        meta_bytes: meta_bytes.to_vec(),
    };
    let encoded_reply = reply.try_encode()?;
    let mut framed =
        Vec::with_capacity(ENCRYPTED_STEALTH_LOOKUP_PREFIX.len() + encoded_reply.len());
    framed.extend_from_slice(&ENCRYPTED_STEALTH_LOOKUP_PREFIX);
    framed.extend_from_slice(&encoded_reply);
    Ok(framed)
}

/// Decodes a plaintext frame prefixed with [`ENCRYPTED_STEALTH_LOOKUP_PREFIX`] into
/// `(stealth_address_id, meta_bytes)`.
pub fn decode_encrypted_stealth_lookup_reply(plaintext: &[u8]) -> Option<(Hash32, Vec<u8>)> {
    let rest = plaintext.strip_prefix(&ENCRYPTED_STEALTH_LOOKUP_PREFIX)?;
    match crate::rpc::NodeRpcResponse::decode(rest)? {
        crate::rpc::NodeRpcResponse::StealthAddressLookup { id, meta_bytes } => {
            Some((id, meta_bytes))
        }
        _ => None,
    }
}

/// Retired P2P message tags that are never reused and always rejected on decode:
/// `6` (`GossipAccountUpsert`), `12` (`EpochSeal`), `16` (`AnnounceGenesisBeacon`),
/// `18` (`GossipStealthClaim`), `20` (`GossipContractRpc`), `22` (`GossipStealthAddress`),
/// `28` (`CertifiedEpochSeal`), `29` (`ContractVoteRequest`), `30` (`CertifiedContractCommit`).
pub const RETIRED_P2P_TAGS: [u8; 9] = [6, 12, 16, 18, 20, 22, 28, 29, 30];

/// Maximum canonical `ConsensusTx` bytes carried in [`P2pMessage::ConsensusTxOp`] (`768 KiB`,
/// accommodating agile `SLH-DSA-256s` multisigs, key rotations, extension DA batches, and STARK
/// exit proofs, `[E-04]`, `RA2-HIGH-02`).
pub const MAX_CONSENSUS_TX_BYTES: usize = 768 * 1024;

/// Maximum 6-byte short IDs carried in [`P2pMessage::CompactBlockAnnounce`] (`S-03`).
pub const MAX_COMPACT_BLOCK_SHORT_IDS: usize = 4_096;

/// Maximum Merkle proof depth in [`P2pMessage::FinalityCommitCompact`].
pub const MAX_COMPACT_FINALITY_PROOF_DEPTH: usize = 32;

/// Maximum items requested/returned in one [`P2pMessage::SyncRangeRequest`] /
/// [`P2pMessage::SyncRangeResponse`].
pub const MAX_SYNC_RANGE_ITEMS: usize = MAX_SYNC_PAGE_ITEMS;

/// Maximum total encoded item bytes requested/returned in one multi-item Merkle-range snap-sync
/// response (`512 KiB`). A single oversized item (such as a 64-validator `SLH-DSA-256s` `SealLink`
/// certificate `~1.23–1.93 MiB`) is permitted on a response of its own up to
/// [`crate::MAX_FRAGMENTED_PACKET_BYTES`] (`4 MiB`, `A2-HIGH-04`).
pub const MAX_SYNC_RANGE_BYTES: usize = 512 * 1024;

/// Maximum encoded wire bytes of one authenticated 2D DA cell sample carried in
/// [`P2pMessage::GossipDa2DCellSample`] (`16 KiB`).
pub const MAX_DA_2D_CELL_SAMPLE_WIRE_BYTES: usize = 16 * 1024;

/// Maximum Merkle boundary proof bytes in [`P2pMessage::SyncRangeResponse`].
pub const MAX_SYNC_BOUNDARY_PROOF_BYTES: usize = 64 * 1024;

/// Maximum payload bytes inside a [`WireProofEnvelope`].
pub const MAX_PROOF_ENVELOPE_BYTES: usize = 512 * 1024;

/// Agile cryptographic proof/signature envelope (`suite_id` + non-empty `payload`) for
/// `SealCertificate` and `BatchVote` migration across post-quantum signature suites.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireProofEnvelope {
    pub suite_id: u8,
    pub payload: Vec<u8>,
}

impl WireProofEnvelope {
    /// Exact encoded byte length.
    pub fn encoded_len(&self) -> usize {
        1 + 4 + self.payload.len()
    }

    /// Fallible encoder returning [`WireError`] when `payload` is empty or exceeds
    /// [`MAX_PROOF_ENVELOPE_BYTES`]. Leaves `out` unchanged on error.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        if self.payload.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        let max = MAX_PROOF_ENVELOPE_BYTES.min(u32::MAX as usize);
        if self.payload.len() > max {
            return Err(WireError::LengthOverflow {
                len: self.payload.len(),
                max,
            });
        }
        let len = u32::try_from(self.payload.len()).map_err(|_| WireError::LengthOverflow {
            len: self.payload.len(),
            max: u32::MAX as usize,
        })?;
        out.push(self.suite_id);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(())
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.suite_id);
        let len = self.payload.len().min(u32::MAX as usize);
        out.extend_from_slice(&(len as u32).to_le_bytes());
        out.extend_from_slice(&self.payload[..len]);
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let mut cur = *pos;
        let suite_id = *bytes.get(cur)?;
        cur = cur.checked_add(1)?;
        let payload = take_bytes_bounded(bytes, &mut cur, MAX_PROOF_ENVELOPE_BYTES)?;
        if payload.is_empty() {
            return None;
        }
        *pos = cur;
        Some(Self { suite_id, payload })
    }
}

/// Maximum encoded byte length of one signed transport locator record carried in
/// [`P2pMessage::AnnounceTransportLocators`] and `NodeRpcResponse::TransportLocators`
/// (`CLAIM-SAFE-07b`, `40 KiB` to fit `SLH-DSA-256s` `29,857 B` signatures, `[E-04]`).
pub const MAX_TRANSPORT_LOCATOR_RECORD_BYTES: usize = 40 * 1024;

/// Maximum number of salted 64-bit short IDs carried in one [`P2pMessage::GossipSketch`] or
/// [`P2pMessage::RequestSketchMissing`] (`IFR-20`).
pub const MAX_GOSSIP_SKETCH_IDS: usize = 256;
/// Gossip sketch domain `0`: PoNC compute shares.
pub const GOSSIP_SKETCH_KIND_SHARES: u8 = 0;
/// Gossip sketch domain `1`: pending contract operations.
pub const GOSSIP_SKETCH_KIND_CONTRACT_OPS: u8 = 1;

/// Maximum direct socket addresses advertised in one signed [`PeerEndpointRecord`].
pub const MAX_PEER_ENDPOINT_DIRECT_ADDRS: usize = 4;
/// Maximum circuit-relay peer addresses advertised in one signed [`PeerEndpointRecord`].
pub const MAX_PEER_ENDPOINT_RELAYS: usize = 4;
/// Maximum payload bytes carried inside one [`P2pMessage::HolePunchRelay`] message.
pub const MAX_HOLE_PUNCH_RELAY_PAYLOAD_BYTES: usize = 2_048;
/// Maximum `32 KiB` binary release chunks represented by one [`SwarmBitfieldWire`] (`2,048` = `64 MiB`).
pub const MAX_SWARM_BITFIELD_CHUNKS: u32 = 2_048;
/// Maximum bitfield byte length in one [`SwarmBitfieldWire`] (`ceil(2,048 / 8) = 256` bytes).
pub const MAX_SWARM_BITFIELD_BYTES: usize = 256;
/// SHAKE256-256 signing domain for [`PeerEndpointRecord`] (`[S3-02]`, `[S3-09]`).
pub const PEER_ENDPOINT_RECORD_DOMAIN: &str = "XCR.P2P.ENDPOINT_RECORD.V1";

/// Signed DHT endpoint & circuit-relay reachability record (`[S3-02]`, `[S3-09]`), supporting all
/// agile post-quantum signature schemes including `SLH-DSA-SHAKE-256s` (`29,857 B`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerEndpointRecord {
    pub address: Address,
    pub epoch: EpochId,
    pub seq: u64,
    /// NAT classification (`0 = unknown`, `1 = public`, `2 = cone`, `3 = symmetric`).
    pub nat_kind: u8,
    pub direct_addrs: Vec<SocketAddr>,
    pub relay_peers: Vec<Address>,
    pub public_key: PublicKey,
    pub signature: Vec<u8>,
}

impl PeerEndpointRecord {
    /// Computes the canonical SHAKE256-256 signing digest covering every endpoint and relay field.
    pub fn signing_digest(&self) -> Hash32 {
        let mut body = Vec::with_capacity(
            32 + 8
                + 8
                + 1
                + 1
                + self.direct_addrs.len() * 19
                + 1
                + self.relay_peers.len() * 32
                + 33,
        );
        body.extend_from_slice(self.address.as_bytes());
        body.extend_from_slice(&self.epoch.0.to_le_bytes());
        body.extend_from_slice(&self.seq.to_le_bytes());
        body.push(self.nat_kind);
        body.push(self.direct_addrs.len().min(MAX_PEER_ENDPOINT_DIRECT_ADDRS) as u8);
        for addr in self
            .direct_addrs
            .iter()
            .take(MAX_PEER_ENDPOINT_DIRECT_ADDRS)
        {
            encode_socket_addr(addr, &mut body);
        }
        body.push(self.relay_peers.len().min(MAX_PEER_ENDPOINT_RELAYS) as u8);
        for relay in self.relay_peers.iter().take(MAX_PEER_ENDPOINT_RELAYS) {
            body.extend_from_slice(relay.as_bytes());
        }
        body.push(self.public_key.scheme as u8);
        body.extend_from_slice(self.public_key.merkle_root.as_bytes());
        xcr_crypto::domain_hash_shake256_256(PEER_ENDPOINT_RECORD_DOMAIN, &[&body])
    }

    /// Signs this endpoint record with an agile post-quantum keypair (`HybridMlDsa65`,
    /// `HybridMlDsa87`, `SlhDsa`, or `SlhDsa256s`).
    pub fn sign(&mut self, kp: &mut xcr_crypto::Keypair) -> bool {
        if self.direct_addrs.len() > MAX_PEER_ENDPOINT_DIRECT_ADDRS
            || self.relay_peers.len() > MAX_PEER_ENDPOINT_RELAYS
            || self.nat_kind > 3
        {
            return false;
        }
        self.public_key = kp.public_key();
        self.address = kp.address();
        let digest = self.signing_digest();
        let Ok(sig) = xcr_crypto::sign_agile_envelope(kp, digest.as_bytes()) else {
            return false;
        };
        self.signature = sig;
        true
    }

    /// Verifies that `public_key` derives `address`, structural bounds hold, and `signature`
    /// cryptographically authenticates [`Self::signing_digest`].
    #[must_use]
    pub fn verify(&self) -> bool {
        if self.nat_kind > 3
            || self.direct_addrs.len() > MAX_PEER_ENDPOINT_DIRECT_ADDRS
            || self.relay_peers.len() > MAX_PEER_ENDPOINT_RELAYS
            || self.public_key.to_address() != self.address
        {
            return false;
        }
        let digest = self.signing_digest();
        xcr_crypto::verify_agile_signature_bytes(
            &self.public_key,
            digest.as_bytes(),
            &self.signature,
            None,
            None,
        )
        .is_ok()
    }
}

/// Compact rarest-first release binary chunk bitfield (`<= 256` bytes for up to `2,048` 32 KiB
/// chunks = `64 MiB`, `[S3-10]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwarmBitfieldWire {
    pub build_number: u64,
    pub target: String,
    pub total_chunks: u32,
    pub bitfield: Vec<u8>,
}

impl SwarmBitfieldWire {
    /// Creates an empty bitfield for `total_chunks` (`1..=MAX_SWARM_BITFIELD_CHUNKS`).
    pub fn new(build_number: u64, target: String, total_chunks: u32) -> Option<Self> {
        if target.is_empty()
            || target.len() > 32
            || total_chunks == 0
            || total_chunks > MAX_SWARM_BITFIELD_CHUNKS
        {
            return None;
        }
        let byte_len = (total_chunks as usize).div_ceil(8);
        Some(Self {
            build_number,
            target,
            total_chunks,
            bitfield: alloc::vec![0u8; byte_len],
        })
    }

    /// Returns `true` iff chunk `index` is marked present.
    #[inline]
    pub fn has_chunk(&self, index: u32) -> bool {
        if index >= self.total_chunks {
            return false;
        }
        let byte_idx = (index / 8) as usize;
        let bit = 1u8 << (index % 8);
        self.bitfield.get(byte_idx).is_some_and(|b| (b & bit) != 0)
    }

    /// Marks chunk `index` present, returning `true` if `index < total_chunks`.
    #[inline]
    pub fn set_chunk(&mut self, index: u32) -> bool {
        if index >= self.total_chunks {
            return false;
        }
        let byte_idx = (index / 8) as usize;
        let bit = 1u8 << (index % 8);
        if let Some(slot) = self.bitfield.get_mut(byte_idx) {
            *slot |= bit;
            true
        } else {
            false
        }
    }

    /// Total number of chunks marked present in this bitfield.
    #[inline]
    pub fn have_count(&self) -> u32 {
        self.bitfield.iter().map(|b| b.count_ones()).sum()
    }

    /// Returns `true` iff `total_chunks`, `bitfield.len()`, and trailing unused padding bits are
    /// all canonical.
    pub fn is_canonical(&self) -> bool {
        if self.target.is_empty()
            || self.target.len() > 32
            || self.total_chunks == 0
            || self.total_chunks > MAX_SWARM_BITFIELD_CHUNKS
        {
            return false;
        }
        let expected_bytes = (self.total_chunks as usize).div_ceil(8);
        if self.bitfield.len() != expected_bytes || expected_bytes > MAX_SWARM_BITFIELD_BYTES {
            return false;
        }
        let rem = (self.total_chunks % 8) as u8;
        if rem != 0 {
            let valid_mask = (1u8 << rem) - 1;
            if let Some(&last) = self.bitfield.last()
                && (last & !valid_mask) != 0
            {
                return false;
            }
        }
        true
    }
}

/// The network commitment carried in [`P2pMessage::Hello`]: the chain id, which run of that
/// network the sender is on (`NetworkProfile::run`), and its `genesis_hash`, so two networks or
/// runs with different genesis states never accept each other's messages.
pub fn hello_chain_id_hash(chain_id: &str, run: u32, genesis_hash: &Hash32) -> Hash32 {
    xcr_crypto::domain_hash(
        "XCR.P2P.HELLO_NETWORK.V2",
        &[
            chain_id.as_bytes(),
            &run.to_le_bytes(),
            genesis_hash.as_bytes(),
        ],
    )
}
