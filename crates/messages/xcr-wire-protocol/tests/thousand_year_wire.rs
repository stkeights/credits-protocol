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

use std::collections::BTreeSet;
use std::net::SocketAddr;

use xcr_consensus::{DagVertex, InclusionProof};
use xcr_crypto::{
    FORS_VERSIONED_SIGNATURE_BYTES, Keypair, SLH_DSA_256S_WIRE_SIG_BYTES, STEALTH_KEM_CT_BYTES,
    Signature, SignatureScheme, sign_agile_envelope,
};
use xcr_ponc::{RelayTrafficKind, SignedRelayReceipt};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32, Transaction, TransactionKind};
use xcr_wire_protocol::cold_sign_wire::{
    AssetClaimWire, RESERVES_ENTRY_VERSION, RESERVES_REPORT_VERSION, ReservesEntryWire,
    ReservesReportWire, ReservesSiblingWire, SignedColdTransfer,
};
use xcr_wire_protocol::p2p::{
    MAX_SWARM_BITFIELD_CHUNKS, P2pMessage, PeerEndpointRecord, RETIRED_P2P_TAGS, SwarmBitfieldWire,
};
use xcr_wire_protocol::peer::PeerDescriptor;
use xcr_wire_protocol::rpc::{
    COMPACT_STEALTH_HEADER_BYTES, CompactStealthHeaderWire, MAX_POOL_WITNESS_POSITIONS,
    NodeRpcRequest, NodeRpcResponse, RETIRED_REQUEST_TAGS, RETIRED_RESPONSE_TAGS,
};
use xcr_wire_protocol::rpc_key_rotation::{EscapeKeyReplacementWire, KeyRotationWire};
use xcr_wire_protocol::rpc_vault::VaultDepositWire;

const ABOVE_U32_MAX: u64 = (u32::MAX as u64) + 1_000_000;

#[test]
fn widened_u64_wire_fields_survive_above_u32_max() {
    // 1. P2P SyncChunkRequest & SyncChunkResponse (`u64` page / total_pages).
    let req = P2pMessage::SyncChunkRequest {
        snapshot_id: 99,
        page: ABOVE_U32_MAX,
    };
    let req_bytes = req.encode();
    assert_eq!(req_bytes[0], 10);
    assert_eq!(P2pMessage::decode(&req_bytes), Some(req));

    let resp = P2pMessage::SyncChunkResponse {
        snapshot_id: 99,
        page: ABOVE_U32_MAX,
        total_pages: ABOVE_U32_MAX + 5,
        items: Vec::new(),
    };
    let resp_bytes = resp.encode();
    assert_eq!(resp_bytes[0], 11);
    assert_eq!(P2pMessage::decode(&resp_bytes), Some(resp));

    // 2. RPC GetFinalizedLegacies & FinalizedLegacyPage (`u64` indices/totals).
    let leg_req = NodeRpcRequest::GetFinalizedLegacies {
        start_index: ABOVE_U32_MAX,
    };
    assert_eq!(NodeRpcRequest::decode(&leg_req.encode()), Some(leg_req));

    let leg_resp = NodeRpcResponse::FinalizedLegacyPage {
        total_finalized: ABOVE_U32_MAX + 123,
        start_index: ABOVE_U32_MAX,
        entries: Vec::new(),
    };
    assert_eq!(NodeRpcResponse::decode(&leg_resp.encode()), Some(leg_resp));

    // 3. RPC LocalityBridgeStatus (`u64` pending_outbox / delivered_count).
    let bridge = NodeRpcResponse::LocalityBridgeStatus {
        accepted: true,
        nullifier: Hash32([0x33; 32]),
        pending_outbox: ABOVE_U32_MAX,
        delivered_count: ABOVE_U32_MAX + 7_777,
        message: "delivered".to_owned(),
    };
    assert_eq!(NodeRpcResponse::decode(&bridge.encode()), Some(bridge));

    // 4. RPC SupplyAndContractsSummary (`u64` open_script_vaults) & PollSnapshot (`u64` total_delegates).
    let supply = NodeRpcResponse::SupplyAndContractsSummary {
        accounts_total: Amount::from_bits(10),
        stealth_utxos_total: Amount::from_bits(20),
        locked_contracts_total: Amount::from_bits(30),
        circulating_supply: Amount::from_bits(60),
        total_burned: Amount::from_bits(5),
        delta_conserved: true,
        open_script_vaults: ABOVE_U32_MAX,
        group_pledges: Vec::new(),
    };
    assert_eq!(NodeRpcResponse::decode(&supply.encode()), Some(supply));

    let polls = NodeRpcResponse::PollSnapshot {
        polls: Vec::new(),
        total_delegates: ABOVE_U32_MAX + 42,
    };
    assert_eq!(NodeRpcResponse::decode(&polls.encode()), Some(polls));

    // 5. Proof-of-Reserves V4 report & V3 entry (`u64` entry_count / leaf index > u32::MAX).
    let report = ReservesReportWire {
        label: "Global Custodian".to_owned(),
        as_of_unix: 1_900_000_000,
        entry_count: ABOVE_U32_MAX,
        assets: vec![AssetClaimWire {
            address: Address::from_bytes([0x11; 32]),
            balance: Amount::from_bits(5_000),
            ownership_proof: "xcrown1_deadbeef".to_owned(),
        }],
        surplus_proof: vec![0xab; 64],
    };
    let report_bytes = report.to_bytes();
    assert_eq!(report_bytes[0], RESERVES_REPORT_VERSION);
    assert_eq!(ReservesReportWire::from_bytes(&report_bytes), Ok(report));

    let mut sib_hash = [0u8; 32];
    sib_hash[..8].copy_from_slice(&123u64.to_le_bytes());
    let entry = ReservesEntryWire {
        label: "Global Custodian".to_owned(),
        as_of_unix: 1_900_000_000,
        index: ABOVE_U32_MAX,
        customer_id: "user@example.org".to_owned(),
        salt: [0x44; 16],
        balance: Amount::from_bits(1_000),
        siblings: vec![ReservesSiblingWire {
            hash_bytes: sib_hash,
            sum_bits: (1u128 << 80) + 1_000,
        }],
    };
    let code = entry.to_code();
    let decoded = ReservesEntryWire::from_code(&code).unwrap();
    assert_eq!(decoded, entry);
    assert_eq!(RESERVES_ENTRY_VERSION, 4);

    // 6. ExecuteBundle carries up to 2,048 bytes of BundleOpV2 (`u128` prices).
    let bundle_req = NodeRpcRequest::ExecuteBundle {
        batch_id: Hash32([0x55; 32]),
        sender: Address::from_bytes([0x66; 32]),
        sender_pubkey: Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x77; 32]).public_key(),
        ops_bytes: vec![0x22; 2_048],
        max_xcr_debit: Amount::from_bits(1_000),
        fee: Amount::from_bits(10),
        salt: [0x11; 16],
        signature_bytes: vec![0x88; SLH_DSA_256S_WIRE_SIG_BYTES],
    };
    assert_eq!(
        NodeRpcRequest::decode(&bundle_req.encode()),
        Some(bundle_req)
    );
}

#[test]
fn slh_dsa_256s_wire_codecs_roundtrip_across_rpc_p2p_and_cold_sign() {
    let mut kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x2a; 32]);
    let pk = kp.public_key();
    let addr = kp.address();
    let sig_bytes = sign_agile_envelope(&mut kp, b"wire-slh-dsa-256s-test").unwrap();
    assert_eq!(sig_bytes.len(), SLH_DSA_256S_WIRE_SIG_BYTES);
    let sig_enum = Signature::from_bytes(&sig_bytes).unwrap();

    // 1. PeerDescriptor with SLH-DSA-256s signature.
    let sock: SocketAddr = "203.0.113.10:9000".parse().unwrap();
    let mut pd = PeerDescriptor::new(addr, [0x11; 32], sock);
    pd.signature = sig_bytes.clone();
    let mut pd_buf = Vec::new();
    pd.encode_into(&mut pd_buf);
    let mut pos = 0;
    assert_eq!(PeerDescriptor::decode_from(&pd_buf, &mut pos), Some(pd));
    assert_eq!(pos, pd_buf.len());

    // 2. Signed PeerEndpointRecord (sign + verify + P2pMessage::PublishPeerEndpoint round-trip).
    let mut ep_rec = PeerEndpointRecord {
        address: Address::ZERO,
        epoch: EpochId(10_000),
        seq: 42,
        nat_kind: 3,
        direct_addrs: vec![sock],
        relay_peers: vec![Address::from_bytes([0x99; 32])],
        public_key: pk,
        signature: Vec::new(),
    };
    assert!(ep_rec.sign(&mut kp));
    assert_eq!(ep_rec.signature.len(), SLH_DSA_256S_WIRE_SIG_BYTES);
    assert!(ep_rec.verify());
    let pub_msg = P2pMessage::PublishPeerEndpoint {
        record: ep_rec.clone(),
    };
    let pub_bytes = pub_msg.encode();
    assert_eq!(pub_bytes[0], 84);
    assert_eq!(P2pMessage::decode(&pub_bytes), Some(pub_msg));

    // 3. QuorumVoteReply with SLH-DSA-256s vote_signature.
    let vote_reply = P2pMessage::QuorumVoteReply {
        request_id: 7,
        tx_id: Hash32([0x33; 32]),
        validator: addr,
        epoch: EpochId(99),
        proof: InclusionProof {
            leaf_count: 1,
            index: 0,
            siblings: Vec::new(),
        },
        vote_signature: sig_bytes.clone(),
    };
    assert_eq!(P2pMessage::decode(&vote_reply.encode()), Some(vote_reply));

    // 4. BftDagVertex & RelayAckReceipt with SLH-DSA-256s signature.
    let chain = ChainDomain::new("xcr-testnet-beta-2027", Hash32::ZERO);
    let dag_msg = P2pMessage::BftDagVertex {
        vertex: DagVertex {
            id: Hash32([0x44; 32]),
            chain,
            epoch: EpochId(12),
            round: 3,
            author: addr,
            public_key: pk,
            parents: Vec::new(),
            shared_tx_ids: Vec::new(),
            timestamp_ms: 1_900_000_000_000,
            signature: sig_enum.clone(),
        },
    };
    assert_eq!(P2pMessage::decode(&dag_msg.encode()), Some(dag_msg));

    let relay_msg = P2pMessage::RelayAckReceipt {
        receipt: SignedRelayReceipt {
            chain,
            epoch: EpochId(12),
            relay_node: addr,
            receiver_node: Address::from_bytes([0x55; 32]),
            traffic_kind: RelayTrafficKind::from_u8(1).unwrap(),
            packet_digest: Hash32([0x66; 32]),
            signature: sig_bytes.clone(),
        },
    };
    assert_eq!(P2pMessage::decode(&relay_msg.encode()), Some(relay_msg));

    // 5. SubmitBulletproofFastPay, VaultDeposit, KeyRotation (+ V2 SHAKE256 FORS), and SignedColdTransfer.
    let fast_pay = NodeRpcRequest::SubmitBulletproofFastPay {
        tx: Transaction::new(
            Hash32([0x77; 32]),
            TransactionKind::FastTransfer {
                from: addr,
                to_stealth: Address::from_bytes([0x88; 32]),
                stealth_view_tag: 5,
                amount: Amount::from_bits(1_000),
                fee: Amount::from_bits(10),
                nonce: 1,
                commitment: Hash32([0x99; 32]),
                innocence_nullifier: None,
            },
            sig_bytes.clone(),
        ),
        value_commitment: [0xaa; 32],
        bulletproof_672: Vec::new(),
    };
    assert_eq!(NodeRpcRequest::decode(&fast_pay.encode()), Some(fast_pay));

    let vault_dep = NodeRpcRequest::VaultDeposit(VaultDepositWire {
        tx_id: Hash32([0x12; 32]),
        owner: addr,
        owner_pubkey: pk,
        amount: Amount::from_bits(5_000),
        timelock_ms: 86_400_000,
        fee: Amount::from_bits(10),
        salt: [0x34; 16],
        sig: sig_bytes.clone(),
    });
    assert_eq!(NodeRpcRequest::decode(&vault_dep.encode()), Some(vault_dep));

    let rot_v2_fors = NodeRpcRequest::RotateAccountKey(KeyRotationWire {
        account: addr,
        generation: 2,
        previous_pubkey: pk,
        new_pubkey: pk,
        effective_epoch: EpochId(500),
        outgoing_sig: None,
        escape: Some((
            Hash32([0xbc; 32]),
            vec![0x02; FORS_VERSIONED_SIGNATURE_BYTES],
        )),
        new_key_pop_sig: sig_bytes,
    });
    assert_eq!(
        NodeRpcRequest::decode(&rot_v2_fors.encode()),
        Some(rot_v2_fors)
    );

    let replace_v2_fors = NodeRpcRequest::ReplaceEscapeKey(EscapeKeyReplacementWire {
        tx_id: Hash32([0xcd; 32]),
        account: addr,
        old_escape_root: Hash32([0xde; 32]),
        new_escape_root: Hash32([0xef; 32]),
        fee: Amount::from_bits(10),
        escape_sig_slot: 1,
        escape_sig: vec![0x02; FORS_VERSIONED_SIGNATURE_BYTES],
    });
    assert_eq!(
        NodeRpcRequest::decode(&replace_v2_fors.encode()),
        Some(replace_v2_fors)
    );

    let cold = SignedColdTransfer::new(Hash32([0xfe; 32]), sig_enum).unwrap();
    let uri = cold.to_uri();
    assert_eq!(SignedColdTransfer::from_uri(&uri), Ok(cold));
}

#[test]
fn new_1b_user_rpc_and_p2p_tags_roundtrip_with_zero_tag_collisions() {
    let sock: SocketAddr = "203.0.113.25:9000".parse().unwrap();
    let addr = Address::from_bytes([0x11; 32]);

    // All 9 new RPC requests (tags 228, 247..=254).
    let new_reqs: Vec<(u8, NodeRpcRequest)> = vec![
        (
            247,
            NodeRpcRequest::GetPoolWitnesses {
                positions: vec![0, ABOVE_U32_MAX, ABOVE_U32_MAX + 99],
                era: Some(3),
            },
        ),
        (
            248,
            NodeRpcRequest::GetStealthHeadersSince {
                since_seq: ABOVE_U32_MAX,
                limit: 4_096,
                birthday_epoch: Some(1_000_000),
            },
        ),
        (
            249,
            NodeRpcRequest::GetStealthAnnouncementsBySeq {
                seqs: vec![1, ABOVE_U32_MAX],
            },
        ),
        (
            250,
            NodeRpcRequest::GetFinalizedLegacyByOwner {
                owner: addr,
                cursor: ABOVE_U32_MAX,
                limit: 16,
            },
        ),
        (
            251,
            NodeRpcRequest::SubmitOmrHint {
                hint_id: Hash32([0x22; 32]),
                clue_key_bytes: vec![0xaa; 512],
                from_epoch: 500_000,
                max_matches: 64,
                fee: Amount::from_bits(1_000),
            },
        ),
        (
            252,
            NodeRpcRequest::FetchOmrDigest {
                hint_id: Hash32([0x22; 32]),
                from_epoch: 500_000,
                to_epoch: 501_000,
            },
        ),
        (
            253,
            NodeRpcRequest::GetRecursiveCheckpoint {
                from_epoch: 0,
                to_epoch: Some(525_600_000),
            },
        ),
        (
            254,
            NodeRpcRequest::SubmitEraMigrationRevival {
                tx_id: Hash32([0x33; 32]),
                source_era: 1,
                note_position: ABOVE_U32_MAX,
                nullifier: Hash32([0x44; 32]),
                archive_root: Hash32([0x55; 32]),
                revival_proof_bytes: vec![0xbb; 1_024],
                new_encrypted_note: vec![0xcc; 256],
                fee: Amount::from_bits(500),
            },
        ),
        (
            228,
            NodeRpcRequest::SubmitEmergencyPoolExit {
                tx_id: Hash32([0x66; 32]),
                proof_suite_id: 0x03,
                era: 2,
                note_position: ABOVE_U32_MAX,
                nullifier: Hash32([0x77; 32]),
                recipient: addr,
                amount: Amount::from_bits(1_000_000),
                fee: Amount::from_bits(500),
                exit_proof_bytes: vec![0xdd; 2_048],
            },
        ),
    ];

    let mut req_tags = BTreeSet::new();
    for (tag, req) in new_reqs {
        assert_ne!(tag, 0);
        assert_ne!(tag, 255);
        assert!(!RETIRED_REQUEST_TAGS.contains(&tag));
        assert!(req_tags.insert(tag), "duplicate request tag {tag}");
        let enc = req.encode();
        assert_eq!(enc[0], tag);
        assert_eq!(enc.len(), req.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&enc), Some(req));
    }

    // Empty and >64 GetPoolWitnesses rejected cleanly on wire decode.
    assert!(NodeRpcRequest::decode(&[247u8, 0u8, 0u8]).is_none());
    let too_many_pos = vec![1u64; MAX_POOL_WITNESS_POSITIONS + 1];
    let mut bad_wit = vec![247u8, too_many_pos.len() as u8];
    for p in too_many_pos {
        bad_wit.extend_from_slice(&p.to_le_bytes());
    }
    bad_wit.push(0);
    assert!(NodeRpcRequest::decode(&bad_wit).is_none());

    // All 7 new RPC responses (tags 150..=156).
    assert_eq!(CompactStealthHeaderWire::ENCODED_LEN, 16);
    assert_eq!(COMPACT_STEALTH_HEADER_BYTES, 16);
    let header = CompactStealthHeaderWire {
        seq: ABOVE_U32_MAX,
        view_tag: 0x42,
        pq_view_tag: 0x99,
        epoch_hint: 1_234_567,
        short_digest: [0xde, 0xad],
    };
    let stealth_item = (
        addr,
        Amount::from_bits(1_000),
        [0x12; 32],
        0x42u8,
        vec![0x34; 16],
        vec![0x56; STEALTH_KEM_CT_BYTES],
        [0x78; 16],
        vec![0x9a; 32],
    );
    let new_resps: Vec<(u8, NodeRpcResponse)> = vec![
        (
            150,
            NodeRpcResponse::PoolWitnesses {
                era: 3,
                root: [0xab; 32],
                total_notes: ABOVE_U32_MAX + 100,
                witnesses: vec![(
                    ABOVE_U32_MAX,
                    Hash32([0x11; 32]),
                    vec![Hash32([0x22; 32]); 32],
                )],
            },
        ),
        (
            151,
            NodeRpcResponse::StealthHeadersSince {
                headers: vec![header],
                next_seq: ABOVE_U32_MAX + 1,
                total_seq: ABOVE_U32_MAX + 50,
                has_more: true,
            },
        ),
        (
            152,
            NodeRpcResponse::StealthAnnouncementsBySeq {
                records: vec![(ABOVE_U32_MAX, stealth_item)],
            },
        ),
        (
            153,
            NodeRpcResponse::FinalizedLegacyByOwner {
                owner: addr,
                total_matching: ABOVE_U32_MAX,
                next_cursor: 16,
                has_more: true,
                entries: Vec::new(),
            },
        ),
        (
            154,
            NodeRpcResponse::OmrHintAck {
                accepted: true,
                hint_id: Hash32([0x22; 32]),
                ready_at_epoch: 500_010,
                message: "queued".to_owned(),
            },
        ),
        (
            155,
            NodeRpcResponse::OmrDigestResponse {
                found: true,
                hint_id: Hash32([0x22; 32]),
                covered_from_epoch: 500_000,
                covered_to_epoch: 501_000,
                digest_bytes: {
                    let mut raw = Vec::from(*b"XOMR");
                    raw.extend_from_slice(&[0xee; 508]);
                    raw
                },
            },
        ),
        (
            156,
            NodeRpcResponse::RecursiveCheckpoint {
                found: true,
                proof_suite_id: 0x04,
                from_epoch: 0,
                to_epoch: 525_600_000,
                state_root: Hash32([0xaa; 32]),
                committee_root: Hash32([0xbb; 32]),
                checkpoint_bytes: vec![0xff; 4_096],
            },
        ),
    ];

    let mut resp_tags = BTreeSet::new();
    for (tag, resp) in new_resps {
        assert_ne!(tag, 0);
        assert_ne!(tag, 255);
        assert!(!RETIRED_RESPONSE_TAGS.contains(&tag));
        assert!(resp_tags.insert(tag), "duplicate response tag {tag}");
        let enc = resp.encode();
        assert_eq!(enc[0], tag);
        assert_eq!(enc.len(), resp.encoded_size_hint());
        // Verify exact 16-byte header overhead for StealthHeadersSince:
        // tag(1) + count(2) + 1*16 + next_seq(8) + total_seq(8) + has_more(1) = 36 bytes!
        if tag == 151 {
            assert_eq!(enc.len(), 1 + 2 + 16 + 8 + 8 + 1);
        }
        assert_eq!(NodeRpcResponse::decode(&enc), Some(resp));
    }

    // All 8 new P2P messages (tags 82..=89).
    let mut kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x4b; 32]);
    let mut ep = PeerEndpointRecord {
        address: kp.address(),
        epoch: EpochId(100),
        seq: 1,
        nat_kind: 2,
        direct_addrs: vec![sock],
        relay_peers: vec![addr],
        public_key: kp.public_key(),
        signature: Vec::new(),
    };
    assert!(ep.sign(&mut kp));

    let mut bf = SwarmBitfieldWire::new(42, "linux-x86_64".to_owned(), 10).unwrap();
    assert!(bf.set_chunk(0));
    assert!(bf.set_chunk(9));
    assert!(!bf.set_chunk(10));
    assert_eq!(bf.have_count(), 2);
    assert!(bf.has_chunk(9));
    assert_eq!(bf.bitfield.len(), 2);

    let pd = PeerDescriptor::new(addr, [0x33; 32], sock);
    let new_p2p: Vec<(u8, P2pMessage)> = vec![
        (
            82,
            P2pMessage::KademliaFindNode {
                query_id: 1,
                target: addr,
                max_results: 20,
            },
        ),
        (
            83,
            P2pMessage::KademliaFindNodeReply {
                query_id: 1,
                target: addr,
                closest_peers: vec![pd.clone()],
            },
        ),
        (84, P2pMessage::PublishPeerEndpoint { record: ep.clone() }),
        (
            85,
            P2pMessage::LookupPeerEndpoint {
                query_id: 2,
                target: addr,
            },
        ),
        (
            86,
            P2pMessage::PeerEndpointRecordReply {
                query_id: 2,
                target: addr,
                record: Some(ep),
                closer_peers: vec![pd],
            },
        ),
        (
            87,
            P2pMessage::HolePunchRelay {
                session_nonce: 999,
                initiator: addr,
                target: Address::from_bytes([0x22; 32]),
                initiator_addr: sock,
                is_circuit_data: true,
                payload: vec![0x5a; 128],
            },
        ),
        (
            88,
            P2pMessage::SwarmBitfield {
                bitfield: bf.clone(),
            },
        ),
        (
            89,
            P2pMessage::ReleaseChunkNotHeld {
                build_number: 42,
                target: "linux-x86_64".to_owned(),
                chunk_index: 9,
            },
        ),
    ];

    let mut p2p_tags = BTreeSet::new();
    for (tag, msg) in new_p2p {
        assert_ne!(tag, 0);
        assert_ne!(tag, 255);
        assert!(!RETIRED_P2P_TAGS.contains(&tag));
        assert!(p2p_tags.insert(tag), "duplicate p2p tag {tag}");
        let enc = msg.encode();
        assert_eq!(enc[0], tag);
        assert_eq!(enc.len(), msg.encoded_size_hint());
        assert_eq!(P2pMessage::decode(&enc), Some(msg));
    }

    // SwarmBitfield rejects non-zero trailing padding bits and > MAX_SWARM_BITFIELD_CHUNKS!
    let mut bad_bf = bf;
    bad_bf.bitfield[1] |= 0x80; // bit 15 >= total_chunks (10)
    assert!(!bad_bf.is_canonical());
    assert!(P2pMessage::decode(&P2pMessage::SwarmBitfield { bitfield: bad_bf }.encode()).is_none());
    assert!(
        SwarmBitfieldWire::new(1, "linux-x86_64".to_owned(), MAX_SWARM_BITFIELD_CHUNKS + 1)
            .is_none()
    );
}
