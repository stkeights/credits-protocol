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

//! Quantum-safe pool messages round-trip, respect their bounds, and fit through gossip.

use xcr_primitives::Amount;
use xcr_wire_protocol::p2p::{MAX_GOSSIPED_CONTRACT_RPC_BYTES, P2pMessage};
use xcr_wire_protocol::rpc::{
    MAX_PQ_NULLIFIER_QUERY, MAX_PQ_POOL_TX_BYTES, NodeRpcRequest, NodeRpcResponse,
    PQ_POOL_NOTES_PER_PAGE, PQ_POOL_PAGE_BYTES,
};

#[test]
fn pool_rpcs_round_trip_within_bounds() {
    let tx = NodeRpcRequest::PqPoolTransact {
        tx_bytes: vec![7; 60_000],
    };
    for req in [
        tx.clone(),
        NodeRpcRequest::GetPqPoolNotes { start_index: 42 },
        NodeRpcRequest::GetPqPoolNotes {
            start_index: u64::from(u32::MAX) + 1_000_000,
        },
        NodeRpcRequest::CheckPqNullifiers {
            nullifiers: vec![[3; 32]; MAX_PQ_NULLIFIER_QUERY],
        },
    ] {
        assert_eq!(NodeRpcRequest::decode(&req.encode()), Some(req));
    }
    let mut empty = vec![67u8];
    empty.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(NodeRpcRequest::decode(&empty), None);
    let mut too_big = vec![67u8];
    too_big.extend_from_slice(&((MAX_PQ_POOL_TX_BYTES + 1) as u32).to_le_bytes());
    too_big.extend(std::iter::repeat_n(0u8, MAX_PQ_POOL_TX_BYTES + 1));
    assert_eq!(NodeRpcRequest::decode(&too_big), None);
    let mut too_many = vec![69u8, (MAX_PQ_NULLIFIER_QUERY + 1) as u8];
    too_many.extend(std::iter::repeat_n(0u8, 32 * (MAX_PQ_NULLIFIER_QUERY + 1)));
    assert_eq!(NodeRpcRequest::decode(&too_many), None);

    let page = NodeRpcResponse::PqPoolNotes {
        total_notes: u64::from(u32::MAX) + 50_000,
        start_index: u64::from(u32::MAX) + 24,
        pool_balance: Amount::from_credits(5).unwrap(),
        root: [9; 32],
        // As full as the node fills a page: 64 notes, or 96 KiB of them.
        notes: vec![vec![1; 1700]; PQ_POOL_NOTES_PER_PAGE.min(PQ_POOL_PAGE_BYTES / 1700)],
    };
    let bytes = page.encode();
    // A full page fits one 128 KiB transport packet, with room for the frame and cipher.
    assert!(bytes.len() < 100 * 1024, "{}", bytes.len());
    assert_eq!(NodeRpcResponse::decode(&bytes), Some(page));
    let status = NodeRpcResponse::PqNullifierStatus {
        spent: vec![true, false, true],
    };
    assert_eq!(NodeRpcResponse::decode(&status.encode()), Some(status));

    // A pool transaction (and any hybrid-signed contract RPC) now survives gossip; the old
    // 800-byte cap dropped them all.
    let gossip = P2pMessage::ContractOp {
        encoded_rpc: tx.encode(),
    };
    assert_eq!(P2pMessage::decode(&gossip.encode()), Some(gossip));
    let mut huge = vec![45u8];
    huge.extend_from_slice(&((MAX_GOSSIPED_CONTRACT_RPC_BYTES + 1) as u32).to_le_bytes());
    huge.extend(std::iter::repeat_n(
        0u8,
        MAX_GOSSIPED_CONTRACT_RPC_BYTES + 1,
    ));
    assert_eq!(P2pMessage::decode(&huge), None);
}

#[test]
fn contract_sync_items_round_trip() {
    use xcr_primitives::Hash32;
    use xcr_wire_protocol::p2p::SyncItem;
    let items = vec![
        SyncItem::ContractRecord(vec![5; 28_000]),
        SyncItem::ContractRecord(vec![6; 33]),
        SyncItem::FinalizedTx(Hash32::from_bytes([7; 32])),
    ];
    let msg = P2pMessage::SyncChunkResponse {
        snapshot_id: 1,
        page: 0,
        total_pages: 1,
        items: items.clone(),
    };
    assert_eq!(P2pMessage::decode(&msg.encode()), Some(msg));
    for item in items {
        let mut out = Vec::new();
        item.encode_into(&mut out);
        assert_eq!(out.len(), item.encoded_len());
    }
    // An oversized or empty record is refused.
    let mut empty = vec![13u8];
    empty.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(SyncItem::decode_from(&empty, &mut 0), None);
    let mut out = vec![13u8];
    let over = xcr_wire_protocol::p2p::MAX_SYNC_CONTRACT_RECORD_BYTES + 1;
    out.extend_from_slice(&(over as u32).to_le_bytes());
    out.extend(std::iter::repeat_n(0u8, over));
    let mut pos = 0;
    assert_eq!(SyncItem::decode_from(&out, &mut pos), None);
}
