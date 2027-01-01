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

//! Decisions the pinned RPC and peer vectors do not recheck: a frame, one empty message of
//! each family, and the refusals around tags, truncation and length prefixes.
//!
//! It does not hash the message tables. Those bytes are already pinned.

use core::net::SocketAddr;

use xcr_primitives::{Address, Hash32};

use crate::frame::{ChannelTag, MAX_WIRE_VERSION, MIN_WIRE_VERSION, WireFrame};
use crate::p2p::{
    HANDSHAKE_V4_TAG_INIT, HANDSHAKE_V4_TAG_INITIATOR_AUTH, HANDSHAKE_V4_TAG_RESP,
    HANDSHAKE_V4_TAG_RESPONDER_AUTH, HandshakePacketV4, MAX_REQUESTED_CONTRACT_OPS,
    NegotiatedHandshakePacket, P2pHandshakePacket, P2pMessage, RETIRED_P2P_TAGS,
};
use crate::peer::{PeerDescriptor, decode_socket_addr, encode_socket_addr};
use crate::rpc::{NodeRpcRequest, NodeRpcResponse, RETIRED_REQUEST_TAGS, RETIRED_RESPONSE_TAGS};

/// The wire format's pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    frame_decisions()?;
    rpc_decisions()?;
    p2p_decisions()?;
    handshake_decisions()?;
    socket_decisions()?;
    let again = crate::rpc::contract_op_id(b"release-probe");
    let again2 = crate::rpc::contract_op_id(b"release-probe");
    let other = crate::rpc::contract_op_id(b"other");
    if again != again2 || again == other {
        return fail("contract op id was not stable, or ignored its bytes");
    }
    Ok(vec![
        "component xcr-wire-protocol frame_round_trip bad_magic_refused short_refused \
         bad_version_refused unknown_channel_refused bad_checksum_refused \
         length_overclaim_refused rpc_round_trip rpc_unknown_tag_refused \
         rpc_truncated_refused rpc_length_overclaim_refused rpc_bound_refused \
         p2p_round_trip p2p_unknown_tag_refused p2p_truncated_refused \
         p2p_length_overclaim_refused p2p_rule_refused hello_trailing_kept \
         handshake_exact retired_refused socket_family_refused"
            .to_owned(),
    ])
}

fn fail<T>(decision: &str) -> Result<T, String> {
    Err(format!("xcr-wire-protocol {decision}"))
}

fn check(decision: &str, holds: bool) -> Result<(), String> {
    if holds { Ok(()) } else { fail(decision) }
}

/// Puts a matching checksum on a frame whose length field still describes this buffer.
fn resign(bytes: &mut [u8]) {
    let body = bytes.len() - 8;
    let tag = xcr_crypto::sha256(&bytes[..body]);
    bytes[body..].copy_from_slice(&tag[..8]);
}

fn frame_decisions() -> Result<(), String> {
    check("channel 0 was accepted", ChannelTag::from_u8(0).is_none())?;
    check(
        "channel 1 was refused",
        ChannelTag::from_u8(1) == Some(ChannelTag::ShareDagGossip),
    )?;
    check(
        "channel 9 was refused",
        ChannelTag::from_u8(9) == Some(ChannelTag::P2pEncryptedMesh),
    )?;
    check("channel 10 was accepted", ChannelTag::from_u8(10).is_none())?;

    let empty = WireFrame {
        channel: ChannelTag::ClientRpcRequest,
        payload: Vec::new(),
    };
    let small = WireFrame {
        channel: ChannelTag::ClientRpcRequest,
        payload: b"ping".to_vec(),
    };
    let empty_bytes = empty.encode();
    let bytes = small.encode();
    check(
        "an empty frame did not round-trip",
        WireFrame::decode(&empty_bytes) == Some(empty),
    )?;
    check(
        "a small frame did not round-trip",
        WireFrame::decode(&bytes) == Some(small.clone()),
    )?;
    check(
        "the frame length prefix is not the payload length",
        bytes.len() >= 18
            && u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]])
                == small.payload.len() as u32,
    )?;

    let mut magic = bytes.clone();
    magic[0] ^= 0xff;
    resign(&mut magic);
    check(
        "accepted a frame whose magic byte was flipped",
        WireFrame::decode(&magic).is_none(),
    )?;

    let mut version = bytes.clone();
    version[4] = MAX_WIRE_VERSION.wrapping_add(1);
    resign(&mut version);
    check(
        "accepted a frame of the next version",
        WireFrame::decode(&version).is_none(),
    )?;
    version[4] = MIN_WIRE_VERSION.wrapping_sub(1);
    resign(&mut version);
    check(
        "accepted a frame of version 0",
        WireFrame::decode(&version).is_none(),
    )?;
    version[4] = MIN_WIRE_VERSION;
    resign(&mut version);
    check(
        "refused a frame of MIN_WIRE_VERSION",
        WireFrame::decode(&version) == Some(small.clone()),
    )?;

    let mut channel = bytes.clone();
    channel[5] = 0;
    resign(&mut channel);
    check(
        "accepted a frame on channel 0",
        WireFrame::decode(&channel).is_none(),
    )?;
    channel[5] = 10;
    resign(&mut channel);
    check(
        "accepted a frame on channel 10",
        WireFrame::decode(&channel).is_none(),
    )?;

    let mut checksum = bytes.clone();
    let last = checksum.len() - 1;
    checksum[last] ^= 0xff;
    check(
        "accepted a frame whose checksum byte was flipped",
        WireFrame::decode(&checksum).is_none(),
    )?;

    check(
        "accepted a frame with its last byte dropped",
        WireFrame::decode(&bytes[..bytes.len() - 1]).is_none(),
    )?;
    check(
        "accepted a 17-byte frame",
        WireFrame::decode(&bytes[..17]).is_none(),
    )?;
    check("accepted an empty buffer", WireFrame::decode(&[]).is_none())?;

    let mut over = bytes.clone();
    let claimed = (small.payload.len() as u32).saturating_add(1);
    over[6..10].copy_from_slice(&claimed.to_le_bytes());
    check(
        "accepted a frame whose length claims one more byte than remains",
        WireFrame::decode(&over).is_none(),
    )?;
    let mut under = bytes.clone();
    under[6..10].copy_from_slice(&0u32.to_le_bytes());
    check(
        "accepted a frame whose length claims none of the payload that follows",
        WireFrame::decode(&under).is_none(),
    )?;
    let mut huge = bytes.clone();
    huge[6..10].copy_from_slice(&u32::MAX.to_le_bytes());
    check(
        "accepted a frame whose length is u32::MAX",
        WireFrame::decode(&huge).is_none(),
    )?;

    let mut trailed = bytes.clone();
    trailed.push(0);
    check(
        "accepted a frame with a trailing byte",
        WireFrame::decode(&trailed).is_none(),
    )?;
    Ok(())
}

fn rpc_decisions() -> Result<(), String> {
    let status = NodeRpcRequest::GetStatus;
    let status_bytes = status.encode();
    check(
        "GetStatus did not round-trip",
        NodeRpcRequest::decode(&status_bytes) == Some(status),
    )?;
    check(
        "accepted an empty request",
        NodeRpcRequest::decode(&[]).is_none(),
    )?;
    let mut trailed = status_bytes.clone();
    trailed.push(0);
    check(
        "accepted GetStatus with a trailing byte",
        NodeRpcRequest::decode(&trailed).is_none(),
    )?;

    let shutdown = NodeRpcResponse::AckShutdown;
    let shutdown_bytes = shutdown.encode();
    check(
        "AckShutdown did not round-trip",
        NodeRpcResponse::decode(&shutdown_bytes) == Some(shutdown),
    )?;
    let mut trailed = shutdown_bytes;
    trailed.push(0);
    check(
        "accepted AckShutdown with a trailing byte",
        NodeRpcResponse::decode(&trailed).is_none(),
    )?;

    for tag in RETIRED_REQUEST_TAGS {
        check(
            "accepted a retired request tag",
            NodeRpcRequest::decode(&[tag]).is_none()
                && NodeRpcRequest::decode(&[tag, 0, 0, 0, 0]).is_none(),
        )?;
    }
    check(
        "accepted request tag 0",
        NodeRpcRequest::decode(&[0]).is_none(),
    )?;
    check(
        "accepted request tag 255",
        NodeRpcRequest::decode(&[255, 0]).is_none(),
    )?;
    for tag in RETIRED_RESPONSE_TAGS {
        check(
            "accepted a retired response tag",
            NodeRpcResponse::decode(&[tag]).is_none(),
        )?;
    }

    let account = NodeRpcRequest::GetAccount {
        address: Address::from_bytes([0x22; 32]),
    };
    let account_bytes = account.encode();
    check(
        "GetPocket did not round-trip",
        NodeRpcRequest::decode(&account_bytes) == Some(account),
    )?;
    check(
        "accepted a pocket request with its last byte dropped",
        NodeRpcRequest::decode(&account_bytes[..account_bytes.len() - 1]).is_none(),
    )?;

    let query = NodeRpcRequest::InspectQuery {
        query: "ab".to_owned(),
    };
    let query_bytes = query.encode();
    check(
        "InspectQuery did not round-trip",
        NodeRpcRequest::decode(&query_bytes) == Some(query),
    )?;
    check(
        "an inspect query length is not a u32 after the tag",
        query_bytes.len() >= 5
            && u32::from_le_bytes([
                query_bytes[1],
                query_bytes[2],
                query_bytes[3],
                query_bytes[4],
            ]) == 2,
    )?;
    let mut over = query_bytes.clone();
    over[1..5].copy_from_slice(&3u32.to_le_bytes());
    check(
        "accepted a query whose length claims more bytes than remain",
        NodeRpcRequest::decode(&over).is_none(),
    )?;
    let empty_query = NodeRpcRequest::InspectQuery {
        query: String::new(),
    };
    check(
        "refused an empty query",
        NodeRpcRequest::decode(&empty_query.encode()) == Some(empty_query),
    )?;
    let at_text = NodeRpcRequest::InspectQuery {
        query: "a".repeat(160),
    };
    check(
        "refused a query of 160 bytes",
        NodeRpcRequest::decode(&at_text.encode()) == Some(at_text),
    )?;
    let mut past_text = vec![14u8];
    past_text.extend_from_slice(&161u32.to_le_bytes());
    past_text.extend(core::iter::repeat_n(b'a', 161));
    check(
        "accepted a query of 161 bytes",
        NodeRpcRequest::decode(&past_text).is_none(),
    )?;
    let mut bad_utf8 = NodeRpcRequest::InspectQuery {
        query: "a".to_owned(),
    }
    .encode();
    *bad_utf8
        .last_mut()
        .ok_or_else(|| "InspectQuery encoding was empty".to_owned())? = 0xff;
    check(
        "accepted a query that is not utf-8",
        NodeRpcRequest::decode(&bad_utf8).is_none(),
    )?;

    let one = NodeRpcRequest::PostSwapOffer {
        offer_bytes: vec![7],
    };
    let one_bytes = one.encode();
    check(
        "a one-byte offer did not round-trip",
        NodeRpcRequest::decode(&one_bytes) == Some(one),
    )?;
    check(
        "accepted an offer whose length prefix was left after its byte was dropped",
        NodeRpcRequest::decode(&one_bytes[..one_bytes.len() - 1]).is_none(),
    )?;
    let mut empty_offer = vec![23u8];
    empty_offer.extend_from_slice(&0u32.to_le_bytes());
    check(
        "accepted an empty offer",
        NodeRpcRequest::decode(&empty_offer).is_none(),
    )?;
    let max_offer_len = xcr_contracts::atomic_swap_offers::AtomicSwapOffer::MAX_RAW_LEN;
    let at_offer = NodeRpcRequest::PostSwapOffer {
        offer_bytes: vec![1; max_offer_len],
    };
    check(
        "refused an offer at AtomicSwapOffer::MAX_RAW_LEN",
        NodeRpcRequest::decode(&at_offer.encode()) == Some(at_offer),
    )?;
    let mut past_offer = vec![23u8];
    past_offer.extend_from_slice(&((max_offer_len + 1) as u32).to_le_bytes());
    past_offer.extend(core::iter::repeat_n(1u8, max_offer_len + 1));
    check(
        "accepted an offer past AtomicSwapOffer::MAX_RAW_LEN",
        NodeRpcRequest::decode(&past_offer).is_none(),
    )?;

    let error = NodeRpcResponse::Error(String::new());
    let error_bytes = error.encode();
    check(
        "an empty error did not round-trip",
        NodeRpcResponse::decode(&error_bytes) == Some(error),
    )?;
    check(
        "an error length is not a u32 after the tag",
        error_bytes.len() >= 5
            && u32::from_le_bytes([
                error_bytes[1],
                error_bytes[2],
                error_bytes[3],
                error_bytes[4],
            ]) == 0,
    )?;
    let mut over = error_bytes;
    over[1..5].copy_from_slice(&1u32.to_le_bytes());
    check(
        "accepted an error whose length claims a byte that is not there",
        NodeRpcResponse::decode(&over).is_none(),
    )?;

    let wrapped = NodeRpcRequest::WithAdminToken {
        token: [0x11; 32],
        inner: Box::new(NodeRpcRequest::GetStatus),
    };
    check(
        "an admin token around GetStatus did not round-trip",
        NodeRpcRequest::decode(&wrapped.encode()) == Some(wrapped),
    )?;
    let nested = NodeRpcRequest::WithAdminToken {
        token: [0x11; 32],
        inner: Box::new(NodeRpcRequest::WithAdminToken {
            token: [0x22; 32],
            inner: Box::new(NodeRpcRequest::GetStatus),
        }),
    };
    check(
        "accepted an admin token wrapped in an admin token",
        NodeRpcRequest::decode(&nested.encode()).is_none(),
    )?;
    let cookie = NodeRpcRequest::WithCookie {
        cookie: [0x33; 8],
        inner: Box::new(NodeRpcRequest::GetStatus),
    };
    check(
        "a cookie around GetStatus did not round-trip",
        NodeRpcRequest::decode(&cookie.encode()) == Some(cookie),
    )?;
    let nested_cookie = NodeRpcRequest::WithCookie {
        cookie: [0x33; 8],
        inner: Box::new(NodeRpcRequest::WithCookie {
            cookie: [0x44; 8],
            inner: Box::new(NodeRpcRequest::GetStatus),
        }),
    };
    check(
        "accepted a cookie wrapped in a cookie",
        NodeRpcRequest::decode(&nested_cookie.encode()).is_none(),
    )?;
    let admin_cookie = NodeRpcRequest::WithAdminToken {
        token: [0x11; 32],
        inner: Box::new(NodeRpcRequest::WithCookie {
            cookie: [0x33; 8],
            inner: Box::new(NodeRpcRequest::GetStatus),
        }),
    };
    check(
        "accepted a cookie wrapped in an admin token",
        NodeRpcRequest::decode(&admin_cookie.encode()).is_none(),
    )?;
    Ok(())
}

fn ids(n: usize) -> Vec<Hash32> {
    (0..n)
        .map(|i| {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
            Hash32::from_bytes(bytes)
        })
        .collect()
}

fn p2p_decisions() -> Result<(), String> {
    let proof = P2pMessage::RequestGenesisProof;
    let proof_bytes = proof.encode();
    check(
        "RequestGenesisProof did not round-trip",
        P2pMessage::decode(&proof_bytes) == Some(proof),
    )?;
    check(
        "accepted an empty peer message",
        P2pMessage::decode(&[]).is_none(),
    )?;
    let mut trailed = proof_bytes;
    trailed.push(0);
    check(
        "accepted RequestGenesisProof with a trailing byte",
        P2pMessage::decode(&trailed).is_none(),
    )?;

    for tag in [0u8, 255].into_iter().chain(RETIRED_P2P_TAGS) {
        let mut body = vec![tag];
        body.extend_from_slice(&[0u8; 64]);
        check(
            "accepted an unknown or retired peer tag",
            P2pMessage::decode(&[tag]).is_none() && P2pMessage::decode(&body).is_none(),
        )?;
    }

    let ping = P2pMessage::DiscoverPing {
        target: Address::from_bytes([0x11; 32]),
    };
    let ping_bytes = ping.encode();
    check(
        "DiscoverPing did not round-trip",
        P2pMessage::decode(&ping_bytes) == Some(ping),
    )?;
    check(
        "accepted a ping with its last byte dropped",
        P2pMessage::decode(&ping_bytes[..ping_bytes.len() - 1]).is_none(),
    )?;

    let ack = P2pMessage::GossipAck { id: 0 };
    let ack_max = P2pMessage::GossipAck { id: u64::MAX };
    check(
        "GossipAck 0 did not round-trip",
        P2pMessage::decode(&ack.encode()) == Some(ack),
    )?;
    let max_bytes = ack_max.encode();
    check(
        "GossipAck of the largest id did not round-trip",
        P2pMessage::decode(&max_bytes) == Some(ack_max),
    )?;
    check(
        "accepted an ack with its last byte dropped",
        P2pMessage::decode(&max_bytes[..max_bytes.len() - 1]).is_none(),
    )?;

    let none = P2pMessage::CommitSummary {
        recent_tx_ids: Vec::new(),
    };
    let one = P2pMessage::CommitSummary {
        recent_tx_ids: ids(1),
    };
    let at = P2pMessage::CommitSummary {
        recent_tx_ids: ids(64),
    };
    let mut past = vec![13u8];
    past.extend_from_slice(&65u32.to_le_bytes());
    for id in ids(65) {
        past.extend_from_slice(id.as_bytes());
    }
    check(
        "an empty commit summary did not round-trip",
        P2pMessage::decode(&none.encode()) == Some(none),
    )?;
    let one_bytes = one.encode();
    check(
        "a one-id commit summary did not round-trip",
        P2pMessage::decode(&one_bytes) == Some(one),
    )?;
    check(
        "accepted a commit summary whose one id was cut short",
        P2pMessage::decode(&one_bytes[..one_bytes.len() - 1]).is_none(),
    )?;
    check(
        "refused a commit summary of 64 ids",
        P2pMessage::decode(&at.encode()) == Some(at),
    )?;
    check(
        "accepted a commit summary of 65 ids",
        P2pMessage::decode(&past).is_none(),
    )?;

    let ops_one = P2pMessage::RequestContractOps { ids: ids(1) };
    let ops_at = P2pMessage::RequestContractOps {
        ids: ids(MAX_REQUESTED_CONTRACT_OPS),
    };
    let mut ops_past = vec![46u8];
    ops_past.extend_from_slice(&((MAX_REQUESTED_CONTRACT_OPS + 1) as u32).to_le_bytes());
    for id in ids(MAX_REQUESTED_CONTRACT_OPS + 1) {
        ops_past.extend_from_slice(id.as_bytes());
    }
    let mut ops_none = vec![46u8];
    ops_none.extend_from_slice(&0u32.to_le_bytes());
    let mut dup = ids(1);
    dup.push(dup[0]);
    let ops_dup = P2pMessage::RequestContractOps { ids: dup.clone() };
    let mut ops_dup_wire = vec![46u8];
    ops_dup_wire.extend_from_slice(&2u32.to_le_bytes());
    ops_dup_wire.extend_from_slice(dup[0].as_bytes());
    ops_dup_wire.extend_from_slice(dup[1].as_bytes());
    check(
        "one contract-op id did not round-trip",
        P2pMessage::decode(&ops_one.encode()) == Some(ops_one),
    )?;
    check(
        "refused a request for the most contract-op ids",
        P2pMessage::decode(&ops_at.encode()) == Some(ops_at),
    )?;
    check(
        "accepted a request for one contract-op id past the maximum",
        P2pMessage::decode(&ops_past).is_none(),
    )?;
    check(
        "accepted a request for no contract-op ids",
        P2pMessage::decode(&ops_none).is_none(),
    )?;
    check(
        "accepted a request that names one contract-op id twice",
        ops_dup.try_encode().is_err() && P2pMessage::decode(&ops_dup_wire).is_none(),
    )?;

    let page = P2pMessage::SyncChunkResponse {
        snapshot_id: 0,
        page: 0,
        total_pages: 1,
        items: Vec::new(),
    };
    check(
        "sync page 0 of 1 did not round-trip",
        P2pMessage::decode(&page.encode()) == Some(page),
    )?;
    for (page, total) in [(0u64, 0u64), (1, 1)] {
        let refused = P2pMessage::SyncChunkResponse {
            snapshot_id: 0,
            page,
            total_pages: total,
            items: Vec::new(),
        };
        check(
            "accepted a sync page that is not before the page count",
            P2pMessage::decode(&refused.encode()).is_none(),
        )?;
    }

    let hello = P2pMessage::Hello {
        chain_id_hash: Hash32::ZERO,
        protocol_version: 1,
        max_known_version: 1,
        build_number: 0,
        feature_bits: 0,
    };
    let hello_bytes = hello.encode();
    check(
        "Hello did not round-trip",
        P2pMessage::decode(&hello_bytes) == Some(hello.clone()),
    )?;
    let mut extra = hello_bytes.clone();
    extra.push(0x5a);
    check(
        "Hello refused a trailing byte a later release may append",
        P2pMessage::decode(&extra) == Some(hello),
    )?;
    check(
        "accepted a Hello with its last byte dropped",
        P2pMessage::decode(&hello_bytes[..hello_bytes.len() - 1]).is_none(),
    )?;

    let genesis = P2pMessage::GenesisSeal {
        time_unix: 0,
        shares: Vec::new(),
    };
    let genesis_bytes = genesis.encode();
    check(
        "an empty genesis seal did not round-trip",
        P2pMessage::decode(&genesis_bytes) == Some(genesis),
    )?;
    check(
        "a genesis seal fee is not the 16 bytes after the time",
        genesis_bytes.len() == 1 + 8 + 16 + 4 && genesis_bytes[9..25].iter().all(|byte| *byte == 0),
    )?;
    let mut fee = genesis_bytes.clone();
    fee[9] = 1;
    check(
        "accepted a genesis seal that settles a fee",
        P2pMessage::decode(&fee).is_none(),
    )?;
    let mut shares = genesis_bytes;
    let count_at = shares.len() - 4;
    shares[count_at..].copy_from_slice(&1u32.to_le_bytes());
    check(
        "accepted a genesis seal whose share count claims a share that is not there",
        P2pMessage::decode(&shares).is_none(),
    )?;
    Ok(())
}

fn handshake_decisions() -> Result<(), String> {
    let probe = P2pHandshakePacket::HolePunchProbe {
        sender: Address::from_bytes([0x44; 32]),
    };
    let bytes = probe.encode();
    check(
        "a hole-punch probe did not round-trip",
        P2pHandshakePacket::decode(&bytes) == Some(probe),
    )?;
    check(
        "accepted an empty handshake",
        P2pHandshakePacket::decode(&[]).is_none(),
    )?;
    check(
        "accepted a hole-punch probe one byte short",
        P2pHandshakePacket::decode(&bytes[..bytes.len() - 1]).is_none(),
    )?;
    let mut extra = bytes;
    extra.push(0);
    check(
        "accepted a hole-punch probe with an extra byte",
        P2pHandshakePacket::decode(&extra).is_none(),
    )?;
    for tag in P2pHandshakePacket::RETIRED_TAGS {
        let mut body = vec![tag];
        body.extend_from_slice(&[0u8; 40]);
        check(
            "accepted a retired handshake tag",
            P2pHandshakePacket::decode(&body).is_none(),
        )?;
    }
    check(
        "accepted handshake tag 0",
        P2pHandshakePacket::decode(&[0]).is_none(),
    )?;
    check(
        "accepted a flight-1 body that is not longer than its cookie",
        P2pHandshakePacket::decode(&[8, 0, 0, 0, 0, 0, 0, 0, 0]).is_none(),
    )?;
    check(
        "accepted a one-byte flight-1 body past the cookie",
        P2pHandshakePacket::decode(&[8, 0, 0, 0, 0, 0, 0, 0, 0, 1]).is_none(),
    )?;

    // Handshake V4 (`tags 16..=19`) & `NegotiatedHandshakePacket` decisions (`DA-P5-TG3`).
    let alice = xcr_crypto::AgilePeerIdentity::from_seed_with_scheme(
        [0x41; 32],
        xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65,
    )
    .ok_or_else(|| "failed to derive V4 probe identity".to_owned())?;
    let bob = xcr_crypto::AgilePeerIdentity::from_seed_with_scheme(
        [0x42; 32],
        xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65,
    )
    .ok_or_else(|| "failed to derive V4 probe responder identity".to_owned())?;
    let net = xcr_crypto::handshake_network_id("xcr-release-probe", 1);
    let (mut init_st, init_v4) = xcr_crypto::InitiatorHandshakeV4::start_with_entropy(
        &alice,
        &net,
        xcr_crypto::KemSuiteId::X25519MlKem768,
        xcr_crypto::SUITE_MASK_V4_MLKEM768_HYBRID65,
        &[0x11; 32],
    )
    .ok_or_else(|| "failed to build V4 flight 1".to_owned())?;
    let (resp_st, resp_v4) =
        xcr_crypto::ResponderHandshakeV4::accept_with_entropy(&bob, &net, &init_v4, &[0x22; 32])
            .ok_or_else(|| "failed to build V4 flight 2".to_owned())?;
    let auth_i = init_st
        .answer(&alice, &resp_v4)
        .ok_or_else(|| "failed to build V4 flight 3".to_owned())?;
    let (_, auth_r, _) = resp_st
        .finish(&bob, &auth_i)
        .map_err(|_| "failed to build V4 flight 4".to_owned())?;

    let v4_cases = [
        (
            HANDSHAKE_V4_TAG_INIT,
            HandshakePacketV4::Init {
                cookie: [0x5c; 8],
                init: init_v4,
            },
        ),
        (HANDSHAKE_V4_TAG_RESP, HandshakePacketV4::Resp(resp_v4)),
        (
            HANDSHAKE_V4_TAG_INITIATOR_AUTH,
            HandshakePacketV4::InitiatorAuth(auth_i),
        ),
        (
            HANDSHAKE_V4_TAG_RESPONDER_AUTH,
            HandshakePacketV4::ResponderAuth(auth_r),
        ),
    ];
    for (tag, pkt) in v4_cases {
        let encoded = pkt
            .try_encode()
            .map_err(|_| "V4 handshake try_encode failed".to_owned())?;
        check(
            "V4 handshake tag mismatch or encode/try_encode diverged",
            encoded.first().copied() == Some(tag) && encoded == pkt.encode(),
        )?;
        check(
            "V4 handshake packet did not round-trip",
            HandshakePacketV4::decode(&encoded) == Some(pkt.clone())
                && NegotiatedHandshakePacket::decode(&encoded)
                    == Some(NegotiatedHandshakePacket::V4(pkt)),
        )?;
        check(
            "V3 decoder accepted a V4 handshake tag",
            P2pHandshakePacket::decode(&encoded).is_none(),
        )?;
        check(
            "V4 decoder accepted a truncated flight",
            HandshakePacketV4::decode(&encoded[..encoded.len() - 1]).is_none(),
        )?;
    }
    check(
        "accepted a V4 flight-1 body no longer than its cookie",
        HandshakePacketV4::decode(&[HANDSHAKE_V4_TAG_INIT, 0, 0, 0, 0, 0, 0, 0, 0]).is_none(),
    )?;
    check(
        "NegotiatedHandshakePacket accepted a retired tag",
        P2pHandshakePacket::RETIRED_TAGS
            .iter()
            .all(|&t| NegotiatedHandshakePacket::decode(&[t, 0, 0, 0, 0]).is_none()),
    )?;
    let huge_v4 = HandshakePacketV4::InitiatorAuth(xcr_crypto::HandshakeAuthV4 {
        ciphertext: vec![0u8; usize::from(u16::MAX) + 1],
        tag: [0u8; 16],
    });
    check(
        "V4 try_encode accepted ciphertext > u16::MAX",
        huge_v4.try_encode().is_err(),
    )?;
    Ok(())
}

fn socket_decisions() -> Result<(), String> {
    let v4: SocketAddr = "203.0.113.5:9000"
        .parse()
        .map_err(|_| "failed to parse IPv4 sample".to_owned())?;
    let v6: SocketAddr = "[2001:db8::1]:443"
        .parse()
        .map_err(|_| "failed to parse IPv6 sample".to_owned())?;
    for addr in [v4, v6] {
        let mut buf = Vec::new();
        encode_socket_addr(&addr, &mut buf);
        let mut pos = 0;
        check(
            "a socket address did not round-trip",
            decode_socket_addr(&buf, &mut pos) == Some(addr) && pos == buf.len(),
        )?;
        check(
            "accepted a socket address with its last byte dropped",
            decode_socket_addr(&buf[..buf.len() - 1], &mut 0).is_none(),
        )?;
    }
    check(
        "accepted an empty socket address",
        decode_socket_addr(&[], &mut 0).is_none(),
    )?;
    check(
        "accepted socket family 0",
        decode_socket_addr(&[0], &mut 0).is_none(),
    )?;
    check(
        "accepted socket family 5",
        decode_socket_addr(&[5, 0, 0, 0, 0, 0, 0], &mut 0).is_none(),
    )?;

    let peer = PeerDescriptor::new(Address::from_bytes([0x07; 32]), [0x08; 32], v4);
    let mut buf = Vec::new();
    peer.encode_into(&mut buf);
    let mut pos = 0;
    check(
        "a peer descriptor did not round-trip",
        PeerDescriptor::decode_from(&buf, &mut pos) == Some(peer) && pos == buf.len(),
    )?;
    check(
        "accepted a peer descriptor with its last byte dropped",
        PeerDescriptor::decode_from(&buf[..buf.len() - 1], &mut 0).is_none(),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
