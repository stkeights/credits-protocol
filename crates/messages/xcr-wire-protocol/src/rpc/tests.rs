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

//! Wire-format tests for RPC messages.

#![allow(unused_imports)]

use super::*;
use std::net::SocketAddr;

use xcr_crypto::{
    HYBRID_SIGNATURE_WITH_KEY_BYTES, PublicKey, STEALTH_KEM_CT_BYTES, STEALTH_META_ADDRESS_BYTES,
    SignatureScheme,
};
use xcr_primitives::{Address, Amount, EpochId, Hash32, Transaction, TransactionKind};

mod telemetry_wire_tests {
    use super::*;

    fn sample() -> NodeRpcResponse {
        NodeRpcResponse::NetworkTelemetry {
            epoch: EpochId(2331),
            circulating_supply: Amount::from_bits(233_099_688_684),
            total_burned: Amount::from_bits(311_316),
            finalized_tx_count: 687,
            state_root: Hash32([7; 32]),
            validator_address: Address([9; 32]),
            connected_peers: 4,
            active_miners: 8,
            peers_seen_24h: 11,
        }
    }

    fn counts(r: &NodeRpcResponse) -> (u32, u32, u32) {
        match r {
            NodeRpcResponse::NetworkTelemetry {
                connected_peers,
                active_miners,
                peers_seen_24h,
                ..
            } => (*connected_peers, *active_miners, *peers_seen_24h),
            other => panic!("decoded as {other:?}"),
        }
    }

    #[test]
    fn telemetry_carries_both_peer_counts() {
        let bytes = sample().encode();
        assert_eq!(
            counts(&NodeRpcResponse::decode(&bytes).unwrap()),
            (4, 8, 11)
        );
    }

    #[test]
    fn telemetry_from_an_older_node_still_decodes() {
        // Older nodes end the reply after `active_miners`.
        let bytes = sample().encode();
        let old = &bytes[..bytes.len() - 4];
        assert_eq!(counts(&NodeRpcResponse::decode(old).unwrap()), (4, 8, 4));
        // Anything else stays malformed.
        assert!(NodeRpcResponse::decode(&bytes[..bytes.len() - 2]).is_none());
    }
}

/// The retired phone-mining messages are rejected on decode.
mod retired_mining_wire_tests {
    use super::*;

    #[test]
    fn mining_job_and_share_submission_are_rejected() {
        for tag in [7u8, 160, 161] {
            assert!(RETIRED_REQUEST_TAGS.contains(&tag));
            assert_eq!(NodeRpcRequest::decode(&[tag]), None);
            let mut body = vec![tag];
            body.extend_from_slice(&[0u8; 64]);
            assert_eq!(NodeRpcRequest::decode(&body), None);
        }
        assert!(RETIRED_RESPONSE_TAGS.contains(&95));
        assert_eq!(NodeRpcResponse::decode(&[95]), None);
        let mut resp_body = vec![95u8];
        resp_body.extend_from_slice(&[0u8; 64]);
        assert_eq!(NodeRpcResponse::decode(&resp_body), None);
    }
}

mod limited_key_state_wire_tests {
    use super::*;

    #[test]
    fn limited_key_state_query_and_reply_round_trip() {
        let ids = vec![Hash32([1; 32]), Hash32([2; 32])];
        let req = NodeRpcRequest::GetLimitedKeyStates {
            session_ids: ids.clone(),
        };
        let bytes = req.encode();
        assert_eq!(bytes[0], 101);
        assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));

        let resp = NodeRpcResponse::LimitedKeyStates {
            states: vec![
                (ids[0], Amount::from_bits(1_500_000), false),
                (ids[1], Amount::ZERO, true),
            ],
        };
        let bytes = resp.encode();
        assert_eq!(bytes[0], 61);
        assert_eq!(NodeRpcResponse::decode(&bytes), Some(resp));
        // A revoked flag other than 0 or 1 is malformed.
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() = 2;
        assert!(NodeRpcResponse::decode(&bad).is_none());

        // Queries are bounded.
        let mut big = vec![101u8, (MAX_LIMITED_KEY_QUERY + 1) as u8];
        big.extend(std::iter::repeat_n(0u8, 32 * (MAX_LIMITED_KEY_QUERY + 1)));
        assert!(NodeRpcRequest::decode(&big).is_none());
    }
}

mod limited_key_grant_size_tests {
    use super::*;

    fn spend_with_grant_len(len: usize) -> NodeRpcRequest {
        NodeRpcRequest::ExecuteLimitedKey {
            is_revoke: false,
            grant_bytes: vec![7; len],
            session_id: Hash32([1; 32]),
            spend_id: Hash32([2; 32]),
            recipient: Address([3; 32]),
            amount: Amount::from_bits(1_000_000),
            fee: Amount::from_bits(500),
            spend_salt: [4; 16],
            actor_pubkey: PublicKey {
                scheme: SignatureScheme::AccountSchnorr25519,
                merkle_root: Hash32([5; 32]),
            },
            actor_signature_bytes: vec![6; 65],
            sponsor: None,
        }
    }

    #[test]
    fn a_grant_signed_by_a_hybrid_wallet_fits_on_the_wire() {
        let req = spend_with_grant_len(MAX_LIMITED_KEY_GRANT_BYTES);
        let valid = req.encode();
        assert_eq!(NodeRpcRequest::decode(&valid), Some(req));
        let mut too_big = vec![27u8, 0];
        too_big.extend_from_slice(&((MAX_LIMITED_KEY_GRANT_BYTES + 1) as u32).to_le_bytes());
        too_big.extend(std::iter::repeat_n(7u8, MAX_LIMITED_KEY_GRANT_BYTES + 1));
        assert!(NodeRpcRequest::decode(&too_big).is_none());
    }
}

mod cancellable_send_wire_tests {
    use super::*;

    #[test]
    fn cancellable_send_requests_and_reply_round_trip_on_their_own_tags() {
        let kp = xcr_crypto::Keypair::from_seed(
            xcr_crypto::SignatureScheme::AccountSchnorr25519,
            [3; 32],
        );
        let pk = kp.public_key();
        let create = NodeRpcRequest::CreateCancellableSend {
            send_id: Hash32([1; 32]),
            sender: pk.to_address(),
            sender_pubkey: pk,
            recipient: Address::from_bytes([2; 32]),
            amount: Amount::from_bits(250_000_000),
            cancel_until_unix: 1_900_000_000,
            fee: Amount::from_bits(10),
            salt: [4; 16],
            sig: vec![5; 65],
        };
        let cancel = NodeRpcRequest::CancelCancellableSend {
            send_id: Hash32([1; 32]),
            sender: pk.to_address(),
            sender_pubkey: pk,
            sig: vec![6; 65],
        };
        let list = NodeRpcRequest::GetCancellableSends {
            address: Address::from_bytes([2; 32]),
        };
        for (req, tag) in [(create, 150u8), (cancel, 151), (list, 152)] {
            let bytes = req.encode();
            assert_eq!(bytes[0], tag);
            assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));
            assert!(NodeRpcRequest::decode(&bytes[..bytes.len() - 1]).is_none());
        }

        let reply = NodeRpcResponse::CancellableSends {
            now_unix: 1_899_999_000,
            settle_grace_secs: 300,
            sends: vec![(
                Hash32([1; 32]),
                Address::from_bytes([7; 32]),
                Address::from_bytes([2; 32]),
                Amount::from_bits(250_000_000),
                1_900_000_000,
            )],
        };
        let bytes = reply.encode();
        assert_eq!(bytes[0], 90);
        assert_eq!(NodeRpcResponse::decode(&bytes), Some(reply));

        // Replies are bounded.
        let mut big = vec![90u8];
        big.extend_from_slice(&[0; 16]);
        big.push((MAX_CANCELLABLE_SENDS_REPLY + 1) as u8);
        big.extend(std::iter::repeat_n(
            0u8,
            112 * (MAX_CANCELLABLE_SENDS_REPLY + 1),
        ));
        assert!(NodeRpcResponse::decode(&big).is_none());
    }
}

mod retired_tag_tests {
    use super::*;

    /// The original RingCT pool's tags stay unused: a frame an old wallet or node sends with one
    /// of them is refused like any unknown message, never read as something else.
    #[test]
    fn retired_original_pool_tags_are_refused() {
        for tag in RETIRED_REQUEST_TAGS {
            let mut frame = vec![tag];
            frame.extend_from_slice(&[0u8; 400]);
            assert_eq!(NodeRpcRequest::decode(&frame), None, "request tag {tag}");
            assert_eq!(NodeRpcRequest::decode(&[tag]), None, "request tag {tag}");
        }
        for tag in RETIRED_RESPONSE_TAGS {
            let mut frame = vec![tag];
            frame.extend_from_slice(&[0u8; 64]);
            assert_eq!(NodeRpcResponse::decode(&frame), None, "response tag {tag}");
        }
    }
}

mod htlc_by_id_wire_tests {
    use super::*;

    #[test]
    fn get_htlc_by_id_round_trips_and_rejects_malformed_lengths() {
        let req = NodeRpcRequest::GetHtlcById {
            escrow_id: Hash32::from_bytes([0xa5; 32]),
        };
        let bytes = req.encode();
        assert_eq!(bytes[0], 92);
        assert_eq!(bytes.len(), 33);
        assert_eq!(bytes.len(), req.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&bytes), Some(req.clone()));
        assert!(NodeRpcRequest::decode(&bytes[..bytes.len() - 1]).is_none());
        let mut padded = bytes;
        padded.push(0);
        assert!(NodeRpcRequest::decode(&padded).is_none());

        let wrapped = NodeRpcRequest::WithCookie {
            cookie: [1, 2, 3, 4, 5, 6, 7, 8],
            inner: Box::new(req),
        };
        assert_eq!(NodeRpcRequest::decode(&wrapped.encode()), Some(wrapped));
    }
}

mod v1_fast_pay_wire_tests {
    use super::*;
    use crate::wire_test_kit::{
        XorShift, assert_never_panics, hostile_variants, length_bombs, mutations,
    };
    use xcr_consensus::{
        plain_wire_value_commitment, plaintext_fast_transfer_commitment, tx_signing_digest,
    };
    use xcr_primitives::{
        ChainDomain, MAX_BATCH_FAST_OUTPUTS, MAX_DIRECT_STEALTH_OUTPUTS, StealthTransferOutput,
    };

    #[test]
    fn v1_fast_pay_rpc_round_trip_size_hint_malleability_and_hostile_fuzz() {
        let chain = ChainDomain::new("xcr-rpc-v1-test", Hash32::from_bytes([0x88; 32]));
        let sender = Address::from_bytes([0x12; 32]);
        let mk_out = |i: u8| StealthTransferOutput {
            to_stealth: Address::from_bytes([0x40 + i; 32]),
            stealth_view_tag: i,
            amount: Amount::from_bits(2_500 * u128::from(i)),
        };

        let (plain_val, plain_commit) =
            plaintext_fast_transfer_commitment(&sender, 5, Amount::from_bits(2_500));
        let cases: Vec<(TransactionKind, Option<[u8; 32]>, usize)> = vec![
            (
                TransactionKind::FastTransfer {
                    from: sender,
                    to_stealth: mk_out(1).to_stealth,
                    stealth_view_tag: 1,
                    amount: Amount::from_bits(2_500),
                    fee: Amount::from_bits(10),
                    nonce: 5,
                    commitment: plain_commit,
                    innocence_nullifier: None,
                },
                Some(plain_val),
                65,
            ),
            (
                TransactionKind::BatchFastTransfer {
                    from: sender,
                    outputs: Vec::new(),
                    fee: Amount::from_bits(20),
                    nonce: 5,
                    expires_epoch: EpochId(75),
                },
                None,
                3_375,
            ),
            (
                TransactionKind::BatchFastTransfer {
                    from: sender,
                    outputs: vec![mk_out(1)],
                    fee: Amount::from_bits(10),
                    nonce: 5,
                    expires_epoch: EpochId(75),
                },
                None,
                3_375,
            ),
            (
                TransactionKind::BatchFastTransfer {
                    from: sender,
                    outputs: (1..=MAX_BATCH_FAST_OUTPUTS as u8).map(mk_out).collect(),
                    fee: Amount::from_bits(45),
                    nonce: 5,
                    expires_epoch: EpochId(1_440),
                },
                None,
                5_359,
            ),
            (
                TransactionKind::DirectStealthTransfer {
                    input_one_time_address: Address::from_bytes([0x71; 32]),
                    input_amount: Amount::from_bits(2_510),
                    spend_pub: [0x72; 32],
                    stealth_tweak: [0x73; 32],
                    outputs: vec![mk_out(1)],
                    fee: Amount::from_bits(10),
                    expires_epoch: EpochId(300),
                },
                None,
                5_359,
            ),
            (
                TransactionKind::DirectStealthTransfer {
                    input_one_time_address: Address::from_bytes([0x81; 32]),
                    input_amount: Amount::from_bits(7_515),
                    spend_pub: [0x82; 32],
                    stealth_tweak: [0x83; 32],
                    outputs: (1..=MAX_DIRECT_STEALTH_OUTPUTS as u8).map(mk_out).collect(),
                    fee: Amount::from_bits(15),
                    expires_epoch: EpochId(300),
                },
                None,
                5_359,
            ),
        ];

        let mut rng = XorShift::new(0x5631_5250_4301);
        for (kind, custom_val, sig_len) in cases {
            let id = tx_signing_digest(&chain, &kind);
            let value_commitment = custom_val.unwrap_or_else(|| plain_wire_value_commitment(&id));
            let req = NodeRpcRequest::SubmitBulletproofFastPay {
                tx: Transaction::new(id, kind, vec![0x6b; sig_len]),
                value_commitment,
                bulletproof_672: Vec::new(),
            };
            let bytes = req.encode();
            assert_eq!(bytes[0], 4);
            assert_eq!(bytes.len(), req.encoded_size_hint());
            assert_eq!(bytes.len(), request_special::request_size_hint(&req));
            assert_eq!(NodeRpcRequest::decode(&bytes), Some(req.clone()));

            // Also round-trips inside WithCookie and WithAdminToken with exact size hints:
            let cookie_wrapped = NodeRpcRequest::WithCookie {
                cookie: [9; 8],
                inner: Box::new(req.clone()),
            };
            let cw_bytes = cookie_wrapped.encode();
            assert_eq!(cw_bytes.len(), cookie_wrapped.encoded_size_hint());
            assert_eq!(NodeRpcRequest::decode(&cw_bytes), Some(cookie_wrapped));

            let admin_wrapped = NodeRpcRequest::WithAdminToken {
                token: [5; 32],
                inner: Box::new(req.clone()),
            };
            let aw_bytes = admin_wrapped.encode();
            assert_eq!(aw_bytes.len(), admin_wrapped.encoded_size_hint());
            assert_eq!(NodeRpcRequest::decode(&aw_bytes), Some(admin_wrapped));

            for m in mutations(&bytes) {
                if let Some(accepted) = NodeRpcRequest::decode(&m) {
                    assert_eq!(accepted.encode(), m, "non-canonical RPC fast-pay decode");
                }
            }
            let hostile = hostile_variants(&mut rng, &bytes, 200).chain(length_bombs(&bytes));
            assert_never_panics(
                "RPC V1 SubmitBulletproofFastPay",
                hostile,
                NodeRpcRequest::decode,
            );
        }

        // Explicit non-canonical malleability checks on RPC FAST_PAY_TAG (offset +1 vs raw fast_tx):
        let cancel_req = NodeRpcRequest::SubmitBulletproofFastPay {
            tx: Transaction::new(
                Hash32::from_bytes([1; 32]),
                TransactionKind::BatchFastTransfer {
                    from: sender,
                    outputs: Vec::new(),
                    fee: Amount::from_bits(20),
                    nonce: 1,
                    expires_epoch: EpochId(99),
                },
                vec![3; 65],
            ),
            value_commitment: [4; 32],
            bulletproof_672: Vec::new(),
        };
        let cancel_bytes = cancel_req.encode();
        assert_eq!(cancel_bytes[1 + 169], 2);
        assert_eq!(cancel_bytes[1 + 170], 0);

        // Non-zero padding in hash_d[8..32] rejected:
        for pad_idx in (1 + 137 + 8)..(1 + 169) {
            let mut dirty = cancel_bytes.clone();
            dirty[pad_idx] = 0xff;
            assert_eq!(NodeRpcRequest::decode(&dirty), None);
        }
        // Dirty word2_addr / byte_a / u128_a when count == 0 rejected:
        for dirty_idx in [1 + 64, 1 + 95, 1 + 96, 1 + 97, 1 + 112] {
            let mut dirty = cancel_bytes.clone();
            dirty[dirty_idx] = 1;
            assert_eq!(NodeRpcRequest::decode(&dirty), None);
        }
    }
}

mod recurring_mandate_wire_tests {
    use super::*;

    #[test]
    fn recurring_mandate_requests_and_list_reply_round_trip() {
        let kp = xcr_crypto::Keypair::from_seed(
            xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65,
            [0x31; 32],
        );
        let pk = kp.public_key();
        let payer = kp.address();
        let payee = Address::from_bytes([0x42; 32]);

        let create = NodeRpcRequest::CreateRecurringMandate {
            mandate_id: Hash32([0x11; 32]),
            payer,
            payer_pubkey: pk,
            payee,
            max_amount_per_period: Amount::from_bits(5_000_000),
            period_secs: 30 * 86_400,
            expires_unix: 1_950_000_000,
            undo_window_secs: 86_400,
            fee: Amount::from_bits(10),
            salt: [1; 16],
            signature_bytes: vec![2; 65],
        };
        let pull = NodeRpcRequest::PullRecurringMandate {
            pull_id: Hash32([0x22; 32]),
            mandate_id: Hash32([0x11; 32]),
            payee,
            payee_pubkey: pk,
            amount: Amount::from_bits(5_000_000),
            fee: Amount::from_bits(10),
            salt: [3; 16],
            signature_bytes: vec![4; 65],
        };
        let undo_or_cancel = NodeRpcRequest::UndoOrCancelRecurringMandate {
            tx_id: Hash32([0x33; 32]),
            mandate_id: Hash32([0x11; 32]),
            is_cancel: true,
            payer,
            payer_pubkey: pk,
            fee: Amount::from_bits(10),
            salt: [5; 16],
            signature_bytes: vec![6; 65],
        };
        let list = NodeRpcRequest::GetRecurringMandates { address: payer };

        for (req, tag) in [
            (create, 231u8),
            (pull, 232),
            (undo_or_cancel, 233),
            (list, 234),
        ] {
            let bytes = req.encode();
            assert_eq!(bytes[0], tag);
            assert_eq!(bytes.len(), req.encoded_size_hint());
            assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));
            assert!(NodeRpcRequest::decode(&bytes[..bytes.len() - 1]).is_none());
        }

        let resp = NodeRpcResponse::RecurringMandateList {
            now_unix: 1_900_000_000,
            mandates: vec![(
                Hash32([0x11; 32]),
                payer,
                payee,
                Amount::from_bits(5_000_000),
                30 * 86_400,
                1_950_000_000,
                86_400,
                Amount::from_bits(100_000),
                Some(0),
                Some((
                    Hash32([0x22; 32]),
                    Amount::from_bits(5_000_000),
                    1_900_000_000,
                )),
                false,
            )],
        };
        let resp_bytes = resp.encode();
        assert_eq!(resp_bytes[0], 141);
        assert_eq!(resp_bytes.len(), resp.encoded_size_hint());
        assert_eq!(NodeRpcResponse::decode(&resp_bytes), Some(resp));
    }
}

mod stage1_rpc_wire_tests {
    use super::*;

    #[test]
    fn rpc_requests_235_to_240_and_responses_142_to_146_round_trip_and_bound() {
        let requests = [
            (NodeRpcRequest::GetWorkCreditRate, 235u8),
            (NodeRpcRequest::GetStateCommitment, 236),
            (NodeRpcRequest::GetFeeMarket, 237),
            (NodeRpcRequest::GetTransportLocators { node: None }, 238),
            (
                NodeRpcRequest::GetTransportLocators {
                    node: Some(Address::from_bytes([0x12; 32])),
                },
                238,
            ),
            (
                NodeRpcRequest::SubmitLocalityBridgeCommit {
                    source_zone_id: 1,
                    target_zone_id: 2,
                    source_epoch: EpochId(99),
                    burned_on_source: Amount::from_bits(5_000_000),
                    claimable_on_target: Amount::from_bits(5_000_000),
                    stark_state_root: Hash32::from_bytes([0xab; 32]),
                    target_locator_bytes: vec![0xcd; MAX_LOCALITY_TARGET_LOCATOR_BYTES],
                },
                239,
            ),
            (
                NodeRpcRequest::GetLocalityBridgeStatus {
                    nullifier: Hash32::from_bytes([0xef; 32]),
                },
                240,
            ),
        ];

        for (req, tag) in requests {
            let bytes = req.encode();
            assert_eq!(bytes[0], tag);
            assert_eq!(bytes.len(), req.encoded_size_hint());
            assert_eq!(NodeRpcRequest::decode(&bytes), Some(req.clone()));
            assert!(NodeRpcRequest::decode(&bytes[..bytes.len() - 1]).is_none());

            // Must also work cleanly inside `WithCookie` and `WithAdminToken`.
            let cookie = NodeRpcRequest::WithCookie {
                cookie: [1, 2, 3, 4, 5, 6, 7, 8],
                inner: Box::new(req.clone()),
            };
            assert_eq!(NodeRpcRequest::decode(&cookie.encode()), Some(cookie));
            let admin = NodeRpcRequest::WithAdminToken {
                token: [9; 32],
                inner: Box::new(req),
            };
            assert_eq!(NodeRpcRequest::decode(&admin.encode()), Some(admin));
        }

        // SubmitLocalityBridgeCommit rejects empty or oversized target_locator_bytes.
        for bad_len in [0, MAX_LOCALITY_TARGET_LOCATOR_BYTES + 1] {
            let mut raw = vec![239u8];
            raw.extend_from_slice(&1u32.to_le_bytes());
            raw.extend_from_slice(&2u32.to_le_bytes());
            raw.extend_from_slice(&1u64.to_le_bytes());
            raw.extend_from_slice(&1u128.to_le_bytes());
            raw.extend_from_slice(&1u128.to_le_bytes());
            raw.extend_from_slice(&[0u8; 32]);
            raw.extend_from_slice(&(bad_len as u32).to_le_bytes());
            raw.extend(std::iter::repeat_n(1u8, bad_len));
            assert_eq!(NodeRpcRequest::decode(&raw), None);
        }

        let responses = [
            (
                NodeRpcResponse::WorkCreditRate {
                    epoch: EpochId(50),
                    work_per_credit_micros_ema: 1_234_567,
                    last_verified_work: 900_000,
                    last_distributed_bits: 100_000_000,
                },
                142u8,
            ),
            (
                NodeRpcResponse::StateCommitmentInfo {
                    epoch: EpochId(50),
                    commitment_bytes: vec![2; 49],
                },
                143,
            ),
            (
                NodeRpcResponse::FeeMarketInfo {
                    epoch: EpochId(50),
                    elastic_active: true,
                    fast_pay_min_fee_bits: 10,
                    contract_min_fee_bits: 20,
                    pool_min_fee_bits: 40,
                },
                144,
            ),
            (
                NodeRpcResponse::TransportLocators {
                    records: vec![
                        vec![0xaa; 64],
                        vec![0xbb; MAX_TRANSPORT_LOCATOR_RECORD_BYTES],
                    ],
                },
                145,
            ),
            (
                NodeRpcResponse::LocalityBridgeStatus {
                    accepted: true,
                    nullifier: Hash32::from_bytes([0xef; 32]),
                    pending_outbox: 2,
                    delivered_count: 17,
                    message: "bridge commit queued".to_owned(),
                },
                146,
            ),
        ];

        for (resp, tag) in responses {
            let bytes = resp.encode();
            assert_eq!(bytes[0], tag);
            assert_eq!(bytes.len(), resp.encoded_size_hint());
            assert_eq!(NodeRpcResponse::decode(&bytes), Some(resp));
            assert!(NodeRpcResponse::decode(&bytes[..bytes.len() - 1]).is_none());
        }

        // StateCommitmentInfo rejects empty or >128 bytes.
        for bad_len in [0, MAX_STATE_COMMITMENT_WIRE_BYTES + 1] {
            let mut raw = vec![143u8];
            raw.extend_from_slice(&1u64.to_le_bytes());
            raw.extend_from_slice(&(bad_len as u32).to_le_bytes());
            raw.extend(std::iter::repeat_n(1u8, bad_len));
            assert_eq!(NodeRpcResponse::decode(&raw), None);
        }

        // TransportLocators rejects >32 records, empty record, or >2048B record.
        let mut too_many = vec![145u8, (MAX_TRANSPORT_LOCATORS_REPLY + 1) as u8];
        for _ in 0..=MAX_TRANSPORT_LOCATORS_REPLY {
            too_many.extend_from_slice(&1u32.to_le_bytes());
            too_many.push(1);
        }
        assert_eq!(NodeRpcResponse::decode(&too_many), None);

        let mut empty_rec = vec![145u8, 1];
        empty_rec.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(NodeRpcResponse::decode(&empty_rec), None);

        let mut over_rec = vec![145u8, 1];
        over_rec
            .extend_from_slice(&((MAX_TRANSPORT_LOCATOR_RECORD_BYTES + 1) as u32).to_le_bytes());
        over_rec.extend(std::iter::repeat_n(
            1u8,
            MAX_TRANSPORT_LOCATOR_RECORD_BYTES + 1,
        ));
        assert_eq!(NodeRpcResponse::decode(&over_rec), None);

        // LocalityBridgeStatus rejects message > 256 bytes.
        let mut over_msg = vec![146u8, 0];
        over_msg.extend_from_slice(&[0u8; 32 + 4 + 4]);
        over_msg.extend_from_slice(&((MAX_LOCALITY_STATUS_MESSAGE_BYTES + 1) as u32).to_le_bytes());
        over_msg.extend(std::iter::repeat_n(
            b'x',
            MAX_LOCALITY_STATUS_MESSAGE_BYTES + 1,
        ));
        assert_eq!(NodeRpcResponse::decode(&over_msg), None);
    }

    #[test]
    fn widened_u128_money_price_fee_and_u64_pool_pagination_round_trip() {
        let pk = PublicKey {
            scheme: SignatureScheme::AccountSchnorr25519,
            merkle_root: Hash32([0x55; 32]),
        };
        let big_u128: u128 = u128::from(u64::MAX) + 123_456_789_012_345;
        let big_index: u64 = u64::from(u32::MAX) + 999_999;

        let reqs = [
            NodeRpcRequest::GetPqPoolNotes {
                start_index: big_index,
            },
            NodeRpcRequest::PlaceOrder {
                order_id: Hash32([1; 32]),
                maker: Address([2; 32]),
                maker_pubkey: pk,
                asset_id: Hash32([3; 32]),
                is_sell_asset: false,
                asset_units: 10,
                price_bits_per_unit: big_u128,
                immediate_or_cancel: false,
                fee: Amount::from_bits(big_u128),
                salt: [4; 16],
                signature_bytes: vec![5; 65],
            },
            NodeRpcRequest::ConvertingPayment {
                tx_id: Hash32([1; 32]),
                payer: Address([2; 32]),
                payer_pubkey: pk,
                recipient: Address([3; 32]),
                in_asset_id: Hash32([4; 32]),
                max_in_units: 50,
                out_asset_id: None,
                min_out_amount_or_units: big_u128,
                fee: Amount::from_bits(10),
                salt: [5; 16],
                signature_bytes: vec![6; 65],
            },
            NodeRpcRequest::BestPriceSwap {
                tx_id: Hash32([1; 32]),
                trader: Address([2; 32]),
                trader_pubkey: pk,
                asset_id: Hash32([3; 32]),
                is_buy_asset: true,
                amount_in_bits_or_units: big_u128,
                min_out_units_or_bits: big_u128 + 1,
                fee: Amount::from_bits(10),
                salt: [4; 16],
                signature_bytes: vec![5; 65],
            },
            NodeRpcRequest::BurnWithReceipt {
                burn_id: Hash32([1; 32]),
                burner: Address([2; 32]),
                burner_pubkey: pk,
                asset_id: None,
                amount_bits_or_units: big_u128,
                memo: "era1-burn".to_owned(),
                fee: Amount::from_bits(10),
                salt: [3; 16],
                signature_bytes: vec![4; 65],
            },
            NodeRpcRequest::BindOrUseRestrictedKey {
                is_execute: true,
                tx_id: Hash32([1; 32]),
                owner: Address([2; 32]),
                actor_pubkey: pk,
                proxy_pubkey: pk,
                role: 2,
                target_id: Hash32([3; 32]),
                vote_choice_or_side: 1,
                units: 7,
                price_bits: big_u128,
                fee: Amount::from_bits(10),
                salt: [4; 16],
                signature_bytes: vec![5; 65],
            },
        ];
        for req in reqs {
            let bytes = req.encode();
            assert_eq!(bytes.len(), req.encoded_size_hint());
            assert_eq!(NodeRpcRequest::decode(&bytes), Some(req));
        }

        let resps = [
            NodeRpcResponse::PqPoolNotes {
                total_notes: big_index + 50,
                start_index: big_index,
                pool_balance: Amount::from_bits(big_u128),
                root: [9; 32],
                notes: vec![vec![1, 2, 3]],
            },
            NodeRpcResponse::OrderBookSnapshot {
                orders: vec![(
                    Hash32([1; 32]),
                    Address([2; 32]),
                    Hash32([3; 32]),
                    true,
                    10,
                    big_u128,
                    Amount::from_bits(big_u128),
                )],
            },
            NodeRpcResponse::RestrictedKeyInfo {
                found: true,
                role: 2,
                proxy_pubkey: Some(pk),
                bind_id: Hash32([4; 32]),
                band_bytes: Vec::new(),
                day: 20_000,
                units_today: 5,
                fee_bits_today: big_u128,
            },
            NodeRpcResponse::WorkCreditRate {
                epoch: EpochId(99),
                work_per_credit_micros_ema: 1_000_000,
                last_verified_work: 500_000,
                last_distributed_bits: big_u128,
            },
            NodeRpcResponse::FeeMarketInfo {
                epoch: EpochId(99),
                elastic_active: true,
                fast_pay_min_fee_bits: big_u128,
                contract_min_fee_bits: big_u128 + 1,
                pool_min_fee_bits: big_u128 + 2,
            },
        ];
        for resp in resps {
            let bytes = resp.encode();
            assert_eq!(bytes.len(), resp.encoded_size_hint());
            assert_eq!(NodeRpcResponse::decode(&bytes), Some(resp));
        }
    }
}

mod compact_shielded_headers_wire_tests {
    use super::*;
    use crate::wire_test_kit::{
        XorShift, assert_never_panics, hostile_variants, length_bombs, mutations,
    };

    #[test]
    fn compact_headers_request_and_response_round_trip_bounds_and_hostile_fuzz() {
        let reqs = [
            (
                NodeRpcRequest::GetPqPoolCompactHeaders {
                    start_index: 0,
                    shard_hint: None,
                    limit: 0,
                },
                12usize,
            ),
            (
                NodeRpcRequest::GetPqPoolCompactHeaders {
                    start_index: u64::from(u32::MAX) + 77_777,
                    shard_hint: Some(0x1234),
                    limit: MAX_COMPACT_HEADERS_PER_REPLY as u16,
                },
                14usize,
            ),
            (
                NodeRpcRequest::GetPqPoolCompactHeaders {
                    start_index: u64::MAX,
                    shard_hint: Some(u16::MAX),
                    limit: u16::MAX,
                },
                14usize,
            ),
        ];

        let mut rng = XorShift::new(0x434f_4d50_4143);
        for (req, expected_len) in reqs {
            let bytes = req.encode();
            assert_eq!(bytes[0], 245);
            assert_eq!(bytes.len(), expected_len);
            assert_eq!(bytes.len(), req.encoded_size_hint());
            assert_eq!(NodeRpcRequest::decode(&bytes), Some(req.clone()));

            // Truncation and trailing bytes rejected.
            assert!(NodeRpcRequest::decode(&bytes[..bytes.len() - 1]).is_none());
            let mut trailed = bytes.clone();
            trailed.push(0);
            assert!(NodeRpcRequest::decode(&trailed).is_none());

            // Must also work cleanly inside `WithCookie` and `WithAdminToken`.
            let cookie = NodeRpcRequest::WithCookie {
                cookie: [1, 2, 3, 4, 5, 6, 7, 8],
                inner: Box::new(req.clone()),
            };
            assert_eq!(NodeRpcRequest::decode(&cookie.encode()), Some(cookie));
            let admin = NodeRpcRequest::WithAdminToken {
                token: [0xaa; 32],
                inner: Box::new(req),
            };
            assert_eq!(NodeRpcRequest::decode(&admin.encode()), Some(admin));

            for m in mutations(&bytes) {
                if let Some(accepted) = NodeRpcRequest::decode(&m) {
                    assert_eq!(accepted.encode(), m, "non-canonical compact header request");
                }
            }
            let hostile = hostile_variants(&mut rng, &bytes, 300).chain(length_bombs(&bytes));
            assert_never_panics("GetPqPoolCompactHeaders", hostile, NodeRpcRequest::decode);
        }

        // Invalid Option<u16> discriminant (`2..=255`) for `shard_hint` must be rejected.
        for bad_opt in [2u8, 3, 0x7f, 0xff] {
            let mut bad = vec![245u8];
            bad.extend_from_slice(&0u64.to_le_bytes());
            bad.push(bad_opt);
            bad.extend_from_slice(&16u16.to_le_bytes());
            assert_eq!(NodeRpcRequest::decode(&bad), None);
        }

        // Response round-trip: empty, typical, and exact MAX_COMPACT_HEADERS_PER_REPLY (4,096).
        let mk_header = |i: usize| -> (u8, [u8; 32], u16) {
            let mut pk = [0u8; 32];
            pk[..8].copy_from_slice(&(i as u64).to_le_bytes());
            pk[31] = (i.wrapping_mul(37) & 0xff) as u8;
            ((i & 0xff) as u8, pk, (i % 1024) as u16)
        };
        let resps = [
            NodeRpcResponse::PqPoolCompactHeaders {
                total_notes: 0,
                start_index: 0,
                headers: Vec::new(),
            },
            NodeRpcResponse::PqPoolCompactHeaders {
                total_notes: u64::from(u32::MAX) + 123_456,
                start_index: u64::from(u32::MAX) + 123_400,
                headers: (0..5).map(mk_header).collect(),
            },
            NodeRpcResponse::PqPoolCompactHeaders {
                total_notes: 100_000,
                start_index: 4_096,
                headers: (0..MAX_COMPACT_HEADERS_PER_REPLY).map(mk_header).collect(),
            },
        ];

        for resp in resps {
            let header_count = match &resp {
                NodeRpcResponse::PqPoolCompactHeaders { headers, .. } => headers.len(),
                _ => unreachable!(),
            };
            let bytes = resp.encode();
            assert_eq!(bytes[0], 148);
            // Exact wire size: tag(1) + total_notes(8) + start_index(8) + count(2) + 35 * len.
            assert_eq!(bytes.len(), 1 + 8 + 8 + 2 + header_count * 35);
            assert_eq!(bytes.len(), resp.encoded_size_hint());
            assert!(bytes.len() <= crate::MAX_FRAGMENTED_PACKET_BYTES);
            assert_eq!(NodeRpcResponse::decode(&bytes), Some(resp));

            assert!(NodeRpcResponse::decode(&bytes[..bytes.len() - 1]).is_none());
            let mut trailed = bytes.clone();
            trailed.push(0);
            assert!(NodeRpcResponse::decode(&trailed).is_none());

            let rounds = if header_count > 64 { 40 } else { 300 };
            let hostile = hostile_variants(&mut rng, &bytes, rounds).chain(length_bombs(&bytes));
            assert_never_panics("PqPoolCompactHeaders", hostile, NodeRpcResponse::decode);
        }

        // Declared header count above MAX_COMPACT_HEADERS_PER_REPLY (4,097) is rejected even with
        // full backing bytes, and huge forged count in a tiny packet never allocates or panics.
        let mut over = vec![148u8];
        over.extend_from_slice(&5_000u64.to_le_bytes());
        over.extend_from_slice(&0u64.to_le_bytes());
        over.extend_from_slice(&((MAX_COMPACT_HEADERS_PER_REPLY + 1) as u16).to_le_bytes());
        over.extend(std::iter::repeat_n(
            0u8,
            (MAX_COMPACT_HEADERS_PER_REPLY + 1) * 35,
        ));
        assert_eq!(NodeRpcResponse::decode(&over), None);

        let mut bomb = vec![148u8];
        bomb.extend_from_slice(&u64::MAX.to_le_bytes());
        bomb.extend_from_slice(&0u64.to_le_bytes());
        bomb.extend_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(NodeRpcResponse::decode(&bomb), None);
    }
}

mod wave_b2_rpc_hardening_tests {
    use super::*;
    use xcr_codec::wire::WireError;
    use xcr_consensus::holder_consent::{
        HolderChoiceWire, SealedHolderSignal, decode_holder_signal_op, encode_holder_signal_op,
    };
    use xcr_crypto::{PublicKey, SignatureScheme};

    fn sample_pk(byte: u8) -> PublicKey {
        PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32::from_bytes([byte; 32]),
        }
    }

    #[test]
    fn inspect_result_9216_cap_error_clamped_and_fallible_try_encode_never_panic() {
        // C-17: InspectResult fits max RadixAccountProof (8,496 B) and full 9,216 B cap without
        // panicking, and returns Err(WireError::LengthOverflow) at 9,217 B via try_encode().
        let mk_inspect = |proof_len: usize| NodeRpcResponse::InspectResult {
            kind: 1,
            target_hex: "aa".repeat(32),
            address: Address::from_bytes([0x11; 32]),
            balance: Amount::from_bits(50_000),
            nonce: 7,
            daily_limit: Amount::from_bits(10_000),
            daily_spent: Amount::from_bits(500),
            current_day: 20_819,
            key_record_commitment: Hash32::ZERO,
            public_key: sample_pk(2),
            last_touched_epoch: EpochId(99),
            epoch: EpochId(100),
            authenticated_root: Hash32::from_bytes([0x33; 32]),
            inclusion_proof_bytes: vec![0x5a; proof_len],
        };
        for len in [8_496usize, 9_216] {
            let resp = mk_inspect(len);
            let raw = resp.try_encode().expect("proof fits inside 9,216 B cap");
            assert_eq!(raw[0], 13);
            assert_eq!(raw.len(), resp.encoded_size_hint());
            assert_eq!(NodeRpcResponse::decode(&raw), Some(resp));
        }
        let oversized = mk_inspect(9_217);
        assert_eq!(
            oversized.try_encode(),
            Err(WireError::LengthOverflow {
                len: 9_217,
                max: 9_216
            })
        );

        // NodeRpcResponse::error_clamped truncates ASCII & multi-byte UTF-8 safely to <= 256 B.
        let long_ascii = "x".repeat(1_000);
        let err_ascii = NodeRpcResponse::error_clamped(&long_ascii);
        let raw_ascii = err_ascii.try_encode().expect("clamped ASCII error encodes");
        assert_eq!(NodeRpcResponse::decode(&raw_ascii), Some(err_ascii));

        let long_utf8 = "🔥".repeat(100); // 400 bytes, 4 bytes per char
        let err_utf8 = NodeRpcResponse::error_clamped(&long_utf8);
        if let NodeRpcResponse::Error(ref s) = err_utf8 {
            assert_eq!(s.len(), 256);
        } else {
            panic!("expected Error");
        }
        let raw_utf8 = err_utf8.try_encode().expect("clamped UTF-8 error encodes");
        assert_eq!(NodeRpcResponse::decode(&raw_utf8), Some(err_utf8));

        let odd_utf8 = format!("a{}", "€".repeat(100)); // 1 + 300 bytes -> clamps to 1 + 85*3 = 256
        let err_odd = NodeRpcResponse::error_clamped(&odd_utf8);
        if let NodeRpcResponse::Error(ref s) = err_odd {
            assert!(s.len() <= 256);
            assert!(odd_utf8.starts_with(s.as_str()));
        } else {
            panic!("expected Error");
        }
        assert!(err_odd.try_encode().is_ok());

        // Oversized unclamped Error returns Err(WireError::LengthOverflow) instead of panicking.
        assert_eq!(
            NodeRpcResponse::Error("z".repeat(300)).try_encode(),
            Err(WireError::LengthOverflow { len: 300, max: 256 })
        );

        // MAX_LIMITED_KEY_GRANT_BYTES matches LimitedKeyGrant::MAX_RAW_LEN (V3 grant fits!).
        assert_eq!(
            MAX_LIMITED_KEY_GRANT_BYTES,
            xcr_contracts::session_keys::LimitedKeyGrant::MAX_RAW_LEN
        );
    }

    #[test]
    fn swap_accept_cancel_and_holder_consent_rpcs_roundtrip_and_bound() {
        let accept = NodeRpcRequest::AcceptSwapOffer {
            offer_id: Hash32::from_bytes([0x11; 32]),
            taker: Address::from_bytes([0x22; 32]),
            taker_pubkey: sample_pk(3),
            fee: Amount::from_bits(1_000),
            signature_bytes: vec![0x44; 65],
        };
        let cancel = NodeRpcRequest::CancelSwapOffer {
            offer_id: Hash32::from_bytes([0x11; 32]),
            maker: Address::from_bytes([0x55; 32]),
            maker_pubkey: sample_pk(6),
            fee: Amount::from_bits(1_000),
            signature_bytes: vec![0x77; 65],
        };
        let sealed = SealedHolderSignal {
            snapshot_root: [0x10; 32],
            unspent_root: [0x20; 32],
            proposal: [0x30; 32],
            choice: HolderChoiceWire::Yes,
            value: 5_000_000,
            signal_nullifier: [0x40; 32],
            version: 2,
            pool_value_at_snapshot: 100_000_000,
            proof: vec![0xab; 256],
        };
        let sig_bytes = encode_holder_signal_op(&sealed);
        let submit_signal = NodeRpcRequest::SubmitHolderSignal {
            signal_bytes: sig_bytes.clone(),
        };
        let get_tally = NodeRpcRequest::GetHolderTally {
            proposal_id: Hash32::from_bytes([0x30; 32]),
        };

        for (req, expected_tag) in [
            (accept, 217u8),
            (cancel, 218),
            (submit_signal, 219),
            (get_tally, 220),
        ] {
            assert!(!RETIRED_REQUEST_TAGS.contains(&expected_tag));
            let raw = req.try_encode().expect("request encodes");
            assert_eq!(raw[0], expected_tag);
            assert_eq!(raw.len(), req.encoded_size_hint());
            assert_eq!(NodeRpcRequest::decode(&raw), Some(req));
            assert!(NodeRpcRequest::decode(&raw[..raw.len() - 1]).is_none());
        }
        assert_eq!(decode_holder_signal_op(&sig_bytes), Some(sealed));

        let tally_resp = NodeRpcResponse::HolderTally {
            found: true,
            proposal_id: Hash32::from_bytes([0x30; 32]),
            version: 2,
            yes_weight: 500_000,
            no_weight: 2_000_000,
            pool_value_at_snapshot: 10_000_000,
            transparent_yes_weight: 100_000,
            transparent_no_weight: 300_000,
            snapshot_transparent_supply: Some(50_000_000),
            signal_count: 42,
            refuses: true,
        };
        let raw_resp = tally_resp.try_encode().expect("HolderTally encodes");
        assert_eq!(raw_resp[0], 157);
        assert_eq!(raw_resp.len(), tally_resp.encoded_size_hint());
        assert_eq!(NodeRpcResponse::decode(&raw_resp), Some(tally_resp));
    }

    #[test]
    fn omr_digest_reply_xcromr01_roundtrips_and_rejects_corruption() {
        let hint_id = Hash32::from_bytes([0x42; 32]);
        let seqs = [1u64, 7, 42, 9_999];
        let raw = encode_omr_digest_reply(&hint_id, 10, 25, &seqs);
        assert!(raw.starts_with(&OMR_DIGEST_REPLY_MAGIC));
        assert_eq!(raw.len(), OMR_DIGEST_REPLY_HEADER_LEN + seqs.len() * 8);
        assert_eq!(
            decode_omr_digest_reply(&raw),
            Some(OmrDigestReply {
                hint_id,
                covered_from_epoch: 10,
                covered_to_epoch: 25,
                matched_seqs: seqs.to_vec(),
            })
        );
        // Truncated, bad magic, or trailing byte fails closed.
        assert!(decode_omr_digest_reply(&raw[..raw.len() - 1]).is_none());
        let mut bad_magic = raw.clone();
        bad_magic[0] ^= 0xFF;
        assert!(decode_omr_digest_reply(&bad_magic).is_none());
        let mut trailing = raw;
        trailing.push(0);
        assert!(decode_omr_digest_reply(&trailing).is_none());
    }

    #[test]
    fn a3_high_02_stealth_rpc_responses_accept_ml_kem_1024_and_v4_outputs() {
        let kem1024 = vec![0x77; xcr_crypto::ML_KEM_1024.ciphertext_bytes];
        let kem768 = vec![0x66; xcr_crypto::ML_KEM_768.ciphertext_bytes];
        let addr = Address::from_bytes([0x11; 32]);
        let amt = Amount::from_bits(1_000_000);
        let eph = [0x22; 32];
        let janus = [0x33; 16];
        let memo = vec![0x44; 92];
        let out_ct = vec![0x55; xcr_crypto::MAX_STEALTH_OUT_CIPHERTEXT_BYTES];

        for kem in [kem768, kem1024.clone()] {
            let responses = [
                NodeRpcResponse::StealthOutputs {
                    outputs: vec![(addr, amt, eph, 0xaa, kem.clone())],
                },
                NodeRpcResponse::StealthOutputsV2 {
                    outputs: vec![(addr, amt, eph, 0xaa, memo.clone(), kem.clone())],
                },
                NodeRpcResponse::StealthOutputsV3 {
                    outputs: vec![(
                        addr,
                        amt,
                        eph,
                        0xaa,
                        memo.clone(),
                        kem.clone(),
                        janus,
                        out_ct.clone(),
                    )],
                },
                NodeRpcResponse::StealthOutputsSince {
                    outputs: vec![(
                        addr,
                        amt,
                        eph,
                        0xaa,
                        memo.clone(),
                        kem.clone(),
                        janus,
                        out_ct.clone(),
                    )],
                    next_seq: 42,
                    total_seq: 100,
                    has_more: true,
                },
                NodeRpcResponse::StealthAnnouncementsBySeq {
                    records: vec![(
                        41,
                        (
                            addr,
                            amt,
                            eph,
                            0xaa,
                            memo.clone(),
                            kem.clone(),
                            janus,
                            out_ct.clone(),
                        ),
                    )],
                },
            ];
            for resp in responses {
                let raw = resp.try_encode().expect("ML-KEM-768/1024 stealth response");
                assert_eq!(raw.len(), resp.encoded_size_hint());
                assert_eq!(NodeRpcResponse::decode(&raw), Some(resp));
            }
        }

        // AnnounceStealthOutputV3 accepts a full V4 ML-KEM-1024 stealth payload up to
        // MAX_STEALTH_OUTPUT_V3_BYTES (2,679 B).
        let v4_ann = NodeRpcRequest::AnnounceStealthOutputV3 {
            output_bytes: vec![0x88; MAX_STEALTH_OUTPUT_V3_BYTES],
            encrypted_memo: Vec::new(),
        };
        let v4_raw = v4_ann.try_encode().expect("V4 stealth output fits cap");
        assert_eq!(NodeRpcRequest::decode(&v4_raw), Some(v4_ann));

        // Invalid KEM lengths fail closed in try_encode without panicking.
        let bad = NodeRpcResponse::StealthOutputsV3 {
            outputs: vec![(
                addr,
                amt,
                eph,
                0xaa,
                Vec::new(),
                vec![0x99; 1087],
                janus,
                Vec::new(),
            )],
        };
        assert!(bad.try_encode().is_err());
    }

    #[test]
    fn a3_med_02_script_vault_witness_and_execute_bundle_accept_pq_sizes() {
        let vault_req = NodeRpcRequest::SpendScriptVault {
            vault_id: Hash32::from_bytes([0x20; 32]),
            script_bytes: vec![0x01; 32],
            witness_bytes: vec![0xaa; MAX_SCRIPT_VAULT_WITNESS_BYTES],
            payouts: vec![(Address::from_bytes([0x30; 32]), Amount::from_bits(50_000))],
        };
        let raw_v = vault_req.try_encode().expect("PQ vault witness fits");
        assert_eq!(NodeRpcRequest::decode(&raw_v), Some(vault_req));

        let too_big_v = NodeRpcRequest::SpendScriptVault {
            vault_id: Hash32::from_bytes([0x20; 32]),
            script_bytes: vec![0x01; 32],
            witness_bytes: vec![0xaa; MAX_SCRIPT_VAULT_WITNESS_BYTES + 1],
            payouts: vec![(Address::from_bytes([0x30; 32]), Amount::from_bits(50_000))],
        };
        assert!(too_big_v.try_encode().is_err());

        let bundle_req = NodeRpcRequest::ExecuteBundle {
            batch_id: Hash32::from_bytes([0x40; 32]),
            sender: Address::from_bytes([0x30; 32]),
            sender_pubkey: sample_pk(7),
            ops_bytes: vec![0xbb; MAX_EXECUTE_BUNDLE_OPS_BYTES],
            max_xcr_debit: Amount::from_bits(100_000),
            fee: Amount::from_bits(2_000),
            salt: [0x11; 16],
            signature_bytes: vec![0x42; 65],
        };
        let raw_b = bundle_req.try_encode().expect("PQ bundle ops fit");
        assert_eq!(NodeRpcRequest::decode(&raw_b), Some(bundle_req));

        let too_big_b = NodeRpcRequest::ExecuteBundle {
            batch_id: Hash32::from_bytes([0x40; 32]),
            sender: Address::from_bytes([0x30; 32]),
            sender_pubkey: sample_pk(7),
            ops_bytes: vec![0xbb; MAX_EXECUTE_BUNDLE_OPS_BYTES + 1],
            max_xcr_debit: Amount::from_bits(100_000),
            fee: Amount::from_bits(2_000),
            salt: [0x11; 16],
            signature_bytes: vec![0x42; 65],
        };
        assert!(too_big_b.try_encode().is_err());
    }

    #[test]
    fn omr_digest_response_requires_xomr_magic_and_rejects_xcromr01() {
        let mut valid_xomr = Vec::from(OMR_WIRE_MAGIC);
        valid_xomr.extend_from_slice(&[0x12; 64]);
        let ok_resp = NodeRpcResponse::OmrDigestResponse {
            found: true,
            hint_id: Hash32::from_bytes([0x55; 32]),
            covered_from_epoch: 10,
            covered_to_epoch: 20,
            digest_bytes: valid_xomr,
        };
        let raw = ok_resp.try_encode().expect("valid XOMR digest encodes");
        assert_eq!(NodeRpcResponse::decode(&raw), Some(ok_resp.clone()));

        // Empty digest_bytes (when found == false) is also valid.
        let empty_resp = NodeRpcResponse::OmrDigestResponse {
            found: false,
            hint_id: Hash32::from_bytes([0x55; 32]),
            covered_from_epoch: 0,
            covered_to_epoch: 0,
            digest_bytes: Vec::new(),
        };
        let raw_empty = empty_resp.try_encode().expect("empty OMR digest encodes");
        assert_eq!(NodeRpcResponse::decode(&raw_empty), Some(empty_resp));

        // `RA2-LOW-03`: Mismatched `found` vs `digest_bytes.is_empty()` MUST be rejected on BOTH
        // `try_encode` and `decode`!
        let found_true_empty = NodeRpcResponse::OmrDigestResponse {
            found: true,
            hint_id: Hash32::from_bytes([0x55; 32]),
            covered_from_epoch: 10,
            covered_to_epoch: 20,
            digest_bytes: Vec::new(),
        };
        assert!(found_true_empty.try_encode().is_err());
        let mut raw_true_empty = raw_empty.clone();
        raw_true_empty[1] = 1;
        assert_eq!(NodeRpcResponse::decode(&raw_true_empty), None);

        let found_false_nonempty = NodeRpcResponse::OmrDigestResponse {
            found: false,
            hint_id: Hash32::from_bytes([0x55; 32]),
            covered_from_epoch: 10,
            covered_to_epoch: 20,
            digest_bytes: match ok_resp {
                NodeRpcResponse::OmrDigestResponse { digest_bytes, .. } => digest_bytes,
                _ => unreachable!(),
            },
        };
        assert!(found_false_nonempty.try_encode().is_err());
        let mut raw_false_nonempty = raw.clone();
        raw_false_nonempty[1] = 0;
        assert_eq!(NodeRpcResponse::decode(&raw_false_nonempty), None);

        // Plaintext `XCROMR01` payload MUST be rejected on both encode and decode!
        let plaintext_xcromr01 = encode_omr_digest_reply(&Hash32([0x55; 32]), 10, 20, &[1, 2, 3]);
        assert!(plaintext_xcromr01.starts_with(b"XCROMR01"));
        let bad_resp = NodeRpcResponse::OmrDigestResponse {
            found: true,
            hint_id: Hash32::from_bytes([0x55; 32]),
            covered_from_epoch: 10,
            covered_to_epoch: 20,
            digest_bytes: plaintext_xcromr01.clone(),
        };
        assert!(bad_resp.try_encode().is_err());

        // Hand-craft a raw tag-155 wire frame containing `XCROMR01` and verify decode rejects it!
        let mut raw_bad = vec![155u8, 1u8];
        raw_bad.extend_from_slice(&[0x55; 32]);
        raw_bad.extend_from_slice(&10u64.to_le_bytes());
        raw_bad.extend_from_slice(&20u64.to_le_bytes());
        raw_bad.extend_from_slice(&(plaintext_xcromr01.len() as u32).to_le_bytes());
        raw_bad.extend_from_slice(&plaintext_xcromr01);
        assert_eq!(NodeRpcResponse::decode(&raw_bad), None);
    }

    #[test]
    fn stage2_orphan_rpc_tags_102_to_119_and_fee_market_4d_roundtrip() {
        let pk = sample_pk(9);
        let addr = Address::from_bytes([0x21; 32]);
        let h = Hash32::from_bytes([0x31; 32]);
        let amt = Amount::from_bits(5_000);
        let sig = vec![0x42; 65];
        let msig = vec![0x43; 128];

        let reqs: Vec<(u8, NodeRpcRequest)> = vec![
            (
                102,
                NodeRpcRequest::SubmitConsensusTx {
                    tx_bytes: vec![0x01; 128],
                },
            ),
            (
                103,
                NodeRpcRequest::PoolLiquidityWithCurve {
                    is_remove: false,
                    tx_id: h,
                    provider: addr,
                    provider_pubkey: pk,
                    asset_id: h,
                    xcr_amount: amt,
                    asset_units_or_lp_shares: 10_000,
                    curve_kind: 1,
                    stableswap_amp: 100,
                    fee: amt,
                    salt: [0x11; 16],
                    signature_bytes: sig.clone(),
                },
            ),
            (
                104,
                NodeRpcRequest::SwapStableSwap {
                    tx_id: h,
                    trader: addr,
                    trader_pubkey: pk,
                    pool_key: h,
                    is_buy_asset: true,
                    amount_in: 50_000,
                    min_out: 49_500,
                    fee: amt,
                    salt: [0x12; 16],
                    signature_bytes: sig.clone(),
                },
            ),
            (
                105,
                NodeRpcRequest::SubmitBatchAuctionCommit {
                    commit_id: h,
                    owner: addr,
                    owner_pubkey: pk,
                    asset_id: h,
                    commit_wave: 7,
                    ciphertext_hash: h,
                    bond_fee: amt,
                    signature_bytes: sig.clone(),
                },
            ),
            (
                106,
                NodeRpcRequest::RevealBatchAuctionOrder {
                    commit_id: h,
                    asset_id: h,
                    auction_id: h,
                    reveal_wave: 8,
                    order_bytes: vec![0xaa; BATCH_AUCTION_ORDER_WIRE_BYTES],
                    salt: [0x13; 32],
                },
            ),
            (
                107,
                NodeRpcRequest::ClearBatchAuction {
                    asset_id: h,
                    auction_id: h,
                    orders: vec![
                        vec![0xbb; 5_509],
                        vec![0xbc; 30_007],
                        vec![0xbd; BATCH_AUCTION_ORDER_WIRE_BYTES],
                    ],
                },
            ),
            (
                108,
                NodeRpcRequest::SubmitAtomicOpBundle {
                    bundle_bytes: vec![0xcc; 256],
                    sender_pubkey: pk,
                    signature_bytes: sig.clone(),
                },
            ),
            (
                109,
                NodeRpcRequest::UpsertAgentQuotaPolicy {
                    tx_id: h,
                    owner: addr,
                    owner_pubkey: pk,
                    policy_bytes: vec![0xdd; 160],
                    fee: amt,
                    signature_bytes: sig.clone(),
                },
            ),
            (
                110,
                NodeRpcRequest::ExecuteAgentQuotaSpend {
                    tx_id: h,
                    owner: addr,
                    agent_pubkey: pk,
                    recipient: Address::from_bytes([0x22; 32]),
                    amount: amt,
                    fee: amt,
                    epoch: 55,
                    salt: [0x14; 16],
                    agent_signature_bytes: sig.clone(),
                },
            ),
            (
                111,
                NodeRpcRequest::ClaimDtnOfflineVoucher {
                    voucher_bytes: vec![0xee; 300],
                    hop_count: 4,
                },
            ),
            (
                112,
                NodeRpcRequest::ClaimHtlcBtcSpv {
                    escrow_id: h,
                    preimage: [0x15; 32],
                    witness_bytes: vec![0xef; 512],
                    expected_prev_block_hash_le: Some([0x16; 32]),
                    raw_btc_tx: vec![0x02; 220],
                },
            ),
            (
                113,
                NodeRpcRequest::RegisterMultisigEscapePolicy {
                    account: addr,
                    presented_pubkey: pk,
                    policy_bytes: vec![0x71; 192],
                    fee: amt,
                    multisig_sig_bytes: msig.clone(),
                },
            ),
            (
                114,
                NodeRpcRequest::RotateMultisigWithEscape {
                    account: addr,
                    previous_pubkey: pk,
                    new_pubkey: sample_pk(10),
                    generation: 2,
                    effective_epoch: EpochId(900),
                    policy_bytes: vec![0x72; 192],
                    escape_shares_bytes: vec![0x73; 256],
                    new_key_pop_sig: msig,
                },
            ),
            (
                115,
                NodeRpcRequest::ClaimCrossShardReceipt {
                    dest_shard: 2,
                    receipt_bytes: vec![0x81; 200],
                    proof_bytes: vec![0x82; 320],
                    expected_source_outbound_root: h,
                },
            ),
            (
                116,
                NodeRpcRequest::RegisterExtensionRollup {
                    entry_bytes: vec![0x91; 256],
                    owner_pubkey: pk,
                    fee: amt,
                    signature_bytes: sig.clone(),
                },
            ),
            (
                117,
                NodeRpcRequest::SubmitExtensionBatchWithDa {
                    submission_bytes: vec![0x92; 512],
                    da_commitment_bytes: vec![0x93; 64],
                    matrix_k: Some(16),
                    da_samples_bytes: vec![0x94; 1_024],
                },
            ),
            (
                118,
                NodeRpcRequest::GetFeeMarket4D {
                    account: Some(addr),
                    object_id: Some(h),
                },
            ),
            (
                119,
                NodeRpcRequest::ReviveArchivedAccount {
                    tx_id: h,
                    archive_root: h,
                    leaf_bytes: vec![0xa1; 256],
                    inclusion_proof_bytes: vec![0xa2; 512],
                    key_bundle_bytes: vec![0xa3; 64],
                    auth_signature_bytes: sig,
                    fee: amt,
                },
            ),
        ];

        for (tag, req) in reqs {
            assert!(!RETIRED_REQUEST_TAGS.contains(&tag));
            let raw = req.try_encode().expect("Stage-2 RPC encodes");
            assert_eq!(raw[0], tag);
            assert_eq!(raw.len(), req.encoded_size_hint());
            assert_eq!(NodeRpcRequest::decode(&raw), Some(req));
            assert!(NodeRpcRequest::decode(&raw[..raw.len() - 1]).is_none());
        }

        let fee_resp = NodeRpcResponse::FeeMarket4DInfo {
            epoch: EpochId(123),
            compute_price_bits: 100,
            bandwidth_price_bits: 200,
            state_growth_price_bits: 300,
            verify_price_bits: 400,
            state_bond_per_byte_bits: 500,
            locked_bond_bits: 600_000,
        };
        let raw_fee = fee_resp.try_encode().expect("FeeMarket4DInfo encodes");
        assert_eq!(raw_fee[0], 158);
        assert_eq!(raw_fee.len(), fee_resp.encoded_size_hint());
        assert_eq!(NodeRpcResponse::decode(&raw_fee), Some(fee_resp));
    }

    #[test]
    fn xomi_pool_note_omr_item_round_trips_production_and_rejects_toy_params() {
        use xcr_crypto::omr::{
            OMR_TAG_BYTES, OMR_TAG_KEM_CT_BYTES, OmrClue, OmrItem, OmrParams, OmrPayloadTag,
        };
        use xcr_crypto::x25519_basepoint;

        let eph_pk = x25519_basepoint(&[0x42; 32]);
        assert!(xcr_crypto::is_canonical_high_order_x25519_point(&eph_pk));

        let make_item = |params: &OmrParams| OmrItem {
            clue: OmrClue {
                a: (0..params.pvw_n)
                    .map(|i| ((i as u64 * 7 + 3) % params.bfv.t) as u16)
                    .collect(),
                b: (0..params.pvw_ell)
                    .map(|i| ((i as u64 * 11 + 5) % params.bfv.t) as u16)
                    .collect(),
            },
            payload: vec![0x5a; 64],
            tag: OmrPayloadTag {
                ephemeral_pk: eph_pk,
                kem_ct: vec![0x3c; OMR_TAG_KEM_CT_BYTES],
                mac: [0x99; OMR_TAG_BYTES],
            },
        };

        // 1. Both production profiles round-trip cleanly.
        for prod in [OmrParams::PRODUCTION, OmrParams::PRODUCTION_LOW_FP] {
            let item = make_item(&prod);
            let wire = encode_pool_note_omr_item(&prod, &item).expect("production XOMI encodes");
            assert_eq!(&wire[..4], &POOL_NOTE_OMR_ITEM_MAGIC);
            let decoded =
                decode_pool_note_omr_item(&wire).expect("production XOMI must decode cleanly");
            assert_eq!(
                decoded,
                PoolNoteOmrItemWire {
                    params: prod,
                    item: item.clone(),
                }
            );
            // Truncation & trailing garbage are rejected.
            assert!(decode_pool_note_omr_item(&wire[..wire.len() - 1]).is_none());
            let mut trailed = wire.clone();
            trailed.push(0);
            assert!(decode_pool_note_omr_item(&trailed).is_none());
            let mut bad_magic = wire.clone();
            bad_magic[3] = b'R';
            assert!(decode_pool_note_omr_item(&bad_magic).is_none());
        }

        // 2. Toy `OmrParams::TEST_FAST` is strictly rejected by BOTH encoder and decoder!
        let toy_item = make_item(&OmrParams::TEST_FAST);
        assert!(encode_pool_note_omr_item(&OmrParams::TEST_FAST, &toy_item).is_err());
        let raw_toy = encode_pool_note_omr_item_checked(&OmrParams::TEST_FAST, &toy_item)
            .expect("internal framing for toy downgrade test");
        assert!(
            decode_pool_note_omr_item(&raw_toy).is_none(),
            "production XOMI decoder MUST reject toy OmrParams::TEST_FAST"
        );

        // 3. Low-order / non-canonical X25519 ephemeral_pk rejected on encode & decode!
        let mut bad_pk_item = make_item(&OmrParams::PRODUCTION);
        bad_pk_item.tag.ephemeral_pk = [0u8; 32];
        assert!(encode_pool_note_omr_item(&OmrParams::PRODUCTION, &bad_pk_item).is_err());
        let valid_wire =
            encode_pool_note_omr_item(&OmrParams::PRODUCTION, &make_item(&OmrParams::PRODUCTION))
                .unwrap();
        let eph_off = valid_wire.len() - (32 + 4 + OMR_TAG_KEM_CT_BYTES + OMR_TAG_BYTES);
        let mut low_order_wire = valid_wire.clone();
        low_order_wire[eph_off..eph_off + 32].fill(0);
        assert!(decode_pool_note_omr_item(&low_order_wire).is_none());

        // 4. Empty payload and wrong kem_ct length rejected!
        let mut empty_payload = make_item(&OmrParams::PRODUCTION);
        empty_payload.payload.clear();
        assert!(encode_pool_note_omr_item(&OmrParams::PRODUCTION, &empty_payload).is_err());
        let mut bad_kem = make_item(&OmrParams::PRODUCTION);
        bad_kem.tag.kem_ct.pop();
        assert!(encode_pool_note_omr_item(&OmrParams::PRODUCTION, &bad_kem).is_err());
    }

    #[test]
    fn tag_113_and_119_roundtrip_slh_dsa_256s_multisig_pop_and_hybrid87_bundles() {
        use xcr_contracts::key_rotation::MAX_MULTISIG_ESCAPE_POP_ENVELOPE_BYTES;

        let addr = Address::from_bytes([11; 32]);
        let pk = sample_pk(12);
        let h = Hash32([13; 32]);
        let amt = Amount::from_credits(2).unwrap();

        // 1. Tag 113 (`RegisterMultisigEscapePolicy`): 8-of-8 SLH-DSA-256s XCRPOP01 bundle
        //    (`312,946 B` > old `MultisigSig` cap `294,953 B`, <= `369,002 B`).
        let pop_8_of_8 = vec![0x5A; 312_946];
        let req_113 = NodeRpcRequest::RegisterMultisigEscapePolicy {
            account: addr,
            presented_pubkey: pk,
            policy_bytes: vec![0x71; 512],
            fee: amt,
            multisig_sig_bytes: pop_8_of_8,
        };
        let wire_113 = req_113
            .try_encode()
            .expect("8-of-8 SLH-DSA-256s XCRPOP01 RegisterMultisigEscapePolicy must encode");
        assert_eq!(wire_113[0], 113);
        assert_eq!(wire_113.len(), req_113.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&wire_113), Some(req_113));

        // Exceeding MAX_MULTISIG_ESCAPE_POP_ENVELOPE_BYTES is rejected cleanly without panicking.
        let oversized_113 = NodeRpcRequest::RegisterMultisigEscapePolicy {
            account: addr,
            presented_pubkey: pk,
            policy_bytes: vec![0x71; 64],
            fee: amt,
            multisig_sig_bytes: vec![0x5A; MAX_MULTISIG_ESCAPE_POP_ENVELOPE_BYTES + 1],
        };
        assert!(oversized_113.try_encode().is_err());

        // 2. Tag 119 (`ReviveArchivedAccount`): multi-signer SLH-DSA-256s HybridMultisig
        //    (`~239 KiB`) + HybridMlDsa87 (`2,624 B`) key bundle.
        let req_119 = NodeRpcRequest::ReviveArchivedAccount {
            tx_id: h,
            archive_root: h,
            leaf_bytes: vec![0xA1; 256],
            inclusion_proof_bytes: vec![0xA2; 512],
            key_bundle_bytes: vec![0xA3; xcr_crypto::HYBRID87_KEY_BUNDLE_BYTES],
            auth_signature_bytes: vec![0xA4; 239_000],
            fee: amt,
        };
        let wire_119 = req_119.try_encode().expect(
            "SLH-DSA-256s HybridMultisig + HybridMlDsa87 ReviveArchivedAccount must encode",
        );
        assert_eq!(wire_119[0], 119);
        assert_eq!(wire_119.len(), req_119.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&wire_119), Some(req_119));

        // Exceeding HYBRID87_KEY_BUNDLE_BYTES is rejected cleanly without panicking.
        let oversized_kb_119 = NodeRpcRequest::ReviveArchivedAccount {
            tx_id: h,
            archive_root: h,
            leaf_bytes: vec![0xA1; 64],
            inclusion_proof_bytes: vec![0xA2; 64],
            key_bundle_bytes: vec![0xA3; xcr_crypto::HYBRID87_KEY_BUNDLE_BYTES + 1],
            auth_signature_bytes: vec![0xA4; 64],
            fee: amt,
        };
        assert!(oversized_kb_119.try_encode().is_err());
    }

    #[test]
    fn cr12_chunked_omr_hi08_u128_lp_burn_md10_omr_put_and_md18_multisig_batch_auction() {
        let h = Hash32([0x51; 32]);
        let pk = sample_pk(19);
        let addr = Address::from_bytes([0x61; 32]);
        let amt = Amount::from_credits(10).unwrap();

        // 1. CR-12: Chunked production OMR RPC tags (`223`, `224`, `159`, `160`).
        assert!(!RETIRED_REQUEST_TAGS.contains(&223));
        assert!(!RETIRED_REQUEST_TAGS.contains(&224));
        assert!(!RETIRED_RESPONSE_TAGS.contains(&159));
        assert!(!RETIRED_RESPONSE_TAGS.contains(&160));
        assert_eq!(MAX_OMR_PARAMS_PROFILE, 1);
        assert_eq!(
            omr_params_for_profile(OMR_PARAMS_PROFILE_PRODUCTION),
            Some(xcr_crypto::omr::OmrParams::PRODUCTION)
        );
        assert_eq!(
            omr_params_for_profile(OMR_PARAMS_PROFILE_PRODUCTION_LOW_FP),
            Some(xcr_crypto::omr::OmrParams::PRODUCTION_LOW_FP)
        );
        // `RA1-C2`: Retired unsafe compact profile `2` and any unknown profile MUST be rejected.
        assert_eq!(omr_params_for_profile(2), None);
        assert_eq!(omr_params_for_profile(MAX_OMR_PARAMS_PROFILE + 1), None);

        let submit_chunk = NodeRpcRequest::SubmitOmrHintChunk {
            hint_id: h,
            total_bytes: MAX_OMR_COMPRESSED_DK_BYTES as u32,
            chunk_index: 0,
            total_chunks: 192,
            k_max: 64,
            params_profile: OMR_PARAMS_PROFILE_PRODUCTION_LOW_FP,
            chunk_data: vec![0xab; OMR_WIRE_CHUNK_BYTES],
        };
        let raw_submit = submit_chunk.try_encode().expect("tag 223 encodes");
        assert_eq!(raw_submit[0], 223);
        assert_eq!(raw_submit.len(), submit_chunk.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&raw_submit), Some(submit_chunk));

        // Oversized chunk, invalid chunk_index >= total_chunks, >256 chunks, >96 MiB, bad profile rejected.
        let oversized_chunk_req = NodeRpcRequest::SubmitOmrHintChunk {
            hint_id: h,
            total_bytes: 100,
            chunk_index: 0,
            total_chunks: 1,
            k_max: 4,
            params_profile: 0,
            chunk_data: vec![0xab; OMR_WIRE_CHUNK_BYTES + 1],
        };
        assert!(oversized_chunk_req.try_encode().is_err());
        let mut raw_oversized_chunk = vec![223u8];
        raw_oversized_chunk.extend_from_slice(h.as_bytes());
        raw_oversized_chunk.extend_from_slice(&100u32.to_le_bytes());
        raw_oversized_chunk.extend_from_slice(&0u16.to_le_bytes());
        raw_oversized_chunk.extend_from_slice(&1u16.to_le_bytes());
        raw_oversized_chunk.extend_from_slice(&4u16.to_le_bytes());
        raw_oversized_chunk.push(0u8);
        raw_oversized_chunk.extend_from_slice(&((OMR_WIRE_CHUNK_BYTES + 1) as u32).to_le_bytes());
        raw_oversized_chunk.resize(raw_oversized_chunk.len() + OMR_WIRE_CHUNK_BYTES + 1, 0xab);
        assert_eq!(NodeRpcRequest::decode(&raw_oversized_chunk), None);

        for bad_req in [
            NodeRpcRequest::SubmitOmrHintChunk {
                hint_id: h,
                total_bytes: 100,
                chunk_index: 2,
                total_chunks: 2,
                k_max: 4,
                params_profile: 0,
                chunk_data: vec![0xab; 16],
            },
            NodeRpcRequest::SubmitOmrHintChunk {
                hint_id: h,
                total_bytes: (MAX_OMR_COMPRESSED_DK_BYTES as u32) + 1,
                chunk_index: 0,
                total_chunks: 1,
                k_max: 4,
                params_profile: 0,
                chunk_data: vec![0xab; 16],
            },
            NodeRpcRequest::SubmitOmrHintChunk {
                hint_id: h,
                total_bytes: 100,
                chunk_index: 0,
                total_chunks: MAX_OMR_HINT_CHUNKS + 1,
                k_max: 4,
                params_profile: 0,
                chunk_data: vec![0xab; 16],
            },
            NodeRpcRequest::SubmitOmrHintChunk {
                hint_id: h,
                total_bytes: 100,
                chunk_index: 0,
                total_chunks: 1,
                k_max: 4,
                params_profile: MAX_OMR_PARAMS_PROFILE + 1,
                chunk_data: vec![0xab; 16],
            },
        ] {
            assert!(bad_req.try_encode().is_err());
            assert_eq!(NodeRpcRequest::decode(&bad_req.encode()), None);
        }

        let fetch_chunk = NodeRpcRequest::FetchOmrDigestChunk {
            epoch: EpochId(777),
            hint_id: h,
            chunk_index: 5,
        };
        let raw_fetch = fetch_chunk.try_encode().expect("tag 224 encodes");
        assert_eq!(raw_fetch[0], 224);
        assert_eq!(NodeRpcRequest::decode(&raw_fetch), Some(fetch_chunk));

        let ack = NodeRpcResponse::OmrHintChunkAck {
            hint_id: h,
            accepted: true,
            complete: true,
            received_chunks: 12,
            total_chunks: 12,
            message: "hint complete".to_owned(),
        };
        let raw_ack = ack.try_encode().expect("tag 159 encodes");
        assert_eq!(raw_ack[0], 159);
        assert_eq!(NodeRpcResponse::decode(&raw_ack), Some(ack));

        let bad_ack = NodeRpcResponse::OmrHintChunkAck {
            hint_id: h,
            accepted: true,
            complete: true,
            received_chunks: 11,
            total_chunks: 12,
            message: "impossible complete".to_owned(),
        };
        assert!(bad_ack.try_encode().is_err());
        assert_eq!(NodeRpcResponse::decode(&bad_ack.encode()), None);

        let digest_chunk = NodeRpcResponse::OmrDigestChunk {
            epoch: EpochId(777),
            hint_id: h,
            total_bytes: 1_048_576,
            chunk_index: 1,
            total_chunks: 2,
            payload_bytes: 1_280,
            chunk_data: vec![0xcd; OMR_WIRE_CHUNK_BYTES],
        };
        let raw_digest = digest_chunk.try_encode().expect("tag 160 encodes");
        assert_eq!(raw_digest[0], 160);
        assert_eq!(NodeRpcResponse::decode(&raw_digest), Some(digest_chunk));

        let empty_digest_chunk = NodeRpcResponse::OmrDigestChunk {
            epoch: EpochId(777),
            hint_id: h,
            total_bytes: 0,
            chunk_index: 0,
            total_chunks: 0,
            payload_bytes: 0,
            chunk_data: Vec::new(),
        };
        assert_eq!(
            NodeRpcResponse::decode(&empty_digest_chunk.try_encode().unwrap()),
            Some(empty_digest_chunk)
        );

        let bad_digest_chunk = NodeRpcResponse::OmrDigestChunk {
            epoch: EpochId(777),
            hint_id: h,
            total_bytes: 100,
            chunk_index: 2,
            total_chunks: 2,
            payload_bytes: 64,
            chunk_data: vec![0xcd; 16],
        };
        assert!(bad_digest_chunk.try_encode().is_err());
        assert_eq!(NodeRpcResponse::decode(&bad_digest_chunk.encode()), None);

        // 2. HI-08: `PoolLiquidityWithCurve` (tag 103) carries full `u128` LP share burns > u64::MAX!
        let deep_lp_burn: u128 = u128::from(u64::MAX) + 987_654_321_000;
        let lp_req = NodeRpcRequest::PoolLiquidityWithCurve {
            is_remove: true,
            tx_id: h,
            provider: addr,
            provider_pubkey: pk,
            asset_id: h,
            xcr_amount: Amount::ZERO,
            asset_units_or_lp_shares: deep_lp_burn,
            curve_kind: 1,
            stableswap_amp: 200,
            fee: amt,
            salt: [0x22; 16],
            signature_bytes: vec![0x33; 65],
        };
        let raw_lp = lp_req.try_encode().expect("HI-08 u128 LP burn encodes");
        assert_eq!(raw_lp[0], 103);
        assert_eq!(raw_lp.len(), lp_req.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&raw_lp), Some(lp_req));

        // 3. MD-10: `OmrDigestBytes::put` never panics even on invalid `XCROMR01` payload;
        //    `try_encode()` returns `Err` and `decode()` strictly rejects it!
        let bad_omr_resp = NodeRpcResponse::OmrDigestResponse {
            found: true,
            hint_id: h,
            covered_from_epoch: 1,
            covered_to_epoch: 10,
            digest_bytes: encode_omr_digest_reply(&h, 1, 10, &[1, 2]),
        };
        assert!(bad_omr_resp.try_encode().is_err());
        let non_panicking_raw = bad_omr_resp.encode();
        assert_eq!(NodeRpcResponse::decode(&non_panicking_raw), None);

        // 4. MD-18: `ClearBatchAuction` (tag 107) accepts full `HybridMultisig` (`64 KiB + 256 B`)
        //    signed orders while keeping aggregate clear payloads strictly within gossip limits!
        let multisig_order = vec![0xee; MAX_SIGNED_BATCH_AUCTION_ORDER_WIRE_BYTES];
        let clear_multisig = NodeRpcRequest::ClearBatchAuction {
            asset_id: h,
            auction_id: h,
            orders: vec![multisig_order.clone(), multisig_order],
        };
        let raw_clear = clear_multisig
            .try_encode()
            .expect("MD-18 HybridMultisig ClearBatchAuction encodes");
        assert_eq!(raw_clear[0], 107);
        assert!(raw_clear.len() <= crate::p2p::MAX_GOSSIPED_CONTRACT_RPC_BYTES);
        assert_eq!(NodeRpcRequest::decode(&raw_clear), Some(clear_multisig));

        // 20 compact orders still fit cleanly.
        let twenty_compact = NodeRpcRequest::ClearBatchAuction {
            asset_id: h,
            auction_id: h,
            orders: vec![vec![0xaa; 5_500]; MAX_BATCH_AUCTION_ORDERS_PER_RPC],
        };
        assert_eq!(
            NodeRpcRequest::decode(&twenty_compact.try_encode().unwrap()),
            Some(twenty_compact)
        );

        // Exceeding per-order bound OR aggregate gossip bound fails cleanly without panicking.
        let oversized_order = NodeRpcRequest::ClearBatchAuction {
            asset_id: h,
            auction_id: h,
            orders: vec![vec![0xff; MAX_SIGNED_BATCH_AUCTION_ORDER_WIRE_BYTES + 1]],
        };
        assert!(oversized_order.try_encode().is_err());
        assert_eq!(NodeRpcRequest::decode(&oversized_order.encode()), None);

        let over_aggregate = NodeRpcRequest::ClearBatchAuction {
            asset_id: h,
            auction_id: h,
            orders: vec![vec![0xee; MAX_SIGNED_BATCH_AUCTION_ORDER_WIRE_BYTES]; 13],
        };
        assert!(over_aggregate.try_encode().is_err());
        assert_eq!(NodeRpcRequest::decode(&over_aggregate.encode()), None);
    }

    #[test]
    fn rpc_request_tag_0xff_extended_escape_reservation_and_clean_rejection() {
        assert_eq!(RPC_REQUEST_TAG_EXTENDED, 0xFF);
        assert!(!RETIRED_REQUEST_TAGS.contains(&RPC_REQUEST_TAG_EXTENDED));

        // Helper parses valid `0xFF || u16_le || payload` and rejects short or non-0xFF slices.
        assert_eq!(decode_extended_rpc_request_tag(&[]), None);
        assert_eq!(decode_extended_rpc_request_tag(&[0xFF]), None);
        assert_eq!(decode_extended_rpc_request_tag(&[0xFF, 0x01]), None);
        assert_eq!(decode_extended_rpc_request_tag(&[0x01, 0x00, 0x00]), None);
        assert_eq!(
            decode_extended_rpc_request_tag(&[0xFF, 0x34, 0x12, 0xAA, 0xBB]),
            Some((0x1234, &[0xAA, 0xBB][..]))
        );

        // `NodeRpcRequest::decode` rejects truncated and unknown extended tags cleanly without
        // misparsing the trailing bytes as a 1-byte tag (e.g. `0x01` = `GetStatus`).
        for wire in [
            vec![RPC_REQUEST_TAG_EXTENDED],
            vec![RPC_REQUEST_TAG_EXTENDED, 0x01],
            vec![RPC_REQUEST_TAG_EXTENDED, 0x00, 0x00],
            vec![RPC_REQUEST_TAG_EXTENDED, 0x01, 0x00],
            vec![RPC_REQUEST_TAG_EXTENDED, 0x01, 0x00, 0x01],
            vec![RPC_REQUEST_TAG_EXTENDED, 0xFF, 0xFF, 0xDE, 0xAD],
        ] {
            assert_eq!(NodeRpcRequest::decode(&wire), None, "accepted {wire:02x?}");

            // Wrapped inside `WithCookie` (`tag 175`) and `WithAdminToken` (`tag 193`), an
            // unknown extended tag must also cleanly decode to `None`.
            let mut with_cookie = vec![175u8];
            with_cookie.extend_from_slice(&[0x11; 8]);
            with_cookie.extend_from_slice(&(wire.len() as u32).to_le_bytes());
            with_cookie.extend_from_slice(&wire);
            assert_eq!(NodeRpcRequest::decode(&with_cookie), None);

            let mut with_admin = vec![193u8];
            with_admin.extend_from_slice(&[0x22; 32]);
            with_admin.extend_from_slice(&(wire.len() as u32).to_le_bytes());
            with_admin.extend_from_slice(&wire);
            assert_eq!(NodeRpcRequest::decode(&with_admin), None);
        }
    }
}
