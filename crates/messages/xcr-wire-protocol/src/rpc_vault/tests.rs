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

//! Hand-built vault, legacy split, cookie and genesis header messages: each comes back
//! unchanged, and the ones past a limit are refused. `rpc/wire_tests.rs` checks every message
//! the tables describe.

use super::*;
use crate::rpc::{NodeRpcRequest, NodeRpcResponse};
use crate::rpc_inheritance::*;
use xcr_crypto::SignatureScheme;
use xcr_primitives::{
    EpochId, KEM_ALG_ML_KEM_768, LEGACY_KEM_CT_BYTES, LEGACY_NOTE_SEALED_BYTES,
    LEGACY_POLICY_VERSION_V1, LegacyAllocation, LegacySplitPolicy, MAX_LEGACY_RECIPIENTS,
};

#[test]
fn vault_legacy_cookie_and_genesis_header_rpcs_roundtrip_exact() {
    let kp = xcr_crypto::Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x15; 32]);
    let pk = kp.public_key();
    let owner = kp.address();
    let alloc1 = LegacyAllocation {
        destination: Address::from_bytes([0x21; 32]),
        share_bps: 6_000,
        kem_alg: KEM_ALG_ML_KEM_768,
        ephemeral_pub: [0x31; 32],
        view_tag: 7,
        kem_ciphertext: vec![0x42; LEGACY_KEM_CT_BYTES],
        sealed_note: [0x55; LEGACY_NOTE_SEALED_BYTES],
    };
    let alloc2 = LegacyAllocation {
        destination: Address::from_bytes([0x22; 32]),
        share_bps: 4_000,
        kem_alg: KEM_ALG_ML_KEM_768,
        ephemeral_pub: [0; 32],
        view_tag: 0,
        kem_ciphertext: Vec::new(),
        sealed_note: [0; LEGACY_NOTE_SEALED_BYTES],
    };
    let policy = LegacySplitPolicy {
        version: LEGACY_POLICY_VERSION_V1,
        owner,
        allocations: vec![alloc1.clone(), alloc2.clone()],
        inactivity_epochs: 525_600,
        grace_epochs: 43_200,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::from_bytes([0x77; 32]),
    };

    let requests = vec![
        NodeRpcRequest::WithCookie {
            cookie: [1, 2, 3, 4, 5, 6, 7, 8],
            inner: Box::new(NodeRpcRequest::GetPqPoolNotes { start_index: 0 }),
        },
        NodeRpcRequest::VaultDeposit(VaultDepositWire {
            tx_id: Hash32([1; 32]),
            owner,
            owner_pubkey: pk,
            amount: Amount::from_credits(100).unwrap(),
            timelock_ms: 86_400_000,
            fee: Amount::from_bits(10),
            salt: [2; 16],
            sig: vec![3; 65],
        }),
        NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
            tx_id: Hash32([4; 32]),
            owner,
            owner_pubkey: pk,
            destination: Address::from_bytes([5; 32]),
            amount: Amount::from_credits(25).unwrap(),
            fee: Amount::from_bits(10),
            salt: [6; 16],
            sig: vec![7; 65],
        }),
        NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
            tx_id: Hash32([8; 32]),
            owner,
            withdrawal_id: 1,
            actor_pubkey: pk,
            is_guardian_wots: true,
            salt: [9; 16],
            sig: vec![10; 2469],
        }),
        NodeRpcRequest::GetVaultState { owner },
        NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
            tx_id: Hash32([11; 32]),
            owner,
            owner_pubkey: pk,
            clear: false,
            policy: Some(policy),
            fee: Amount::from_bits(10),
            salt: [12; 16],
            sig: vec![13; 65],
        }),
        NodeRpcRequest::ProofOfLife(ProofOfLifeWire {
            tx_id: Hash32([14; 32]),
            owner,
            owner_pubkey: pk,
            epoch: EpochId(99),
            salt: [15; 16],
            sig: vec![16; 65],
        }),
        NodeRpcRequest::CancelLegacyClaim(LegacyCancelClaimWire {
            tx_id: Hash32([17; 32]),
            owner,
            actor_pubkey: pk,
            is_guardian_wots: false,
            epoch: EpochId(100),
            salt: [18; 16],
            sig: vec![19; 65],
        }),
        NodeRpcRequest::GetOwnLegacyStatus(LegacyStatusQueryWire {
            owner,
            owner_pubkey: pk,
            epoch: EpochId(101),
            sig: vec![20; 65],
        }),
        NodeRpcRequest::GetFinalizedLegacies { start_index: 5 },
        NodeRpcRequest::UnlockGenesisWithHeaders {
            headers: (0..9u8).map(|i| [0xa0 | i; 80]).collect(),
        },
    ];

    for req in requests {
        let raw = req.encode();
        assert_eq!(NodeRpcRequest::decode(&raw), Some(req));
    }

    let responses = vec![
        NodeRpcResponse::RetryWithCookie {
            cookie: [9, 8, 7, 6, 5, 4, 3, 2],
        },
        NodeRpcResponse::ContractPending {
            op_id: Hash32([7u8; 32]),
            retry_after_ms: 250,
        },
        NodeRpcResponse::VaultInfo(VaultInfoWire {
            owner,
            balance: Amount::from_credits(75).unwrap(),
            timelock_ms: 86_400_000,
            now_ms: 1_799_000_000_000,
            has_active_guardian: true,
            pending: vec![(
                1,
                Address::from_bytes([5; 32]),
                Amount::from_credits(25).unwrap(),
                1_799_086_400_000,
            )],
            next_withdrawal_id: 2,
        }),
        NodeRpcResponse::LegacyOwnerStatus(LegacyOwnerStatusWire {
            owner,
            has_policy: true,
            recipient_count: 2,
            inactivity_epochs: 525_600,
            grace_epochs: 43_200,
            last_active_epoch: 10,
            claim_started_epoch: Some(525_615),
            finalized_epoch: None,
            active_epoch: 525_700,
        }),
        NodeRpcResponse::FinalizedLegacyPage {
            total_finalized: 1,
            start_index: 0,
            entries: vec![FinalizedLegacyEntryWire {
                deceased_owner: owner,
                finalized_epoch: 568_820,
                pool_owner_commitment: Hash32::from_bytes([0x77; 32]),
                allocations: vec![alloc1, alloc2],
            }],
        },
    ];

    for resp in responses {
        let raw = resp.encode();
        assert_eq!(NodeRpcResponse::decode(&raw), Some(resp));
    }
}

#[test]
fn unlock_genesis_with_headers_is_bounded_and_refuses_the_old_header_pair() {
    use xcr_consensus::{MAX_GENESIS_CHAIN_HEADERS, MIN_GENESIS_CHAIN_HEADERS};
    let request = |n: usize| NodeRpcRequest::UnlockGenesisWithHeaders {
        headers: (0..n).map(|i| [i as u8; 80]).collect(),
    };
    for n in [MIN_GENESIS_CHAIN_HEADERS, MAX_GENESIS_CHAIN_HEADERS] {
        let raw = request(n).encode();
        assert_eq!(raw.len(), 1 + 2 + n * 80);
        assert_eq!(NodeRpcRequest::decode(&raw), Some(request(n)));
        // The loopback admin wrapper every caller uses carries the largest proof.
        let wrapped = NodeRpcRequest::WithAdminToken {
            token: [7; 32],
            inner: Box::new(request(n)),
        };
        assert_eq!(NodeRpcRequest::decode(&wrapped.encode()), Some(wrapped));
    }

    let mut raw = Vec::new();
    for n in [
        0,
        2,
        MIN_GENESIS_CHAIN_HEADERS - 1,
        MAX_GENESIS_CHAIN_HEADERS + 1,
    ] {
        raw.clear();
        request(n).encode_into(&mut raw);
        assert!(NodeRpcRequest::decode(&raw).is_none(), "{n} headers");
    }
    let good = request(8).encode();
    assert!(NodeRpcRequest::decode(&good[..good.len() - 80]).is_none());
    let mut trailing = good.clone();
    trailing.extend_from_slice(&[0u8; 80]);
    assert!(NodeRpcRequest::decode(&trailing).is_none());

    // The retired request: tag 190 followed by exactly two headers and no count.
    let mut legacy = vec![190u8];
    legacy.extend_from_slice(&[0xaa; 80]);
    legacy.extend_from_slice(&[0xbb; 80]);
    assert_eq!(legacy.len(), 161);
    assert!(NodeRpcRequest::decode(&legacy).is_none());
}

fn allocation(share_bps: u16, kem_len: usize) -> LegacyAllocation {
    LegacyAllocation {
        destination: Address::from_bytes([0x21; 32]),
        share_bps,
        kem_alg: KEM_ALG_ML_KEM_768,
        ephemeral_pub: [0x31; 32],
        view_tag: 7,
        kem_ciphertext: vec![0x42; kem_len],
        sealed_note: [0x55; LEGACY_NOTE_SEALED_BYTES],
    }
}

fn set_policy(clear: bool, allocations: Option<Vec<LegacyAllocation>>) -> NodeRpcRequest {
    NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
        tx_id: Hash32([11; 32]),
        owner: Address::from_bytes([1; 32]),
        owner_pubkey: PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32([2; 32]),
        },
        clear,
        policy: allocations.map(|allocations| LegacySplitPolicy {
            version: LEGACY_POLICY_VERSION_V1,
            owner: Address::from_bytes([1; 32]),
            allocations,
            inactivity_epochs: 525_600,
            grace_epochs: 43_200,
            deeds_recipient_index: 0,
            pool_owner_commitment: Hash32([0x77; 32]),
        }),
        fee: Amount::from_bits(10),
        salt: [12; 16],
        sig: vec![13; 65],
    })
}

fn sent(request: &NodeRpcRequest) -> Vec<u8> {
    let mut raw = Vec::new();
    request.encode_into(&mut raw);
    raw
}

#[test]
fn a_legacy_policy_request_clears_or_sets_and_its_shares_are_checked() {
    let kem = LEGACY_KEM_CT_BYTES;
    let mut max_allocs = vec![allocation(312, kem); MAX_LEGACY_RECIPIENTS];
    max_allocs[0].share_bps += 10_000 - 312 * MAX_LEGACY_RECIPIENTS as u16;
    let accepted = [
        set_policy(true, None),
        set_policy(false, Some(vec![allocation(10_000, 0)])),
        set_policy(false, Some(max_allocs)),
    ];
    for request in accepted {
        assert_eq!(NodeRpcRequest::decode(&sent(&request)), Some(request));
    }
    // Wire-bounds violations are refused cleanly by fallible `try_encode()` without panicking.
    let encode_refused = [
        // No recipients; too many.
        set_policy(false, Some(Vec::new())),
        set_policy(
            false,
            Some(vec![allocation(1, 0); MAX_LEGACY_RECIPIENTS + 1]),
        ),
        // A share outside 1..=10,000 basis points.
        set_policy(false, Some(vec![allocation(0, 0)])),
        set_policy(false, Some(vec![allocation(10_001, 0)])),
        // A ciphertext that is neither absent nor whole.
        set_policy(false, Some(vec![allocation(10_000, kem - 1)])),
        set_policy(false, Some(vec![allocation(10_000, kem + 1)])),
    ];
    for request in encode_refused {
        assert!(request.try_encode().is_err(), "{request:?}");
    }

    // Semantic violations & mutated wire bytes are refused on decode.
    let decode_refused = [
        // Neither clears nor sets; does both.
        set_policy(false, None),
        set_policy(true, Some(vec![allocation(10_000, 0)])),
        // Shares not summing to 10,000.
        set_policy(false, Some(vec![allocation(9_999, 0)])),
        set_policy(
            false,
            Some(vec![allocation(5_000, 0), allocation(4_999, 0)]),
        ),
    ];
    for request in decode_refused {
        assert_eq!(NodeRpcRequest::decode(&sent(&request)), None, "{request:?}");
    }

    // Mutated raw bytes for out-of-range share_bps (0 and 10,001), empty recipient list, and
    // truncated KEM ciphertext are also rejected by the decoder.
    let valid_wire = sent(&set_policy(false, Some(vec![allocation(10_000, 0)])));
    // Offset to allocations count in SetPolicy:
    // tag(1) + tx_id(32) + owner(32) + pubkey(33) + clear(1) + opt_policy(1)
    // + version(1) + owner(32) + inactivity(8) + grace(8) + deeds_idx(1) + pool_commit(32) = 182
    let alloc_count_off = 1 + 32 + 32 + 33 + 1 + 1 + 1 + 32 + 8 + 8 + 1 + 32;
    assert_eq!(valid_wire[alloc_count_off], 1);
    let mut zero_allocs = valid_wire.clone();
    zero_allocs[alloc_count_off] = 0;
    assert_eq!(NodeRpcRequest::decode(&zero_allocs), None);
    let share_bps_off = alloc_count_off + 1 + 32;
    assert_eq!(
        u16::from_le_bytes([valid_wire[share_bps_off], valid_wire[share_bps_off + 1]]),
        10_000
    );
    for bad_bps in [0u16, 10_001] {
        let mut mutated = valid_wire.clone();
        mutated[share_bps_off..share_bps_off + 2].copy_from_slice(&bad_bps.to_le_bytes());
        assert_eq!(NodeRpcRequest::decode(&mutated), None);
    }
    let valid_kem_wire = sent(&set_policy(false, Some(vec![allocation(10_000, kem)])));
    let kem_len_off = share_bps_off + 2 + 1 + 32 + 1;
    assert_eq!(
        u32::from_le_bytes(
            valid_kem_wire[kem_len_off..kem_len_off + 4]
                .try_into()
                .unwrap()
        ) as usize,
        kem
    );
    let mut bad_kem = valid_kem_wire.clone();
    bad_kem[kem_len_off..kem_len_off + 4].copy_from_slice(&((kem - 1) as u32).to_le_bytes());
    bad_kem.remove(kem_len_off + 4);
    assert_eq!(NodeRpcRequest::decode(&bad_kem), None);
}

#[test]
fn a_cookie_refuses_nested_wrappers_and_genesis_unlocks() {
    let cookie = |inner: NodeRpcRequest| NodeRpcRequest::WithCookie {
        cookie: [1, 2, 3, 4, 5, 6, 7, 8],
        inner: Box::new(inner),
    };
    let status = cookie(NodeRpcRequest::GetStatus);
    assert_eq!(NodeRpcRequest::decode(&sent(&status)), Some(status));
    // A cookie cannot wrap WithAdminToken, another WithCookie, or genesis unlock requests.
    let admin = cookie(NodeRpcRequest::WithAdminToken {
        token: [5; 32],
        inner: Box::new(NodeRpcRequest::GetStatus),
    });
    assert_eq!(NodeRpcRequest::decode(&sent(&admin)), None);
    let mut unlock_legacy = vec![175u8, 1, 2, 3, 4, 5, 6, 7, 8];
    let inner_legacy = [7u8];
    unlock_legacy.extend_from_slice(&(inner_legacy.len() as u32).to_le_bytes());
    unlock_legacy.extend_from_slice(&inner_legacy);
    assert_eq!(NodeRpcRequest::decode(&unlock_legacy), None);
    let unlock_headers = cookie(NodeRpcRequest::UnlockGenesisWithHeaders {
        headers: vec![[0xaa; 80]; xcr_consensus::MIN_GENESIS_CHAIN_HEADERS],
    });
    assert_eq!(NodeRpcRequest::decode(&sent(&unlock_headers)), None);
    let nested = cookie(cookie(NodeRpcRequest::GetStatus));
    assert_eq!(NodeRpcRequest::decode(&sent(&nested)), None);
    // An admin request cannot carry a cookie either.
    let inside_admin = NodeRpcRequest::WithAdminToken {
        token: [5; 32],
        inner: Box::new(cookie(NodeRpcRequest::GetStatus)),
    };
    assert_eq!(NodeRpcRequest::decode(&sent(&inside_admin)), None);
}

#[test]
fn replies_past_their_limits_are_refused() {
    let vault = |pending: usize| {
        NodeRpcResponse::VaultInfo(VaultInfoWire {
            pending: vec![(1, Address::from_bytes([5; 32]), Amount::from_bits(25), 9); pending],
            ..VaultInfoWire::default()
        })
    };
    let status = |recipient_count: u8| {
        NodeRpcResponse::LegacyOwnerStatus(LegacyOwnerStatusWire {
            recipient_count,
            ..LegacyOwnerStatusWire::default()
        })
    };
    let page =
        |entries: usize, allocations: Vec<LegacyAllocation>| NodeRpcResponse::FinalizedLegacyPage {
            total_finalized: 1,
            start_index: 0,
            entries: vec![
                FinalizedLegacyEntryWire {
                    deceased_owner: Address::from_bytes([1; 32]),
                    finalized_epoch: 568_820,
                    pool_owner_commitment: Hash32([0x77; 32]),
                    allocations,
                };
                entries
            ],
        };
    let most = MAX_LEGACY_RECIPIENTS;
    let accepted_cases = [
        vault(MAX_VAULT_PENDING_WIRE),
        status(most as u8),
        page(MAX_FINALIZED_LEGACY_PAGE, vec![allocation(1, 0)]),
    ];
    for reply in accepted_cases {
        let mut raw = Vec::new();
        reply.encode_into(&mut raw);
        assert_eq!(NodeRpcResponse::decode(&raw), Some(reply));
    }
    let refused_status = status(most as u8 + 1);
    let mut raw = Vec::new();
    refused_status.encode_into(&mut raw);
    assert_eq!(NodeRpcResponse::decode(&raw), None);

    // Over-limit pending withdrawals in VaultInfo (tag 110).
    let mut over_vault = vec![110u8];
    over_vault.extend_from_slice(&[0u8; 32 + 16 + 8 + 8 + 1]);
    over_vault.push((MAX_VAULT_PENDING_WIRE + 1) as u8);
    over_vault.extend(std::iter::repeat_n(
        0u8,
        (MAX_VAULT_PENDING_WIRE + 1) * (8 + 32 + 16 + 8),
    ));
    over_vault.extend_from_slice(&0u64.to_le_bytes());
    assert_eq!(NodeRpcResponse::decode(&over_vault), None);

    // Over-limit entries in FinalizedLegacyPage (tag 112: tag + u64 total + u64 start).
    let mut over_page = Vec::new();
    page(MAX_FINALIZED_LEGACY_PAGE, vec![allocation(1, 0)]).encode_into(&mut over_page);
    over_page[1 + 8 + 8] = (MAX_FINALIZED_LEGACY_PAGE + 1) as u8;
    assert_eq!(NodeRpcResponse::decode(&over_page), None);

    // Empty or over-limit allocations inside a FinalizedLegacyEntryWire.
    for bad_allocs in [0u8, (most + 1) as u8] {
        let mut bad_page = vec![112u8];
        bad_page.extend_from_slice(&1u64.to_le_bytes());
        bad_page.extend_from_slice(&0u64.to_le_bytes());
        bad_page.push(1); // 1 entry
        bad_page.extend_from_slice(&[1u8; 32]);
        bad_page.extend_from_slice(&568_820u64.to_le_bytes());
        bad_page.extend_from_slice(&[0x77; 32]);
        bad_page.push(bad_allocs);
        assert_eq!(NodeRpcResponse::decode(&bad_page), None);
    }
}

/// The unsigned legacy requests are gone (XCR-12): a `BeginLegacyClaim` or
/// `FinalizeLegacyDistribution` naming any account (tags 186 and 188), and a `GetLegacyStatus`
/// naming an owner or none (tag 189), exactly as old wallets sent them, decode as nothing.
#[test]
fn retired_unsigned_legacy_requests_no_longer_decode() {
    let owner = [0x42u8; 32];
    let mut old = Vec::new();
    for tag in [186u8, 188] {
        old.push([&[tag][..], &owner].concat());
    }
    // `GetLegacyStatus { owner: Some(..), finalized_start_index: 0 }` and `{ None, 5 }`.
    old.push([&[189u8, 1][..], &owner, &0u32.to_le_bytes()].concat());
    old.push([&[189u8, 0][..], &5u32.to_le_bytes()].concat());
    for bytes in &old {
        assert_eq!(NodeRpcRequest::decode(bytes), None, "tag {}", bytes[0]);
    }
    for tag in [186u8, 188, 189] {
        assert!(crate::rpc::RETIRED_REQUEST_TAGS.contains(&tag));
    }
}
