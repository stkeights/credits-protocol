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

//! The Account operations as pure functions: a registration grants at most the network's cap
//! and writes nothing for an Account that exists, and a stealth claim at a seal takes only what
//! the seal reserved, opens the claimant's Account if need be and gives the rest back.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::account_registration::sign_account_registration;
use xcr_contracts::keys::account_keypair;
use xcr_crypto::stealth::StealthKeypair;
use xcr_primitives::{AccountState, Amount, ChainDomain, DEFAULT_ACCOUNT_DAILY_LIMIT, EpochId};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::account_ops::{MAX_TESTNET_STARTING_GRANT_XCR, claim_stealth, register};
use crate::{Change, Ctx, Outcome, Reply, charge_split};

const ALICE: [u8; 32] = [0xA1; 32];

fn xcr(n: u128) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn chain() -> ChainDomain {
    NetworkProfile::TestnetBeta.chain_domain()
}

fn ctx(legacy_supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    Ctx {
        legacy_supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000)
    }
}

fn write(outcome: Outcome, state: &mut LedgerState) -> Change {
    let Outcome::Write(change) = outcome else {
        panic!("a valid request writes: {outcome:?}");
    };
    for record in change.records.clone() {
        state.apply_in_memory(record, true);
    }
    change
}

fn registration(grant: Amount) -> NodeRpcRequest {
    let limit = xcr(40);
    let (address, public_key, signature) =
        sign_account_registration(&chain(), &ALICE, limit, grant);
    NodeRpcRequest::RegisterAccount {
        address,
        public_key,
        grant_from_miner: grant,
        daily_limit: limit,
        signature,
    }
}

#[test]
fn a_registration_grants_at_most_the_cap_and_only_once() {
    let req = registration(xcr(1_000));
    let mut state = LedgerState::new();
    let mainnet = register(&chain(), &req, &state, &ctx(0), NetworkProfile::Mainnet);
    let Outcome::Write(change) = mainnet else {
        panic!("a new Pocket is written");
    };
    assert!(matches!(
        &change.records[..],
        [WalRecord::UpsertAccount { state, .. }] if state.balance.is_zero()
    ));

    let change = write(
        register(&chain(), &req, &state, &ctx(0), NetworkProfile::TestnetBeta),
        &mut state,
    );
    assert!(change.fees.is_empty());
    let cap = xcr(MAX_TESTNET_STARTING_GRANT_XCR);
    assert!(
        matches!(change.reply, Reply::AccountInfo { balance, daily_limit, .. }
            if balance == cap && daily_limit == xcr(40)),
        "{:?}",
        change.reply
    );
    let address = account_keypair(&ALICE).address();
    assert_eq!(state.accounts[&address].state.balance, cap);

    // Again: the Account as it stands, and nothing written.
    let again = register(&chain(), &req, &state, &ctx(0), NetworkProfile::TestnetBeta);
    assert!(
        matches!(again, Outcome::Answer(NodeRpcResponse::AccountInfo { found: true, balance, .. }) if balance == cap)
    );
}

#[test]
fn a_registration_signed_for_another_limit_is_refused() {
    let mut req = registration(Amount::ZERO);
    if let NodeRpcRequest::RegisterAccount { daily_limit, .. } = &mut req {
        *daily_limit = xcr(41);
    }
    let out = register(
        &chain(),
        &req,
        &LedgerState::new(),
        &ctx(0),
        NetworkProfile::TestnetBeta,
    );
    assert!(matches!(out, Outcome::Answer(NodeRpcResponse::Error(_))));
}

#[test]
fn a_claim_at_a_seal_takes_what_was_reserved_and_gives_the_rest_back() {
    let stealth = StealthKeypair::from_seed(&[0x5E; 32]);
    let (derived, stealth_tweak) =
        xcr_crypto::derive_stealth_output(&stealth.meta_address(), &[0x07; 32]).unwrap();
    let one_time_address = derived.one_time_address;
    let claimant = account_keypair(&ALICE);
    let claimant_account = claimant.address();
    let mut state = LedgerState::new();
    assert!(state.add_stealth_utxo_mem(one_time_address, xcr(10), true));
    let req = NodeRpcRequest::ClaimStealthUtxo {
        one_time_address,
        claimant_account,
        claimant_pubkey: claimant.public_key(),
        spend_pub: [0u8; 32],
        stealth_tweak,
        claim_signature: stealth
            .sign_claim(
                &chain(),
                &one_time_address,
                &claimant_account,
                &stealth_tweak,
            )
            .to_bytes(),
    };

    // A seal that reserved nothing of the output for this claim.
    let none = claim_stealth(&chain(), &req, &state, &ctx(0), Some(Amount::ZERO));
    assert!(matches!(
        none,
        Outcome::Answer(NodeRpcResponse::StealthClaimReceipt {
            accepted: false,
            ..
        })
    ));

    let c_floor = ctx(5_000);
    let fee = crate::weight_min_fee(&req, &c_floor);
    let net = xcr(6).checked_sub(fee).unwrap();
    let change = write(
        claim_stealth(&chain(), &req, &state, &c_floor, Some(xcr(6))),
        &mut state,
    );
    assert_eq!(change.fees, vec![charge_split(5_000, fee)]);
    let [
        WalRecord::UpsertAccount { state: opened, .. },
        WalRecord::ClaimStealthUtxo {
            new_account_balance,
            ..
        },
        WalRecord::KeepStealthRemainder { amount, .. },
    ] = &change.records[..]
    else {
        panic!("open, claim, remainder: {:?}", change.records);
    };
    let mut expected_opened = AccountState::new(Amount::ZERO, DEFAULT_ACCOUNT_DAILY_LIMIT);
    expected_opened.current_day = 1_900_000_000 / 86_400;
    assert_eq!(opened, &expected_opened);
    assert_eq!(*new_account_balance, net);
    assert_eq!(*amount, xcr(4));
    assert_eq!(state.stealth_utxos[&one_time_address], xcr(4));
    assert_eq!(state.accounts[&claimant_account].state.balance, net);

    // The rest, claimed off-seal, empties the output into the Account that now exists.
    let change = write(
        claim_stealth(&chain(), &req, &state, &ctx(0), None),
        &mut state,
    );
    assert!(matches!(
        &change.records[..],
        [WalRecord::ClaimStealthUtxo { .. }]
    ));
    assert!(
        state
            .stealth_utxos
            .get(&one_time_address)
            .is_none_or(|a| a.is_zero())
    );
}

#[test]
fn stealth_v3_announce_and_claim_dispatch_and_hostile_inputs() {
    let stealth = StealthKeypair::from_seed(&[0x9A; 32]);
    let (derived, shared_secret) =
        xcr_crypto::derive_stealth_output(&stealth.meta_address(), &[0x9B; 32]).unwrap();
    let one_time_address = derived.one_time_address;
    let claimant = account_keypair(&ALICE);
    let claimant_account = claimant.address();
    let mut state = LedgerState::new();
    let c = ctx(0);

    // Valid V3 announcement is accepted via top-level execute dispatcher.
    let announce = NodeRpcRequest::AnnounceStealthOutputV3 {
        output_bytes: derived.to_bytes(),
        encrypted_memo: vec![0x22; 16],
    };
    assert!(matches!(
        crate::execute(&chain(), &announce, &state, &c),
        Some(Outcome::Answer(NodeRpcResponse::AckStealthAnnounce))
    ));

    // Hostile V3 announcements: wrong version, truncated, low-order ephemeral_pub, oversized memo.
    let mut bad_ver = derived.to_bytes();
    bad_ver[0] = 2;
    for bad_req in [
        NodeRpcRequest::AnnounceStealthOutputV3 {
            output_bytes: bad_ver,
            encrypted_memo: Vec::new(),
        },
        NodeRpcRequest::AnnounceStealthOutputV3 {
            output_bytes: derived.to_bytes()[..100].to_vec(),
            encrypted_memo: Vec::new(),
        },
        NodeRpcRequest::AnnounceStealthOutputV3 {
            output_bytes: {
                let mut b = derived.to_bytes();
                b[1..33].fill(0);
                b
            },
            encrypted_memo: Vec::new(),
        },
        NodeRpcRequest::AnnounceStealthOutputV3 {
            output_bytes: derived.to_bytes(),
            encrypted_memo: vec![0; xcr_crypto::MAX_SEALED_STEALTH_MEMO_V2_BYTES + 1],
        },
    ] {
        assert!(matches!(
            crate::execute(&chain(), &bad_req, &state, &c),
            Some(Outcome::Answer(NodeRpcResponse::Error(_)))
        ));
    }

    // Fund stealth output and claim via V3 unlinkable claim (no spend_pub / stealth_tweak).
    assert!(state.add_stealth_utxo_mem(one_time_address, xcr(5), true));
    let claim_bytes = stealth
        .sign_claim(
            &chain(),
            &one_time_address,
            &claimant_account,
            &shared_secret,
        )
        .to_bytes();

    // Corrupted claim bytes are rejected.
    let mut bad_claim = claim_bytes.clone();
    bad_claim[10] ^= 0xFF;
    let bad_claim_req = NodeRpcRequest::ClaimStealthUtxoV3 {
        one_time_address,
        claimant_account,
        claimant_pubkey: claimant.public_key(),
        claim_bytes: bad_claim,
    };
    assert!(matches!(
        crate::execute(&chain(), &bad_claim_req, &state, &c),
        Some(Outcome::Answer(NodeRpcResponse::StealthClaimReceipt {
            accepted: false,
            ..
        }))
    ));

    // Valid V3 claim succeeds via execute dispatcher and settles full balance minus fee.
    let claim_req = NodeRpcRequest::ClaimStealthUtxoV3 {
        one_time_address,
        claimant_account,
        claimant_pubkey: claimant.public_key(),
        claim_bytes,
    };
    let out = crate::execute(&chain(), &claim_req, &state, &c).expect("ClaimStealthUtxoV3 handled");
    write(out, &mut state);
    let fee = crate::weight_min_fee(&claim_req, &c);
    assert_eq!(
        state.accounts[&claimant_account].state.balance,
        xcr(5).checked_sub(fee).unwrap()
    );
    assert!(
        state
            .stealth_utxos
            .get(&one_time_address)
            .is_none_or(|a| a.is_zero())
    );
}
