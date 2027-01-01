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

//! The limited key operation as a pure function: a spend writes the key's state and balances,
//! then the owner's note, and its fee counts against the key's cap unless someone covers it.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::fee_sponsorship::sign_covered_fee;
use xcr_contracts::keys::account_keypair;
use xcr_contracts::session_keys::LimitedKeyGrant;
use xcr_primitives::{AccountState, Address, Amount, ChainDomain, EpochId};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

use crate::{Ctx, Outcome, Reply};

const NOW: u64 = 1_800_000_000;
const OWNER: [u8; 32] = [1; 32];
const SHOP: [u8; 32] = [2; 32];
const PARENT: [u8; 32] = [3; 32];

fn xcr(n: u128) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_accounts(seeds: &[[u8; 32]]) -> LedgerState {
    let mut state = LedgerState::new();
    for seed in seeds {
        let kp = account_keypair(seed);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(xcr(50), xcr(50)),
            },
            true,
        );
    }
    state
}

fn ctx(legacy_supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        legacy_supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

fn spend(
    chain: &ChainDomain,
    grant: &LimitedKeyGrant,
    recipient: Address,
    amount: Amount,
    fee: Amount,
    covered_by: Option<&[u8; 32]>,
) -> NodeRpcRequest {
    let (spend_id, actor_signature_bytes) = grant
        .sign_session_spend(chain, recipient, amount, fee, [8; 16])
        .unwrap();
    NodeRpcRequest::ExecuteLimitedKey {
        is_revoke: false,
        grant_bytes: grant.public_grant().to_bytes(),
        session_id: grant.session_id,
        spend_id,
        recipient,
        amount,
        fee,
        spend_salt: [8; 16],
        actor_pubkey: grant.session_pubkey,
        actor_signature_bytes,
        sponsor: covered_by.map(|seed| sign_covered_fee(chain, seed, &spend_id, fee)),
    }
}

/// An uncovered spend charges amount plus fee to the owner and to the key's cap, splits the
/// fee by the supply rule, and notes the fee; a covered one charges the fee to whoever
/// covers it, counts only the amount, and notes no fee.
#[test]
fn a_spend_counts_its_fee_against_the_cap_unless_covered() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let owner = account_keypair(&OWNER).address();
    let shop = account_keypair(&SHOP).address();
    let parent = account_keypair(&PARENT).address();
    for floor in [0, 5_000] {
        for covered in [false, true] {
            let ctx = ctx(floor);
            let fee = crate::test_fee(&ctx);
            let state = with_accounts(&[OWNER, SHOP, PARENT]);
            let grant = LimitedKeyGrant::issue(&chain, &OWNER, xcr(10), None, NOW + 3_600, [4; 32])
                .unwrap();
            let req = spend(
                &chain,
                &grant,
                shop,
                xcr(3),
                fee,
                covered.then_some(&PARENT),
            );
            let Some(Outcome::Write(change)) = crate::execute(&chain, &req, &state, &ctx) else {
                panic!("a valid spend writes");
            };
            let split = crate::charge_split(floor, fee);
            assert_eq!(change.fees, vec![split]);
            let [
                WalRecord::UpsertSessionState {
                    state: key,
                    account_updates,
                    fee_burned,
                    ..
                },
                WalRecord::LimitedKeySpendNote(note),
            ] = change.records.as_slice()
            else {
                panic!("the key's state, then the note");
            };
            assert_eq!(*fee_burned, split.burned);
            assert_eq!(note.unix, NOW);
            let Reply::Receipt { message, .. } = &change.reply else {
                panic!("an accepted receipt");
            };
            if covered {
                assert_eq!(key.cumulative_spent, xcr(3));
                assert_eq!(note.fee, Amount::ZERO);
                assert_eq!(
                    account_updates,
                    &vec![
                        (owner, xcr(47)),
                        (shop, xcr(53)),
                        (parent, xcr(50).checked_sub(fee).unwrap()),
                    ]
                    .into_iter()
                    .collect::<std::collections::BTreeMap<_, _>>()
                    .into_iter()
                    .collect::<Vec<_>>()
                );
                assert!(message.ends_with(" [fee covered]"));
            } else {
                assert_eq!(key.cumulative_spent, xcr(3).checked_add(fee).unwrap());
                assert_eq!(note.fee, fee);
                assert!(account_updates.contains(&(owner, xcr(47).checked_sub(fee).unwrap())));
                assert!(!message.contains("[fee covered]"));
            }
        }
    }
}

/// An uncovered fee above four times the minimum is refused, and writes nothing.
#[test]
fn an_uncovered_fee_above_the_multiple_is_refused() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let state = with_accounts(&[OWNER, SHOP]);
    let grant =
        LimitedKeyGrant::issue(&chain, &OWNER, xcr(10), None, NOW + 3_600, [4; 32]).unwrap();
    let shop = account_keypair(&SHOP).address();
    let probe = spend(&chain, &grant, shop, xcr(1), crate::test_fee(&ctx), None);
    let min_req = crate::weight_min_fee(&probe, &ctx);
    let too_much = Amount::from_bits(
        min_req.bits() * u128::from(crate::session_keys::LIMITED_KEY_MAX_FEE_MULTIPLE) + 1,
    );
    let req = spend(&chain, &grant, shop, xcr(1), too_much, None);
    let Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
        accepted: false,
        message,
        ..
    })) = crate::execute(&chain, &req, &state, &ctx)
    else {
        panic!("refused");
    };
    assert_eq!(message, "rejected: limited key spend fee too high");
}

#[test]
fn high10_enforces_v3_recipients_opcodes_per_asset_caps_p256_and_unused_revoke_weight_fee() {
    use xcr_contracts::consensus_tx::opcodes::{OP_CHEQUES, OP_SESSION_KEYS};
    use xcr_contracts::session_keys::{
        encode_p256_session_sig, limited_key_revoke_digest, limited_key_spend_digest,
    };
    use xcr_crypto::{Keypair, P256_SIGNATURE_BYTES, SignatureScheme};
    use xcr_primitives::Hash32;

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let fee = crate::test_fee(&ctx);
    let other_seed = [9; 32];
    let state = with_accounts(&[OWNER, SHOP, PARENT, other_seed]);
    let shop = account_keypair(&SHOP).address();
    let parent = account_keypair(&PARENT).address();
    let stranger = account_keypair(&other_seed).address();

    // 1. V3 `allowed_recipients` + `allowed_opcodes` + `per_asset_caps` (native XCR cap = 2 XCR < max_spend = 10 XCR).
    let v3_grant = LimitedKeyGrant::issue_with_policy(
        &chain,
        &OWNER,
        xcr(10),
        None,
        NOW + 3_600,
        [0x11; 32],
        vec![OP_SESSION_KEYS],
        vec![(Hash32::ZERO, xcr(2))],
        Some(vec![shop, parent]),
        None,
    )
    .unwrap();

    // Unauthorized recipient (`stranger`, not in `allowed_recipients`) MUST be rejected!
    let mut raw_session = Keypair::from_seed(
        SignatureScheme::AccountSchnorr25519,
        v3_grant.session_secret.unwrap(),
    );
    let bad_rcpt_id = limited_key_spend_digest(
        &chain,
        &v3_grant.session_id,
        &stranger,
        xcr(1),
        fee,
        &[1; 16],
    );
    let bad_rcpt_sig = raw_session.sign(bad_rcpt_id.as_bytes()).to_bytes();
    let bad_rcpt_req = NodeRpcRequest::ExecuteLimitedKey {
        is_revoke: false,
        grant_bytes: v3_grant.public_grant().to_bytes(),
        session_id: v3_grant.session_id,
        spend_id: bad_rcpt_id,
        recipient: stranger,
        amount: xcr(1),
        fee,
        spend_salt: [1; 16],
        actor_pubkey: v3_grant.session_pubkey,
        actor_signature_bytes: bad_rcpt_sig,
        sponsor: None,
    };
    assert!(matches!(
        crate::execute(&chain, &bad_rcpt_req, &state, &ctx),
        Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }))
    ));

    // Per-asset cap (2 XCR) exceeded even though < global max_spend (10 XCR) MUST be rejected
    // on-chain even when a malicious app bypasses client SDK checks and signs directly!
    let over_cap_id =
        limited_key_spend_digest(&chain, &v3_grant.session_id, &shop, xcr(3), fee, &[2; 16]);
    let over_cap_sig = raw_session.sign(over_cap_id.as_bytes()).to_bytes();
    let over_cap_req = NodeRpcRequest::ExecuteLimitedKey {
        is_revoke: false,
        grant_bytes: v3_grant.public_grant().to_bytes(),
        session_id: v3_grant.session_id,
        spend_id: over_cap_id,
        recipient: shop,
        amount: xcr(3),
        fee,
        spend_salt: [2; 16],
        actor_pubkey: v3_grant.session_pubkey,
        actor_signature_bytes: over_cap_sig,
        sponsor: None,
    };
    assert!(matches!(
        crate::execute(&chain, &over_cap_req, &state, &ctx),
        Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }))
    ));

    // Valid V3 spend to `parent` within 2 XCR per-asset cap MUST succeed!
    let ok_req = spend(&chain, &v3_grant, parent, xcr(1), fee, None);
    assert!(matches!(
        crate::execute(&chain, &ok_req, &state, &ctx),
        Some(Outcome::Write(_))
    ));

    // 2. Grant whose `allowed_opcodes` excludes `OP_SESSION_KEYS` MUST be rejected on-chain!
    let wrong_op_grant = LimitedKeyGrant::issue_with_policy(
        &chain,
        &OWNER,
        xcr(10),
        Some(shop),
        NOW + 3_600,
        [0x22; 32],
        vec![OP_CHEQUES],
        vec![],
        None,
        None,
    )
    .unwrap();
    let mut wrong_op_signer = Keypair::from_seed(
        SignatureScheme::AccountSchnorr25519,
        wrong_op_grant.session_secret.unwrap(),
    );
    let wrong_op_id = limited_key_spend_digest(
        &chain,
        &wrong_op_grant.session_id,
        &shop,
        xcr(1),
        fee,
        &[3; 16],
    );
    let wrong_op_sig = wrong_op_signer.sign(wrong_op_id.as_bytes()).to_bytes();
    let wrong_op_req = NodeRpcRequest::ExecuteLimitedKey {
        is_revoke: false,
        grant_bytes: wrong_op_grant.public_grant().to_bytes(),
        session_id: wrong_op_grant.session_id,
        spend_id: wrong_op_id,
        recipient: shop,
        amount: xcr(1),
        fee,
        spend_salt: [3; 16],
        actor_pubkey: wrong_op_grant.session_pubkey,
        actor_signature_bytes: wrong_op_sig,
        sponsor: None,
    };
    assert!(matches!(
        crate::execute(&chain, &wrong_op_req, &state, &ctx),
        Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }))
    ));

    // 3. P-256 WebAuthn session grant MUST refuse Schnorr bypass AND pass P-256 envelopes cleanly
    //    to `verify_session_spend_signature` (NOT premature `Signature::from_bytes` error)!
    let p256_pk = xcr_crypto::p256_public_key_from_secret(&[0x07; 32]).unwrap();
    let p256_grant = LimitedKeyGrant::issue_with_policy(
        &chain,
        &OWNER,
        xcr(5),
        Some(shop),
        NOW + 3_600,
        [0x33; 32],
        vec![OP_SESSION_KEYS],
        vec![],
        None,
        Some(p256_pk.to_vec()),
    )
    .unwrap();
    let p256_spend_id =
        limited_key_spend_digest(&chain, &p256_grant.session_id, &shop, xcr(1), fee, &[5; 16]);
    let mut bypass_kp = Keypair::from_seed(
        SignatureScheme::AccountSchnorr25519,
        p256_grant.session_secret.unwrap(),
    );
    let bypass_sig = bypass_kp.sign(p256_spend_id.as_bytes()).to_bytes();
    let bypass_req = NodeRpcRequest::ExecuteLimitedKey {
        is_revoke: false,
        grant_bytes: p256_grant.public_grant().to_bytes(),
        session_id: p256_grant.session_id,
        spend_id: p256_spend_id,
        recipient: shop,
        amount: xcr(1),
        fee,
        spend_salt: [5; 16],
        actor_pubkey: p256_grant.session_pubkey,
        actor_signature_bytes: bypass_sig,
        sponsor: None,
    };
    assert!(matches!(
        crate::execute(&chain, &bypass_req, &state, &ctx),
        Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }))
    ));
    let bad_p256_req = NodeRpcRequest::ExecuteLimitedKey {
        is_revoke: false,
        grant_bytes: p256_grant.public_grant().to_bytes(),
        session_id: p256_grant.session_id,
        spend_id: p256_spend_id,
        recipient: shop,
        amount: xcr(1),
        fee,
        spend_salt: [5; 16],
        actor_pubkey: p256_grant.session_pubkey,
        actor_signature_bytes: encode_p256_session_sig(&[0u8; P256_SIGNATURE_BYTES]),
        sponsor: None,
    };
    match crate::execute(&chain, &bad_p256_req, &state, &ctx) {
        Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        })) => {
            assert!(
                !message.contains("malformed signature"),
                "P-256 signature envelope must reach verify_session_spend_signature, got: {message}"
            );
        }
        other => panic!("expected P-256 verification rejection, got {other:?}"),
    }

    // 4. Revoking an UNUSED limited key requires weight-scaled fee (flat 1x `min_fee` rejected!).
    let mut owner_kp = account_keypair(&OWNER);
    let rev_digest = limited_key_revoke_digest(&chain, &v3_grant.session_id);
    let rev_sig = owner_kp
        .sign_publishing_key_bundle(rev_digest.as_bytes())
        .unwrap()
        .to_bytes();
    let cheap_revoke = NodeRpcRequest::ExecuteLimitedKey {
        is_revoke: true,
        grant_bytes: v3_grant.public_grant().to_bytes(),
        session_id: v3_grant.session_id,
        spend_id: Hash32::ZERO,
        recipient: shop,
        amount: Amount::ZERO,
        fee: ctx.min_fee,
        spend_salt: [0; 16],
        actor_pubkey: owner_kp.public_key(),
        actor_signature_bytes: rev_sig.clone(),
        sponsor: None,
    };
    assert!(matches!(
        crate::execute(&chain, &cheap_revoke, &state, &ctx),
        Some(Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        }))
    ));
    let fair_fee = crate::weight_min_fee(&cheap_revoke, &ctx);
    let fair_revoke = NodeRpcRequest::ExecuteLimitedKey {
        is_revoke: true,
        grant_bytes: v3_grant.public_grant().to_bytes(),
        session_id: v3_grant.session_id,
        spend_id: Hash32::ZERO,
        recipient: shop,
        amount: Amount::ZERO,
        fee: fair_fee,
        spend_salt: [0; 16],
        actor_pubkey: owner_kp.public_key(),
        actor_signature_bytes: rev_sig,
        sponsor: None,
    };
    assert!(matches!(
        crate::execute(&chain, &fair_revoke, &state, &ctx),
        Some(Outcome::Write(_))
    ));
}
