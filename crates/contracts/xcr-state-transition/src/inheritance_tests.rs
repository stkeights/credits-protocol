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

//! The inheritance plan operations as pure functions: a plan costs the fee split by the supply
//! rule, a check-in records its id and restarts the count, and the seal starts a claim's grace
//! countdown only once the plan's inactivity window has passed.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::inheritance::{
    HEARTBEAT_FUTURE_SLACK_EPOCHS, HEARTBEAT_PAST_WINDOW_EPOCHS, PreSignedHeartbeat,
    build_direct_legacy_allocation, build_presigned_heartbeat_batch, heartbeat_ping_digest,
    legacy_set_policy_digest, sign_legacy_owner,
};
use xcr_contracts::keys::account_keypair;
use xcr_primitives::{AccountState, Amount, ChainDomain, EpochId, Hash32, LegacySplitPolicy};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_wire_protocol::rpc_inheritance::{LegacySetPolicyWire, ProofOfLifeWire};

use crate::inheritance::{begin_claim, execute_at_epoch};
use crate::{Ctx, Outcome, charge_split};

const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB0; 32];

fn apply(outcome: Outcome, state: &mut LedgerState) -> crate::Change {
    let Outcome::Write(change) = outcome else {
        panic!("writes: {outcome:?}");
    };
    for record in change.records.clone() {
        state.apply_in_memory(record, true);
    }
    change
}

fn heartbeat(chain: &ChainDomain, epoch: EpochId) -> NodeRpcRequest {
    let mut kp = account_keypair(&ALICE);
    let owner = kp.address();
    let salt = [epoch.0 as u8; 16];
    let tx_id = heartbeat_ping_digest(chain, &owner, epoch, &salt);
    NodeRpcRequest::ProofOfLife(ProofOfLifeWire {
        tx_id,
        owner,
        owner_pubkey: kp.public_key(),
        epoch,
        salt,
        sig: sign_legacy_owner(&mut kp, &tx_id),
    })
}

#[test]
fn a_plans_claim_starts_only_after_its_inactivity_window() {
    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    let ctx = Ctx {
        legacy_supply_floor_bps: 5_000,
        ..Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000)
    };
    let mut kp = account_keypair(&ALICE);
    let owner = kp.address();
    let mut state = LedgerState::new();
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: owner,
            public_key: kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(10).unwrap(),
                Amount::from_credits(10).unwrap(),
            ),
        },
        true,
    );
    let window = ctx.legacy_window;
    let policy = LegacySplitPolicy {
        version: 1,
        owner,
        allocations: vec![
            build_direct_legacy_allocation(account_keypair(&BOB).address(), 10_000).unwrap(),
        ],
        inactivity_epochs: window.min_inactivity_epochs,
        grace_epochs: window.min_grace_epochs,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
    };
    let fee = crate::test_fee(&ctx);
    let salt = [9; 16];
    let tx_id = legacy_set_policy_digest(&chain, &owner, false, Some(&policy), fee, &salt);
    let set = NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
        tx_id,
        owner,
        owner_pubkey: kp.public_key(),
        clear: false,
        policy: Some(policy),
        fee,
        salt,
        sig: sign_legacy_owner(&mut kp, &tx_id),
    });
    let start = EpochId(10);
    let change = apply(
        execute_at_epoch(&chain, &set, &state, &ctx, start).unwrap(),
        &mut state,
    );
    assert_eq!(change.fees, vec![charge_split(5_000, fee)]);

    // A check-in a few epochs later restarts the count from there.
    let ping_at = EpochId(start.0 + 3);
    let change = apply(
        execute_at_epoch(&chain, &heartbeat(&chain, ping_at), &state, &ctx, ping_at).unwrap(),
        &mut state,
    );
    assert_eq!(change.fees, vec![charge_split(5_000, ctx.min_fee)]);
    assert!(
        change
            .records
            .iter()
            .any(|r| matches!(r, WalRecord::UpsertPriceOrFreeTransfer { .. }))
    );
    assert_eq!(state.legacy_states[&owner].last_active_epoch, ping_at.0);

    let due = EpochId(ping_at.0 + window.min_inactivity_epochs);
    assert!(matches!(
        begin_claim(&owner, &state, EpochId(due.0 - 1)),
        Outcome::Answer(_)
    ));
    apply(begin_claim(&owner, &state, due), &mut state);
    assert_eq!(state.legacy_states[&owner].claim_started_epoch, Some(due.0));
}

fn presigned_to_request(item: &PreSignedHeartbeat) -> NodeRpcRequest {
    NodeRpcRequest::ProofOfLife(ProofOfLifeWire {
        tx_id: item.tx_id,
        owner: item.owner,
        owner_pubkey: item.owner_pubkey,
        epoch: item.target_epoch,
        salt: item.salt,
        sig: item.sig.clone(),
    })
}

fn assert_rejected_with(outcome: Outcome, expected_substr: &str) {
    let Outcome::Answer(NodeRpcResponse::ContractReceipt {
        accepted: false,
        message,
        ..
    }) = outcome
    else {
        panic!("expected rejected receipt containing `{expected_substr}`, got {outcome:?}");
    };
    assert!(
        message.contains(expected_substr),
        "expected `{expected_substr}` in `{message}`"
    );
}

#[test]
fn presigned_cold_heartbeat_batch_enforces_schedule_7_day_window_and_monotonic_epoch() {
    let chain = NetworkProfile::Mainnet.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
    let mut kp = account_keypair(&ALICE);
    let owner = kp.address();
    let mut state = LedgerState::new();
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: owner,
            public_key: kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(25).unwrap(),
                Amount::from_credits(25).unwrap(),
            ),
        },
        true,
    );

    let policy = LegacySplitPolicy {
        version: 1,
        owner,
        allocations: vec![
            build_direct_legacy_allocation(account_keypair(&BOB).address(), 10_000).unwrap(),
        ],
        inactivity_epochs: 86_400, // 60 days
        grace_epochs: ctx.legacy_window.min_grace_epochs,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
    };
    let fee = crate::test_fee(&ctx);
    let salt = [0x33; 16];
    let tx_id = legacy_set_policy_digest(&chain, &owner, false, Some(&policy), fee, &salt);
    let set = NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
        tx_id,
        owner,
        owner_pubkey: kp.public_key(),
        clear: false,
        policy: Some(policy),
        fee,
        salt,
        sig: sign_legacy_owner(&mut kp, &tx_id),
    });
    let start = EpochId(100);
    apply(
        execute_at_epoch(&chain, &set, &state, &ctx, start).unwrap(),
        &mut state,
    );
    assert_eq!(state.legacy_states[&owner].last_active_epoch, 100);

    // Generate a 12-month air-gapped pre-signed batch (30-day = 43,200-epoch intervals):
    let interval = 43_200u64;
    let first_target = EpochId(start.0 + interval); // 43,300
    let batch =
        build_presigned_heartbeat_batch(&chain, &mut kp, first_target, interval, 12, &[0x77; 32])
            .expect("12-month air-gapped batch");
    assert_eq!(batch.len(), 12);

    // 1. Early submission (`target_epoch - 5`, outside `HEARTBEAT_FUTURE_SLACK_EPOCHS = 4`) is
    //    refused, and future months cannot be burned early by an attacker holding the batch file:
    let too_early = EpochId(batch[0].target_epoch.0 - HEARTBEAT_FUTURE_SLACK_EPOCHS - 1);
    assert_rejected_with(
        execute_at_epoch(
            &chain,
            &presigned_to_request(&batch[0]),
            &state,
            &ctx,
            too_early,
        )
        .unwrap(),
        "HeartbeatPing epoch outside active window",
    );
    assert_rejected_with(
        execute_at_epoch(
            &chain,
            &presigned_to_request(&batch[1]),
            &state,
            &ctx,
            batch[0].target_epoch,
        )
        .unwrap(),
        "HeartbeatPing epoch outside active window",
    );

    // 2. Submission right at the 4-epoch future clock-skew boundary (`target_epoch - 4`) succeeds:
    let future_slack_ok = EpochId(batch[0].target_epoch.0 - HEARTBEAT_FUTURE_SLACK_EPOCHS);
    apply(
        execute_at_epoch(
            &chain,
            &presigned_to_request(&batch[0]),
            &state,
            &ctx,
            future_slack_ok,
        )
        .unwrap(),
        &mut state,
    );
    assert_eq!(
        state.legacy_states[&owner].last_active_epoch,
        future_slack_ok.0
    );

    // 3. Companion device suffers a 7-day (`10,080`-epoch) outage past Month 2's `target_epoch`:
    //    still accepted at the exact 7-day boundary (`target_epoch + 10_080`), while Month 3
    //    submitted 1 epoch past the 7-day window (`target_epoch + 10_081`) is refused!
    let month2_late_ok = EpochId(batch[1].target_epoch.0 + HEARTBEAT_PAST_WINDOW_EPOCHS);
    apply(
        execute_at_epoch(
            &chain,
            &presigned_to_request(&batch[1]),
            &state,
            &ctx,
            month2_late_ok,
        )
        .unwrap(),
        &mut state,
    );
    assert_eq!(
        state.legacy_states[&owner].last_active_epoch,
        month2_late_ok.0
    );

    let month3_too_stale = EpochId(batch[2].target_epoch.0 + HEARTBEAT_PAST_WINDOW_EPOCHS + 1);
    assert_rejected_with(
        execute_at_epoch(
            &chain,
            &presigned_to_request(&batch[2]),
            &state,
            &ctx,
            month3_too_stale,
        )
        .unwrap(),
        "HeartbeatPing epoch outside active window",
    );

    // 4. Monotonic `last_active_epoch` guard: Month 4 (`target_epoch = 172,900`) is submitted at
    //    `epoch = 173,500`, advancing `last_active_epoch` to `173,500`. Replaying an unused older
    //    pre-signed heartbeat (`target_epoch = 170,000`, which is still within `10,080` epochs of
    //    `173,500`!) is refused because `170,000 < 173,500`.
    let month4_submit = EpochId(batch[3].target_epoch.0 + 600);
    apply(
        execute_at_epoch(
            &chain,
            &presigned_to_request(&batch[3]),
            &state,
            &ctx,
            month4_submit,
        )
        .unwrap(),
        &mut state,
    );
    assert_eq!(
        state.legacy_states[&owner].last_active_epoch,
        month4_submit.0
    );

    let older_within_7d =
        build_presigned_heartbeat_batch(&chain, &mut kp, EpochId(170_000), 60, 1, &[0x99; 32])
            .unwrap();
    assert!(month4_submit.0 - older_within_7d[0].target_epoch.0 <= HEARTBEAT_PAST_WINDOW_EPOCHS);
    assert_rejected_with(
        execute_at_epoch(
            &chain,
            &presigned_to_request(&older_within_7d[0]),
            &state,
            &ctx,
            month4_submit,
        )
        .unwrap(),
        "HeartbeatPing predates latest recorded account activity",
    );
}

#[test]
fn heartbeat_is_rate_limited_to_once_per_epoch_and_cancel_requires_active_grace_h7() {
    use xcr_contracts::inheritance::legacy_cancel_claim_digest;
    use xcr_wire_protocol::rpc_inheritance::LegacyCancelClaimWire;

    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    let ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
    let mut kp = account_keypair(&ALICE);
    let owner = kp.address();
    let mut state = LedgerState::new();
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: owner,
            public_key: kp.public_key(),
            state: AccountState::new(
                Amount::from_credits(10).unwrap(),
                Amount::from_credits(10).unwrap(),
            ),
        },
        true,
    );
    let policy = LegacySplitPolicy {
        version: 1,
        owner,
        allocations: vec![
            build_direct_legacy_allocation(account_keypair(&BOB).address(), 10_000).unwrap(),
        ],
        inactivity_epochs: ctx.legacy_window.min_inactivity_epochs,
        grace_epochs: ctx.legacy_window.min_grace_epochs,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
    };
    let fee = crate::test_fee(&ctx);
    let salt = [0x11; 16];
    let tx_id = legacy_set_policy_digest(&chain, &owner, false, Some(&policy), fee, &salt);
    let set = NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
        tx_id,
        owner,
        owner_pubkey: kp.public_key(),
        clear: false,
        policy: Some(policy),
        fee,
        salt,
        sig: sign_legacy_owner(&mut kp, &tx_id),
    });
    let start = EpochId(10);
    apply(
        execute_at_epoch(&chain, &set, &state, &ctx, start).unwrap(),
        &mut state,
    );

    // Second free heartbeat in the SAME epoch (`last_active_epoch == 10`) is rejected.
    let same_epoch_salt = [0x22; 16];
    let same_tx = heartbeat_ping_digest(&chain, &owner, start, &same_epoch_salt);
    let same_req = NodeRpcRequest::ProofOfLife(ProofOfLifeWire {
        tx_id: same_tx,
        owner,
        owner_pubkey: kp.public_key(),
        epoch: start,
        salt: same_epoch_salt,
        sig: sign_legacy_owner(&mut kp, &same_tx),
    });
    assert_rejected_with(
        execute_at_epoch(&chain, &same_req, &state, &ctx, start).unwrap(),
        "heartbeat already recorded for this epoch",
    );

    // Free CancelLegacyClaim when NO claim is in grace is rejected.
    let cancel_salt = [0x33; 16];
    let cancel_tx = legacy_cancel_claim_digest(&chain, &owner, false, start, &cancel_salt);
    let cancel_req = NodeRpcRequest::CancelLegacyClaim(LegacyCancelClaimWire {
        tx_id: cancel_tx,
        owner,
        actor_pubkey: kp.public_key(),
        is_guardian_wots: false,
        epoch: start,
        salt: cancel_salt,
        sig: sign_legacy_owner(&mut kp, &cancel_tx),
    });
    assert_rejected_with(
        execute_at_epoch(&chain, &cancel_req, &state, &ctx, start).unwrap(),
        "no Legacy Split claim is currently in grace",
    );

    // Once a claim IS in grace, CancelLegacyClaim succeeds.
    let due = EpochId(start.0 + ctx.legacy_window.min_inactivity_epochs);
    apply(begin_claim(&owner, &state, due), &mut state);
    let cancel_due_tx = legacy_cancel_claim_digest(&chain, &owner, false, due, &cancel_salt);
    let cancel_due_req = NodeRpcRequest::CancelLegacyClaim(LegacyCancelClaimWire {
        tx_id: cancel_due_tx,
        owner,
        actor_pubkey: kp.public_key(),
        is_guardian_wots: false,
        epoch: due,
        salt: cancel_salt,
        sig: sign_legacy_owner(&mut kp, &cancel_due_tx),
    });
    apply(
        execute_at_epoch(&chain, &cancel_due_req, &state, &ctx, due).unwrap(),
        &mut state,
    );
    assert!(!state.legacy_states[&owner].is_claim_in_grace());
}

#[test]
fn med04_proof_of_life_succeeds_when_100_percent_of_funds_are_vaulted_or_in_grace() {
    use xcr_primitives::VaultState;

    let chain = NetworkProfile::Mainnet.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
    let mut kp = account_keypair(&ALICE);
    let owner = kp.address();
    let mut state = LedgerState::new();
    let set_fee = crate::test_fee(&ctx);
    // 1. Register account with enough XCR to set the policy, then move 100% into Safety Vault.
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: owner,
            public_key: kp.public_key(),
            state: AccountState::new(set_fee, Amount::from_credits(100).unwrap()),
        },
        true,
    );
    let policy = LegacySplitPolicy {
        version: 1,
        owner,
        allocations: vec![
            build_direct_legacy_allocation(account_keypair(&BOB).address(), 10_000).unwrap(),
        ],
        inactivity_epochs: ctx.legacy_window.min_inactivity_epochs,
        grace_epochs: ctx.legacy_window.min_grace_epochs,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
    };
    let set_salt = [0x51; 16];
    let set_tx = legacy_set_policy_digest(&chain, &owner, false, Some(&policy), set_fee, &set_salt);
    let set_req = NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
        tx_id: set_tx,
        owner,
        owner_pubkey: kp.public_key(),
        clear: false,
        policy: Some(policy),
        fee: set_fee,
        salt: set_salt,
        sig: sign_legacy_owner(&mut kp, &set_tx),
    });
    let start = EpochId(10);
    apply(
        execute_at_epoch(&chain, &set_req, &state, &ctx, start).unwrap(),
        &mut state,
    );
    // Hot Account balance is now 0, and 100% of funds (10 XCR) sit in Safety Vault!
    assert_eq!(state.accounts[&owner].state.balance, Amount::ZERO);
    let vaulted = Amount::from_credits(10).unwrap();
    state.apply_in_memory(
        WalRecord::UpsertVaultState {
            tx_id: None,
            owner,
            vault: VaultState::new(vaulted, 86_400_000, 0, Hash32::ZERO),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );

    // ProofOfLife with 0 hot balance MUST succeed by debiting `ctx.min_fee` from the Safety Vault!
    let ping_epoch = EpochId(start.0 + 5);
    let change = apply(
        execute_at_epoch(
            &chain,
            &heartbeat(&chain, ping_epoch),
            &state,
            &ctx,
            ping_epoch,
        )
        .unwrap(),
        &mut state,
    );
    assert_eq!(state.legacy_states[&owner].last_active_epoch, ping_epoch.0);
    assert_eq!(
        state.vaults[&owner].balance,
        vaulted.checked_sub(ctx.min_fee).unwrap()
    );
    assert_eq!(change.fees.len(), 1);

    // 2. Even if BOTH hot balance AND vault balance are 0 (e.g. 100% pending withdrawal or
    //    shielded PQ pool), an emergency `ProofOfLife` during grace MUST still succeed!
    state.apply_in_memory(
        WalRecord::UpsertVaultState {
            tx_id: None,
            owner,
            vault: VaultState::new(Amount::ZERO, 86_400_000, 0, Hash32::ZERO),
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );
    // Outside grace, 0-hot + 0-vault ProofOfLife is refused (anti-spam).
    assert_rejected_with(
        execute_at_epoch(
            &chain,
            &heartbeat(&chain, EpochId(ping_epoch.0 + 1)),
            &state,
            &ctx,
            EpochId(ping_epoch.0 + 1),
        )
        .unwrap(),
        "insufficient",
    );
    // Once grace countdown starts, emergency grace ProofOfLife cancels the claim!
    let due = EpochId(ping_epoch.0 + ctx.legacy_window.min_inactivity_epochs);
    apply(begin_claim(&owner, &state, due), &mut state);
    assert!(state.legacy_states[&owner].is_claim_in_grace());
    let grace_change = apply(
        execute_at_epoch(&chain, &heartbeat(&chain, due), &state, &ctx, due).unwrap(),
        &mut state,
    );
    assert!(grace_change.fees.is_empty());
    assert!(!state.legacy_states[&owner].is_claim_in_grace());
    assert_eq!(state.legacy_states[&owner].last_active_epoch, due.0);
}

#[test]
fn ra2_med01_set_policy_rejects_flat_min_fee_for_slh_dsa_256s_and_matches_wire_size_hint() {
    use xcr_crypto::{Keypair, SignatureScheme, sign_agile_envelope};

    let chain = NetworkProfile::TestnetBeta.chain_domain();
    let schedule = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    let ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
    let flat_fee = ctx.min_fee;

    let mut slh_owner = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xE5; 32]);
    let owner = slh_owner.address();
    let mut state = LedgerState::new();
    let rich = Amount::from_credits(100).unwrap();
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: owner,
            public_key: slh_owner.public_key(),
            state: AccountState::new(rich, rich),
        },
        true,
    );

    let policy = LegacySplitPolicy {
        version: 1,
        owner,
        allocations: vec![
            build_direct_legacy_allocation(account_keypair(&BOB).address(), 10_000).unwrap(),
        ],
        inactivity_epochs: ctx.legacy_window.min_inactivity_epochs,
        grace_epochs: ctx.legacy_window.min_grace_epochs,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
    };

    // 1. ~30 KB SLH-DSA-256s `SetLegacySplitPolicy` paying flat `ctx.min_fee` MUST be rejected!
    let flat_salt = [0x61; 16];
    let flat_tx =
        legacy_set_policy_digest(&chain, &owner, false, Some(&policy), flat_fee, &flat_salt);
    let flat_sig = sign_agile_envelope(&mut slh_owner, flat_tx.as_bytes()).unwrap();
    assert!(flat_sig.len() > 25_000, "SLH-DSA-256s sig is ~30 KB");
    let flat_wire = LegacySetPolicyWire {
        tx_id: flat_tx,
        owner,
        owner_pubkey: slh_owner.public_key(),
        clear: false,
        policy: Some(policy.clone()),
        fee: flat_fee,
        salt: flat_salt,
        sig: flat_sig,
    };
    let wire_len = crate::inheritance::set_policy_wire_len(&flat_wire);
    let flat_req = NodeRpcRequest::SetLegacySplitPolicy(flat_wire);
    assert_eq!(
        wire_len,
        flat_req.encoded_size_hint(),
        "set_policy_wire_len must match NodeRpcRequest::encoded_size_hint() byte-for-byte"
    );
    assert_rejected_with(
        execute_at_epoch(&chain, &flat_req, &state, &ctx, EpochId(10)).unwrap(),
        "weight-scaled",
    );

    // 2. Paying the exact weight-scaled fee succeeds!
    let required_fee = crate::weight_min_fee_for_bytes(wire_len, &ctx);
    assert!(required_fee > flat_fee);
    let ok_salt = [0x62; 16];
    let ok_tx =
        legacy_set_policy_digest(&chain, &owner, false, Some(&policy), required_fee, &ok_salt);
    let ok_sig = sign_agile_envelope(&mut slh_owner, ok_tx.as_bytes()).unwrap();
    let ok_req = NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
        tx_id: ok_tx,
        owner,
        owner_pubkey: slh_owner.public_key(),
        clear: false,
        policy: Some(policy),
        fee: required_fee,
        salt: ok_salt,
        sig: ok_sig,
    });
    let change = apply(
        execute_at_epoch(&chain, &ok_req, &state, &ctx, EpochId(10)).unwrap(),
        &mut state,
    );
    assert_eq!(change.fees, vec![charge_split(0, required_fee)]);
    assert!(state.legacy_states[&owner].policy.is_some());
}
