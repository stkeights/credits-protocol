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

//! The payment channel operations as pure functions: an open writes the channel and then its
//! opened marker, a partial close keeps the rest in the channel, and a close after expiry
//! returns the rest to the payer.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::account_keypair;
use xcr_contracts::paychan::{PayChanVoucher, sign_paychan_open};
use xcr_primitives::{AccountState, Amount, ChainDomain, EpochId, Hash32};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::{Change, Ctx, Outcome};

const NOW: u64 = 1_800_000_000;
const PAYER: [u8; 32] = [1; 32];
const PAYEE: [u8; 32] = [2; 32];

fn xcr(n: u128) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_accounts() -> LedgerState {
    let mut state = LedgerState::new();
    for seed in [PAYER, PAYEE] {
        let kp = account_keypair(&seed);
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

fn ctx(legacy_supply_floor_bps: u16, now_unix: u64) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        legacy_supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), now_unix)
    }
}

fn write(chain: &ChainDomain, req: &NodeRpcRequest, state: &mut LedgerState, ctx: &Ctx) -> Change {
    let Some(Outcome::Write(change)) = crate::execute(chain, req, state, ctx) else {
        panic!("a valid request writes");
    };
    for record in change.records.clone() {
        state.apply_in_memory(record, true);
    }
    change
}

fn open(chain: &ChainDomain, fee: Amount) -> (Hash32, NodeRpcRequest) {
    let payee = account_keypair(&PAYEE).address();
    let (payer, payer_pubkey, channel_id, signature_bytes) =
        sign_paychan_open(chain, &PAYER, &payee, xcr(10), fee, NOW + 3_600, [5; 16]);
    (
        channel_id,
        NodeRpcRequest::OpenPayChannel {
            channel_id,
            payer,
            payer_pubkey,
            payee,
            deposit: xcr(10),
            fee,
            expiry_unix: NOW + 3_600,
            salt: [5; 16],
            signature_bytes,
        },
    )
}

fn close(chain: &ChainDomain, channel_id: Hash32, total: Amount) -> NodeRpcRequest {
    let v = PayChanVoucher::sign_tick(chain, &PAYER, channel_id, total);
    NodeRpcRequest::ClosePayChannel {
        channel_id,
        cumulative_amount: v.cumulative_amount,
        voucher_signature_bytes: v.signature_bytes,
    }
}

/// An open writes the channel, then its opened marker, with the fee split by the supply rule.
#[test]
fn an_open_writes_the_channel_and_its_marker() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    for floor in [0, 5_000] {
        let ctx = ctx(floor, NOW);
        let mut state = with_accounts();
        let (channel_id, req) = open(&chain, crate::test_fee(&ctx));
        let change = write(&chain, &req, &mut state, &ctx);
        let split = crate::charge_split(floor, crate::test_fee(&ctx));
        assert_eq!(change.fees, vec![split]);
        let [
            WalRecord::UpsertPayChan { fee_burned, .. },
            WalRecord::RecordSpentNullifiers { nullifiers },
        ] = change.records.as_slice()
        else {
            panic!("the channel, then its marker");
        };
        assert_eq!(*fee_burned, split.burned);
        assert_eq!(nullifiers, &vec![crate::opened_marker(&channel_id)]);
    }
}

/// Before and during the 3-day grace window after expiry, a partial voucher settles its delta
/// and keeps the channel open; the payer reclaims the unspent remainder via `ReclaimPayChannel`
/// after the grace window closes.
#[test]
fn a_partial_close_keeps_the_rest_until_post_grace_reclaim() {
    use xcr_contracts::paychan::{paychan_reclaim_opens_at, sign_paychan_reclaim};

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let payer = account_keypair(&PAYER).address();
    let payee = account_keypair(&PAYEE).address();
    let mut state = with_accounts();
    let ctx_now = ctx(0, NOW);
    let (channel_id, req) = open(&chain, crate::test_fee(&ctx_now));
    write(&chain, &req, &mut state, &ctx_now);
    let payer_after_open = state.accounts[&payer].state.balance;

    let change = write(
        &chain,
        &close(&chain, channel_id, xcr(3)),
        &mut state,
        &ctx_now,
    );
    assert_eq!(change.fees, vec![crate::charge_split(0, ctx_now.min_fee)]);
    let [
        WalRecord::UpsertPayChan {
            channel,
            account_updates,
            ..
        },
    ] = change.records.as_slice()
    else {
        panic!("one channel record");
    };
    assert!(!channel.closed);
    assert_eq!(channel.deposit, xcr(7));
    assert_eq!(
        account_updates,
        &vec![(payee, xcr(53).checked_sub(ctx_now.min_fee).unwrap())]
    );

    // At expiry (inside the 3-day grace window), a partial voucher pays the delta and keeps
    // the remaining escrow open (no auto-close / no refund yet).
    let at_expiry = ctx(0, NOW + 3_600);
    let change = write(
        &chain,
        &close(&chain, channel_id, xcr(4)),
        &mut state,
        &at_expiry,
    );
    let [
        WalRecord::UpsertPayChan {
            channel,
            account_updates,
            ..
        },
    ] = change.records.as_slice()
    else {
        panic!("one channel record");
    };
    assert!(!channel.closed);
    assert_eq!(channel.deposit, xcr(6));
    let two_fees = ctx_now.min_fee.checked_add(at_expiry.min_fee).unwrap();
    assert_eq!(
        account_updates,
        &vec![(payee, xcr(54).checked_sub(two_fees).unwrap())]
    );
    assert_eq!(state.accounts[&payer].state.balance, payer_after_open);

    // After the 3-day grace window, the payer's signed ReclaimPayChannel closes and refunds.
    let reclaim_req = NodeRpcRequest::ReclaimPayChannel {
        channel_id,
        signature_bytes: sign_paychan_reclaim(&chain, &PAYER, &channel_id),
    };
    let after_grace = ctx(0, paychan_reclaim_opens_at(NOW + 3_600));
    let change = write(&chain, &reclaim_req, &mut state, &after_grace);
    let [
        WalRecord::UpsertPayChan {
            channel,
            account_updates,
            ..
        },
    ] = change.records.as_slice()
    else {
        panic!("one channel record");
    };
    assert!(channel.closed);
    assert_eq!(channel.deposit, Amount::ZERO);
    assert_eq!(
        account_updates,
        &vec![(payer, payer_after_open.checked_add(xcr(6)).unwrap())]
    );
}

#[test]
fn payer_one_bit_voucher_at_expiry_cannot_close_channel_or_steal_grace_window_c2() {
    use xcr_contracts::paychan::{paychan_reclaim_opens_at, sign_paychan_reclaim};

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let payer = account_keypair(&PAYER).address();
    let payee = account_keypair(&PAYEE).address();
    let mut state = LedgerState::new();
    for seed in [PAYER, PAYEE] {
        let kp = account_keypair(&seed);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(xcr(200), xcr(200)),
            },
            true,
        );
    }

    let ctx_now = ctx(0, NOW);
    let expiry = NOW + 3_600;
    let (payer_addr, payer_pubkey, channel_id, signature_bytes) = sign_paychan_open(
        &chain,
        &PAYER,
        &payee,
        xcr(100),
        crate::test_fee(&ctx_now),
        expiry,
        [7; 16],
    );
    let open_req = NodeRpcRequest::OpenPayChannel {
        channel_id,
        payer: payer_addr,
        payer_pubkey,
        payee,
        deposit: xcr(100),
        fee: crate::test_fee(&ctx_now),
        expiry_unix: expiry,
        salt: [7; 16],
        signature_bytes,
    };
    write(&chain, &open_req, &mut state, &ctx_now);
    let payer_after_open = state.accounts[&payer].state.balance;

    // At expiry_unix, malicious payer submits a 1-bit voucher: rejected because non-final partial
    // closes must cover at least `ctx.min_fee` (stopping 1-bit partial-close DoS).
    let at_expiry = ctx(0, expiry);
    let one_bit_out = crate::execute(
        &chain,
        &close(&chain, channel_id, Amount::from_bits(1)),
        &state,
        &at_expiry,
    );
    assert!(matches!(
        one_bit_out,
        Some(Outcome::Answer(
            xcr_wire_protocol::rpc::NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
        ))
    ));
    let ch = &state.pay_channels[&channel_id];
    assert!(
        !ch.closed,
        "1-bit voucher at expiry_unix must NOT close the channel during the 3-day grace window"
    );
    assert_eq!(ch.deposit, xcr(100));
    assert_eq!(state.accounts[&payer].state.balance, payer_after_open);

    // Even a min_fee partial voucher at expiry_unix keeps the channel open during grace.
    let min_partial = at_expiry.min_fee;
    write(
        &chain,
        &close(&chain, channel_id, min_partial),
        &mut state,
        &at_expiry,
    );
    let ch = &state.pay_channels[&channel_id];
    assert!(!ch.closed);
    assert_eq!(ch.deposit, xcr(100).checked_sub(min_partial).unwrap());
    assert_eq!(state.accounts[&payer].state.balance, payer_after_open);

    // During the 3-day grace window, payee submits their real 90 XCR voucher and collects in full
    // (minus the partial-close fee on each non-final settlement).
    let in_grace = ctx(0, paychan_reclaim_opens_at(expiry) - 1);
    write(
        &chain,
        &close(&chain, channel_id, xcr(90)),
        &mut state,
        &in_grace,
    );
    let total_close_fees = min_partial.checked_add(in_grace.min_fee).unwrap();
    assert_eq!(
        state.accounts[&payee].state.balance,
        xcr(290).checked_sub(total_close_fees).unwrap()
    );
    assert!(!state.pay_channels[&channel_id].closed);
    assert_eq!(state.pay_channels[&channel_id].deposit, xcr(10));

    // After the 3-day grace window, payer legitimately reclaims the remaining 10 XCR.
    let after_grace = ctx(0, paychan_reclaim_opens_at(expiry));
    let reclaim_req = NodeRpcRequest::ReclaimPayChannel {
        channel_id,
        signature_bytes: sign_paychan_reclaim(&chain, &PAYER, &channel_id),
    };
    write(&chain, &reclaim_req, &mut state, &after_grace);
    assert!(!state.pay_channels.contains_key(&channel_id));
    assert_eq!(
        state.accounts[&payer].state.balance,
        payer_after_open.checked_add(xcr(10)).unwrap()
    );
}

#[test]
fn w1e_md18_paychan_close_and_close_sub_bit_accept_rotated_slh_dsa_256s_key() {
    use xcr_contracts::key_rotation::KeyRecord;
    use xcr_contracts::paychan::{PICO_PER_BIT, paychan_subbit_tick_digest, paychan_tick_digest};
    use xcr_crypto::{Keypair, SignatureScheme, sign_agile_envelope};
    use xcr_wire_protocol::rpc::NodeRpcResponse;

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx_now = ctx(0, NOW);
    let fee = crate::test_fee(&ctx_now);
    let mut state = with_accounts();
    let payer = account_keypair(&PAYER).address();
    let payee = account_keypair(&PAYEE).address();

    // Open two channels pre-rotation under payer's original Hybrid key.
    let (ch1_id, open1) = open(&chain, fee);
    write(&chain, &open1, &mut state, &ctx_now);

    let (p2, pk2, ch2_id, sig2) =
        sign_paychan_open(&chain, &PAYER, &payee, xcr(10), fee, NOW + 3_600, [6; 16]);
    let open2 = NodeRpcRequest::OpenPayChannel {
        channel_id: ch2_id,
        payer: p2,
        payer_pubkey: pk2,
        payee,
        deposit: xcr(10),
        fee,
        expiry_unix: NOW + 3_600,
        salt: [6; 16],
        signature_bytes: sig2,
    };
    write(&chain, &open2, &mut state, &ctx_now);

    // Rotate payer's active key to `SLH-DSA-256s` (`WalRecord::SetKeyRecord`).
    let mut slh_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x99; 32]);
    let slh_pk = slh_kp.public_key();
    state.apply_in_memory(
        WalRecord::SetKeyRecord {
            tx_id: Some(Hash32([0x9A; 32])),
            address: payer,
            record: KeyRecord {
                generation: 1,
                active_pubkey: slh_pk,
                escape_root: None,
                escape_signed_only: false,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );

    // 1. An unrelated attacker key MUST still be rejected after rotation!
    let mut attacker_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x77; 32]);
    let atk_digest = paychan_tick_digest(&chain, &ch1_id, xcr(10));
    let atk_sig = sign_agile_envelope(&mut attacker_kp, atk_digest.as_bytes()).unwrap();
    let atk_close = NodeRpcRequest::ClosePayChannel {
        channel_id: ch1_id,
        cumulative_amount: xcr(10),
        voucher_signature_bytes: atk_sig,
    };
    assert!(matches!(
        crate::execute(&chain, &atk_close, &state, &ctx_now).unwrap(),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    // 2. Whole-bit voucher signed by rotated `SLH-DSA-256s` key closes channel #1 cleanly!
    let tick_digest = paychan_tick_digest(&chain, &ch1_id, xcr(10));
    let slh_whole_sig = sign_agile_envelope(&mut slh_kp, tick_digest.as_bytes()).unwrap();
    let close_whole = NodeRpcRequest::ClosePayChannel {
        channel_id: ch1_id,
        cumulative_amount: xcr(10),
        voucher_signature_bytes: slh_whole_sig,
    };
    write(&chain, &close_whole, &mut state, &ctx_now);
    assert!(!state.pay_channels.contains_key(&ch1_id));
    assert_eq!(state.accounts[&payee].state.balance, xcr(60));

    // 3. Sub-bit voucher signed by rotated `SLH-DSA-256s` key closes channel #2 cleanly!
    let sub_pico = xcr(10).bits().saturating_mul(PICO_PER_BIT);
    let sub_digest = paychan_subbit_tick_digest(&chain, &ch2_id, sub_pico);
    let slh_sub_sig = sign_agile_envelope(&mut slh_kp, sub_digest.as_bytes()).unwrap();
    let close_sub = NodeRpcRequest::ClosePayChannelSubBit {
        channel_id: ch2_id,
        cumulative_pico_xcr_le: sub_pico.to_le_bytes(),
        voucher_sig: slh_sub_sig,
    };
    write(&chain, &close_sub, &mut state, &ctx_now);
    assert!(!state.pay_channels.contains_key(&ch2_id));
    assert_eq!(state.accounts[&payee].state.balance, xcr(70));
}

#[test]
fn ra2_high01_rotation_cannot_frontrun_pre_rotation_vouchers_while_reclaim_requires_rotated_key() {
    use xcr_contracts::key_rotation::KeyRecord;
    use xcr_contracts::paychan::{
        PICO_PER_BIT, SubBitPayChanVoucher, paychan_reclaim_digest, paychan_reclaim_opens_at,
        paychan_subbit_tick_digest, paychan_tick_digest, sign_paychan_reclaim,
    };
    use xcr_crypto::{Keypair, SignatureScheme, sign_agile_envelope};
    use xcr_wire_protocol::rpc::NodeRpcResponse;

    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx_now = ctx(0, NOW);
    let fee = crate::test_fee(&ctx_now);
    let mut state = with_accounts();
    // Top up Alice so she can fund 4 channels cleanly.
    let payer = account_keypair(&PAYER).address();
    let payee = account_keypair(&PAYEE).address();
    state.apply_in_memory(
        WalRecord::UpsertAccount {
            address: payer,
            public_key: account_keypair(&PAYER).public_key(),
            state: AccountState::new(xcr(100), xcr(100)),
        },
        true,
    );

    let open_with_salt = |salt: [u8; 16], state: &mut LedgerState| -> Hash32 {
        let (p, pk, ch_id, sig) =
            sign_paychan_open(&chain, &PAYER, &payee, xcr(10), fee, NOW + 3_600, salt);
        let req = NodeRpcRequest::OpenPayChannel {
            channel_id: ch_id,
            payer: p,
            payer_pubkey: pk,
            payee,
            deposit: xcr(10),
            fee,
            expiry_unix: NOW + 3_600,
            salt,
            signature_bytes: sig,
        };
        write(&chain, &req, state, &ctx_now);
        ch_id
    };

    // Alice opens 4 channels under her original Hybrid key `pk_old`:
    //   ch1: closed with pre-rotation whole-bit voucher (`pk_old`)
    //   ch2: closed with pre-rotation sub-bit voucher (`pk_old`)
    //   ch3: closed with post-rotation whole-bit + sub-bit vouchers (`pk_new`)
    //   ch4: tested for post-grace `reclaim` (must reject `pk_old`, accept `pk_new`)
    let ch1 = open_with_salt([0x11; 16], &mut state);
    let ch2 = open_with_salt([0x12; 16], &mut state);
    let ch3 = open_with_salt([0x13; 16], &mut state);
    let ch4 = open_with_salt([0x14; 16], &mut state);

    // Before rotating, Alice signs honest off-chain vouchers for Bob with `pk_old`.
    let old_whole_close = close(&chain, ch1, xcr(10));
    let old_sub_pico = xcr(10).bits().saturating_mul(PICO_PER_BIT);
    let old_sub_v = SubBitPayChanVoucher::sign_subbit_tick(&chain, &PAYER, ch2, old_sub_pico);
    let old_sub_close = NodeRpcRequest::ClosePayChannelSubBit {
        channel_id: ch2,
        cumulative_pico_xcr_le: old_sub_v.cumulative_pico_xcr.to_le_bytes(),
        voucher_sig: old_sub_v.signature,
    };

    // Dishonest Alice front-runs Bob's settlement by rotating her key to `SLH-DSA-256s` (`pk_new`)!
    let mut slh_new = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xAA; 32]);
    let pk_new = slh_new.public_key();
    state.apply_in_memory(
        WalRecord::SetKeyRecord {
            tx_id: Some(Hash32([0xAB; 32])),
            address: payer,
            record: KeyRecord {
                generation: 1,
                active_pubkey: pk_new,
                escape_root: None,
                escape_signed_only: false,
            },
            account_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        },
        true,
    );

    // (a) Bob STILL redeems BOTH his pre-rotation `pk_old` whole-bit AND sub-bit vouchers!
    write(&chain, &old_whole_close, &mut state, &ctx_now);
    assert!(!state.pay_channels.contains_key(&ch1));
    assert_eq!(state.accounts[&payee].state.balance, xcr(60));

    write(&chain, &old_sub_close, &mut state, &ctx_now);
    assert!(!state.pay_channels.contains_key(&ch2));
    assert_eq!(state.accounts[&payee].state.balance, xcr(70));

    // (b) Post-rotation vouchers signed with `pk_new` ALSO settle cleanly (partial whole-bit +
    //     final sub-bit on ch3)!
    let new_whole_dig = paychan_tick_digest(&chain, &ch3, xcr(4));
    let new_whole_sig = sign_agile_envelope(&mut slh_new, new_whole_dig.as_bytes()).unwrap();
    let new_whole_req = NodeRpcRequest::ClosePayChannel {
        channel_id: ch3,
        cumulative_amount: xcr(4),
        voucher_signature_bytes: new_whole_sig,
    };
    write(&chain, &new_whole_req, &mut state, &ctx_now);
    assert_eq!(state.pay_channels[&ch3].settled_amount, xcr(4));

    let new_sub_pico = xcr(10).bits().saturating_mul(PICO_PER_BIT);
    let new_sub_dig = paychan_subbit_tick_digest(&chain, &ch3, new_sub_pico);
    let new_sub_sig = sign_agile_envelope(&mut slh_new, new_sub_dig.as_bytes()).unwrap();
    let new_sub_req = NodeRpcRequest::ClosePayChannelSubBit {
        channel_id: ch3,
        cumulative_pico_xcr_le: new_sub_pico.to_le_bytes(),
        voucher_sig: new_sub_sig,
    };
    write(&chain, &new_sub_req, &mut state, &ctx_now);
    assert!(!state.pay_channels.contains_key(&ch3));

    // (c) An unrelated attacker key is STILL rejected on both `close` and `close_sub_bit`!
    let mut attacker = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xCC; 32]);
    let atk_whole_dig = paychan_tick_digest(&chain, &ch4, xcr(5));
    let atk_whole_req = NodeRpcRequest::ClosePayChannel {
        channel_id: ch4,
        cumulative_amount: xcr(5),
        voucher_signature_bytes: sign_agile_envelope(&mut attacker, atk_whole_dig.as_bytes())
            .unwrap(),
    };
    assert!(matches!(
        crate::execute(&chain, &atk_whole_req, &state, &ctx_now).unwrap(),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));
    let atk_sub_pico = xcr(5).bits().saturating_mul(PICO_PER_BIT);
    let atk_sub_dig = paychan_subbit_tick_digest(&chain, &ch4, atk_sub_pico);
    let atk_sub_req = NodeRpcRequest::ClosePayChannelSubBit {
        channel_id: ch4,
        cumulative_pico_xcr_le: atk_sub_pico.to_le_bytes(),
        voucher_sig: sign_agile_envelope(&mut attacker, atk_sub_dig.as_bytes()).unwrap(),
    };
    assert!(matches!(
        crate::execute(&chain, &atk_sub_req, &state, &ctx_now).unwrap(),
        Outcome::Answer(NodeRpcResponse::ContractReceipt {
            accepted: false,
            ..
        })
    ));

    // (d) Post-grace `reclaim` strictly requires `pk_new` — revoked `pk_old` is REJECTED!
    let after_grace = ctx(0, paychan_reclaim_opens_at(NOW + 3_600));
    let stale_reclaim = NodeRpcRequest::ReclaimPayChannel {
        channel_id: ch4,
        signature_bytes: sign_paychan_reclaim(&chain, &PAYER, &ch4),
    };
    assert!(
        matches!(
            crate::execute(&chain, &stale_reclaim, &state, &after_grace).unwrap(),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ),
        "reclaim with revoked pre-rotation key pk_old must be rejected"
    );
    let reclaim_dig = paychan_reclaim_digest(&chain, &ch4);
    let valid_reclaim = NodeRpcRequest::ReclaimPayChannel {
        channel_id: ch4,
        signature_bytes: sign_agile_envelope(&mut slh_new, reclaim_dig.as_bytes()).unwrap(),
    };
    write(&chain, &valid_reclaim, &mut state, &after_grace);
    assert!(!state.pay_channels.contains_key(&ch4));
}
