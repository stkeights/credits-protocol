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

//! Samples beyond the three sizes of each kind: lists around the 255-item mark, every flag
//! and status, and records the decoder refuses.

use xcr_contracts::wire::SampleMode;

use super::accounts::*;
use super::contracts::*;
use super::{Maker, Sample};
use crate::archival::ArchiveRecord;
use crate::records::StoredDepositFilter;
use crate::wal_record::WalRecord;

/// Lists just below, at and above 255 items, where the count grows from one byte to five;
/// every flag combination of an offline allowance; every status of a cancellable send.
pub fn edge_cases() -> Vec<Sample> {
    let mut out = Vec::new();
    let mut edge = |name: String, record: WalRecord| {
        out.push(Sample {
            name,
            mode: "edge",
            record,
        });
    };
    for n in [1usize, 254, 255, 256] {
        let mut m = Maker::new(50_000 + n as u64, SampleMode::Typical);
        edge(
            format!("SettleCheck.pockets{n}"),
            WalRecord::SettleCheck {
                check_id: m.hash(),
                account_updates: m.accounts(n),
                fee_burned: m.amt(),
                auto_onboard_account: None,
            },
        );
        edge(
            format!("UpsertOrderBook.orders{n}"),
            WalRecord::UpsertOrderBook {
                tx_id: m.hash(),
                order_updates: m.orders(n),
                asset_updates: vec![],
                account_updates: vec![],
                fee_burned: m.amt(),
            },
        );
        edge(
            format!("UpsertOrderBook.assets{n}"),
            WalRecord::UpsertOrderBook {
                tx_id: m.hash(),
                order_updates: vec![],
                asset_updates: m.assets(n),
                account_updates: vec![],
                fee_burned: m.amt(),
            },
        );
        edge(
            format!("UpsertLiquidityPool.lp{n}"),
            WalRecord::UpsertLiquidityPool {
                tx_id: m.hash(),
                pool: None,
                lp_updates: m.lp_shares(n),
                order_updates: vec![],
                asset_updates: vec![],
                account_updates: vec![],
                fee_burned: m.amt(),
            },
        );
        edge(
            format!("UpsertGovOrShield.allowlist{n}"),
            WalRecord::UpsertGovOrShield {
                tx_id: m.hash(),
                poll: None,
                delegate_update: None,
                shield: Some(StoredDepositFilter {
                    owner: m.addr(),
                    min_deposit: m.amt(),
                    strict_allowlist_only: true,
                    allowlist: m.addrs(n),
                }),
                account_updates: vec![],
                fee_burned: m.amt(),
            },
        );
        edge(
            format!("UpsertPqPool.nullifiers{n}"),
            WalRecord::UpsertPqPool {
                tx_id: m.hash(),
                nullifiers: m.hashes(n),
                notes: vec![],
                roots: vec![],
                frontier: vec![],
                new_pool_balance: m.amt(),
                account_updates: vec![],
                fee_burned: m.amt(),
            },
        );
    }
    {
        // An Account whose spare commitment is set, hot and archived.
        let mut m = Maker::new(62_000, SampleMode::Typical);
        let mut record = account(&mut m);
        if let WalRecord::UpsertAccount { state, .. } = &mut record {
            state.aux_commitment = m.hash();
        }
        edge("UpsertPocket.aux_set".to_string(), record);
        let mut record = archive_revive(&mut m);
        if let WalRecord::Archive(ArchiveRecord::Revive { leaf, .. }) = &mut record {
            leaf.aux_commitment = m.hash();
        }
        edge("Archive.Revive.aux_set".to_string(), record);
    }
    for flags in 0..4u8 {
        let mut m = Maker::new(60_000 + u64::from(flags), SampleMode::Typical);
        let mut record = offline_allowance(&mut m);
        if let WalRecord::UpsertOfflineAllowance { allowance, .. } = &mut record {
            allowance.double_spent = flags & 1 != 0;
            allowance.closed = flags & 2 != 0;
        }
        edge(format!("UpsertOfflineAllowance.flags{flags}"), record);
    }
    for status in 0..3u8 {
        let mut m = Maker::new(61_000 + u64::from(status), SampleMode::Typical);
        let mut record = cancellable_send(&mut m);
        if let WalRecord::UpsertCancellableSend { send, .. } = &mut record {
            send.status = status;
        }
        edge(format!("UpsertCancellableSend.status{status}"), record);
    }
    out
}

/// Records whose bytes fit their count-field encoding bounds (since `Counted8/16/32::put`
/// asserts `len <= max` instead of silently clamping) yet which the decoder refuses on semantic
/// or inner-field validation.
pub fn refused() -> Vec<Sample> {
    let mut out = Vec::new();
    let mut m = Maker::new(70_000, SampleMode::Typical);
    let mut push = |name: &str, record: WalRecord| {
        out.push(Sample {
            name: name.to_owned(),
            mode: "refused",
            record,
        });
    };
    let long_text = |m: &mut Maker, len: usize| m.s.text(len);

    let mut rec = handle(&mut m);
    if let WalRecord::UpsertHandle { handle, .. } = &mut rec {
        handle.name = long_text(&mut m, 2);
    }
    push("UpsertHandle.name2", rec);

    let mut rec = offline_allowance(&mut m);
    if let WalRecord::UpsertOfflineAllowance { allowance, .. } = &mut rec {
        allowance.claims.reverse();
        allowance.claims[0].status = 9;
    }
    push("UpsertOfflineAllowance.unsorted", rec);

    let mut rec = cancellable_send(&mut m);
    if let WalRecord::UpsertCancellableSend { send, .. } = &mut rec {
        send.status = 3;
    }
    push("UpsertCancellableSend.status3", rec);

    let mut rec = legacy_state(&mut m);
    if let WalRecord::UpsertLegacyState { state, .. } = &mut rec {
        state.policy.as_mut().unwrap().allocations[0].share_bps += 1;
    }
    push("UpsertLegacyState.bps10001", rec);

    let mut rec = order_book(&mut m);
    if let WalRecord::UpsertOrderBook { order_updates, .. } = &mut rec {
        let order = &mut order_updates[0];
        (order.closed, order.is_sell_asset) = (false, false);
        (order.remaining_units, order.price_bits_per_unit) = (2, u128::MAX);
    }
    push("UpsertOrderBook.bid_overflow", rec);

    out
}
