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

//! Each signing domain added before genesis is hashed in exactly one place in the workspace.
//! Every contract signing domain is one: each was given a new version when signatures were
//! bound to the network and its genesis (`xcr_crypto::chain_domain_hash`).
//!
//! A signature is only as narrow as its digest's domain. If a second function hashed under one
//! of these domains, a signature made for one purpose could be read as one for another. This
//! test reads every crate's sources and fails if one of the domains below appears in code more
//! than once, or anywhere outside `xcr-contracts`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

/// The domains, and the file of `xcr-contracts/src` that owns each.
const DOMAINS: &[(&str, &str)] = &[
    (
        "XCR.CANCELLABLE_SEND.COPILOT_CANCEL.V2",
        "cosigner_cancel.rs",
    ),
    (
        "XCR.CANCELLABLE_SEND.COPILOT_REGISTER.V2",
        "cosigner_cancel.rs",
    ),
    ("XCR.CANCELLABLE_SEND.CANCEL.V2", "cancellable_sends.rs"),
    ("XCR.CANCELLABLE_SEND.CREATE.V2", "cancellable_sends.rs"),
    ("XCR.CHECK.CANCEL.V2", "cheques.rs"),
    ("XCR.CHECK.CANCEL.V3", "cheques.rs"),
    ("XCR.CHECK.CASH.V2", "cheques.rs"),
    ("XCR.CHECK.CASH.V3", "cheques.rs"),
    ("XCR.CHECK.ID.V2", "cheques.rs"),
    ("XCR.CONSENSUS_TX.V1", "consensus_tx.rs"),
    ("XCR.CREDSCRIPT.LOCK.V2", "credscript.rs"),
    ("XCR.CREDSCRIPT.SPEND.V2", "credscript.rs"),
    ("XCR.DEED.ISSUE.V2", "deeds.rs"),
    ("XCR.DEED.TRANSFER.V2", "deeds.rs"),
    ("XCR.ENDORSE.ISSUE.V2", "endorsements.rs"),
    ("XCR.ENDORSE.REVOKE.V2", "endorsements.rs"),
    ("XCR.EXTENSION.BATCH.V1", "extension_rollup.rs"),
    ("XCR.FREE_TRANSFER.POW.V1", "free_transfers.rs"),
    ("XCR.FREE_TRANSFER.V2", "free_transfers.rs"),
    ("XCR.POCKET.REGISTER.V1", "account_registration.rs"),
    ("XCR.GROUP_PLEDGE.CREATE.V3", "group_pledges.rs"),
    ("XCR.GROUP_PLEDGE.JOIN.V2", "group_pledges.rs"),
    ("XCR.GUARDIAN.REGISTER.V2", "guardian_keys.rs"),
    ("XCR.BURN_RECEIPT.FEE_SIGN.V3", "burn_receipts.rs"),
    ("XCR.DROP.CLAIM.V2", "drops.rs"),
    ("XCR.DROP.CLAIM_KEY.V1", "drops.rs"),
    ("XCR.DROP.CREATE.V3", "drops.rs"),
    ("XCR.DROP.RECLAIM.V1", "drops.rs"),
    ("XCR.HELD_PAYMENT.CLAIM.V2", "held_payments.rs"),
    ("XCR.HELD_PAYMENT.CREATE.V2", "held_payments.rs"),
    ("XCR.HTLC.LOCK_MSG.V2", "htlc.rs"),
    ("XCR.SWAP.OFFER_ID.V2", "atomic_swap_offers.rs"),
    (
        "XCR.ACCOUNT.ESCAPE_ROOT_POP.V1",
        "key_rotation/escape_root.rs",
    ),
    (
        "XCR.ACCOUNT.ESCAPE_ROOT_REGISTER.V2",
        "key_rotation/escape_root.rs",
    ),
    (
        "XCR.ACCOUNT.ESCAPE_ROOT_REGISTER_ESCAPE_ONLY.V1",
        "key_rotation/escape_root.rs",
    ),
    (
        "XCR.ACCOUNT.ESCAPE_ROOT_REPLACE.V1",
        "key_rotation/escape_root.rs",
    ),
    ("XCR.ACCOUNT.KEY_ROTATION_FEE.V1", "key_rotation.rs"),
    ("XCR.BUNDLE.V2", "bundles.rs"),
    ("XCR.BUNDLE.V3", "bundles.rs"),
    ("XCR.LANE.ADVANCE.V2", "lanes.rs"),
    ("XCR.LANE.PAY.V3", "lanes.rs"),
    ("XCR.LANE.PAY.V4", "lanes.rs"),
    ("XCR.LEGACY.CANCEL_CLAIM.V2", "inheritance.rs"),
    ("XCR.LEGACY.HEARTBEAT_PING.V2", "inheritance.rs"),
    ("XCR.LEGACY.NOTE_NONCE.V2", "inheritance.rs"),
    ("XCR.LEGACY.POLICY_HASH.V2", "inheritance.rs"),
    ("XCR.LEGACY.SET_POLICY.V2", "inheritance.rs"),
    ("XCR.VAULT.DEPOSIT.V2", "vault.rs"),
    ("XCR.VAULT.EMERGENCY_CANCEL.V2", "vault.rs"),
    ("XCR.VAULT.QUEUE_WITHDRAWAL.V2", "vault.rs"),
    ("XCR.COVERED_FEE.V2", "fee_sponsorship.rs"),
    ("XCR.PAYMASTER.VOUCHER.V2", "fee_sponsorship.rs"),
    ("XCR.LIMITED_KEY.ADJUST.V2", "session_keys.rs"),
    ("XCR.LIMITED_KEY.GRANT_ID.V2", "session_keys.rs"),
    ("XCR.LIMITED_KEY.GRANT_ID.V3", "session_keys.rs"),
    ("XCR.LIMITED_KEY.REVOKE.V2", "session_keys.rs"),
    ("XCR.LIMITED_KEY.SPEND.V3", "session_keys.rs"),
    ("XCR.POOL.BEST_PRICE_SWAP.V2", "smart_order_router.rs"),
    ("XCR.POOL.BEST_PRICE_SWAP.V3", "smart_order_router.rs"),
    ("XCR.POOL.LIQUIDITY.V2", "amm_pools.rs"),
    ("XCR.POOL.LIQUIDITY.V3", "amm_pools.rs"),
    ("XCR.POOL.LIQUIDITY_CURVE.V1", "amm_pools.rs"),
    ("XCR.POOL.TIER_KEY.V1", "amm_pools.rs"),
    ("XCR.MANDATE.CREATE.V1", "recurring_mandates.rs"),
    ("XCR.MANDATE.PULL.V1", "recurring_mandates.rs"),
    ("XCR.MANDATE.UNDO_OR_CANCEL.V1", "recurring_mandates.rs"),
    ("XCR.CHECK.METERED.V2", "metered_cheques.rs"),
    ("XCR.CHECK.METERED_CANCEL.V2", "metered_cheques.rs"),
    ("XCR.CHECK.METERED_CASH.V2", "metered_cheques.rs"),
    ("XCR.CHECK.METER_KEY.V1", "metered_cheques.rs"),
    ("XCR.CHECK.METER_READING.V2", "metered_cheques.rs"),
    ("XCR.METERED_CHECK.CANCEL_FEE.V1", "metered_cheques.rs"),
    ("XCR.METERED_CHECK.CASH_FEE.V1", "metered_cheques.rs"),
    (
        "XCR.GROUP_PLEDGE.MILESTONE_CREATE.V3",
        "milestone_pledges.rs",
    ),
    ("XCR.GROUP_PLEDGE.VETO.V2", "milestone_pledges.rs"),
    ("XCR.GROUP_PLEDGE.VETO_WITHDRAW.V2", "milestone_pledges.rs"),
    ("XCR.OFFLINE.ALLOWANCE.V2", "offline_allowance.rs"),
    ("XCR.OFFLINE.PAYMENT.V2", "offline_allowance.rs"),
    ("XCR.HANDLE.COMMIT.V1", "handles.rs"),
    ("XCR.HANDLE.COMMITMENT.V1", "handles.rs"),
    ("XCR.HANDLE.REGISTER.V3", "handles.rs"),
    ("XCR.HANDLE.RELEASE.V1", "handles.rs"),
    ("XCR.HANDLE.TRANSFER.V2", "handles.rs"),
    ("XCR.ORACLE.AGGREGATED_REPORT.V1", "oracle_feeds.rs"),
    ("XCR.ORACLE.ATTESTATION.V1", "oracle_feeds.rs"),
    ("XCR.ORACLE.CURSE.V1", "oracle_feeds.rs"),
    ("XCR.ORDER_BOOK.CANCEL.V2", "order_book.rs"),
    ("XCR.ORDER_BOOK.CONVERTING_PAY.V2", "token_payments.rs"),
    ("XCR.ORDER_BOOK.ORDER_ID.V2", "order_book.rs"),
    ("XCR.TOKEN.SEND_FEE_IN_TOKEN.V2", "token_payments.rs"),
    ("XCR.PAYCHAN.OPEN_MSG.V2", "paychan.rs"),
    ("XCR.PAYCHAN.RECLAIM.V1", "paychan.rs"),
    ("XCR.PAYCHAN.SUBBIT_TICK.V2", "paychan.rs"),
    ("XCR.PAYCHAN.TICK.V2", "paychan.rs"),
    ("XCR.POCKET.DEPOSIT_FILTER.V2", "deposit_filter.rs"),
    ("XCR.POLL.CREATE.V2", "polls.rs"),
    ("XCR.POLL.CREATE.V3", "polls.rs"),
    ("XCR.POLL.DELEGATE.V2", "polls.rs"),
    ("XCR.POLL.DELEGATE.V3", "polls.rs"),
    ("XCR.POLL.VOTE.V2", "polls.rs"),
    ("XCR.POLL.VOTE.V3", "polls.rs"),
    ("XCR.PRICE.LOCAL_CURRENCY_PAY.V2", "fiat_indexed_pay.rs"),
    ("XCR.PRICE.LOCAL_CURRENCY_PAY.V3", "fiat_indexed_pay.rs"),
    ("XCR.PRICE.REPORT.V2", "oracle_feeds.rs"),
    ("XCR.RESTRICTED_KEY.BIND.V3", "restricted_keys.rs"),
    ("XCR.RESTRICTED_KEY.BIND.V4", "restricted_keys.rs"),
    ("XCR.RESTRICTED_KEY.FEE_SIGN.V3", "restricted_keys.rs"),
    ("XCR.RESTRICTED_KEY.USE.V3", "restricted_keys.rs"),
    ("XCR.TOKEN.ISSUE_ID.V2", "tokens.rs"),
    ("XCR.TOKEN.SEND.V2", "tokens.rs"),
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n != "target") {
                rust_files(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn each_new_domain_is_hashed_in_one_place() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace = here
        .ancestors()
        .find(|dir| dir.join("Cargo.toml").is_file() && dir.join("crates").is_dir())
        .expect("workspace root");
    let mut files = Vec::new();
    rust_files(&workspace.join("crates"), &mut files);
    // Callers in xcr-core must not hash a domain a second time.
    if let Some(parent) = workspace.parent() {
        let core = parent.join("xcr-core").join("crates");
        if core.is_dir() {
            rust_files(&core, &mut files);
        }
    }
    assert!(files.len() > 50, "the workspace sources were not found");
    let this_file = Path::new(file!()).file_name().expect("file name");
    for (domain, owner) in DOMAINS {
        let quoted = format!("\"{domain}\"");
        let mut uses = Vec::new();
        for file in &files {
            if file.file_name() == Some(this_file) {
                continue;
            }
            let text = fs::read_to_string(file).expect("read source file");
            for (number, line) in text.lines().enumerate() {
                if !line.trim_start().starts_with("//") && line.contains(&quoted) {
                    uses.push(format!("{}:{}", file.display(), number + 1));
                }
            }
        }
        assert_eq!(uses.len(), 1, "{domain} is used at: {uses:?}");
        let got = uses[0].replace('\\', "/");
        let file = format!("xcr-contracts/src/{owner}");
        let module = format!("xcr-contracts/src/{}/", owner.trim_end_matches(".rs"));
        assert!(
            got.contains(&file) || got.contains(&module),
            "{domain} is hashed in {} instead of {owner}",
            uses[0]
        );
    }
}

#[test]
fn no_new_domain_differs_from_another_only_by_case() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut all = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).expect("read source file");
        for line in text.lines().filter(|l| !l.trim_start().starts_with("//")) {
            for piece in line.split('"').skip(1).step_by(2) {
                if piece.starts_with("XCR.") && piece.contains(".V") {
                    all.push(piece.to_owned());
                }
            }
        }
    }
    for (domain, _) in DOMAINS {
        let same = all
            .iter()
            .filter(|d| d.eq_ignore_ascii_case(domain))
            .count();
        assert_eq!(same, 1, "{domain}");
    }
}
