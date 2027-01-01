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

//! Bundles of operations that apply together or not at all.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use xcr_contracts::bundles::{
    AtomicOpBundle, BundleOpV2, bundle_digest, decode_bundle_ops_v2, verify_bundle_sig_in,
};
use xcr_crypto::{PublicKey, SignatureScheme, chain_domain_hash};
use xcr_primitives::{Amount, ChainDomain, FeeSplit, Hash32};
use xcr_state::{LedgerState, LedgerUndoLog, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::staged_ledger::{StagedLedger, checked_quote_bits_u128};
use crate::{
    Change, Ctx, Outcome, already_done, charge_split, debit_balance_checked, execute, reject,
    require_weight_fee,
};

/// `ExecuteBundle`: runs a signed list of transfers and trades on a scratch view of the ledger
/// and writes their combined effect as one `UpsertLaneOrBundle` record, or nothing if any op
/// fails or the sender's net XCR debit exceeds `max_xcr_debit`.
pub fn bundle(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let NodeRpcRequest::ExecuteBundle {
        batch_id,
        sender,
        sender_pubkey,
        ops_bytes,
        max_xcr_debit,
        fee,
        salt,
        signature_bytes,
    } = req
    else {
        return crate::reject(
            state,
            xcr_primitives::Hash32::ZERO,
            "unexpected request variant",
        );
    };
    if state.spent_nullifiers.contains(batch_id) {
        return already_done(state, *batch_id, Amount::ZERO, "Bundle already finalized");
    }
    let Some(ops) = decode_bundle_ops_v2(ops_bytes) else {
        return reject(state, *batch_id, "malformed Bundle ops");
    };
    let expected = bundle_digest(chain, sender, ops_bytes, *max_xcr_debit, *fee, salt);
    if expected != *batch_id
        || require_weight_fee(req, *fee, ctx).is_err()
        || !verify_bundle_sig_in(state, sender_pubkey, sender, batch_id, signature_bytes)
    {
        return reject(state, *batch_id, "invalid Bundle signature");
    }

    let mut stage = StagedLedger::new(state);
    let Some(initial_bal) = stage.account_bal(sender) else {
        return reject(state, *batch_id, "sender Pocket not found");
    };
    if let Err(e) = stage.debit_xcr(sender, *fee) {
        return reject(state, *batch_id, e);
    }

    for op in &ops {
        match op {
            BundleOpV2::TransferXcr { to, amount } => {
                if amount.is_zero() || (!stage.account_exists(to) && !state.is_archived(to)) {
                    return reject(state, *batch_id, "reverted: invalid TransferXcr op");
                }
                if let Err(e) = state.check_deposit_filter_allowed(sender, to, *amount) {
                    return reject(state, *batch_id, e);
                }
                if let Err(e) = stage.debit_xcr(sender, *amount) {
                    return reject(state, *batch_id, e);
                }
                if let Err(e) = stage.credit_xcr(to, *amount) {
                    return reject(state, *batch_id, e);
                }
            }
            BundleOpV2::TransferAsset {
                asset_id,
                to,
                units,
            } => {
                if *units == 0 || !stage.account_exists(to) {
                    return reject(state, *batch_id, "reverted: invalid TransferAsset op");
                }
                if let Err(e) = stage.debit_asset(sender, asset_id, *units) {
                    return reject(state, *batch_id, e);
                }
                if let Err(e) = stage.credit_asset(to, asset_id, *units) {
                    return reject(state, *batch_id, e);
                }
            }
            BundleOpV2::BuyToken {
                asset_id,
                units,
                max_price_bits,
            } => {
                let max_price = *max_price_bits;
                let Some(budget) = checked_quote_bits_u128(*units, max_price) else {
                    return reject(state, *batch_id, "reverted: quote overflow");
                };
                if let Err(e) = stage.debit_xcr(sender, Amount::from_bits(budget)) {
                    return reject(state, *batch_id, e);
                }
                let (bought, spent) = match stage.buy_from_asks(asset_id, *units, max_price, budget)
                {
                    Ok(v) => v,
                    Err(e) => return reject(state, *batch_id, e),
                };
                if bought < *units {
                    return reject(
                        state,
                        *batch_id,
                        "reverted: insufficient ask liquidity for exact bundle buy",
                    );
                }
                if let Err(e) = stage.credit_asset(sender, asset_id, bought) {
                    return reject(state, *batch_id, e);
                }
                if let Err(e) = stage.credit_xcr(sender, Amount::from_bits(budget - spent)) {
                    return reject(state, *batch_id, e);
                }
            }
            BundleOpV2::SellToken {
                asset_id,
                units,
                min_price_bits,
            } => {
                if let Err(e) = stage.debit_asset(sender, asset_id, *units) {
                    return reject(state, *batch_id, e);
                }
                let (sold, proceeds) = match stage.sell_into_bids(asset_id, *units, *min_price_bits)
                {
                    Ok(v) => v,
                    Err(e) => return reject(state, *batch_id, e),
                };
                if sold < *units {
                    return reject(
                        state,
                        *batch_id,
                        "reverted: insufficient bid liquidity for exact bundle sell",
                    );
                }
                if let Err(e) = stage.credit_xcr(sender, Amount::from_bits(proceeds)) {
                    return reject(state, *batch_id, e);
                }
            }
        }
    }

    let final_bal = stage.account_bal(sender).unwrap_or(Amount::ZERO);
    let net_debit = initial_bal.checked_sub(final_bal).unwrap_or(Amount::ZERO);
    if net_debit > *max_xcr_debit {
        return reject(
            state,
            *batch_id,
            "reverted by Post-Condition Guard: net XCR debit exceeded max_xcr_debit",
        );
    }

    if !net_debit.is_zero()
        && let Err(e) = debit_balance_checked(state, sender, net_debit)
    {
        return reject(state, *batch_id, e);
    }

    let fs = charge_split(ctx.legacy_supply_floor_bps, *fee);
    let op_len = ops.len();
    let ((order_updates, asset_updates, account_updates), archive_rec) =
        stage.into_deltas_with_archive();
    let mut records = vec![WalRecord::UpsertLaneOrBundle {
        tx_id: *batch_id,
        lane_update: None,
        order_updates,
        asset_updates,
        account_updates,
        fee_burned: fs.burned,
    }];
    records.extend(archive_rec);
    Change::receipt(
        records,
        Some(fs),
        *batch_id,
        net_debit,
        format!(
            "composable Bundle settled all {op_len} ops atomically (net debit {})",
            net_debit.format_symbolic()
        ),
    )
}

/// Canonical replay-prevention nullifier recorded once an [`AtomicOpBundle`] settles.
pub fn atomic_bundle_nullifier(chain: &ChainDomain, bundle_id: &Hash32) -> Hash32 {
    chain_domain_hash(
        "XCR.ATOMIC_BUNDLE.NULLIFIER.V1",
        chain,
        &[bundle_id.as_bytes()],
    )
}

/// Encodes a signed [`AtomicOpBundle`] envelope payload for `ConsensusTx` (`OP_ATOMIC_BUNDLE`):
/// `pubkey(33) || sig_len(4 LE) || sig || bundle_bytes`.
pub fn encode_atomic_bundle_payload(
    bundle: &AtomicOpBundle,
    sender_pubkey: &PublicKey,
    signature_bytes: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if signature_bytes.is_empty()
        || signature_bytes.len() > xcr_contracts::wire::MAX_ACCOUNT_SIG_BYTES
    {
        return Err("invalid AtomicOpBundle signature length");
    }
    let encoded_bundle = bundle.encode().map_err(|_| "invalid AtomicOpBundle")?;
    let mut out = Vec::with_capacity(33 + 4 + signature_bytes.len() + encoded_bundle.len());
    out.push(sender_pubkey.scheme as u8);
    out.extend_from_slice(sender_pubkey.merkle_root.as_bytes());
    out.extend_from_slice(&(signature_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(signature_bytes);
    out.extend_from_slice(&encoded_bundle);
    Ok(out)
}

/// Decodes a signed [`AtomicOpBundle`] payload produced by [`encode_atomic_bundle_payload`].
pub fn decode_atomic_bundle_payload(bytes: &[u8]) -> Option<(AtomicOpBundle, PublicKey, Vec<u8>)> {
    if bytes.len() < 37 {
        return None;
    }
    let scheme = SignatureScheme::from_u8(bytes[0])?;
    let merkle_root = Hash32::from_bytes(bytes[1..33].try_into().ok()?);
    let sig_len = u32::from_le_bytes(bytes[33..37].try_into().ok()?) as usize;
    if sig_len == 0 || sig_len > xcr_contracts::wire::MAX_ACCOUNT_SIG_BYTES {
        return None;
    }
    let bundle_start = 37usize.checked_add(sig_len)?;
    let sig = bytes.get(37..bundle_start)?.to_vec();
    let bundle = AtomicOpBundle::decode(bytes.get(bundle_start..)?).ok()?;
    Some((
        bundle,
        PublicKey {
            scheme,
            merkle_root,
        },
        sig,
    ))
}

/// Computes the outer weight-scaled minimum fee floor for an [`AtomicOpBundle`] (`A3-HIGH-10`):
/// `ceil(max(encoded_bundle + 37 + sig_len, 1) / 512) * ctx.min_fee`.
pub fn atomic_bundle_weight_min_fee(
    bundle: &AtomicOpBundle,
    signature_len: usize,
    ctx: &Ctx,
) -> Amount {
    let inner_len = bundle.encode().map_or(0, |b| b.len());
    let total_len = inner_len
        .saturating_add(37)
        .saturating_add(signature_len)
        .max(1);
    let weight_units = (total_len as u64).div_ceil(512).max(1);
    Amount::from_bits(ctx.min_fee.bits().saturating_mul(u128::from(weight_units)))
}

/// Executes a bounded (`1..=8` ops, non-nested) [`AtomicOpBundle`] (`OP_ATOMIC_BUNDLE = 0x0103`)
/// all-or-nothing (`[E-07]`, `[E-04]`, `A3-HIGH-10`):
/// - Verifies structural bounds, expiry epoch, outer weight-scaled fee floor, replay nullifier,
///   and suite-agile signature via [`AtomicOpBundle::verify_sig_in`] (accepting `SLH-DSA-256s`
///   `0x07` up to `36,864 B`).
/// - Executes every inner operation in-place against `state` under an `O(mutations)`
///   [`LedgerUndoLog`] checkpoint (ZERO `O(|State|)` full-state clone!) and unconditionally rolls
///   back the temporary staging mutations before returning `Outcome`, so callers always observe
///   an untouched `state` on both failure and success.
pub fn execute_atomic_op_bundle(
    chain: &ChainDomain,
    bundle: &AtomicOpBundle,
    sender_pubkey: &PublicKey,
    signature_bytes: &[u8],
    state: &mut LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let bundle_id = bundle.signing_digest(chain);
    if bundle.validate().is_err() {
        return reject(state, bundle_id, "invalid AtomicOpBundle structure");
    }
    let nullifier = atomic_bundle_nullifier(chain, &bundle_id);
    if state.spent_nullifiers.contains(&nullifier) {
        return already_done(
            state,
            bundle_id,
            Amount::ZERO,
            "AtomicOpBundle already settled",
        );
    }
    let current_epoch = state.seal_clock().map_or(state.latest_epoch, |c| c.epoch);
    if bundle.expiry_epoch < current_epoch.0 {
        return reject(state, bundle_id, "AtomicOpBundle expired");
    }
    let outer_min_fee = atomic_bundle_weight_min_fee(bundle, signature_bytes.len(), ctx);
    if bundle.max_fee_bits < outer_min_fee.bits() {
        return reject(
            state,
            bundle_id,
            "AtomicOpBundle max_fee_bits below outer weight-scaled minimum fee",
        );
    }
    if !bundle.verify_sig_in(state, chain, sender_pubkey, signature_bytes) {
        return reject(state, bundle_id, "invalid AtomicOpBundle signature");
    }

    let mut undo = LedgerUndoLog::begin(state);
    let mut all_records: Vec<WalRecord> = Vec::new();
    let mut all_fees: Vec<FeeSplit> = Vec::new();
    let mut total_fee_bits: u128 = 0;

    for op in &bundle.ops {
        if !crate::consensus_dispatch::is_contract_opcode(op.opcode) {
            undo.rollback(state);
            return reject(
                state,
                bundle_id,
                "reverted: unsupported opcode inside AtomicOpBundle",
            );
        }
        let Some(req) = NodeRpcRequest::decode(&op.payload) else {
            undo.rollback(state);
            return reject(
                state,
                bundle_id,
                "reverted: malformed inner request inside AtomicOpBundle",
            );
        };
        if !crate::consensus_dispatch::opcode_matches_request(op.opcode, &req) {
            undo.rollback(state);
            return reject(
                state,
                bundle_id,
                "reverted: inner opcode/payload mismatch inside AtomicOpBundle",
            );
        }
        let outcome = execute(chain, &req, state, ctx)
            .or_else(|| {
                crate::inheritance::execute_at_epoch(chain, &req, state, ctx, current_epoch)
            })
            .or_else(|| {
                crate::key_rotation::execute_at_epoch(chain, &req, state, ctx, current_epoch)
            });
        let Some(Outcome::Write(change)) = outcome else {
            undo.rollback(state);
            return reject(
                state,
                bundle_id,
                "reverted: inner AtomicOpBundle operation did not succeed",
            );
        };
        for f in &change.fees {
            let Some(next_total) = total_fee_bits.checked_add(f.total.bits()) else {
                undo.rollback(state);
                return reject(state, bundle_id, "reverted: AtomicOpBundle fee overflow");
            };
            total_fee_bits = next_total;
        }
        if total_fee_bits > bundle.max_fee_bits {
            undo.rollback(state);
            return reject(
                state,
                bundle_id,
                "reverted: AtomicOpBundle fees exceeded max_fee_bits",
            );
        }
        for rec in &change.records {
            undo.apply_in_memory(state, rec.clone(), false);
        }
        all_records.extend(change.records);
        all_fees.extend(change.fees);
    }

    // Enforce the outer bundle weight/fee floor by charging any shortfall from `bundle.sender`
    // against its post-inner balance (`A3-HIGH-10`).
    let outer_shortfall_bits = outer_min_fee.bits().saturating_sub(total_fee_bits);
    if outer_shortfall_bits > 0 {
        let shortfall = Amount::from_bits(outer_shortfall_bits);
        let new_sender_bal = match debit_balance_checked(state, &bundle.sender, shortfall) {
            Ok(b) => b,
            Err(err) => {
                undo.rollback(state);
                return reject(state, bundle_id, err);
            }
        };
        let fs = charge_split(ctx.legacy_supply_floor_bps, shortfall);
        all_records.push(WalRecord::UpsertLaneOrBundle {
            tx_id: nullifier,
            lane_update: None,
            order_updates: Vec::new(),
            asset_updates: Vec::new(),
            account_updates: vec![(bundle.sender, new_sender_bal)],
            fee_burned: fs.burned,
        });
        all_fees.push(fs);
        total_fee_bits = total_fee_bits.saturating_add(outer_shortfall_bits);
    } else {
        all_records.push(WalRecord::RecordSpentNullifiers {
            nullifiers: vec![nullifier],
        });
    }

    undo.rollback(state);
    Outcome::Write(Change {
        records: all_records,
        fees: all_fees,
        reply: crate::Reply::Receipt {
            contract_id: bundle_id,
            amount: Amount::from_bits(total_fee_bits),
            message: format!(
                "AtomicOpBundle settled all {} ops atomically",
                bundle.ops.len()
            ),
        },
    })
}
