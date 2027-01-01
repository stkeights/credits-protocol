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

//! Consensus-critical order in which a node applies a sealed epoch (`docs/UPGRADES.md` §10).
//!
//! The node (`xcr-node`) used to own this ordering in `mesh_node::apply_seal`. Anything peers
//! must agree on belongs in the rules layer behind the sealed firewall. This module is the
//! single source of truth for that sequence; the node is a thin adapter that loads facts and
//! persists side effects for each step.

use xcr_primitives::EpochId;

pub use crate::seal_apply_plan::{
    CLOSED_CONTRACT_PRUNE_GRACE_SECS, DAILY_ARCHIVAL_BATCH_SIZE, DAILY_ARCHIVAL_INTERVAL_EPOCHS,
};

/// One step of the sealed-epoch apply pipeline. Nodes must run these in [`SEAL_APPLY_ORDER`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealApplyStep {
    /// Apply certified pool spends before any sealed contract op can touch their nullifiers
    /// (`docs/CONSENSUS_PONC.md` §4.3.1).
    ApplyPoolSpends,
    /// Run the seal's listed contract operations under the seal's reserved accounts.
    RunContractOps,
    /// Settlement, epoch advance, legacy/handle/archival hygiene (`apply_verified_seal`).
    ApplyVerifiedSeal,
}

/// The only legal order for applying a sealed epoch. Changing this is Tier 3.
pub const SEAL_APPLY_ORDER: &[SealApplyStep] = &[
    SealApplyStep::ApplyPoolSpends,
    SealApplyStep::RunContractOps,
    SealApplyStep::ApplyVerifiedSeal,
];

/// Canonical sub-order of the due-contract settlement sweep executed at `seal_time_unix`
/// during seal application (`Boundary Audit P0.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DueContractSweepStep {
    /// Settle cancellable sends whose cancellation window has passed.
    SettleDueCancellableSends,
    /// Refund expired unclaimed held payments back to their senders.
    RefundExpiredHeldPayments,
    /// Settle Safety Vault withdrawals whose maturity delay has elapsed.
    SettleMaturedVaultWithdrawals,
    /// Settle milestone pledges' due tranches and refunds.
    SettleMilestonePledges,
}

/// The only legal order for settling due contracts at a seal's timestamp. Changing this is Tier 3.
pub const DUE_CONTRACT_SWEEP_ORDER: [DueContractSweepStep; 4] = [
    DueContractSweepStep::SettleDueCancellableSends,
    DueContractSweepStep::RefundExpiredHeldPayments,
    DueContractSweepStep::SettleMaturedVaultWithdrawals,
    DueContractSweepStep::SettleMilestonePledges,
];

/// Canonical sub-order of post-settlement hygiene operations applied once epoch settlement
/// records are built (`Boundary Audit P0.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostSealHygieneStep {
    /// Append the epoch settlement, handover/work-rate/phi, reward, and signal/holder WAL batch.
    AppendSettlementBatch,
    /// Advance Heartbeat Legacy Split policies at `next_epoch` under reserved account exclusions.
    AdvanceLegacyPolicies,
    /// Release abandoned `@name.xcr` handles at `(next_epoch, seal_time_unix)`.
    ReleaseAbandonedHandles,
    /// Run bounded per-epoch `ArchiveRootOnly` cold-Account archival
    /// ([`crate::seal_apply_plan::build_epoch_archival_plan`], batch cap
    /// [`DAILY_ARCHIVAL_BATCH_SIZE`]) together with in-stage WAL-atomic post-seal hygiene:
    /// settled-legacy compaction & cascaded estate-escrow pruning
    /// (`WalRecord::CompactSettledLegacy`), expired daily free-transfer slot pruning
    /// (`WalRecord::PruneFreeTransfersBeforeDay`), retired shielded-pool era nullifier compaction
    /// (`WalRecord::CompactRetiredEra`), holder-proposal snapshot capture
    /// (`WalRecord::SetHolderProposalSnapshot`), and consensus-gated shielded-pool sunset
    /// activation (`WalRecord::SetPqPoolSunset`).
    DailyArchivalSweep,
    /// Prune superseded non-nullifier fast-path tx IDs on the daily archival cadence.
    PruneSupersededFastTxIds,
    /// Record the post-seal shielded-pool anchor before committing the seal WAL group.
    RecordSealPoolAnchor,
    /// Prune closed contracts past [`CLOSED_CONTRACT_PRUNE_GRACE_SECS`] after the seal commits.
    PruneClosedContracts,
}

/// The only legal order for post-settlement seal hygiene. Changing this is Tier 3.
pub const POST_SEAL_HYGIENE_ORDER: [PostSealHygieneStep; 7] = [
    PostSealHygieneStep::AppendSettlementBatch,
    PostSealHygieneStep::AdvanceLegacyPolicies,
    PostSealHygieneStep::ReleaseAbandonedHandles,
    PostSealHygieneStep::DailyArchivalSweep,
    PostSealHygieneStep::PruneSupersededFastTxIds,
    PostSealHygieneStep::RecordSealPoolAnchor,
    PostSealHygieneStep::PruneClosedContracts,
];

/// Facts the node supplies for one seal apply. Pure rules do not open sockets or clocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealApplyContext {
    pub sealing_epoch: EpochId,
    pub seal_time_unix: u64,
}

/// Walks [`SEAL_APPLY_ORDER`], calling `run` for each step. Stops on the first error.
pub fn run_seal_apply_order<E>(
    ctx: SealApplyContext,
    mut run: impl FnMut(SealApplyStep, SealApplyContext) -> Result<(), E>,
) -> Result<(), E> {
    for step in SEAL_APPLY_ORDER {
        run(*step, ctx)?;
    }
    Ok(())
}

/// Walks [`DUE_CONTRACT_SWEEP_ORDER`], calling `run` for each step at `seal_time_unix`. Stops on
/// the first error.
pub fn run_due_contract_sweep_order<E>(
    seal_time_unix: u64,
    mut run: impl FnMut(DueContractSweepStep, u64) -> Result<(), E>,
) -> Result<(), E> {
    for step in DUE_CONTRACT_SWEEP_ORDER {
        run(step, seal_time_unix)?;
    }
    Ok(())
}

/// Walks [`POST_SEAL_HYGIENE_ORDER`], calling `run` for each step. Stops on the first error.
pub fn run_post_seal_hygiene_order<E>(
    ctx: SealApplyContext,
    mut run: impl FnMut(PostSealHygieneStep, SealApplyContext) -> Result<(), E>,
) -> Result<(), E> {
    for step in POST_SEAL_HYGIENE_ORDER {
        run(step, ctx)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn pool_spends_precede_contract_ops_and_settlement() {
        let pool = SEAL_APPLY_ORDER
            .iter()
            .position(|s| *s == SealApplyStep::ApplyPoolSpends)
            .unwrap();
        let ops = SEAL_APPLY_ORDER
            .iter()
            .position(|s| *s == SealApplyStep::RunContractOps)
            .unwrap();
        let settle = SEAL_APPLY_ORDER
            .iter()
            .position(|s| *s == SealApplyStep::ApplyVerifiedSeal)
            .unwrap();
        assert!(pool < ops);
        assert!(ops < settle);
        assert_eq!(SEAL_APPLY_ORDER.len(), 3);
    }

    #[test]
    fn driver_invokes_every_step_exactly_once_in_order() {
        let mut seen = Vec::new();
        run_seal_apply_order(
            SealApplyContext {
                sealing_epoch: EpochId(7),
                seal_time_unix: 1_700_000_000,
            },
            |step, ctx| {
                assert_eq!(ctx.sealing_epoch, EpochId(7));
                seen.push(step);
                Ok::<(), ()>(())
            },
        )
        .unwrap();
        assert_eq!(seen.as_slice(), SEAL_APPLY_ORDER);
    }

    #[test]
    fn driver_stops_on_first_error() {
        let mut seen = 0usize;
        let err = run_seal_apply_order(
            SealApplyContext {
                sealing_epoch: EpochId(1),
                seal_time_unix: 1,
            },
            |step, _| {
                seen += 1;
                if step == SealApplyStep::RunContractOps {
                    Err("boom")
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
        assert_eq!(err, "boom");
        assert_eq!(seen, 2, "stopped at contract ops (second step)");
    }

    #[test]
    fn due_contract_sweep_order_and_driver_are_canonical() {
        assert_eq!(
            DUE_CONTRACT_SWEEP_ORDER,
            [
                DueContractSweepStep::SettleDueCancellableSends,
                DueContractSweepStep::RefundExpiredHeldPayments,
                DueContractSweepStep::SettleMaturedVaultWithdrawals,
                DueContractSweepStep::SettleMilestonePledges,
            ]
        );
        let mut seen = Vec::new();
        run_due_contract_sweep_order(1_800_000_000, |step, ts| {
            assert_eq!(ts, 1_800_000_000);
            seen.push(step);
            Ok::<(), ()>(())
        })
        .unwrap();
        assert_eq!(seen.as_slice(), &DUE_CONTRACT_SWEEP_ORDER);

        let mut count = 0usize;
        let err = run_due_contract_sweep_order(42, |step, _| {
            count += 1;
            if step == DueContractSweepStep::RefundExpiredHeldPayments {
                Err("refund failed")
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert_eq!(err, "refund failed");
        assert_eq!(count, 2);
    }

    #[test]
    fn post_seal_hygiene_order_and_archival_constants_are_canonical() {
        assert_eq!(DAILY_ARCHIVAL_INTERVAL_EPOCHS, 1_440);
        assert_eq!(
            DAILY_ARCHIVAL_BATCH_SIZE,
            xcr_state::MAX_EPOCH_ARCHIVAL_SWEEP
        );
        assert_eq!(DAILY_ARCHIVAL_BATCH_SIZE, 16_384);
        assert_eq!(CLOSED_CONTRACT_PRUNE_GRACE_SECS, 3_600);
        assert_eq!(
            POST_SEAL_HYGIENE_ORDER,
            [
                PostSealHygieneStep::AppendSettlementBatch,
                PostSealHygieneStep::AdvanceLegacyPolicies,
                PostSealHygieneStep::ReleaseAbandonedHandles,
                PostSealHygieneStep::DailyArchivalSweep,
                PostSealHygieneStep::PruneSupersededFastTxIds,
                PostSealHygieneStep::RecordSealPoolAnchor,
                PostSealHygieneStep::PruneClosedContracts,
            ]
        );
        let ctx = SealApplyContext {
            sealing_epoch: EpochId(1_439),
            seal_time_unix: 1_900_000_000,
        };
        let mut seen = Vec::new();
        run_post_seal_hygiene_order(ctx, |step, c| {
            assert_eq!(c, ctx);
            seen.push(step);
            Ok::<(), ()>(())
        })
        .unwrap();
        assert_eq!(seen.as_slice(), &POST_SEAL_HYGIENE_ORDER);

        let mut count = 0usize;
        let err = run_post_seal_hygiene_order(ctx, |step, _| {
            count += 1;
            if step == PostSealHygieneStep::DailyArchivalSweep {
                Err("archival halted")
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert_eq!(err, "archival halted");
        assert_eq!(count, 4);
    }
}
