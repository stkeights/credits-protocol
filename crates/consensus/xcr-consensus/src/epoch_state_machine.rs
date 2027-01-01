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

//! Per-epoch consensus lifecycle transition report ([`EpochTransitionReport`]).
//!
//! Live consensus epoch transitions are driven by `xcr-epoch-kernel`.

use xcr_ponc::EpochSettlement;
use xcr_primitives::{Amount, EpochId, Hash32, MonetaryPhase};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochTransitionReport {
    pub closed_epoch: EpochId,
    pub next_epoch: EpochId,
    pub next_epoch_seed: Hash32,
    pub settlement: EpochSettlement,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub next_base_fee: Amount,
    /// The sealed work-per-credit rate after this epoch, in micro-units of work per credit.
    pub work_rate_micros: u64,
    pub active_phase: MonetaryPhase,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::genesis_beacon::{
        GenesisStandbyStatus, MAINNET_GENESIS_UNIX, NetworkProfile, VerifiableGenesisBeacon,
    };
    use xcr_ponc::{EpochShareDag, PoncVmConfig};

    #[test]
    fn genesis_standby_zero_premine_and_transition_report_fields() {
        assert_eq!(
            VerifiableGenesisBeacon::evaluate_genesis_standby(
                MAINNET_GENESIS_UNIX - 3_600,
                Some("00000000000000000002a7c4"),
                Some("Early attempt"),
            ),
            GenesisStandbyStatus::StandbyCountdown {
                target_unix: MAINNET_GENESIS_UNIX,
                seconds_remaining: 3_600,
            }
        );
        assert_eq!(NetworkProfile::Mainnet.chain_id(), "xcr-mainnet-2027");

        let GenesisStandbyStatus::ReadyToLaunch(beacon) =
            VerifiableGenesisBeacon::evaluate_genesis_standby(
                MAINNET_GENESIS_UNIX,
                Some("00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054"),
                Some("2027-01-01 00:00 UTC — Global Open Monetary Genesis"),
            )
        else {
            panic!("Genesis timestamp with valid public beacon must unlock Epoch 0");
        };
        let phase = MonetaryPhase::Phase1Bootstrap {
            epoch: EpochId(0),
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
        };
        assert!(beacon.verify_zero_premine(&phase));

        let seed = beacon.derive_epoch0_seed();
        let dag = EpochShareDag::new(EpochId(0), seed, 3, PoncVmConfig::devnet_profile());
        let settlement = dag.settle_epoch(Amount::ZERO);
        let report = EpochTransitionReport {
            closed_epoch: EpochId(0),
            next_epoch: EpochId(1),
            next_epoch_seed: seed,
            settlement,
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
            next_base_fee: Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS),
            work_rate_micros: 1_000_000,
            active_phase: phase,
        };
        assert_eq!(report.closed_epoch, EpochId(0));
        assert_eq!(report.next_epoch, EpochId(1));
        assert_eq!(report.work_rate_micros, 1_000_000);
    }
}
