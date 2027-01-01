// Frozen. A change here breaks the network.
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

//! Sealed domain-separated nullifier newtype (`DM-A3`, `CR-01`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Every consensus nullifier key written into
//!   `LedgerState::spent_nullifiers` must be derived under a dedicated registered domain tag so
//!   no caller-chosen `tx_id` or `auction_id` can collide with or poison another subsystem's
//!   replay marker.
//!
//! [`DomainNullifier`] hides its inner [`Hash32`] behind a private field and exposes ONLY
//! domain-separated constructors registered in `xcr_crypto::domain_inventory::ACTIVE`.

use xcr_crypto::{
    DEX_BATCH_AUCTION_CLEAR_DOMAIN, POOL_EMERGENCY_EXIT_TX_DOMAIN, POOL_ERA_REVIVAL_TX_DOMAIN,
    chain_domain_hash, domain_hash,
};
use xcr_primitives::{ChainDomain, Hash32};

/// Sealed domain-separated consensus replay key for `LedgerState::spent_nullifiers`.
///
/// Raw caller-supplied `Hash32` values cannot be constructed into a [`DomainNullifier`] directly;
/// every value must be produced by one of the domain-tagged constructors below.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainNullifier(Hash32);

impl DomainNullifier {
    /// Chain- and asset-scoped replay nullifier for uniform-price epoch batch-auction clearing
    /// (`DEX_BATCH_AUCTION_CLEAR_DOMAIN`).
    #[inline]
    #[must_use]
    pub fn batch_auction_clear(
        chain: &ChainDomain,
        asset_id: &Hash32,
        auction_id: &Hash32,
    ) -> Self {
        Self(chain_domain_hash(
            DEX_BATCH_AUCTION_CLEAR_DOMAIN,
            chain,
            &[asset_id.as_bytes(), auction_id.as_bytes()],
        ))
    }

    /// Asset-scoped domain-separated replay nullifier for legacy chainless
    /// [`crate::orders::execute_batch_auction_clear`] callers (`DEX_BATCH_AUCTION_CLEAR_DOMAIN`).
    #[inline]
    #[must_use]
    pub fn batch_auction_clear_unscoped(asset_id: &Hash32, auction_id: &Hash32) -> Self {
        Self(domain_hash(
            DEX_BATCH_AUCTION_CLEAR_DOMAIN,
            &[asset_id.as_bytes(), auction_id.as_bytes()],
        ))
    }

    /// Chain-scoped transaction replay nullifier for [`xcr_wire_protocol::rpc::NodeRpcRequest::SubmitEraMigrationRevival`]
    /// (`POOL_ERA_REVIVAL_TX_DOMAIN`).
    #[inline]
    #[must_use]
    pub fn era_migration_revival(chain: &ChainDomain, tx_id: &Hash32) -> Self {
        Self(chain_domain_hash(
            POOL_ERA_REVIVAL_TX_DOMAIN,
            chain,
            &[tx_id.as_bytes()],
        ))
    }

    /// Chain-scoped transaction replay nullifier for [`xcr_wire_protocol::rpc::NodeRpcRequest::SubmitEmergencyPoolExit`]
    /// (`POOL_EMERGENCY_EXIT_TX_DOMAIN`).
    #[inline]
    #[must_use]
    pub fn emergency_pool_exit(chain: &ChainDomain, tx_id: &Hash32) -> Self {
        Self(chain_domain_hash(
            POOL_EMERGENCY_EXIT_TX_DOMAIN,
            chain,
            &[tx_id.as_bytes()],
        ))
    }

    /// Returns the underlying domain-separated 32-byte digest for `LedgerState::spent_nullifiers`.
    #[inline]
    #[must_use]
    pub const fn as_hash(&self) -> Hash32 {
        self.0
    }
}
