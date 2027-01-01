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

//! Partition heal for an offline allowance (`docs/LONG_TERM_SUSTAINABILITY.md` #26).
//!
//! After a long split, each side may have recorded offline spends the other has not seen.
//! [`apply_partition_heal`] asks [`xcr_state::offline_allowances::merge_offline_allowances`]
//! whether those spends fit in the
//! one allowance. It returns the allowance record both sides can keep. It does not credit an
//! account, burn a fee, or write the ledger. Short partitions are not handled here.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec;

use xcr_crypto::domain_hash;
use xcr_primitives::{Address, Amount};
use xcr_state::offline_allowances::{
    HealedOfflineAllowance, OfflineAllowanceMergeReject, StoredOfflineAllowance,
};
use xcr_state::{ArchivedAccountStub, LedgerState, WalRecord};

use crate::staged_ledger::{archive_stub_record, credit_account_or_archived};
use crate::{Change, Outcome, reject};

const _: () = assert!(
    xcr_state::offline_allowances::MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS
        == xcr_consensus::rules::MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS
);

/// The allowance both sides of a long partition can keep, together with remote paid claims not
/// yet credited on `local`.
pub fn apply_partition_heal(
    local: &StoredOfflineAllowance,
    remote: &StoredOfflineAllowance,
) -> Result<HealedOfflineAllowance, OfflineAllowanceMergeReject> {
    xcr_state::heal_allowance_replicas(local, remote)
}

/// Applies a partition heal against `state`, emitting `UpsertOfflineAllowance` with atomic
/// `account_updates` (and an archive stub snapshot if any recipient is archived) crediting every
/// `(addr, amount)` in `newly_paid_claims`.
#[must_use]
pub fn apply_partition_heal_change(
    local: &StoredOfflineAllowance,
    remote: &StoredOfflineAllowance,
    state: &LedgerState,
) -> Outcome {
    let healed = match xcr_state::heal_allowance_replicas(local, remote) {
        Ok(h) => h,
        Err(err) => {
            return reject(
                state,
                local.allowance_id,
                &format!("offline allowance partition heal rejected: {err:?}"),
            );
        }
    };
    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut archived_stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    for (addr, amt) in &healed.newly_paid_claims {
        if let Err(err) =
            credit_account_or_archived(state, &mut accounts, &mut archived_stubs, addr, *amt)
        {
            return reject(state, local.allowance_id, err);
        }
    }
    let tx_id = domain_hash(
        "XCR.OFFLINE_ALLOWANCE.HEAL.V1",
        &[
            local.allowance_id.as_bytes(),
            &healed.allowance.paid_out.bits().to_le_bytes(),
        ],
    );
    let paid_out = healed.allowance.paid_out;
    let mut records = vec![WalRecord::UpsertOfflineAllowance {
        tx_id,
        allowance: healed.allowance,
        auto_onboard_account: None,
        account_updates: accounts.into_iter().collect(),
        fee_burned: Amount::ZERO,
    }];
    if let Some(archive_rec) = archive_stub_record(archived_stubs) {
        records.push(archive_rec);
    }
    Change::receipt(
        records,
        None,
        local.allowance_id,
        paid_out,
        "offline allowance partition healed",
    )
}

#[cfg(test)]
mod tests {
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::{Address, Amount, Hash32};
    use xcr_state::offline_allowances::{
        CLAIM_PAID, OfflineAllowanceMergeReject, StoredOfflineClaim,
    };

    use super::*;

    fn claim(nonce: u32, slice_start: u128, amount_bits: u128, payment: u8) -> StoredOfflineClaim {
        StoredOfflineClaim {
            payment_id: Hash32::from_bytes([payment; 32]),
            recipient: Address::from_bytes([payment; 32]),
            counter: nonce,
            slice_start: Amount::from_bits(slice_start),
            amount: Amount::from_bits(amount_bits),
            status: CLAIM_PAID,
            paid: Amount::from_bits(amount_bits),
        }
    }

    fn allowance(claims: Vec<StoredOfflineClaim>) -> StoredOfflineAllowance {
        StoredOfflineAllowance {
            allowance_id: Hash32::from_bytes([0x11; 32]),
            owner: Address::from_bytes([0x22; 32]),
            owner_pubkey: PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32::from_bytes([0x33; 32]),
            },
            amount: Amount::from_bits(100),
            pay_until_unix: 1_000,
            claims_until_unix: 2_000,
            paid_out: Amount::ZERO,
            double_spent: false,
            closed: false,
            claims,
        }
    }

    #[test]
    fn heal_merges_disjoint_claims_and_does_not_apply_balances() {
        let local = allowance(vec![claim(2, 40, 10, 2), claim(1, 0, 40, 1)]);
        let remote = allowance(vec![claim(3, 50, 50, 3)]);
        let healed = apply_partition_heal(&local, &remote).unwrap();
        let swapped = apply_partition_heal(&remote, &local).unwrap();
        let merged = healed.allowance;
        assert_eq!(merged, swapped.allowance);
        assert_eq!(
            healed.newly_paid_claims,
            vec![(Address::from_bytes([3; 32]), Amount::from_bits(50))]
        );
        assert_eq!(merged.paid_out, Amount::from_bits(100));
        assert_eq!(merged.amount, local.amount);
        assert!(!merged.double_spent);
        assert_eq!(
            merged.claims.iter().map(|c| c.counter).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert!(
            merged
                .claims
                .windows(2)
                .all(|pair| pair[0].payment_id < pair[1].payment_id)
        );
    }

    #[test]
    fn heal_rejects_a_reused_nonce() {
        let local = allowance(vec![claim(1, 0, 10, 1)]);
        let remote = allowance(vec![claim(1, 0, 10, 2)]);
        assert_eq!(
            apply_partition_heal(&local, &remote),
            Err(OfflineAllowanceMergeReject::NonceReuse)
        );
    }
}
