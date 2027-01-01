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

//! Builders for the records of accounts and payments, and of the features with their own
//! modules: offline allowances, guardian and limited keys, cancellable sends, legacy splits,
//! vaults and the archive.

use xcr_crypto::{Keypair, PublicKey, SignatureScheme};
use xcr_primitives::{
    EpochId, LEGACY_KEM_CT_BYTES, LEGACY_NOTE_SEALED_BYTES, LegacyAllocation, LegacySplitPolicy,
    MAX_LEGACY_RECIPIENTS, PendingWithdrawal, VaultState,
};

use super::Maker;
use crate::archival::{ArchiveRecord, ArchivedAccountLeaf, ArchivedAccountStub, MAX_ARCHIVE_BATCH};
use crate::cancellable_sends::StoredCancellableSend;
use crate::cosigner_cancel::StoredCopilot;
use crate::family::{StoredLimitedKeyLimits, StoredLimitedKeySpend};
use crate::guardian::StoredGuardianKey;
use crate::inheritance::StoredLegacyState;
use crate::offline_allowances::{
    MAX_STORED_OFFLINE_CLAIMS, StoredOfflineAllowance, StoredOfflineClaim,
};
use crate::wal_record::WalRecord;

pub(super) fn key_bundle(m: &mut Maker) -> WalRecord {
    let keypair = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, m.arr());
    WalRecord::PublishKeyBundle {
        address: m.addr(),
        bundle: keypair.hybrid_key_bundle().expect("hybrid key").clone(),
    }
}

pub(super) fn account(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertAccount {
        address: m.addr(),
        public_key: m.pubkey(),
        state: m.account_state(),
    }
}

pub(super) fn fast_finality(m: &mut Maker) -> WalRecord {
    WalRecord::RecordFastFinality {
        tx_id: m.hash(),
        sender: m.addr(),
        new_nonce: m.u64(),
        new_balance: m.amt(),
        new_daily_spent: m.amt(),
        day_index: m.u64(),
        recipient_stealth: m.addr(),
        stealth_amount: m.amt(),
        fee_worker: m.amt(),
        fee_burned: m.amt(),
        nullifier: m.opt(Maker::hash),
        epoch: EpochId(m.u64()),
    }
}

pub(super) fn open_seal(m: &mut Maker) -> WalRecord {
    WalRecord::OpenSeal {
        epoch: EpochId(m.u64()),
        time_unix: m.u64(),
    }
}

pub(super) fn seal_compute(m: &mut Maker) -> WalRecord {
    let epoch = EpochId(m.u64());
    let settled_fees = m.amt();
    let n = m.many();
    WalRecord::RecordSealCompute {
        epoch,
        settled_fees,
        authors: (0..n).map(|_| (m.addr(), m.u64())).collect(),
    }
}

pub(super) fn restore_release_handover(m: &mut Maker) -> WalRecord {
    let keys_retired_at_epoch = m.opt(Maker::u64);
    let last_epoch = m.opt(Maker::u64);
    let summary = crate::release_handover::HandoverSummary {
        keys_retired_at_epoch,
        last_epoch,
        day: m.u64(),
        day_seals: m.u64(),
        day_fee_bits: m.u128(),
        qualifying_days: m.u64(),
        fee_run_epochs: m.u64(),
        fee_days: {
            let n = m.many();
            (0..n).map(|_| m.u128()).collect()
        },
    };
    let n = m.many();
    WalRecord::RestoreReleaseHandover {
        summary,
        day_compute: (0..n).map(|_| (m.addr(), m.u64())).collect(),
    }
}

pub(super) fn signal_tally(m: &mut Maker) -> WalRecord {
    let n = m.pick(0, 2, 8);
    WalRecord::SetSignalTally {
        last_epoch: m.opt(Maker::u64).map(EpochId),
        rows: (0..n)
            .map(|i| {
                (
                    m.u64() as u16 ^ i as u16,
                    (m.u64() as u128) << 64 | m.u64() as u128,
                    m.u64() as u128,
                    m.opt(Maker::u64),
                    m.opt(Maker::u64),
                )
            })
            .collect(),
    }
}

pub(super) fn holder_tally(m: &mut Maker) -> WalRecord {
    let n = m.pick(0, 1, 4);
    let nfs = m.pick(0, 2, 8);
    WalRecord::SetHolderTally {
        rows: (0..n)
            .map(|i| {
                (
                    m.u64() as u16 ^ i as u16,
                    m.u64() as u128,
                    m.u64() as u128,
                    m.u64() as u128,
                )
            })
            .collect(),
        nullifiers: (0..nfs)
            .map(|i| (m.u64() as u16 ^ i as u16, m.hash()))
            .collect(),
    }
}

pub(super) fn pool_fast_state(m: &mut Maker) -> WalRecord {
    WalRecord::SetPqPoolFastState {
        anchors: vec![m.hash(), m.hash()],
        frozen: vec![(m.hash(), EpochId(m.u64()), m.hash())],
    }
}

pub(super) fn epoch_settlement(m: &mut Maker) -> WalRecord {
    WalRecord::RecordEpochSettlement {
        epoch: EpochId(m.u64()),
        minted_emission: m.amt(),
        worker_fees: m.amt(),
        burned_fees: m.amt(),
        payouts: m.accounts(m.many()),
    }
}

pub(super) fn vault(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertVault {
        owner: m.addr(),
        timelock_ms: m.u64(),
        balance: m.amt(),
        guardian_threshold: m.u8(),
        pq_guardian_root: m.hash(),
    }
}

pub(super) fn claim_stealth(m: &mut Maker) -> WalRecord {
    WalRecord::ClaimStealthUtxo {
        tx_id: m.hash(),
        one_time_address: m.addr(),
        claimant_account: m.addr(),
        new_account_balance: m.amt(),
        fee_burned: m.amt(),
        claim_nullifier: m.hash(),
    }
}

pub(super) fn keep_remainder(m: &mut Maker) -> WalRecord {
    WalRecord::KeepStealthRemainder {
        one_time_address: m.addr(),
        amount: m.amt(),
    }
}

/// Claims in the order the decoder requires: by payment id, no two alike.
pub(super) fn claims(m: &mut Maker, n: usize) -> Vec<StoredOfflineClaim> {
    let mut claims: Vec<StoredOfflineClaim> = (0..n)
        .map(|_| StoredOfflineClaim {
            payment_id: m.hash(),
            recipient: m.addr(),
            counter: m.u64() as u32,
            slice_start: m.amt(),
            amount: m.amt(),
            status: m.u8() % 3,
            paid: m.amt(),
        })
        .collect();
    claims.sort_by_key(|c| c.payment_id);
    claims
}

pub(super) fn offline_allowance(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertOfflineAllowance {
        tx_id: m.hash(),
        allowance: StoredOfflineAllowance {
            allowance_id: m.hash(),
            owner: m.addr(),
            owner_pubkey: m.pubkey(),
            amount: m.amt(),
            pay_until_unix: m.u64(),
            claims_until_unix: m.u64(),
            paid_out: m.amt(),
            double_spent: m.flag(),
            closed: m.flag(),
            claims: claims(m, m.pick(0, 3, MAX_STORED_OFFLINE_CLAIMS)),
        },
        auto_onboard_account: m.opt(Maker::onboard),
        account_updates: m.accounts(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn guardian_key(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertGuardianKey {
        tx_id: m.hash(),
        key: StoredGuardianKey {
            owner: m.addr(),
            generation: m.u64() as u32,
            root: m.hash(),
            active_from_unix: m.u64(),
            previous_root: m.hash(),
        },
    }
}

pub(super) fn limited_key_limits(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertLimitedKeyLimits {
        tx_id: m.hash(),
        limits: StoredLimitedKeyLimits {
            session_id: m.hash(),
            max_spend: m.amt(),
            expiry_unix: m.u64(),
            version: m.u64() as u32,
        },
    }
}

pub(super) fn limited_key_spend(m: &mut Maker) -> WalRecord {
    WalRecord::LimitedKeySpendNote(StoredLimitedKeySpend {
        session_id: m.hash(),
        spend_id: m.hash(),
        recipient: m.addr(),
        amount: m.amt(),
        fee: m.amt(),
        unix: m.u64(),
    })
}

pub(super) fn cancellable_send(m: &mut Maker) -> WalRecord {
    let tx_id = m.hash();
    // The co-pilot key is made from the record's id and takes nothing from the sampler, so the
    // samples built after this one are the ones they were before sends carried a co-pilot.
    let copilot_at_creation = m.opt(|_| PublicKey {
        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: xcr_primitives::Hash32::from_bytes(tx_id.as_bytes().map(|b| !b)),
    });
    WalRecord::UpsertCancellableSend {
        tx_id,
        send: StoredCancellableSend {
            send_id: m.hash(),
            sender: m.addr(),
            recipient: m.addr(),
            amount: m.amt(),
            cancel_until_unix: m.u64(),
            status: m.u8() % 3,
            copilot_at_creation,
        },
        account_updates: m.accounts(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn copilot(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertCopilot {
        tx_id: m.hash(),
        copilot: StoredCopilot {
            owner: m.addr(),
            current: m.opt(Maker::pubkey),
            pending: m.opt(|m| (m.opt(Maker::pubkey), m.u64())),
        },
        account_updates: m.accounts(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn allocation(m: &mut Maker, share_bps: u16, with_kem: bool) -> LegacyAllocation {
    let kem_len = if with_kem { LEGACY_KEM_CT_BYTES } else { 0 };
    LegacyAllocation {
        destination: m.addr(),
        share_bps,
        kem_alg: xcr_primitives::KEM_ALG_ML_KEM_768,
        ephemeral_pub: m.arr(),
        view_tag: m.u8(),
        kem_ciphertext: m.s.bytes(kem_len),
        sealed_note: m.arr::<LEGACY_NOTE_SEALED_BYTES>(),
    }
}

pub(super) fn legacy_state(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertLegacyState {
        owner: m.addr(),
        state: StoredLegacyState {
            last_active_epoch: m.u64(),
            claim_started_epoch: m.opt(Maker::u64),
            finalized_epoch: m.opt(Maker::u64),
            policy: m.opt(|m| {
                let count = m.pick(1, 3, MAX_LEGACY_RECIPIENTS);
                let each = 10_000 / count as u16;
                let last = 10_000 - each * (count as u16 - 1);
                LegacySplitPolicy {
                    version: xcr_primitives::LEGACY_POLICY_VERSION_V1,
                    owner: m.addr(),
                    allocations: (0..count)
                        .map(|i| {
                            let share = if i + 1 == count { last } else { each };
                            let with_kem = m.pick(0, i % 2, 1) == 1;
                            allocation(m, share, with_kem)
                        })
                        .collect(),
                    inactivity_epochs: m.u64(),
                    grace_epochs: m.u64(),
                    deeds_recipient_index: (m.u64() % count as u64) as u8,
                    pool_owner_commitment: m.hash(),
                }
            }),
        },
    }
}

pub(super) fn estate_escrow(m: &mut Maker) -> WalRecord {
    let count = m.pick(1, 3, MAX_LEGACY_RECIPIENTS);
    let each = 10_000 / count as u16;
    let mut shares = vec![each; count];
    shares[count - 1] = 10_000 - each * (count as u16 - 1);
    let mut escrow =
        crate::inheritance::CascadingEstateEscrow::new(m.u64(), m.u64().max(1), shares)
            .expect("shares add up");
    for i in 0..count {
        escrow.claimed[i] = m.flag();
        escrow.stealth_paid_bits[i] = m.u128();
    }
    escrow.cascaded = m.flag();
    WalRecord::UpsertEstateEscrow {
        owner: m.addr(),
        escrow,
    }
}

pub(super) fn pending(m: &mut Maker) -> PendingWithdrawal {
    PendingWithdrawal {
        id: m.u64(),
        destination: m.addr(),
        amount: m.amt(),
        unlock_at_ms: m.u64(),
    }
}

pub(super) fn vault_state(m: &mut Maker) -> WalRecord {
    WalRecord::UpsertVaultState {
        tx_id: m.opt(Maker::hash),
        owner: m.addr(),
        vault: VaultState {
            version: xcr_primitives::VAULT_STATE_VERSION_V1,
            balance: m.amt(),
            timelock_ms: m.u64(),
            guardian_threshold: m.u8(),
            pq_guardian_root: m.hash(),
            next_withdrawal_id: m.u64(),
            pending: (0..m.few()).map(|_| pending(m)).collect(),
        },
        account_updates: m.accounts(m.many()),
        fee_burned: m.amt(),
    }
}

pub(super) fn archive_batch(m: &mut Maker) -> WalRecord {
    WalRecord::Archive(ArchiveRecord::Archive {
        archive_root: m.hash(),
        evict_key_bundles: m.pick(0, 1, 1) == 1,
        addresses: m.addrs(m.pick(1, 3, MAX_ARCHIVE_BATCH)),
    })
}

pub(super) fn archive_revive(m: &mut Maker) -> WalRecord {
    WalRecord::Archive(ArchiveRecord::Revive {
        archive_root: m.hash(),
        leaf: ArchivedAccountLeaf {
            address: m.addr(),
            public_key: m.pubkey(),
            balance: m.amt(),
            nonce: m.u64(),
            daily_limit: m.amt(),
            archived_at_epoch: EpochId(m.u64()),
            archive_seq: m.u64(),
            aux_commitment: xcr_primitives::Hash32::ZERO,
        },
    })
}

pub(super) fn archive_snapshot(m: &mut Maker) -> WalRecord {
    WalRecord::Archive(ArchiveRecord::Snapshot {
        roots: (0..m.pick(0, 2, 800))
            .map(|_| (m.hash(), m.u64() as u32))
            .collect(),
        stubs: (0..m.pick(0, 3, 800))
            .map(|_| {
                let stub = ArchivedAccountStub {
                    nonce_floor: m.u64(),
                    outstanding: m.u64() as u32,
                    archived_bits: m.u128(),
                };
                (m.addr(), stub)
            })
            .collect(),
    })
}

pub(super) fn key_record(m: &mut Maker) -> WalRecord {
    WalRecord::SetKeyRecord {
        tx_id: m.opt(Maker::hash),
        address: m.addr(),
        record: xcr_contracts::key_rotation::KeyRecord {
            generation: m.u64() as u32,
            active_pubkey: m.pubkey(),
            escape_root: m.opt(Maker::hash),
            escape_signed_only: m.flag(),
        },
        fee_burned: m.amt(),
        account_updates: m.accounts(m.many()),
    }
}

pub(super) fn trailing_fee_ems(m: &mut Maker) -> WalRecord {
    let lo = m.u64() as u128;
    let hi = m.u64() as u128;
    WalRecord::SetTrailingFeeEms {
        trailing_fee_ems_bits: (hi << 64) | lo,
        unreplenished_archived_bits: m.u128(),
    }
}

pub(super) fn work_rate(m: &mut Maker) -> WalRecord {
    WalRecord::SetWorkRate {
        work_per_credit_micros_ema: m.u128(),
        last_verified_work: m.u128(),
        last_distributed_bits: m.u128(),
    }
}

pub(super) fn forwarding_phi(m: &mut Maker) -> WalRecord {
    WalRecord::SetForwardingPhi {
        phi_bytes: m.arr::<44>(),
    }
}

pub(super) fn snapshot_pq_pool(m: &mut Maker) -> WalRecord {
    let n_notes = m.pick(0, 2, 16);
    WalRecord::SnapshotPqPool {
        nullifiers: m.hashes(m.many()),
        notes: (0..n_notes)
            .map(|_| m.s.bytes(m.pick(0, 64, 256)))
            .collect(),
        roots: m.hashes(m.few()),
        frontier: m.s.bytes(m.pick(0, 32, 128)),
        pool_balance: m.amt(),
    }
}

pub(super) fn record_payout_root(m: &mut Maker) -> WalRecord {
    WalRecord::RecordPayoutRoot {
        payouts_root: m.hash(),
        payout_count: m.u64(),
        total_bits: m.u128(),
        epoch: EpochId(m.u64()),
    }
}

pub(super) fn record_archived_batch_root(m: &mut Maker) -> WalRecord {
    WalRecord::RecordArchivedBatchRoot {
        batch: crate::archival::ArchivedBatchRoot {
            epoch: EpochId(m.u64()),
            root: m.hash(),
            leaf_count: m.u64(),
            total_archived_bits: m.u128(),
        },
    }
}

pub(super) fn record_extension_entry(m: &mut Maker) -> WalRecord {
    WalRecord::RecordExtensionEntry {
        entry: xcr_contracts::extension_rollup::ExtensionRegistryEntry {
            extension_id: m.hash(),
            verifier_suite_id: m.u8(),
            state_root: m.hash(),
            batch_nonce: m.u64(),
            owner: m.addr(),
            bond: m.amt(),
            paused: m.flag(),
        },
    }
}

pub(super) fn record_holder_tally_root(m: &mut Maker) -> WalRecord {
    WalRecord::RecordHolderTallyRoot {
        root: m.hash(),
        row_count: m.u64(),
        nullifier_count: m.u64(),
        epoch: EpochId(m.u64()),
    }
}

pub(super) fn upsert_swap_offer(m: &mut Maker) -> WalRecord {
    let sig_len = m.pick(0, 65, 256);
    WalRecord::UpsertSwapOffer {
        offer: xcr_contracts::atomic_swap_offers::AtomicSwapOffer {
            offer_id: m.hash(),
            maker_address: m.addr(),
            maker_pubkey: m.pubkey(),
            xcr_amount: m.amt(),
            counter_asset: m.text(1, 24),
            counter_amount: m.text(1, 32),
            hashlock: m.hash(),
            timelock_secs: m.u64(),
            expiry_unix: m.u64(),
            signature_bytes: m.s.bytes(sig_len),
        },
    }
}

pub(super) fn remove_swap_offer(m: &mut Maker) -> WalRecord {
    WalRecord::RemoveSwapOffer { offer_id: m.hash() }
}

pub(super) fn set_extension_locked(m: &mut Maker) -> WalRecord {
    WalRecord::SetExtensionLocked {
        extension_id: m.hash(),
        asset_id: m.hash(),
        amount: m.amt(),
    }
}

pub(super) fn archive_state_snapshot(m: &mut Maker) -> WalRecord {
    let n_retired = m.pick(0, 2, 16);
    let n_frozen = m.pick(0, 2, 16);
    let n_pending = m.pick(0, 2, 16);
    let n_backup = m.pick(0, 2, 16);
    WalRecord::Archive(ArchiveRecord::StateSnapshot {
        root_only_min_post_archive_nonce: m.u64(),
        root_only_archive_epoch_waterline: EpochId(m.u64()),
        dust_swept_bits: m.u128(),
        next_archive_seq: m.u64(),
        retired_era_archives: (0..n_retired)
            .map(|i| crate::archival::RetiredEraRecord {
                era: (m.u64() as u32) ^ (i as u32),
                frozen_note_root: m.hash(),
                retired_at_epoch: m.u64(),
                unspent_archive_root: m.hash(),
                evicted_nullifier_count: m.u64(),
                retired_backup_root_384: m.arr::<48>(),
            })
            .collect(),
        pq_pool_frozen_era_roots: m.hashes(n_frozen),
        pq_pool_era_retired_at: (0..n_pending)
            .map(|i| ((m.u64() as u32) ^ (i as u32), m.u64()))
            .collect(),
        retired_era_backup_roots_384: (0..n_backup)
            .map(|i| ((m.u64() as u32) ^ (i as u32), m.arr::<48>()))
            .collect(),
    })
}

pub(super) fn set_pq_pool_meta(m: &mut Maker) -> WalRecord {
    let n_note = m.pick(0, 2, 16);
    let n_nf = m.pick(0, 2, 16);
    let n_rev = m.pick(0, 2, 16);
    WalRecord::SetPqPoolMeta {
        total_notes: m.u64(),
        active_era: m.u64() as u32,
        note_acc: m.hash(),
        backup_root_384: m.arr::<48>(),
        retired_era_note_roots: (0..n_note)
            .map(|i| ((m.u64() as u32) ^ (i as u32), m.hash()))
            .collect(),
        retired_era_nullifier_roots: (0..n_nf)
            .map(|i| ((m.u64() as u32) ^ (i as u32), m.hash()))
            .collect(),
        revival_nullifiers: m.hashes(n_rev),
    }
}

pub(super) fn set_state_bond_lock(m: &mut Maker) -> WalRecord {
    WalRecord::SetStateBondLock {
        object_id: m.hash(),
        locked_bond_bits: m.u128(),
    }
}

pub(super) fn set_compacted_legacies(m: &mut Maker) -> WalRecord {
    WalRecord::SetCompactedLegacies {
        compacted_root: m.hash(),
        compacted_count: m.u64(),
    }
}

pub(super) fn set_epoch_difficulty(m: &mut Maker) -> WalRecord {
    WalRecord::SetEpochDifficulty {
        difficulty_q8: m.u64() as u32,
    }
}

pub(super) fn set_lane_fee_market(m: &mut Maker) -> WalRecord {
    WalRecord::SetLaneFeeMarket {
        market: crate::StoredLaneFeeMarket {
            fast_pay_base_fee_bits: m.u128(),
            fast_pay_min_fee_bits: m.u128(),
            contract_seal_base_fee_bits: m.u128(),
            contract_seal_min_fee_bits: m.u128(),
            shielded_pool_base_fee_bits: m.u128(),
            shielded_pool_min_fee_bits: m.u128(),
            fast_path_lane_capacity: m.u64() as u32,
            seal_lane_capacity: m.u64() as u32,
            shielded_lane_capacity: m.u64() as u32,
        },
    }
}

pub(super) fn restore_finalized_tx_order(m: &mut Maker) -> WalRecord {
    let n = m.pick(0, 3, 64);
    WalRecord::RestoreFinalizedTxOrder {
        entries: (0..n).map(|_| (EpochId(m.u64()), m.hash())).collect(),
    }
}

pub(super) fn record_pq_pool_era_nullifiers(m: &mut Maker) -> WalRecord {
    let n_keyed = m.pick(0, 2, 32);
    let n_raw = m.pick(0, 2, 32);
    WalRecord::RecordPqPoolEraNullifiers {
        era: m.u64() as u32,
        keyed_nullifiers: m.hashes(n_keyed),
        raw_nullifiers: m.hashes(n_raw),
    }
}

pub(super) fn set_dust_swept_dripped(m: &mut Maker) -> WalRecord {
    WalRecord::SetDustSweptDripped {
        dust_swept_dripped_bits: m.u128(),
    }
}

pub(super) fn set_pq_pool_sunset(m: &mut Maker) -> WalRecord {
    WalRecord::SetPqPoolSunset {
        sunset: crate::PoolSunsetState {
            frozen_rpo_era: m.u64() as u32,
            activated_epoch: EpochId(m.u64()),
            frozen_pool_balance_bits: m.u128(),
            reason_code: m.u8(),
        },
    }
}

pub(super) fn set_pq_pool_backup_frontier_384(m: &mut Maker) -> WalRecord {
    let leaves_count = m.pick(0, 5, 255) as u64;
    let mut filled_subtrees = Vec::new();
    for d in 0..crate::BACKUP_NOTE_TREE_384_DEPTH {
        if ((leaves_count >> d) & 1) == 1 {
            filled_subtrees.push((d as u8, m.arr::<48>()));
        }
    }
    WalRecord::SetPqPoolBackupFrontier384 {
        frontier: crate::BackupNoteFrontier384 {
            leaves_count,
            filled_subtrees,
        },
    }
}

pub(super) fn set_revived_account_nonces(m: &mut Maker) -> WalRecord {
    let n = m.pick(0, 3, 32);
    WalRecord::SetRevivedAccountNonces {
        entries: (0..n)
            .map(|_| (m.addr(), EpochId(m.u64()), m.u64()))
            .collect(),
    }
}

pub(super) fn archive_root_only(m: &mut Maker) -> WalRecord {
    let n = m.pick(1, 3, 32);
    WalRecord::ArchiveRootOnly {
        archive_root: m.hash(),
        epoch: EpochId(m.u64()),
        min_resurrection_fee: m.amt(),
        evict_key_bundles: m.flag(),
        addresses: m.addrs(n),
    }
}

pub(super) fn revive_root_only(m: &mut Maker) -> WalRecord {
    let depth = m.pick(0, 2, crate::archival::MAX_ARCHIVE_PROOF_DEPTH);
    let mut siblings = alloc::vec::Vec::with_capacity(depth);
    for _ in 0..depth {
        siblings.push(m.hash());
    }
    let leaf_index = if depth == 0 {
        0
    } else {
        m.u64() & ((1u64 << depth.min(63)) - 1)
    };
    WalRecord::ReviveRootOnly {
        archive_root: m.hash(),
        leaf: crate::ArchivedAccountLeaf {
            address: m.addr(),
            public_key: m.pubkey(),
            balance: m.amt(),
            nonce: m.u64(),
            daily_limit: m.amt(),
            archived_at_epoch: EpochId(m.u64()),
            archive_seq: m.u64(),
            aux_commitment: xcr_primitives::Hash32::ZERO,
        },
        proof: crate::archival::ArchiveInclusionProof {
            leaf_index,
            siblings,
        },
    }
}

pub(super) fn set_state_bond_lock_with_owner(m: &mut Maker) -> WalRecord {
    WalRecord::SetStateBondLockWithOwner {
        object_id: m.hash(),
        owner: m.addr(),
        locked_bond_bits: m.u128(),
    }
}

pub(super) fn upsert_agent_quota_policy(m: &mut Maker) -> WalRecord {
    let max_tx = 1u128 + u128::from(m.u64());
    let max_epoch = max_tx.saturating_add(u128::from(m.u64()));
    let n_allow = m.pick(0, 2, xcr_contracts::restricted_keys::MAX_AGENT_ALLOWLIST);
    let n_accts = m.pick(0, 2, 16);
    WalRecord::UpsertAgentQuotaPolicy {
        tx_id: m.opt(Maker::hash),
        owner: m.addr(),
        policy: xcr_contracts::restricted_keys::AgentQuotaPolicy {
            agent_key: m.pubkey(),
            max_bits_per_epoch: max_epoch,
            max_bits_per_tx: max_tx,
            allowed_recipients: m.addrs(n_allow),
            revoked_by_owner: m.flag(),
            expiry_epoch: m.opt(Maker::u64),
        },
        account_updates: m.accounts(n_accts),
        fee_burned: m.amt(),
    }
}

pub(super) fn record_agent_quota_spend(m: &mut Maker) -> WalRecord {
    let n_accts = m.pick(0, 2, 16);
    WalRecord::RecordAgentQuotaSpend {
        tx_id: m.opt(Maker::hash),
        owner: m.addr(),
        agent: m.addr(),
        epoch: EpochId(m.u64()),
        epoch_spent_bits: m.u128(),
        account_updates: m.accounts(n_accts),
        fee_burned: m.amt(),
    }
}

pub(super) fn set_holder_proposal_snapshot(m: &mut Maker) -> WalRecord {
    WalRecord::SetHolderProposalSnapshot {
        version: m.u64() as u16,
        snapshot: crate::HolderProposalSnapshot {
            snapshot_root: m.arr(),
            unspent_root: m.arr(),
            pool_value_at_snapshot: m.u128(),
            snapshot_epoch: EpochId(m.u64()),
        },
    }
}

pub(super) fn set_cross_shard_locked(m: &mut Maker) -> WalRecord {
    WalRecord::SetCrossShardLocked {
        source_shard: m.u64() as u32,
        dest_shard: m.u64() as u32,
        asset_id: m.hash(),
        locked_bits: m.u128(),
    }
}

pub(super) fn record_holder_signal(m: &mut Maker) -> WalRecord {
    WalRecord::RecordHolderSignal {
        version: m.u64() as u16,
        choice_yes: m.flag(),
        weight_bits: m.u128(),
        nullifier: m.hash(),
        snapshot_pool_bits: m.u128(),
    }
}

pub(super) fn set_pq_pool_live_root(m: &mut Maker) -> WalRecord {
    WalRecord::SetPqPoolLiveRoot { root: m.hash() }
}

pub(super) fn compact_settled_legacy(m: &mut Maker) -> WalRecord {
    let n_owners = m.pick(0, 2, 16);
    let n_escrows = m.pick(0, 2, 16);
    WalRecord::CompactSettledLegacy {
        owners: m.addrs(n_owners),
        pruned_cascaded_escrows: m.addrs(n_escrows),
    }
}

pub(super) fn prune_free_transfers_before_day(m: &mut Maker) -> WalRecord {
    WalRecord::PruneFreeTransfersBeforeDay {
        min_keep_day: m.u64(),
    }
}

pub(super) fn compact_retired_era(m: &mut Maker) -> WalRecord {
    WalRecord::CompactRetiredEra {
        era: m.u64() as u32,
    }
}

pub(super) fn set_pq_pool_clean_frontier(m: &mut Maker) -> WalRecord {
    let len = m.pick(0, 64, crate::PQ_POOL_FRONTIER_ENCODED_LEN);
    WalRecord::SetPqPoolCleanFrontier {
        frontier: m.s.bytes(len),
    }
}

pub(super) fn append_pq_pool_fast_frozen(m: &mut Maker) -> WalRecord {
    let n = m.pick(0, 2, 4);
    WalRecord::AppendPqPoolFastFrozen {
        frozen: (0..n)
            .map(|_| (m.hash(), EpochId(m.u64()), m.hash()))
            .collect(),
    }
}
