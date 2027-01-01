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

//! The release handover measurement (CLAIM-REL-02), and the attacks on it.

use super::*;
use xcr_primitives::{Amount, EpochId};

/// Small thresholds with the shape of the real ones: four authors, four-epoch days, a
/// three-day window.
const SMALL: HandoverThresholds = HandoverThresholds {
    min_counted_authors: 4,
    day_epochs: 4,
    window_days: 3,
    release_supermajority_bps: 8_500,
    sunset_epoch: 0,
};

fn addr(i: u32) -> Address {
    let mut b = [0u8; 32];
    b[..4].copy_from_slice(&i.to_le_bytes());
    b[31] = 0xA5;
    Address(b)
}

fn even(n: u32, weight: u64) -> Vec<(Address, u64)> {
    (0..n).map(|i| (addr(i), weight)).collect()
}

/// Feeds seals `from..to`, each with `authors` and `fee` bits. Returns the epoch the keys
/// retired at, if one of them retired them.
fn feed(
    s: &mut ReleaseHandoverState,
    from: u64,
    to: u64,
    authors: &[(Address, u64)],
    fee: u64,
) -> Option<u64> {
    let mut retired = None;
    for e in from..to {
        if s.observe_seal(e, u128::from(fee), authors, &SMALL, None) {
            retired = Some(e);
        }
    }
    retired
}

#[test]
fn a_day_counts_authors_from_the_largest_down_to_more_than_half() {
    let d = DayMeasurement::of([10, 10, 10, 10]).unwrap();
    assert_eq!(d.counted_authors, 3);
    assert_eq!(d.largest_share_bps, 2_500);
    assert_eq!(DayMeasurement::of([0, 0]), None);
    // The blocking share exactly is allowed; a bit more is not.
    let at_line = DayMeasurement {
        counted_authors: 4,
        largest_share_bps: 1_500,
    };
    assert!(at_line.meets(&SMALL));
    assert!(
        !DayMeasurement {
            largest_share_bps: 1_501,
            ..at_line
        }
        .meets(&SMALL)
    );
    // The real thresholds: 10,000 counted authors and 15% (freeze upgrade-weight pins).
    let th = HandoverThresholds::PHASE2;
    assert_eq!(th.min_counted_authors, 10_000);
    assert_eq!(th.day_epochs, 1_440);
    assert_eq!(th.window_days, 30);
    assert_eq!(th.window_epochs(), 43_200);
    assert_eq!(th.release_supermajority_bps, 8_500);
    assert_eq!(10_000 - th.release_supermajority_bps, 1_500);
}

/// Proves CLAIM-REL-02.
/// The keys retire by themselves at the last seal of a day once a whole window of days met the
/// compute tests and two windows of fees show use that is not fading, and never come back.
#[test]
fn the_keys_retire_at_the_end_of_two_windows_of_broad_compute_and_steady_fees() {
    let mut s = ReleaseHandoverState::default();
    // Eight even authors: five are needed to make up more than half, at 12.5% each.
    let authors = even(8, 7);
    // One window of qualifying days is not enough: fees need a window before it to compare.
    assert_eq!(feed(&mut s, 0, 12, &authors, 1), None);
    assert_eq!(s.summary.qualifying_days, 3);
    assert_eq!(feed(&mut s, 12, 23, &authors, 1), None);
    assert_eq!(feed(&mut s, 23, 24, &authors, 1), Some(23));
    assert_eq!(s.keys_retired_at_epoch(), Some(23));
    // One way: nothing is measured again, whatever the seals show.
    assert!(!s.observe_seal(24, 0, &[(addr(0), 1_000_000)], &SMALL, None));
    assert_eq!(s.keys_retired_at_epoch(), Some(23));
    assert!(s.day_compute.is_empty());
}

/// Proves CLAIM-REL-02.
/// One operator splits 40% of the compute across 2,000 addresses beside three real nodes: the
/// count, taken from the largest author down to half the compute, stays at three.
#[test]
fn one_operator_splitting_its_work_across_many_addresses_is_not_counted() {
    // Three real nodes hold 60% of the compute. One operator holds the other 40% and splits it
    // across 2,000 addresses, so the seals show 2,003 distinct authors.
    let mut authors = even(3, 1_000);
    authors.extend((10_000..12_000).map(|i| (addr(i), 1)));
    let d = DayMeasurement::of(authors.iter().map(|(_, w)| *w)).unwrap();
    assert_eq!(authors.len(), 2_003);
    assert_eq!(d.counted_authors, 3, "the small addresses add nothing");
    let mut s = ReleaseHandoverState::default();
    assert_eq!(feed(&mut s, 0, 48, &authors, 1), None);
    assert_eq!(s.summary.qualifying_days, 0);

    // Split into addresses as large as the real nodes, the operator's pieces count, but each
    // costs as much compute as a real node: five equal authors count three, as five real
    // nodes would.
    let mut sized = even(3, 1_000);
    sized.extend([(addr(20_000), 1_000), (addr(20_001), 1_000)]);
    assert_eq!(
        DayMeasurement::of(sized.iter().map(|(_, w)| *w))
            .unwrap()
            .counted_authors,
        3
    );
}

/// Proves CLAIM-REL-02.
/// An author with more than 15% of the compute, enough to block every release alone, holds the
/// keys however many authors there are.
#[test]
fn one_author_above_the_blocking_share_holds_the_keys() {
    // Eight even authors and one with 20% of the compute: it could block every release alone.
    let mut authors = even(8, 10);
    authors.push((addr(99), 20));
    let d = DayMeasurement::of(authors.iter().map(|(_, w)| *w)).unwrap();
    assert!(d.counted_authors >= SMALL.min_counted_authors);
    assert_eq!(d.largest_share_bps, 2_000);
    let mut s = ReleaseHandoverState::default();
    assert_eq!(feed(&mut s, 0, 48, &authors, 1), None);
    assert_eq!(s.summary.qualifying_days, 0);

    // Exact cross-multiplication boundary: 15,000 / 100,000 (exact 15.00%) passes, while
    // 15,001 / 100,000 (15.001%) must NOT truncate down to 1,500 bps and pass.
    let exact_15 =
        DayMeasurement::of([15_000, 15_000, 15_000, 15_000, 15_000, 15_000, 10_000]).unwrap();
    assert_eq!(exact_15.largest_share_bps, 1_500);
    assert!(exact_15.meets(&SMALL));
    let over_15 =
        DayMeasurement::of([15_001, 15_000, 15_000, 15_000, 15_000, 15_000, 9_999]).unwrap();
    assert_eq!(over_15.largest_share_bps, 1_501);
    assert!(!over_15.meets(&SMALL));
}

/// Proves CLAIM-REL-02.
/// Fees lower than the 30 days before, or one epoch that settled none, hold the keys.
#[test]
fn fading_fees_or_an_epoch_without_fees_hold_the_keys() {
    let authors = even(8, 7);
    // Fees fall in the second window.
    let mut s = ReleaseHandoverState::default();
    assert_eq!(feed(&mut s, 0, 12, &authors, 5), None);
    assert_eq!(feed(&mut s, 12, 24, &authors, 4), None);
    // They recover: at the end of day 6 its window (days 4 to 6: 16, 16 and 24 bits) holds as
    // much as the window before it (days 1 to 3: 20, 20 and 16).
    assert_eq!(feed(&mut s, 24, 27, &authors, 6), None);
    assert_eq!(feed(&mut s, 27, 28, &authors, 6), Some(27));

    // One epoch without fees starts the run of fee-paying epochs again.
    let mut s = ReleaseHandoverState::default();
    assert_eq!(feed(&mut s, 0, 20, &authors, 1), None);
    assert_eq!(feed(&mut s, 20, 21, &authors, 0), None);
    assert_eq!(feed(&mut s, 21, 32, &authors, 1), None);
    assert_eq!(s.summary.fee_run_epochs, 11);
    assert_eq!(feed(&mut s, 32, 36, &authors, 1), Some(35));
}

/// Proves CLAIM-REL-02.
/// A missing seal, or a day measured from its middle, counts for nothing.
#[test]
fn a_gap_or_a_part_day_starts_the_measurement_again() {
    let authors = even(8, 7);
    let mut s = ReleaseHandoverState::default();
    assert_eq!(feed(&mut s, 0, 20, &authors, 1), None);
    // Epoch 20 is missing: the day it falls in doesn't count, and nothing before it does.
    assert_eq!(feed(&mut s, 21, 24, &authors, 1), None);
    assert_eq!(s.summary.qualifying_days, 0);
    assert!(s.summary.fee_days.is_empty());
    assert_eq!(feed(&mut s, 24, 47, &authors, 1), None);
    assert_eq!(feed(&mut s, 47, 48, &authors, 1), Some(47));
    // Measuring from the middle of a day: that day is not whole.
    let mut s = ReleaseHandoverState::default();
    assert_eq!(feed(&mut s, 2, 4, &authors, 1), None);
    assert_eq!(s.summary.qualifying_days, 0);
    assert!(
        !s.observe_seal(3, 1, &authors, &SMALL, None),
        "a seal is measured once"
    );
}

/// Proves CLAIM-REL-02.
/// The state leaves kept seal by seal match a rebuilt tree, and snapshot records rebuild them.
#[test]
fn the_leaves_kept_seal_by_seal_match_a_rebuilt_tree() {
    let authors = even(8, 7);
    let mut s = ReleaseHandoverState::default();
    let mut tree = RadixMerkleSet::with_capacity(16);
    for e in 0..30 {
        s.observe_seal(
            e,
            1,
            &authors[..(e % 8 + 1) as usize],
            &SMALL,
            Some(&mut tree),
        );
        let mut rebuilt = RadixMerkleSet::with_capacity(16);
        s.add_leaves(&mut rebuilt);
        assert_eq!(tree.root(), rebuilt.root(), "after epoch {e}");
    }
    let mut restored = ReleaseHandoverState::default();
    let mut restored_tree = RadixMerkleSet::with_capacity(16);
    s.observe_seal(30, 1, &authors, &SMALL, Some(&mut tree));
    for r in s.snapshot_records() {
        let WalRecord::RestoreReleaseHandover {
            summary,
            day_compute,
        } = r
        else {
            panic!("a snapshot holds only handover records");
        };
        restored.restore(summary, &day_compute, Some(&mut restored_tree));
    }
    assert_eq!(restored, s);
    assert_eq!(restored_tree.root(), tree.root());
}

/// Proves CLAIM-REL-02.
/// The ledger path with the real thresholds: 20,000 even authors a day, 60 days of seals,
/// through the log records. A ledger rebuilt from a snapshot taken part way through, in the
/// middle of a day, ends with the same state and the same state root, and retires the keys at
/// the same epoch. (The leaves are rebuilt only where roots are compared, to keep the test
/// fast; the test above checks the leaves kept seal by seal.)
#[test]
fn the_ledger_records_the_handover_and_a_snapshot_carries_it() {
    let th = HandoverThresholds::PHASE2;
    let day_authors = even(20_000, 3);
    let seal = |epoch: u64| WalRecord::RecordSealCompute {
        epoch: EpochId(epoch),
        settled_fees: Amount::from_bits(10),
        authors: if epoch.is_multiple_of(th.day_epochs) {
            day_authors.clone()
        } else {
            Vec::new()
        },
    };
    let last = 2 * th.window_epochs() - 1;
    let mut a = LedgerState::new();
    let split_at = 45 * th.day_epochs + 700;
    for e in 0..split_at {
        a.apply_in_memory(seal(e), false);
    }
    assert_eq!(a.release_keys_retired_at_epoch(), None);
    let mut b = LedgerState::new();
    let mut records = Vec::new();
    a.push_release_handover_snapshot(&mut records);
    for r in records {
        b.apply_in_memory(r, true);
    }
    assert_eq!(b.release_handover, a.release_handover);
    a.recompute_state_tree();
    assert_eq!(b.state_tree.root(), a.state_tree.root());
    for e in split_at..last + 50 {
        a.apply_in_memory(seal(e), false);
        b.apply_in_memory(seal(e), false);
    }
    assert_eq!(a.release_keys_retired_at_epoch(), Some(last));
    assert_eq!(b.release_keys_retired_at_epoch(), Some(last));
    a.recompute_state_tree();
    b.recompute_state_tree();
    assert_eq!(a.state_tree.root(), b.state_tree.root());
    // A snapshot after the handover still says the keys retired.
    let mut c = LedgerState::new();
    let mut records = Vec::new();
    a.push_release_handover_snapshot(&mut records);
    assert_eq!(records.len(), 1);
    for r in records {
        c.apply_in_memory(r, true);
    }
    assert_eq!(c.release_keys_retired_at_epoch(), Some(last));
    // restore() must never un-retire `keys_retired_at_epoch`.
    c.apply_restore_release_handover_mem(HandoverSummary::default(), &[(addr(1), 99)], true);
    assert_eq!(c.release_keys_retired_at_epoch(), Some(last));
    assert!(c.release_handover.day_compute.is_empty());
}

#[test]
fn hybrid_hard_sunset_and_ninety_percent_fee_days_threshold() {
    let mut s = ReleaseHandoverState::default();
    let sunset_th = HandoverThresholds {
        sunset_epoch: 500,
        ..SMALL
    };
    assert!(!s.observe_seal(499, 0, &[], &sunset_th, None));
    assert!(s.keys_retired_at_epoch().is_none());
    assert!(s.observe_seal(500, 0, &[], &sunset_th, None));
    assert_eq!(s.keys_retired_at_epoch(), Some(500));

    // restore() clears stale day_compute when replacing summary.
    let mut r = ReleaseHandoverState::default();
    r.day_compute.insert(addr(99), 50);
    let next = HandoverSummary {
        day: 2,
        ..Default::default()
    };
    r.restore(next, &[(addr(1), 10)], None);
    assert_eq!(r.day_compute.len(), 1);
    assert_eq!(r.day_compute.get(&addr(1)), Some(&10));

    // 90% of 30 days = 27 non-empty days passes; 26 fails.
    let mut days_27 = vec![0u128; 30];
    for d in days_27.iter_mut().take(27) {
        *d = 1;
    }
    assert!(fee_days_active_enough(&days_27, 30));
    days_27[26] = 0;
    assert!(!fee_days_active_enough(&days_27, 30));
}
