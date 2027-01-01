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

//! Which shares a seal holds: each author's shares, which authors a proposer takes when they
//! don't all fit, and when leaving an author out is justified.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use xcr_crypto::PublicKey;
use xcr_ponc::{ComputeShare, EpochShareDag, WorkProof};
use xcr_primitives::{Address, Hash32};
use xcr_wire_protocol::p2p::{
    MAX_EPOCH_SEAL_SHARES, MAX_SEAL_SHARES_WIRE_BYTES, seal_shares_wire_bytes,
};

use crate::seal::SealShares;

/// Basis-point share (`15%`) of [`MAX_EPOCH_SEAL_SHARES`] and [`MAX_SEAL_SHARES_WIRE_BYTES`]
/// reserved for `WorkProof::EdgeRelay` shares so weight-0 relay commitments are never starved by
/// `CpuVm` shares when a seal fills to capacity.
pub const EDGE_RELAY_SEAL_QUOTA_BPS: usize = 1_500;

/// Maximum number of seal share slots reserved for `EdgeRelay` shares (~15% = `76` of `512`).
pub const MAX_RESERVED_EDGE_RELAY_SEAL_SHARES: usize =
    (MAX_EPOCH_SEAL_SHARES * EDGE_RELAY_SEAL_QUOTA_BPS) / 10_000;

/// Maximum wire bytes reserved for `EdgeRelay` shares (~15% of [`MAX_SEAL_SHARES_WIRE_BYTES`]).
pub const MAX_RESERVED_EDGE_RELAY_SEAL_BYTES: usize =
    (MAX_SEAL_SHARES_WIRE_BYTES * EDGE_RELAY_SEAL_QUOTA_BPS) / 10_000;

/// Hard basis-point ceiling (`30%`) on the fraction of [`MAX_EPOCH_SEAL_SHARES`] and
/// [`MAX_SEAL_SHARES_WIRE_BYTES`] that `WorkProof::RecursiveZkState` shares may occupy (`[E-01]`).
pub const MAX_ZK_SEAL_QUOTA_BPS: usize = 3_000;

/// Minimum basis-point fraction (`70%`) of [`MAX_EPOCH_SEAL_SHARES`] strictly protected for
/// memory-hard `WorkProof::CpuVm` shares (`[E-01]`).
pub const MIN_CPU_SEAL_RESERVE_BPS: usize = 7_000;

/// Maximum number of `RecursiveZkState` shares permitted in a single epoch seal
/// (`<= 30%` = `153` of `512`) (`[E-01]`).
pub const MAX_ZK_SEAL_SHARES: usize = (MAX_EPOCH_SEAL_SHARES * MAX_ZK_SEAL_QUOTA_BPS) / 10_000;

/// Maximum wire bytes of `RecursiveZkState` shares permitted in a single epoch seal
/// (`<= 30%` of [`MAX_SEAL_SHARES_WIRE_BYTES`]) (`[E-01]`).
pub const MAX_ZK_SEAL_BYTES: usize = (MAX_SEAL_SHARES_WIRE_BYTES * MAX_ZK_SEAL_QUOTA_BPS) / 10_000;

/// Minimum number of seal share slots (`>= 70%` = `359` of `512`) strictly protected for
/// `WorkProof::CpuVm` shares (`[E-01]`).
pub const MIN_RESERVED_CPU_SEAL_SHARES: usize =
    (MAX_EPOCH_SEAL_SHARES * MIN_CPU_SEAL_RESERVE_BPS).div_ceil(10_000);

/// One author's shares within a seal or a Share-DAG.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuthorShares {
    pub weight: u64,
    pub count: usize,
    pub bytes: usize,
}

/// Each author's shares in `shares`, with the weight `weight_of` gives the author.
pub fn author_shares(
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    weight_of: impl Fn(&Address) -> u64,
) -> BTreeMap<Address, AuthorShares> {
    let mut out: BTreeMap<Address, AuthorShares> = BTreeMap::new();
    for entry in shares {
        let author = entry.0.author;
        let per = out.entry(author).or_insert_with(|| AuthorShares {
            weight: weight_of(&author),
            ..AuthorShares::default()
        });
        per.count = per.count.saturating_add(1);
        per.bytes = per
            .bytes
            .saturating_add(seal_shares_wire_bytes(core::slice::from_ref(entry)));
    }
    out
}

/// Every share in `dag` with the keys named for its author, in the DAG's own order.
pub fn dag_shares(
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> SealShares {
    dag.shares()
        .iter()
        .filter_map(|share| {
            let (author_pk, reward_pk) = share_meta.get(&share.author)?;
            Some((share.clone(), *author_pk, *reward_pk))
        })
        .collect()
}

/// The order a proposer considers authors in: most work first, then by address.
pub fn considered_before(a: (u64, &Address), b: (u64, &Address)) -> bool {
    a.0 > b.0 || (a.0 == b.0 && a.1 < b.1)
}

/// The authors a proposer's seal holds: all of them when their shares fit. When they don't,
/// authors are taken whole, heaviest first, while reserving up to ~15%
/// ([`MAX_RESERVED_EDGE_RELAY_SEAL_SHARES`] / [`MAX_RESERVED_EDGE_RELAY_SEAL_BYTES`]) for
/// weight-0 `EdgeRelay`-only authors whenever any are present so they are never starved by
/// `CpuVm` shares. Every validator can check that rule against the seal ([`omission_is_justified`]).
pub fn choose_authors(per_author: &BTreeMap<Address, AuthorShares>) -> BTreeSet<Address> {
    let mut compute_order: Vec<(&Address, &AuthorShares)> = Vec::new();
    let mut relay_only_order: Vec<(&Address, &AuthorShares)> = Vec::new();
    let (mut raw_relay_count, mut raw_relay_bytes) = (0usize, 0usize);
    for (author, per) in per_author {
        if per.weight == 0 {
            relay_only_order.push((author, per));
            raw_relay_count = raw_relay_count.saturating_add(per.count);
            raw_relay_bytes = raw_relay_bytes.saturating_add(per.bytes);
        } else {
            compute_order.push((author, per));
        }
    }
    compute_order.sort_by(|a, b| b.1.weight.cmp(&a.1.weight).then(a.0.cmp(b.0)));
    relay_only_order.sort_by(|a, b| a.0.cmp(b.0));

    let relay_reserve_count = raw_relay_count.min(MAX_RESERVED_EDGE_RELAY_SEAL_SHARES);
    let relay_reserve_bytes = raw_relay_bytes.min(MAX_RESERVED_EDGE_RELAY_SEAL_BYTES);
    let compute_limit_count = MAX_EPOCH_SEAL_SHARES.saturating_sub(relay_reserve_count);
    let compute_limit_bytes = MAX_SEAL_SHARES_WIRE_BYTES.saturating_sub(relay_reserve_bytes);

    let mut chosen: BTreeSet<Address> = BTreeSet::new();
    let (mut count, mut bytes) = (0usize, 0usize);

    // Pass 1: compute authors within reserved headroom.
    for &(author, per) in &compute_order {
        if count.saturating_add(per.count) <= compute_limit_count
            && bytes.saturating_add(per.bytes) <= compute_limit_bytes
        {
            chosen.insert(*author);
            count = count.saturating_add(per.count);
            bytes = bytes.saturating_add(per.bytes);
        }
    }

    // Pass 2: weight-0 EdgeRelay authors up to the dedicated ~15% quota.
    let (mut relay_used_count, mut relay_used_bytes) = (0usize, 0usize);
    for &(author, per) in &relay_only_order {
        if count.saturating_add(per.count) <= MAX_EPOCH_SEAL_SHARES
            && bytes.saturating_add(per.bytes) <= MAX_SEAL_SHARES_WIRE_BYTES
            && relay_used_count.saturating_add(per.count) <= MAX_RESERVED_EDGE_RELAY_SEAL_SHARES
            && relay_used_bytes.saturating_add(per.bytes) <= MAX_RESERVED_EDGE_RELAY_SEAL_BYTES
        {
            chosen.insert(*author);
            count = count.saturating_add(per.count);
            bytes = bytes.saturating_add(per.bytes);
            relay_used_count = relay_used_count.saturating_add(per.count);
            relay_used_bytes = relay_used_bytes.saturating_add(per.bytes);
        }
    }

    // Pass 3: fill any leftover capacity with remaining compute authors.
    for &(author, per) in &compute_order {
        if chosen.contains(author) {
            continue;
        }
        if count.saturating_add(per.count) <= MAX_EPOCH_SEAL_SHARES
            && bytes.saturating_add(per.bytes) <= MAX_SEAL_SHARES_WIRE_BYTES
        {
            chosen.insert(*author);
            count = count.saturating_add(per.count);
            bytes = bytes.saturating_add(per.bytes);
        }
    }
    chosen
}

/// Maps each author present in `shares` to the set of distinct other authors whose shares appear
/// directly in `parents`.
fn build_parent_authors(
    shares: &[(ComputeShare, PublicKey, PublicKey)],
) -> BTreeMap<Address, BTreeSet<Address>> {
    let id_to_author: BTreeMap<Hash32, Address> =
        shares.iter().map(|(sh, _, _)| (sh.id, sh.author)).collect();
    let mut parent_authors: BTreeMap<Address, BTreeSet<Address>> = BTreeMap::new();
    for (sh, _, _) in shares {
        let deps = parent_authors.entry(sh.author).or_default();
        for p in &sh.parents {
            if let Some(&pa) = id_to_author.get(p)
                && pa != sh.author
            {
                deps.insert(pa);
            }
        }
    }
    parent_authors
}

/// Computes the transitive ancestor closure of `root` not already present in `already_selected`.
/// Returns `None` if any reachable ancestor is absent from `per_author`.
fn unselected_ancestor_closure(
    root: Address,
    already_selected: &BTreeSet<Address>,
    parent_authors: &BTreeMap<Address, BTreeSet<Address>>,
    per_author: &BTreeMap<Address, AuthorShares>,
) -> Option<BTreeSet<Address>> {
    let mut closure: BTreeSet<Address> = BTreeSet::new();
    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        if already_selected.contains(&cur) || !closure.insert(cur) {
            continue;
        }
        if !per_author.contains_key(&cur) {
            return None;
        }
        if let Some(deps) = parent_authors.get(&cur) {
            for &dep in deps {
                if !already_selected.contains(&dep) && !closure.contains(&dep) {
                    stack.push(dep);
                }
            }
        }
    }
    Some(closure)
}

/// Selects a parent-closed subset of shares for an epoch seal (`<= MAX_EPOCH_SEAL_SHARES` and
/// `<= MAX_SEAL_SHARES_WIRE_BYTES`, `CONS-01`), pulling in any unselected ancestor authors of a
/// candidate author before inserting it and skipping any candidate whose unselected ancestor
/// closure exceeds remaining seal capacity so descendants never cascade-orphan high-weight work.
///
/// Callers holding verified receipt-bundle credits should prefer
/// [`select_seal_shares_with_verified_relays`] so `EdgeRelay` slots rank strictly by verified
/// receipt-bundle proof status and verified credit (`[C-07]`).
pub fn select_seal_shares(
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
) -> SealShares {
    select_seal_shares_with_verified_relays(dag, share_meta, &BTreeMap::new())
}

/// Like [`select_seal_shares`], ranking `EdgeRelay` shares strictly by verified receipt-bundle
/// proof status and verified credit (`verified_relay_credits`) — NEVER untrusted self-reported
/// `relayed_packets` (`[C-07]`).
pub fn select_seal_shares_with_verified_relays(
    dag: &EpochShareDag,
    share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
    verified_relay_credits: &BTreeMap<Address, u32>,
) -> SealShares {
    let all = shares_with_parents_present(dag_shares(dag, share_meta));
    let per_author = author_shares(&all, |author| dag.worker_weight(author));
    select_seal_shares_from_parts_with_verified_relays(all, &per_author, verified_relay_credits)
}

pub(crate) fn select_seal_shares_from_parts(
    all: SealShares,
    per_author: &BTreeMap<Address, AuthorShares>,
) -> SealShares {
    select_seal_shares_from_parts_with_verified_relays(all, per_author, &BTreeMap::new())
}

pub(crate) fn select_seal_shares_from_parts_with_verified_relays(
    all: SealShares,
    per_author: &BTreeMap<Address, AuthorShares>,
    verified_relay_credits: &BTreeMap<Address, u32>,
) -> SealShares {
    if per_author.is_empty() {
        return Vec::new();
    }
    let parent_authors = build_parent_authors(&all);

    // Partition authors by work class (`[E-01]`, `[C-07]`):
    // - `cpu_authors`: carry at least one `WorkProof::CpuVm` share (strictly protected first,
    //   >= 70% reserved; can NEVER be displaced by `RecursiveZkState`-only authors).
    // - `zk_only_authors`: carry `WorkProof::RecursiveZkState` without any `CpuVm` share
    //   (strictly capped at `<= MAX_ZK_SEAL_SHARES` / `<= MAX_ZK_SEAL_BYTES` = `<= 30%`).
    // - `relay_authors`: carry `WorkProof::EdgeRelay` shares (dedicated ~15% quota, tracked with
    //   PoW-auth status rather than untrusted raw `relayed_packets`).
    let mut cpu_authors: BTreeSet<Address> = BTreeSet::new();
    let mut zk_share_stats: BTreeMap<Address, (usize, usize)> = BTreeMap::new();
    let mut relay_authors: BTreeMap<Address, bool> = BTreeMap::new();
    for entry in &all {
        let sh = &entry.0;
        match sh.work {
            WorkProof::CpuVm { .. } => {
                cpu_authors.insert(sh.author);
            }
            WorkProof::RecursiveZkState { .. } => {
                let st = zk_share_stats.entry(sh.author).or_insert((0, 0));
                st.0 = st.0.saturating_add(1);
                st.1 =
                    st.1.saturating_add(seal_shares_wire_bytes(core::slice::from_ref(entry)));
            }
            WorkProof::EdgeRelay { .. } => {
                let has_pow_auth = sh.vrf_anchor != [0u8; 32];
                let entry_flag = relay_authors.entry(sh.author).or_insert(false);
                *entry_flag |= has_pow_auth;
            }
            WorkProof::EarnOnlyCpu { .. } => {}
        }
    }
    let zk_only_authors: BTreeSet<Address> = zk_share_stats
        .keys()
        .copied()
        .filter(|a| !cpu_authors.contains(a))
        .collect();

    let (mut raw_relay_shares, mut raw_relay_bytes) = (0usize, 0usize);
    for addr in relay_authors.keys() {
        if let Some(per) = per_author.get(addr) {
            raw_relay_shares = raw_relay_shares.saturating_add(per.count);
            raw_relay_bytes = raw_relay_bytes.saturating_add(per.bytes);
        }
    }
    let relay_reserve_shares = raw_relay_shares.min(MAX_RESERVED_EDGE_RELAY_SEAL_SHARES);
    let relay_reserve_bytes = raw_relay_bytes.min(MAX_RESERVED_EDGE_RELAY_SEAL_BYTES);
    let compute_limit_shares = MAX_EPOCH_SEAL_SHARES.saturating_sub(relay_reserve_shares);
    let compute_limit_bytes = MAX_SEAL_SHARES_WIRE_BYTES.saturating_sub(relay_reserve_bytes);

    let mut cpu_order: Vec<(&Address, &AuthorShares)> = per_author
        .iter()
        .filter(|&(a, _)| !zk_only_authors.contains(a))
        .collect();
    cpu_order.sort_by(|a, b| b.1.weight.cmp(&a.1.weight).then(a.0.cmp(b.0)));

    let mut zk_only_order: Vec<(&Address, &AuthorShares)> = per_author
        .iter()
        .filter(|&(a, _)| zk_only_authors.contains(a))
        .collect();
    zk_only_order.sort_by(|a, b| b.1.weight.cmp(&a.1.weight).then(a.0.cmp(b.0)));

    let mut chosen: BTreeSet<Address> = BTreeSet::new();
    let (mut count, mut bytes) = (0usize, 0usize);
    let (mut zk_used_shares, mut zk_used_bytes) = (0usize, 0usize);

    let closure_totals = |closure: &BTreeSet<Address>| -> (usize, usize, usize, usize) {
        let (mut add_c, mut add_b, mut add_zc, mut add_zb) = (0usize, 0usize, 0usize, 0usize);
        for a in closure {
            if let Some(p) = per_author.get(a) {
                add_c = add_c.saturating_add(p.count);
                add_b = add_b.saturating_add(p.bytes);
            }
            if let Some(&(zc, zb)) = zk_share_stats.get(a) {
                add_zc = add_zc.saturating_add(zc);
                add_zb = add_zb.saturating_add(zb);
            }
        }
        (add_c, add_b, add_zc, add_zb)
    };

    // Pass 1: highest-weight `CpuVm` compute authors within the non-reserved compute headroom
    // (protected >= 70% slots; `RecursiveZkState`-only authors never enter this pass).
    for &(author, per) in &cpu_order {
        if !relay_authors.is_empty() && per.weight == 0 && relay_authors.contains_key(author) {
            continue;
        }
        if chosen.contains(author) {
            continue;
        }
        let Some(closure) =
            unselected_ancestor_closure(*author, &chosen, &parent_authors, per_author)
        else {
            continue;
        };
        let (add_count, add_bytes, add_zk_count, add_zk_bytes) = closure_totals(&closure);
        if count.saturating_add(add_count) <= compute_limit_shares
            && bytes.saturating_add(add_bytes) <= compute_limit_bytes
            && zk_used_shares.saturating_add(add_zk_count) <= MAX_ZK_SEAL_SHARES
            && zk_used_bytes.saturating_add(add_zk_bytes) <= MAX_ZK_SEAL_BYTES
        {
            chosen.extend(closure);
            count = count.saturating_add(add_count);
            bytes = bytes.saturating_add(add_bytes);
            zk_used_shares = zk_used_shares.saturating_add(add_zk_count);
            zk_used_bytes = zk_used_bytes.saturating_add(add_zk_bytes);
        }
    }

    // Pass 2 (`[C-07]`): dedicated ~15% EdgeRelay quota, ranked strictly by verified
    // receipt-bundle proof status & verified credit, then PoW authentication & verified PoNC
    // author weight, then deterministic `addr ASC` — NEVER untrusted raw `relayed_packets`!
    if !relay_authors.is_empty() {
        let mut relay_order: Vec<(Address, bool, u32, bool, u64)> = relay_authors
            .iter()
            .filter_map(|(&addr, &has_pow_auth)| {
                let per = per_author.get(&addr)?;
                let verified_credit = verified_relay_credits.get(&addr).copied().unwrap_or(0);
                let has_verified_bundle = verified_credit > 0;
                Some((
                    addr,
                    has_verified_bundle,
                    verified_credit,
                    has_pow_auth,
                    per.weight,
                ))
            })
            .collect();
        relay_order.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then(b.2.cmp(&a.2))
                .then(b.3.cmp(&a.3))
                .then(b.4.cmp(&a.4))
                .then(a.0.cmp(&b.0))
        });
        let (mut relay_used_shares, mut relay_used_bytes) = (0usize, 0usize);
        for (author, _, _, _, _) in relay_order {
            if chosen.contains(&author) {
                continue;
            }
            let Some(closure) =
                unselected_ancestor_closure(author, &chosen, &parent_authors, per_author)
            else {
                continue;
            };
            let (add_count, add_bytes, add_zk_count, add_zk_bytes) = closure_totals(&closure);
            if count.saturating_add(add_count) <= MAX_EPOCH_SEAL_SHARES
                && bytes.saturating_add(add_bytes) <= MAX_SEAL_SHARES_WIRE_BYTES
                && relay_used_shares.saturating_add(add_count)
                    <= MAX_RESERVED_EDGE_RELAY_SEAL_SHARES
                && relay_used_bytes.saturating_add(add_bytes) <= MAX_RESERVED_EDGE_RELAY_SEAL_BYTES
                && zk_used_shares.saturating_add(add_zk_count) <= MAX_ZK_SEAL_SHARES
                && zk_used_bytes.saturating_add(add_zk_bytes) <= MAX_ZK_SEAL_BYTES
            {
                chosen.extend(closure);
                count = count.saturating_add(add_count);
                bytes = bytes.saturating_add(add_bytes);
                relay_used_shares = relay_used_shares.saturating_add(add_count);
                relay_used_bytes = relay_used_bytes.saturating_add(add_bytes);
                zk_used_shares = zk_used_shares.saturating_add(add_zk_count);
                zk_used_bytes = zk_used_bytes.saturating_add(add_zk_bytes);
            }
        }

        // Pass 3: fill any leftover unused capacity with remaining `CpuVm` authors.
        for &(author, per) in &cpu_order {
            if per.weight == 0 || chosen.contains(author) {
                continue;
            }
            let Some(closure) =
                unselected_ancestor_closure(*author, &chosen, &parent_authors, per_author)
            else {
                continue;
            };
            let (add_count, add_bytes, add_zk_count, add_zk_bytes) = closure_totals(&closure);
            if count.saturating_add(add_count) <= MAX_EPOCH_SEAL_SHARES
                && bytes.saturating_add(add_bytes) <= MAX_SEAL_SHARES_WIRE_BYTES
                && zk_used_shares.saturating_add(add_zk_count) <= MAX_ZK_SEAL_SHARES
                && zk_used_bytes.saturating_add(add_zk_bytes) <= MAX_ZK_SEAL_BYTES
            {
                chosen.extend(closure);
                count = count.saturating_add(add_count);
                bytes = bytes.saturating_add(add_bytes);
                zk_used_shares = zk_used_shares.saturating_add(add_zk_count);
                zk_used_bytes = zk_used_bytes.saturating_add(add_zk_bytes);
            }
        }
    }

    // Pass 4 (`[E-01]`): `RecursiveZkState`-only authors strictly capped at `<= 30%`
    // (`MAX_ZK_SEAL_SHARES` / `MAX_ZK_SEAL_BYTES`) in whatever capacity remains after `CpuVm` +
    // `EdgeRelay` so ZK provers can NEVER displace a single honest `CpuVm` author.
    for &(author, _) in &zk_only_order {
        if chosen.contains(author) {
            continue;
        }
        let Some(closure) =
            unselected_ancestor_closure(*author, &chosen, &parent_authors, per_author)
        else {
            continue;
        };
        let (add_count, add_bytes, add_zk_count, add_zk_bytes) = closure_totals(&closure);
        if count.saturating_add(add_count) <= MAX_EPOCH_SEAL_SHARES
            && bytes.saturating_add(add_bytes) <= MAX_SEAL_SHARES_WIRE_BYTES
            && zk_used_shares.saturating_add(add_zk_count) <= MAX_ZK_SEAL_SHARES
            && zk_used_bytes.saturating_add(add_zk_bytes) <= MAX_ZK_SEAL_BYTES
        {
            chosen.extend(closure);
            count = count.saturating_add(add_count);
            bytes = bytes.saturating_add(add_bytes);
            zk_used_shares = zk_used_shares.saturating_add(add_zk_count);
            zk_used_bytes = zk_used_bytes.saturating_add(add_zk_bytes);
        }
    }

    let out: SealShares = all
        .into_iter()
        .filter(|(share, _, _)| chosen.contains(&share.author))
        .collect();
    shares_with_parents_present(out)
}

/// Drops every share whose parent is not in the same set, repeating until nothing more drops.
pub(crate) fn shares_with_parents_present(mut out: SealShares) -> SealShares {
    loop {
        let ids: BTreeSet<Hash32> = out.iter().map(|(share, _, _)| share.id).collect();
        let before = out.len();
        out.retain(|(share, _, _)| share.parents.iter().all(|parent| ids.contains(parent)));
        if out.len() == before {
            break;
        }
    }
    out
}

/// Whether a seal holding `included` could rightly leave out an author with shares `omitted`:
/// only if those shares did not fit once every included author the proposer considered first
/// (heavier, or as heavy with a lower address) was in.
///
/// When the full parent-closed Share-DAG is available, prefer [`omission_is_justified_with_closure`]
/// which matches [`select_seal_shares`]'s exact ancestor-closure accounting.
pub fn omission_is_justified(
    included: &BTreeMap<Address, AuthorShares>,
    author: &Address,
    omitted: AuthorShares,
) -> bool {
    let (mut count, mut bytes) = (0usize, 0usize);
    for (other, per) in included {
        if considered_before((per.weight, other), (omitted.weight, author)) {
            count = count.saturating_add(per.count);
            bytes = bytes.saturating_add(per.bytes);
        }
    }
    count.saturating_add(omitted.count) > MAX_EPOCH_SEAL_SHARES
        || bytes.saturating_add(omitted.bytes) > MAX_SEAL_SHARES_WIRE_BYTES
}

/// Parent-closure-aware variant of [`omission_is_justified`] matching [`select_seal_shares`]:
///
/// 1. Every included author considered before `(omitted.weight, author)` counts **together with**
///    its transitive included ancestor closure (even if an ancestor itself has lower weight than
///    `author`, because [`select_seal_shares`] pulled that ancestor in alongside the heavier child).
/// 2. `author` itself requires capacity for its **entire** unselected transitive ancestor closure
///    in `all_shares`, not merely `omitted`'s own shares.
/// 3. If an ancestor of `author` is absent from `per_author`, omitting `author` is also justified.
///
/// Consequently, an honest proposer's [`select_seal_shares`] output can never fail this check.
pub fn omission_is_justified_with_closure(
    included: &BTreeMap<Address, AuthorShares>,
    all_shares: &[(ComputeShare, PublicKey, PublicKey)],
    per_author: &BTreeMap<Address, AuthorShares>,
    author: &Address,
    omitted: AuthorShares,
) -> bool {
    let parent_authors = build_parent_authors(all_shares);

    // Partition `CpuVm` vs `RecursiveZkState`-only authors to match `select_seal_shares_from_parts`
    // (`[E-01]`): `CpuVm` authors are always prioritized before `RecursiveZkState`-only authors,
    // and ZK shares are strictly bounded by `MAX_ZK_SEAL_SHARES` / `MAX_ZK_SEAL_BYTES`.
    let mut cpu_authors: BTreeSet<Address> = BTreeSet::new();
    let mut zk_share_stats: BTreeMap<Address, (usize, usize)> = BTreeMap::new();
    for entry in all_shares {
        let sh = &entry.0;
        match sh.work {
            WorkProof::CpuVm { .. } => {
                cpu_authors.insert(sh.author);
            }
            WorkProof::RecursiveZkState { .. } => {
                let st = zk_share_stats.entry(sh.author).or_insert((0, 0));
                st.0 = st.0.saturating_add(1);
                st.1 =
                    st.1.saturating_add(seal_shares_wire_bytes(core::slice::from_ref(entry)));
            }
            WorkProof::EdgeRelay { .. } | WorkProof::EarnOnlyCpu { .. } => {}
        }
    }
    let omitted_is_zk_only = zk_share_stats.contains_key(author) && !cpu_authors.contains(author);

    let mut prior_chosen: BTreeSet<Address> = BTreeSet::new();
    let mut stack: Vec<Address> = Vec::new();
    for (other, per) in included {
        let other_is_zk_only = zk_share_stats.contains_key(other) && !cpu_authors.contains(other);
        let other_precedes = if omitted_is_zk_only {
            !other_is_zk_only || considered_before((per.weight, other), (omitted.weight, author))
        } else {
            !other_is_zk_only && considered_before((per.weight, other), (omitted.weight, author))
        };
        if other_precedes {
            stack.push(*other);
        }
    }
    while let Some(cur) = stack.pop() {
        if !prior_chosen.insert(cur) {
            continue;
        }
        if let Some(deps) = parent_authors.get(&cur) {
            for &dep in deps {
                if included.contains_key(&dep) && !prior_chosen.contains(&dep) {
                    stack.push(dep);
                }
            }
        }
    }
    let (mut count, mut bytes, mut zk_count, mut zk_bytes) = (0usize, 0usize, 0usize, 0usize);
    for a in &prior_chosen {
        if let Some(per) = included.get(a) {
            count = count.saturating_add(per.count);
            bytes = bytes.saturating_add(per.bytes);
        }
        if let Some(&(zc, zb)) = zk_share_stats.get(a) {
            zk_count = zk_count.saturating_add(zc);
            zk_bytes = zk_bytes.saturating_add(zb);
        }
    }

    // Account for included authors legitimately occupying the dedicated ~15% EdgeRelay seal quota
    // (weight-0 relay-only authors or authors carrying an EdgeRelay share in `all_shares`),
    // capped at `MAX_RESERVED_EDGE_RELAY_SEAL_SHARES` / `MAX_RESERVED_EDGE_RELAY_SEAL_BYTES`.
    if omitted.weight > 0 {
        let relay_in_all: BTreeSet<Address> = all_shares
            .iter()
            .filter_map(|(sh, _, _)| {
                matches!(sh.work, WorkProof::EdgeRelay { .. }).then_some(sh.author)
            })
            .collect();
        let (mut relay_extra_count, mut relay_extra_bytes) = (0usize, 0usize);
        for (other, per) in included {
            if !prior_chosen.contains(other) && (per.weight == 0 || relay_in_all.contains(other)) {
                relay_extra_count = relay_extra_count.saturating_add(per.count);
                relay_extra_bytes = relay_extra_bytes.saturating_add(per.bytes);
            }
        }
        count = count.saturating_add(relay_extra_count.min(MAX_RESERVED_EDGE_RELAY_SEAL_SHARES));
        bytes = bytes.saturating_add(relay_extra_bytes.min(MAX_RESERVED_EDGE_RELAY_SEAL_BYTES));
    }

    let Some(closure) =
        unselected_ancestor_closure(*author, &prior_chosen, &parent_authors, per_author)
    else {
        return true;
    };
    let (mut add_count, mut add_bytes, mut add_zk_count, mut add_zk_bytes) =
        (0usize, 0usize, 0usize, 0usize);
    for a in &closure {
        if a == author {
            add_count = add_count.saturating_add(omitted.count);
            add_bytes = add_bytes.saturating_add(omitted.bytes);
        } else if let Some(per) = per_author.get(a) {
            add_count = add_count.saturating_add(per.count);
            add_bytes = add_bytes.saturating_add(per.bytes);
        }
        if let Some(&(zc, zb)) = zk_share_stats.get(a) {
            add_zk_count = add_zk_count.saturating_add(zc);
            add_zk_bytes = add_zk_bytes.saturating_add(zb);
        }
    }
    count.saturating_add(add_count) > MAX_EPOCH_SEAL_SHARES
        || bytes.saturating_add(add_bytes) > MAX_SEAL_SHARES_WIRE_BYTES
        || zk_count.saturating_add(add_zk_count) > MAX_ZK_SEAL_SHARES
        || zk_bytes.saturating_add(add_zk_bytes) > MAX_ZK_SEAL_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::SignatureScheme;
    use xcr_ponc::WorkProof;
    use xcr_primitives::EpochId;

    fn mk_share(author: Address, id: u8, parents: Vec<Hash32>, weight: u64) -> ComputeShare {
        ComputeShare {
            id: Hash32([id; 32]),
            epoch: EpochId(1),
            author,
            parents,
            work: WorkProof::CpuVm {
                nonce: u64::from(id),
                digest: Hash32::ZERO,
            },
            verified_weight: weight,
            signal_bits: 0,
            reward: None,
            vrf_anchor: [0u8; 32],
            shard_id: 0,
            extra_nonce: 0,
            release_digest: None,
        }
    }

    fn pk(tag: u8) -> PublicKey {
        PublicKey {
            scheme: SignatureScheme::Ed25519,
            merkle_root: Hash32([tag; 32]),
        }
    }

    #[test]
    fn closure_omission_justifies_honest_selection_when_heavy_pulls_light_parent() {
        let light = Address::from_bytes([0x01; 32]);
        let medium = Address::from_bytes([0x02; 32]);
        let heavy = Address::from_bytes([0x03; 32]);
        let s_light = mk_share(light, 1, vec![], 1);
        let s_heavy = mk_share(heavy, 2, vec![s_light.id], 100);
        let s_medium = mk_share(medium, 3, vec![], 50);

        let all = vec![
            (s_light, pk(1), pk(1)),
            (s_heavy, pk(3), pk(3)),
            (s_medium, pk(2), pk(2)),
        ];
        // Heavy + light fills the entire MAX_EPOCH_SEAL_SHARES budget, leaving no room for medium.
        let mut per_author = BTreeMap::new();
        per_author.insert(
            light,
            AuthorShares {
                weight: 1,
                count: 1,
                bytes: 100,
            },
        );
        per_author.insert(
            heavy,
            AuthorShares {
                weight: 100,
                count: MAX_EPOCH_SEAL_SHARES - 1,
                bytes: 100,
            },
        );
        per_author.insert(
            medium,
            AuthorShares {
                weight: 50,
                count: 1,
                bytes: 100,
            },
        );

        let selected = select_seal_shares_from_parts(all.clone(), &per_author);
        let selected_authors: BTreeSet<Address> =
            selected.iter().map(|(s, _, _)| s.author).collect();
        assert_eq!(selected_authors, BTreeSet::from([heavy, light]));

        let mut included = BTreeMap::new();
        included.insert(heavy, per_author[&heavy]);
        included.insert(light, per_author[&light]);

        // Naive `omission_is_justified` fails here because `light` has lower weight than `medium`.
        assert!(!omission_is_justified(
            &included,
            &medium,
            per_author[&medium]
        ));
        // Closure-aware `omission_is_justified_with_closure` matches `select_seal_shares`.
        assert!(omission_is_justified_with_closure(
            &included,
            &all,
            &per_author,
            &medium,
            per_author[&medium],
        ));
    }

    #[test]
    fn closure_omission_justifies_omitted_author_whose_unselected_ancestor_overflows_cap() {
        let heavy = Address::from_bytes([0x01; 32]);
        let medium = Address::from_bytes([0x02; 32]);
        let anc = Address::from_bytes([0x03; 32]);
        let s_heavy = mk_share(heavy, 1, vec![], 100);
        let s_anc = mk_share(anc, 2, vec![], 1);
        let s_medium = mk_share(medium, 3, vec![s_anc.id], 50);

        let all = vec![
            (s_heavy, pk(1), pk(1)),
            (s_anc, pk(3), pk(3)),
            (s_medium, pk(2), pk(2)),
        ];
        // Heavy takes MAX - 1. Medium alone is 1 (fits!), but medium + anc is 2 (does not fit!).
        let mut per_author = BTreeMap::new();
        per_author.insert(
            heavy,
            AuthorShares {
                weight: 100,
                count: MAX_EPOCH_SEAL_SHARES - 1,
                bytes: 100,
            },
        );
        per_author.insert(
            medium,
            AuthorShares {
                weight: 50,
                count: 1,
                bytes: 100,
            },
        );
        per_author.insert(
            anc,
            AuthorShares {
                weight: 1,
                count: 1,
                bytes: 100,
            },
        );

        let mut included = BTreeMap::new();
        included.insert(heavy, per_author[&heavy]);

        assert!(!omission_is_justified(
            &included,
            &medium,
            per_author[&medium]
        ));
        assert!(omission_is_justified_with_closure(
            &included,
            &all,
            &per_author,
            &medium,
            per_author[&medium],
        ));
    }

    #[test]
    fn edge_relay_dedicated_seal_quota_prevents_cpu_starvation_and_justifies_omission() {
        let mut all = Vec::new();
        let mut per_author = BTreeMap::new();

        // 520 CPU-only authors (> MAX_EPOCH_SEAL_SHARES = 512), weights 100..619.
        let mut cpu_addrs = Vec::new();
        for i in 0u16..520 {
            let mut b = [0u8; 32];
            b[0] = 0x10;
            b[1..3].copy_from_slice(&i.to_le_bytes());
            let addr = Address::from_bytes(b);
            cpu_addrs.push(addr);
            let mut id = [0u8; 32];
            id[0] = 0x10;
            id[1..3].copy_from_slice(&i.to_le_bytes());
            let sh = ComputeShare {
                id: Hash32(id),
                epoch: EpochId(1),
                author: addr,
                parents: vec![],
                work: WorkProof::CpuVm {
                    nonce: u64::from(i),
                    digest: Hash32::ZERO,
                },
                verified_weight: 100 + u64::from(i),
                signal_bits: 0,
                reward: None,
                vrf_anchor: [0u8; 32],
                shard_id: 0,
                extra_nonce: 0,
                release_digest: None,
            };
            all.push((sh, pk(1), pk(1)));
            per_author.insert(
                addr,
                AuthorShares {
                    weight: 100 + u64::from(i),
                    count: 1,
                    bytes: 120,
                },
            );
        }

        // 100 weight-0 EdgeRelay-only authors: authors 0..100 carry verified receipt credits
        // 1..=100, while an adversarial unverified spammer claims `relayed_packets = u32::MAX`
        // with 0 verified credit (`[C-07]`).
        let mut relay_addrs = Vec::new();
        let mut verified_credits: BTreeMap<Address, u32> = BTreeMap::new();
        for i in 0u16..100 {
            let mut b = [0u8; 32];
            b[0] = 0x80;
            b[1..3].copy_from_slice(&i.to_le_bytes());
            let addr = Address::from_bytes(b);
            relay_addrs.push(addr);
            verified_credits.insert(addr, u32::from(i) + 1);
            let mut id = [0u8; 32];
            id[0] = 0x80;
            id[1..3].copy_from_slice(&i.to_le_bytes());
            let sh = ComputeShare {
                id: Hash32(id),
                epoch: EpochId(1),
                author: addr,
                parents: vec![],
                work: WorkProof::EdgeRelay {
                    relayed_packets: 1, // deliberately minimal raw claim
                    receipt_root: Hash32([0xab; 32]),
                },
                verified_weight: 0,
                signal_bits: 0,
                reward: None,
                vrf_anchor: [0x11; 32],
                shard_id: 0,
                extra_nonce: 0,
                release_digest: None,
            };
            all.push((sh, pk(2), pk(2)));
            per_author.insert(
                addr,
                AuthorShares {
                    weight: 0,
                    count: 1,
                    bytes: 120,
                },
            );
        }
        // Unverified spammer claiming `relayed_packets = u32::MAX` with 0 verified credit.
        let spammer_addr = Address::from_bytes([0xee; 32]);
        all.push((
            ComputeShare {
                id: Hash32([0xee; 32]),
                epoch: EpochId(1),
                author: spammer_addr,
                parents: vec![],
                work: WorkProof::EdgeRelay {
                    relayed_packets: u32::MAX,
                    receipt_root: Hash32([0xcd; 32]),
                },
                verified_weight: 0,
                signal_bits: 0,
                reward: None,
                vrf_anchor: [0u8; 32],
                shard_id: 0,
                extra_nonce: 0,
                release_digest: None,
            },
            pk(2),
            pk(2),
        ));
        per_author.insert(
            spammer_addr,
            AuthorShares {
                weight: 0,
                count: 1,
                bytes: 120,
            },
        );

        let selected = select_seal_shares_from_parts_with_verified_relays(
            all.clone(),
            &per_author,
            &verified_credits,
        );
        assert_eq!(selected.len(), MAX_EPOCH_SEAL_SHARES);

        let selected_relay_addrs: Vec<Address> = selected
            .iter()
            .filter_map(|(sh, _, _)| match sh.work {
                WorkProof::EdgeRelay { .. } => Some(sh.author),
                _ => None,
            })
            .collect();
        let selected_cpus = selected.len() - selected_relay_addrs.len();
        assert_eq!(
            selected_relay_addrs.len(),
            MAX_RESERVED_EDGE_RELAY_SEAL_SHARES
        );
        assert_eq!(
            selected_cpus,
            MAX_EPOCH_SEAL_SHARES - MAX_RESERVED_EDGE_RELAY_SEAL_SHARES
        );
        // [C-07]: Unverified spammer claiming `relayed_packets = u32::MAX` MUST NOT be admitted
        // ahead of honest relays with verified receipt bundles!
        assert!(
            !selected_relay_addrs.contains(&spammer_addr),
            "unverified EdgeRelay spammer claiming u32::MAX packets must not evict verified relays"
        );
        // Top verified-credit relays (25..=100 for 76 slots) are preserved!
        let min_kept_credit = selected_relay_addrs
            .iter()
            .map(|a| verified_credits[a])
            .min()
            .unwrap();
        assert_eq!(
            min_kept_credit,
            100 - MAX_RESERVED_EDGE_RELAY_SEAL_SHARES as u32 + 1
        );

        // Omission of an excluded CPU author is justified because the 76 reserved EdgeRelay slots
        // legitimately consumed the ~15% quota.
        let mut included = BTreeMap::new();
        for (sh, _, _) in &selected {
            included.insert(sh.author, per_author[&sh.author]);
        }
        let omitted_cpu = cpu_addrs[0]; // lightest CPU author, excluded
        assert!(!included.contains_key(&omitted_cpu));
        assert!(included.contains_key(&relay_addrs[99])); // highest verified-credit relay included
        assert!(!included.contains_key(&relay_addrs[0])); // lowest verified-credit relay excluded
        assert!(omission_is_justified_with_closure(
            &included,
            &all,
            &per_author,
            &omitted_cpu,
            per_author[&omitted_cpu],
        ));
    }

    #[test]
    fn e01_zk_seal_quota_protects_honest_cpu_authors_and_caps_zk_at_30_percent() {
        assert_eq!(MAX_ZK_SEAL_QUOTA_BPS, 3_000);
        assert_eq!(MAX_ZK_SEAL_SHARES, 153);
        const { assert!(MIN_RESERVED_CPU_SEAL_SHARES * 10 >= MAX_EPOCH_SEAL_SHARES * 7) };

        let mut all = Vec::new();
        let mut per_author = BTreeMap::new();
        let mut cpu_addrs = Vec::new();

        // 400 honest low-weight CPU miners (weight = 50) vs 300 ultra-high-weight ZK provers (weight = 10_000_000).
        for i in 0..400u16 {
            let mut raw = [0x10u8; 32];
            raw[0..2].copy_from_slice(&i.to_le_bytes());
            let addr = Address::from_bytes(raw);
            cpu_addrs.push(addr);
            let sh = mk_share(addr, (i & 0xff) as u8, vec![], 50);
            let entry = (sh, pk(1), pk(1));
            let bytes = seal_shares_wire_bytes(core::slice::from_ref(&entry));
            all.push(entry);
            per_author.insert(
                addr,
                AuthorShares {
                    weight: 50,
                    count: 1,
                    bytes,
                },
            );
        }
        for i in 0..300u16 {
            let mut raw = [0x90u8; 32];
            raw[0..2].copy_from_slice(&i.to_le_bytes());
            let addr = Address::from_bytes(raw);
            let sh = ComputeShare {
                id: Hash32([((i + 1) & 0xff) as u8; 32]),
                epoch: EpochId(1),
                author: addr,
                parents: vec![],
                work: WorkProof::RecursiveZkState {
                    verified_tx_count: 10_000,
                    zk_nonce: i as u64,
                    state_root: Hash32([0xab; 32]),
                    proof_digest: Hash32([0x00; 32]),
                },
                verified_weight: 10_000_000,
                signal_bits: 0,
                reward: None,
                vrf_anchor: [0u8; 32],
                shard_id: 0,
                extra_nonce: 0,
                release_digest: None,
            };
            let entry = (sh, pk(2), pk(2));
            let bytes = seal_shares_wire_bytes(core::slice::from_ref(&entry));
            all.push(entry);
            per_author.insert(
                addr,
                AuthorShares {
                    weight: 10_000_000,
                    count: 1,
                    bytes,
                },
            );
        }

        let selected = select_seal_shares_from_parts(all.clone(), &per_author);
        let selected_cpu = selected
            .iter()
            .filter(|(sh, _, _)| matches!(sh.work, WorkProof::CpuVm { .. }))
            .count();
        let selected_zk = selected
            .iter()
            .filter(|(sh, _, _)| matches!(sh.work, WorkProof::RecursiveZkState { .. }))
            .count();

        // ALL 400 honest low-weight CPU miners are preserved; ZK gets at most 112 (<= 153 <= 30%)!
        assert_eq!(selected_cpu, 400);
        assert!(selected_zk <= MAX_ZK_SEAL_SHARES);
        assert_eq!(selected.len(), MAX_EPOCH_SEAL_SHARES);

        // Even with only 100 CPU miners and 300 ZK provers, ZK is strictly capped at MAX_ZK_SEAL_SHARES (153)!
        let small_cpu_all: SealShares = all
            .into_iter()
            .enumerate()
            .filter(|(idx, (sh, _, _))| !matches!(sh.work, WorkProof::CpuVm { .. }) || *idx < 100)
            .map(|(_, e)| e)
            .collect();
        let small_per_author: BTreeMap<Address, AuthorShares> = small_cpu_all
            .iter()
            .map(|(sh, _, _)| (sh.author, per_author[&sh.author]))
            .collect();
        let selected_capped = select_seal_shares_from_parts(small_cpu_all, &small_per_author);
        let zk_capped = selected_capped
            .iter()
            .filter(|(sh, _, _)| matches!(sh.work, WorkProof::RecursiveZkState { .. }))
            .count();
        assert_eq!(zk_capped, MAX_ZK_SEAL_SHARES);
    }
}
