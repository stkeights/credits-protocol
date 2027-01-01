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

//! Pure, zero-I/O codecs and digest derivations for serverless peer discovery (BEP-5/BEP-32
//! Mainline DHT KRPC, `XCL1` LAN multicast beacons, `XCHP`/`XCPP` UDP hole-punching) and salted
//! 64-bit SipHash-2-4 gossip sketch reconciliation (`IFR-20`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Rotating BEP-5 DHT `info_hash` derivation, static `NetworkProfile`
//!   Mainline DHT rendezvous hash, `XCL1` LAN beacons, `XCHP`/`XCPP` hole-punch frames, and
//!   SipHash-2-4 sketch reconciliation keys are live discovery/sync formats; breaking edits
//!   isolate peers or silently break lazy gossip sync.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use xcr_codec::wire::WireError;
use xcr_consensus::NetworkProfile;
use xcr_crypto::{
    Keypair, PublicKey, SignatureScheme, ct_eq_slice, domain_hash, domain_hash_shake256_256,
    sha3_256, sign_agile_envelope, verify_agile_signature_bytes,
};
use xcr_primitives::{Address, EpochId, Hash32};

use crate::p2p::{
    GOSSIP_SKETCH_KIND_CONTRACT_OPS, GOSSIP_SKETCH_KIND_SHARES, MAX_GOSSIP_SKETCH_IDS, P2pMessage,
};
use crate::peer::{decode_socket_addr, decode_socket_addr_allow_loopback, encode_socket_addr};

// ── Serverless Discovery Constants & Domain Tags ────────────────────────────────────────────────

/// Seconds per UTC day (`86,400`), rotating the global Mainline DHT rendezvous topic every 24 hours.
pub const SECONDS_PER_UTC_DAY: u64 = 86_400;

/// Epoch rotation duration for sharded Mainline DHT rendezvous hashes (`1` UTC day).
pub const DHT_SHARD_EPOCH_SECS: u64 = SECONDS_PER_UTC_DAY;
/// Pre-midnight lookahead window (`30` minutes) during which `utc_day + 1` is also probed so
/// nodes crossing `00:00:00 UTC` with clock skew converge seamlessly (`C-32`).
pub const DHT_MIDNIGHT_LOOKAHEAD_SECS: u64 = 30 * 60;
/// Default Mainnet rendezvous shard count (`64` shards, with mandatory shard `0` bootstrap
/// rendezvous bucket eliminating launch cold-start misses, `C-32`).
pub const DHT_SHARD_COUNT_MAINNET: u16 = 64;
/// Default TestnetBeta rendezvous shard count (`8` shards).
pub const DHT_SHARD_COUNT_TESTNET: u16 = 8;
/// Minimum adaptive Mainnet shard count (`64`, power of 2).
pub const MIN_ADAPTIVE_DHT_SHARDS: u16 = 64;
/// Maximum adaptive power-of-2 shard count (`32,768`) for billion-node swarms.
pub const MAX_DHT_SHARDS: u16 = 32_768;
/// Mandatory bootstrap rendezvous shard index (`0`) included in every announce and lookup plan so
/// small Genesis launch swarms converge with 0% miss rate while scaling across `1..K` (`C-32`).
pub const MANDATORY_BOOTSTRAP_SHARD: u16 = 0;
/// Number of distinct shards queried per cold bootstrap pass (shard `0` + 2 random shards in `1..K`).
pub const BOOTSTRAP_QUERY_SHARDS: usize = 3;
/// Target healthy public announcers per DHT shard for the `O(1/N)` self-regulating lottery.
pub const DEFAULT_TARGET_SHARD_ANNOUNCERS: usize = 128;
/// Minimum clamped target shard announcers for the `O(1/N)` lottery.
pub const MIN_TARGET_SHARD_ANNOUNCERS: usize = 64;
/// Maximum clamped target shard announcers for the `O(1/N)` lottery (`<= 256`).
pub const MAX_TARGET_SHARD_ANNOUNCERS: usize = 256;

/// Administratively scoped IPv4 multicast address (`239.255.88.67`, `'X' = 88, 'C' = 67`) for LAN rendezvous.
pub const LAN_RENDEZVOUS_MULTICAST_IPV4: Ipv4Addr = Ipv4Addr::new(239, 255, 88, 67);
/// Default UDP port for local LAN multicast peer discovery (`9509`).
pub const LAN_RENDEZVOUS_PORT: u16 = 9_509;
/// 4-byte wire magic for local LAN rendezvous frames (`"XCL1"`).
pub const LAN_RENDEZVOUS_MAGIC: [u8; 4] = *b"XCL1";
/// Fixed 102-byte length of a [`LanRendezvousFrame`].
pub const LAN_FRAME_LEN: usize = 102;
/// Wire magic for authenticated `XCL2` LAN rendezvous beacons signed by the sender's agile PQ
/// validator keypair (`[S3-09]`, `[CRIT-2]`).
pub const SIGNED_LAN_BEACON_MAGIC: [u8; 4] = *b"XCL2";
/// Signing domain for `XCL2` authenticated LAN rendezvous beacons.
pub const SIGNED_LAN_BEACON_DOMAIN: &str = "XCR.SERVERLESS.LAN_BEACON_SIGNED.V2";
/// Maximum allowed timestamp skew (`120` seconds) for `XCL2` signed LAN beacons.
pub const SIGNED_LAN_BEACON_MAX_SKEW_SECS: u64 = 120;
/// Maximum wire length of one `XCL2` signed LAN beacon (`40 KiB`, accommodating `SLH-DSA-256s`).
pub const MAX_SIGNED_LAN_BEACON_BYTES: usize = 40 * 1024;

/// 4-byte wire magic for coordinated UDP hole-punch plans (`"XCHP"`).
pub const HOLE_PUNCH_PLAN_MAGIC: [u8; 4] = *b"XCHP";
/// 4-byte wire magic for 53-byte UDP hole-punch probe payloads (`"XCPP"`).
pub const HOLE_PUNCH_PROBE_MAGIC: [u8; 4] = *b"XCPP";
/// Fixed wire length of a hole-punch probe payload.
pub const HOLE_PUNCH_PROBE_LEN: usize = 53;

/// Maximum accepted KRPC packet size (`8 KiB`).
pub const MAX_KRPC_PACKET_BYTES: usize = 8_192;
/// Maximum bencode nesting depth accepted from untrusted UDP packets.
pub const MAX_BENCODE_DEPTH: usize = 16;
/// Maximum bencode items accepted in one KRPC packet.
pub const MAX_BENCODE_ITEMS: usize = 512;

/// Default persistent filename for cached responsive BitTorrent DHT routers (`[S3-01]`).
pub const DHT_ROUTERS_FILE: &str = "dht_routers.bin";
/// Maximum responsive DHT router contacts persisted in [`DHT_ROUTERS_FILE`].
pub const MAX_PERSISTED_DHT_ROUTERS: usize = 256;
/// Hard byte cap when reading [`DHT_ROUTERS_FILE`] from disk (`256 * 19 + 15 = 4,879 B`).
pub const MAX_DHT_ROUTERS_FILE_BYTES: usize = 16 * 1024;
/// 4-byte wire magic for persistent Mainline DHT router cache files (`"XDR1"`).
pub const DHT_ROUTERS_MAGIC: [u8; 4] = *b"XDR1";
/// Current wire version for `XDR1` Mainline DHT router cache files (`1`).
pub const DHT_ROUTERS_VERSION: u8 = 1;
/// Domain tag for the 8-byte integrity digest authenticating `XDR1` router cache files.
pub const DHT_ROUTERS_CHECKSUM_DOMAIN: &str = "XCR.MAINLINE_DHT.ROUTER_CACHE.V1";

/// Domain tag for daily rotating BEP-5 `info_hash` derivation.
pub const DHT_RENDEZVOUS_DOMAIN: &str = "XCR.SERVERLESS.DHT_RENDEZVOUS.V1";
/// Domain tag for epoch-salted sharded dual-stack Mainline DHT rendezvous hashes (`C-32`, `BI-H03`).
pub const DHT_SHARD_DOMAIN: &str = "XCR.MAINLINE_DHT.SHARD.V1";
/// Domain prefix for static `NetworkProfile` Mainline DHT `sha3_256` rendezvous derivation.
pub const MAINLINE_DHT_RENDEZVOUS_PREFIX: &str = "XCR.MAINLINE_DHT.RENDEZVOUS.V1:";
/// Domain tag for the 16-byte chain tag inside `XCL1` LAN rendezvous beacons.
pub const LAN_BEACON_TAG_DOMAIN: &str = "XCR.SERVERLESS.LAN_BEACON_TAG.V1";
/// Domain tag for the 8-byte integrity digest inside `XCL1` LAN rendezvous beacons.
pub const LAN_BEACON_MAC_DOMAIN: &str = "XCR.SERVERLESS.LAN_BEACON_MAC.V1";
/// Domain tag for the 8-byte probe tag inside `XCPP` hole-punch probes.
pub const HOLE_PUNCH_PROBE_DOMAIN: &str = "XCR.SERVERLESS.HOLE_PUNCH_PROBE.V1";
/// Domain tag for deriving per-pair hole-punch session nonces.
pub const HOLE_PUNCH_NONCE_DOMAIN: &str = "XCR.SERVERLESS.HOLE_PUNCH_NONCE.V1";
/// Domain tag for deriving symmetric per-link SipHash-2-4 gossip sketch keys.
pub const SKETCH_LINK_KEY_DOMAIN: &str = "XCR.P2P.SKETCH_LINK_KEY.V1";
/// Domain tag for deriving per-node gossip sketch rotation seeds.
pub const SKETCH_ROTATION_DOMAIN: &str = "XCR.P2P.SKETCH_ROTATION.V1";

// ── Mainline DHT Rendezvous Info-Hash Derivations ───────────────────────────────────────────────

/// Deterministically derives the 20-byte BEP-5 `info_hash` for `(chain_id, run, utc_day)`.
#[must_use]
pub fn rendezvous_info_hash(chain_id: &str, run: u32, utc_day: u64) -> [u8; 20] {
    let digest = domain_hash(
        DHT_RENDEZVOUS_DOMAIN,
        &[
            chain_id.as_bytes(),
            &run.to_le_bytes(),
            &utc_day.to_le_bytes(),
        ],
    );
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest.0[..20]);
    out
}

/// Returns `[current_utc_day_hash, previous_utc_day_hash]` so peers across UTC midnight boundaries
/// or minor clock skews still find each other on the Mainline DHT.
#[must_use]
pub fn active_rendezvous_info_hashes(
    chain_id: &str,
    run: u32,
    unix_timestamp_secs: u64,
) -> [[u8; 20]; 2] {
    let utc_day = unix_timestamp_secs / SECONDS_PER_UTC_DAY;
    [
        rendezvous_info_hash(chain_id, run, utc_day),
        rendezvous_info_hash(chain_id, run, utc_day.saturating_sub(1)),
    ]
}

/// Derives the deterministic 20-byte static BEP-5 `info_hash` for `network` using SHA3-256.
/// Returns `None` for `NetworkProfile::LocalDevnet`.
#[must_use]
pub fn network_dht_infohash(network: NetworkProfile) -> Option<[u8; 20]> {
    if matches!(network, NetworkProfile::LocalDevnet) {
        return None;
    }
    let mut preimage = Vec::with_capacity(64);
    preimage.extend_from_slice(MAINLINE_DHT_RENDEZVOUS_PREFIX.as_bytes());
    preimage.extend_from_slice(network.chain_id().as_bytes());
    let digest = sha3_256(&preimage);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..20]);
    Some(out)
}

/// Kademlia 160-bit XOR distance between two BEP-5 node/info hashes.
#[must_use]
pub fn xor_distance(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    let mut d = [0u8; 20];
    for i in 0..20 {
        d[i] = a[i] ^ b[i];
    }
    d
}

// ── Unified Sharded Dual-Stack Mainline DHT Rendezvous (`C-32`, `BI-H03`) ───────────────────────

/// Returns the default deterministic rendezvous shard count `K` for `network` (`0` on `LocalDevnet`).
#[inline]
#[must_use]
pub const fn dht_shard_count(network: NetworkProfile) -> u16 {
    match network {
        NetworkProfile::Mainnet => DHT_SHARD_COUNT_MAINNET,
        NetworkProfile::TestnetBeta => DHT_SHARD_COUNT_TESTNET,
        NetworkProfile::LocalDevnet => 0,
    }
}

/// Computes an adaptive power-of-2 shard count scaled to `estimated_network_nodes` so each shard
/// targets `<= 256` healthy announcers from Genesis launch through `1,000,000,000` nodes.
///
/// When `estimated_network_nodes == 0`, returns [`dht_shard_count`]`(network)`.
#[must_use]
pub fn adaptive_dht_shard_count(network: NetworkProfile, estimated_network_nodes: u64) -> u16 {
    match network {
        NetworkProfile::LocalDevnet => 0,
        NetworkProfile::TestnetBeta => {
            if estimated_network_nodes == 0 {
                return DHT_SHARD_COUNT_TESTNET;
            }
            let raw = estimated_network_nodes
                .div_ceil(MAX_TARGET_SHARD_ANNOUNCERS as u64)
                .max(u64::from(DHT_SHARD_COUNT_TESTNET));
            let pow2 = raw.checked_next_power_of_two().unwrap_or(1_024).min(1_024);
            pow2 as u16
        }
        NetworkProfile::Mainnet => {
            if estimated_network_nodes == 0 {
                return DHT_SHARD_COUNT_MAINNET;
            }
            let raw = estimated_network_nodes
                .div_ceil(MAX_TARGET_SHARD_ANNOUNCERS as u64)
                .max(u64::from(MIN_ADAPTIVE_DHT_SHARDS));
            let pow2 = raw
                .checked_next_power_of_two()
                .unwrap_or(u64::from(MAX_DHT_SHARDS))
                .min(u64::from(MAX_DHT_SHARDS));
            pow2 as u16
        }
    }
}

/// Self-regulating `O(1/N)` Mainline DHT announce lottery:
/// - Returns `true` unconditionally when `observed_shard_peers < target_announcers`.
/// - When `observed_shard_peers >= target_announcers`, returns `true` with exact integer
///   probability `target_announcers / observed_shard_peers` using uniform 64-bit `random_u64`.
/// - Returns `false` when `target_announcers == 0`.
#[must_use]
pub fn should_announce_to_dht(
    observed_shard_peers: usize,
    target_announcers: usize,
    random_u64: u64,
) -> bool {
    if target_announcers == 0 {
        return false;
    }
    if observed_shard_peers < target_announcers {
        return true;
    }
    let lhs = u128::from(random_u64).saturating_mul(observed_shard_peers as u128);
    let rhs = (target_announcers as u128).saturating_mul(1u128 << 64);
    lhs < rhs
}

/// Returns the active UTC day numbers to query at `unix_timestamp_secs` (`C-32`):
/// - Always includes BOTH `utc_day` AND `utc_day.saturating_sub(1)` (eliminating the
///   `2027-01-01T00:00:00Z` UTC midnight cold-start partition; deduplicated at day `0`).
/// - During the last [`DHT_MIDNIGHT_LOOKAHEAD_SECS`] (30 min) before UTC midnight, ALSO includes
///   `utc_day.saturating_add(1)` so nodes crossing midnight with clock skew converge seamlessly.
#[must_use]
pub fn active_dht_utc_days(unix_timestamp_secs: u64) -> Vec<u64> {
    let utc_day = unix_timestamp_secs / DHT_SHARD_EPOCH_SECS;
    let secs_in_day = unix_timestamp_secs % DHT_SHARD_EPOCH_SECS;
    let mut days = Vec::with_capacity(3);
    days.push(utc_day);
    let prev = utc_day.saturating_sub(1);
    if !days.contains(&prev) {
        days.push(prev);
    }
    if secs_in_day >= DHT_SHARD_EPOCH_SECS - DHT_MIDNIGHT_LOOKAHEAD_SECS {
        let next = utc_day.saturating_add(1);
        if !days.contains(&next) {
            days.push(next);
        }
    }
    days
}

/// Derives the deterministic 20-byte epoch-salted BEP-5/BEP-32 `info_hash` for
/// `(network, utc_day, shard)` reduced modulo `shard_count`.
///
/// Returns `None` on `NetworkProfile::LocalDevnet` or when `shard_count == 0`.
#[must_use]
pub fn network_dht_shard_infohash_for_count(
    network: NetworkProfile,
    utc_day: u64,
    shard: u16,
    shard_count: u16,
) -> Option<[u8; 20]> {
    if matches!(network, NetworkProfile::LocalDevnet) || shard_count == 0 {
        return None;
    }
    let bucket = shard % shard_count;
    let digest = domain_hash(
        DHT_SHARD_DOMAIN,
        &[
            network.chain_id().as_bytes(),
            &utc_day.to_le_bytes(),
            &bucket.to_le_bytes(),
        ],
    );
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest.0[..20]);
    Some(out)
}

/// Derives the deterministic 20-byte epoch-salted BEP-5/BEP-32 `info_hash` for
/// `(network, utc_day, shard)` modulo [`dht_shard_count`]`(network)`.
///
/// Returns `None` on `NetworkProfile::LocalDevnet`.
#[must_use]
pub fn network_dht_shard_infohash(
    network: NetworkProfile,
    utc_day: u64,
    shard: u16,
) -> Option<[u8; 20]> {
    network_dht_shard_infohash_for_count(network, utc_day, shard, dht_shard_count(network))
}

/// Deterministic shard plan for one Mainline DHT bootstrap / refresh pass (`C-32`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhtBootstrapShardPlan {
    /// Shards to query across the active UTC day window (`utc_day`, `utc_day.saturating_sub(1)`,
    /// and pre-midnight lookahead `utc_day + 1`). ALWAYS includes mandatory shard `0` plus
    /// uniform-random shards in `1..K`.
    pub query_shards: Vec<(u16, [u8; 20])>,
    /// Shards to announce this node's listening port to when `announce == true`: ALWAYS includes
    /// mandatory shard `0` (on `utc_day`, plus `utc_day - 1` when within 30 min after midnight? No,
    /// `utc_day` shard `0` + secondary random shard in `1..K` so all queries across `utc_day` and
    /// `utc_day - 1` overlap deterministically).
    pub announce_shards: Vec<(u16, [u8; 20])>,
    /// Primary announce shard (`announce_shards.first().copied()`, mandatory shard `0` when
    /// `announce == true`).
    pub announce_shard: Option<(u16, [u8; 20])>,
}

/// Selects bootstrap query and announce shards across an adaptive shard count for
/// `estimated_network_nodes` (`0` uses [`dht_shard_count`]`(network)`):
/// 1. Always includes BOTH `utc_day` and `utc_day.saturating_sub(1)` (plus `utc_day + 1` in the
///    30-minute pre-midnight lookahead window) to eliminate UTC midnight launch partitions (`C-32`).
/// 2. Always includes [`MANDATORY_BOOTSTRAP_SHARD`] (`0`) in BOTH `query_shards` AND
///    `announce_shards`, plus uniform-random shards in `1..K` for horizontal load spread.
#[must_use]
pub fn select_adaptive_bootstrap_shard_plan(
    network: NetworkProfile,
    unix_timestamp_secs: u64,
    announce: bool,
    estimated_network_nodes: u64,
    entropy: &[u8; 32],
) -> DhtBootstrapShardPlan {
    let k = adaptive_dht_shard_count(network, estimated_network_nodes);
    if k == 0 {
        return DhtBootstrapShardPlan {
            query_shards: Vec::new(),
            announce_shards: Vec::new(),
            announce_shard: None,
        };
    }
    let days = active_dht_utc_days(unix_timestamp_secs);
    let current_day = days[0];
    let target_count = BOOTSTRAP_QUERY_SHARDS.min(usize::from(k));

    let mut chosen: Vec<u16> = Vec::with_capacity(target_count);
    // C-32: Always include mandatory shard `0` bootstrap rendezvous bucket.
    chosen.push(MANDATORY_BOOTSTRAP_SHARD);

    let secondary_announce_bucket = if k > 1 {
        let span = k - 1;
        Some(1 + (u16::from_le_bytes([entropy[0], entropy[1]]) % span))
    } else {
        None
    };
    if announce
        && let Some(sec) = secondary_announce_bucket
        && !chosen.contains(&sec)
    {
        chosen.push(sec);
    }

    let mut offset = 2usize;
    while chosen.len() < target_count && offset + 1 < entropy.len() {
        let raw = u16::from_le_bytes([entropy[offset], entropy[offset + 1]]);
        offset += 2;
        let candidate = raw % k;
        if !chosen.contains(&candidate) {
            chosen.push(candidate);
        }
    }
    let mut step = 1u16;
    while chosen.len() < target_count && step < k {
        let candidate = step % k;
        step += 1;
        if !chosen.contains(&candidate) {
            chosen.push(candidate);
        }
    }

    let mut query_shards = Vec::with_capacity(chosen.len() * days.len());
    for &day in &days {
        for &bucket in &chosen {
            if let Some(ih) = network_dht_shard_infohash_for_count(network, day, bucket, k) {
                query_shards.push((bucket, ih));
            }
        }
    }

    let mut announce_shards = Vec::new();
    if announce {
        if let Some(ih0) =
            network_dht_shard_infohash_for_count(network, current_day, MANDATORY_BOOTSTRAP_SHARD, k)
        {
            announce_shards.push((MANDATORY_BOOTSTRAP_SHARD, ih0));
        }
        if let Some(sec) = secondary_announce_bucket
            && let Some(ih_sec) = network_dht_shard_infohash_for_count(network, current_day, sec, k)
        {
            announce_shards.push((sec, ih_sec));
        }
    }
    let announce_shard = announce_shards.first().copied();

    DhtBootstrapShardPlan {
        query_shards,
        announce_shards,
        announce_shard,
    }
}

/// Selects bootstrap query and announce shards using [`dht_shard_count`]`(network)` (`64` on Mainnet,
/// `8` on TestnetBeta), enforcing both `utc_day` + `utc_day - 1` overlap and mandatory shard `0`
/// in both announce and lookup plans (`C-32`).
#[must_use]
pub fn select_bootstrap_shard_plan(
    network: NetworkProfile,
    unix_timestamp_secs: u64,
    announce: bool,
    entropy: &[u8; 32],
) -> DhtBootstrapShardPlan {
    select_adaptive_bootstrap_shard_plan(network, unix_timestamp_secs, announce, 0, entropy)
}

// ── Logarithmic Dyadic Mainline DHT Rendezvous Hierarchy (`S4-01`) ──────────────────────────────

/// Number of logarithmic dyadic rendezvous tiers (`L in 0..=15`, `2^0 = 1` up to `2^15 = 32,768`
/// shards per tier) preventing Shard-0 DDoS across `1M..1B` nodes while keeping Genesis discovery
/// 100% deterministic (`S4-01`).
pub const DHT_DYADIC_TIERS: u8 = 16;

/// Target healthy public announcers per shard at every dyadic tier (`128`, `S4-01`).
pub const DHT_TARGET_ANNOUNCERS_PER_SHARD: u64 = 128;

/// Returns the number of shards `2^tier` at dyadic tier `tier` (clamped to `0..=15`, yielding
/// `1..=32,768`, `S4-01`).
#[inline]
#[must_use]
pub const fn dyadic_tier_shard_count(tier: u8) -> u32 {
    let clamped = if tier >= DHT_DYADIC_TIERS {
        DHT_DYADIC_TIERS - 1
    } else {
        tier
    };
    1u32 << clamped
}

/// Deterministically maps `(node_id, utc_day, tier)` to a shard index in
/// `0..dyadic_tier_shard_count(tier)` (`S4-01`).
#[must_use]
pub fn dyadic_shard_for_node(node_id: &Hash32, utc_day: u64, tier: u8) -> u32 {
    let clamped = tier.min(DHT_DYADIC_TIERS - 1);
    let count = dyadic_tier_shard_count(clamped);
    if count <= 1 {
        return 0;
    }
    let digest = domain_hash(
        DHT_SHARD_DOMAIN,
        &[
            b"dyadic-shard-v1",
            node_id.as_bytes(),
            &utc_day.to_le_bytes(),
            &[clamped],
        ],
    );
    let raw = u32::from_le_bytes([digest.0[0], digest.0[1], digest.0[2], digest.0[3]]);
    raw & (count - 1)
}

/// Derives the deterministic 20-byte BEP-5/BEP-32 Mainline DHT `info_hash` for dyadic
/// `(network, utc_day, tier, shard)` using registered active domain [`DHT_SHARD_DOMAIN`]
/// with explicit `"dyadic-v1"` sub-tag separation (`S4-01`).
#[must_use]
pub fn dyadic_dht_infohash(
    network: NetworkProfile,
    utc_day: u64,
    tier: u8,
    shard: u32,
) -> [u8; 20] {
    let clamped = tier.min(DHT_DYADIC_TIERS - 1);
    let bucket = shard % dyadic_tier_shard_count(clamped);
    let digest = domain_hash(
        DHT_SHARD_DOMAIN,
        &[
            b"dyadic-v1",
            network.chain_id().as_bytes(),
            &utc_day.to_le_bytes(),
            &[clamped],
            &bucket.to_le_bytes(),
        ],
    );
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest.0[..20]);
    out
}

/// Deterministic VRF/hash announce gate for dyadic tier `tier` (`S4-01`):
/// announces with exact probability `min(1, DHT_TARGET_ANNOUNCERS_PER_SHARD * 2^tier / max(1, N_est))`,
/// guaranteeing `~128` announcers on EVERY shard of EVERY tier — including tier `0` (shard `0`)
/// even in a `1,000,000,000`-node network!
#[must_use]
pub fn should_announce_dyadic_tier(
    node_id: &Hash32,
    utc_day: u64,
    tier: u8,
    estimated_network_nodes: u64,
) -> bool {
    let clamped = tier.min(DHT_DYADIC_TIERS - 1);
    let shards = u128::from(dyadic_tier_shard_count(clamped));
    let n = u128::from(estimated_network_nodes.max(1));
    let target_total = u128::from(DHT_TARGET_ANNOUNCERS_PER_SHARD).saturating_mul(shards);
    if target_total >= n {
        return true;
    }
    let digest = domain_hash(
        DHT_SHARD_DOMAIN,
        &[
            b"dyadic-announce-v1",
            node_id.as_bytes(),
            &utc_day.to_le_bytes(),
            &[clamped],
        ],
    );
    let ticket = u64::from_le_bytes([
        digest.0[0],
        digest.0[1],
        digest.0[2],
        digest.0[3],
        digest.0[4],
        digest.0[5],
        digest.0[6],
        digest.0[7],
    ]);
    u128::from(ticket).saturating_mul(n) < target_total.saturating_mul(1u128 << 64)
}

/// Produces a top-down cold-bootstrap query plan `(info_hash, tier, shard)` descending from
/// `tier = 15` (`32,768` shards) down to `tier = 0` (`1` shard) across `[utc_day, utc_day - 1]`
/// (deduplicated at `utc_day == 0`, `S4-01`).
///
/// Billion-node swarms converge immediately at high tiers without touching tier `0`, while tiny
/// Genesis swarms cleanly descend to tier `0` within `<= 16` steps.
#[must_use]
pub fn dyadic_cold_bootstrap_query_plan(
    network: NetworkProfile,
    node_id: &Hash32,
    utc_day: u64,
) -> Vec<([u8; 20], u8, u32)> {
    let prev_day = utc_day.saturating_sub(1);
    let day_count = if prev_day == utc_day { 1 } else { 2 };
    let mut plan = Vec::with_capacity(usize::from(DHT_DYADIC_TIERS) * day_count);
    for tier in (0..DHT_DYADIC_TIERS).rev() {
        let shard_cur = dyadic_shard_for_node(node_id, utc_day, tier);
        plan.push((
            dyadic_dht_infohash(network, utc_day, tier, shard_cur),
            tier,
            shard_cur,
        ));
        if prev_day != utc_day {
            let shard_prev = dyadic_shard_for_node(node_id, prev_day, tier);
            plan.push((
                dyadic_dht_infohash(network, prev_day, tier, shard_prev),
                tier,
                shard_prev,
            ));
        }
    }
    plan
}

// ── IP Classification Helpers ───────────────────────────────────────────────────────────────────

/// Returns `true` iff `ip` is globally routable public unicast (excluding loopback, RFC 1918,
/// link-local, CGNAT, documentation, benchmarking, Teredo/6to4/NAT64, multicast, and reserved).
#[must_use]
pub fn is_public_ip(ip: &IpAddr) -> bool {
    let mut ip = *ip;
    if let IpAddr::V6(v6) = ip
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        ip = IpAddr::V4(v4);
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_zero_net = o[0] == 0;
            let is_reserved_class_e = o[0] >= 240;
            let is_ietf_protocol = o[0] == 192 && o[1] == 0 && o[2] == 0;
            let is_6to4_relay = o[0] == 192 && o[1] == 88 && o[2] == 99;
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            let is_benchmarking = o[0] == 198 && (o[1] & 0xfe) == 18;
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || is_zero_net
                || is_reserved_class_e
                || is_ietf_protocol
                || is_6to4_relay
                || is_cgnat
                || is_benchmarking)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let first = segs[0];
            // Restrict public IPv6 strictly to IANA Global Unicast `2000::/3` minus special-purpose
            // reservations (documentation, Teredo, 6to4, benchmarking, ORCHID).
            let is_global_unicast = (first & 0xe000) == 0x2000;
            let is_documentation = first == 0x2001 && segs[1] == 0x0db8;
            let is_teredo = first == 0x2001 && segs[1] == 0x0000;
            let is_benchmarking = first == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000;
            let is_orchid = first == 0x2001 && (segs[1] & 0xfff0) == 0x0010;
            let is_orchid_v2 = first == 0x2001 && (segs[1] & 0xfff0) == 0x0020;
            let is_6to4 = first == 0x2002;
            is_global_unicast
                && !(is_documentation
                    || is_teredo
                    || is_benchmarking
                    || is_orchid
                    || is_orchid_v2
                    || is_6to4)
        }
    }
}

/// Returns `true` strictly for loopback, RFC 1918 private, RFC 3927 link-local, RFC 4193 IPv6 ULA,
/// or IPv6 link-local addresses (`NODE-07`).
#[must_use]
pub fn is_lan_or_loopback_ip(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

/// Rejects unspecified (`0.0.0.0/8`, `::`), broadcast, multicast, Class E (`240.0.0.0/4`),
/// 6to4 (`2002::/16`), Teredo (`2001:0000::/32`), NAT64 (`64:ff9b::/96`), and RFC 6666 discard
/// (`100::/64`) addresses from Kademlia/DHT routing (`NODE-15`), while still allowing loopback and
/// private LAN addresses for local multi-node meshes.
#[must_use]
pub fn is_routable_dht_ip(ip: &IpAddr) -> bool {
    let ip = match *ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && o[0] != 0
                && o[0] < 240
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let first = segs[0];
            let is_teredo = first == 0x2001 && segs[1] == 0x0000;
            let is_6to4 = first == 0x2002;
            let is_nat64 = first == 0x0064 && segs[1] == 0xff9b;
            let is_discard = first == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
            !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_teredo
                && !is_6to4
                && !is_nat64
                && !is_discard
        }
    }
}

// ── XDR1 Mainline DHT Router Cache Codec ────────────────────────────────────────────────────────

fn encode_clean_dht_routers_bytes(clean: &[SocketAddr]) -> Vec<u8> {
    let mut body = Vec::with_capacity(7 + clean.len() * 19 + 8);
    body.extend_from_slice(&DHT_ROUTERS_MAGIC);
    body.push(DHT_ROUTERS_VERSION);
    let count = u16::try_from(clean.len()).unwrap_or(u16::MAX);
    body.extend_from_slice(&count.to_le_bytes());
    for addr in clean {
        encode_socket_addr(addr, &mut body);
    }
    let checksum = domain_hash(DHT_ROUTERS_CHECKSUM_DOMAIN, &[&body]).0;
    body.extend_from_slice(&checksum[..8]);
    body
}

/// Canonical `XDR1` router-cache encoder matching `dht_routers.bin`: canonicalizes IPv4-mapped
/// IPv6 addresses, drops zero-port / non-routable / duplicate entries, caps at
/// [`MAX_PERSISTED_DHT_ROUTERS`] (`256`), and appends the 8-byte `XCR.MAINLINE_DHT.ROUTER_CACHE.V1`
/// integrity checksum.
#[must_use]
pub fn encode_dht_routers(routers: &[SocketAddr]) -> Vec<u8> {
    let mut clean: Vec<SocketAddr> =
        Vec::with_capacity(routers.len().min(MAX_PERSISTED_DHT_ROUTERS));
    for &raw in routers {
        if clean.len() >= MAX_PERSISTED_DHT_ROUTERS {
            break;
        }
        let addr = crate::transport_frame::canonical_peer_addr(raw);
        if addr.port() == 0 || !is_routable_dht_ip(&addr.ip()) || clean.contains(&addr) {
            continue;
        }
        clean.push(addr);
    }
    encode_clean_dht_routers_bytes(&clean)
}

/// Fallible `XDR1` router-cache encoder rejecting input slices exceeding
/// [`MAX_PERSISTED_DHT_ROUTERS`] or containing zero-port / non-routable router endpoints.
/// Canonicalizes IPv4-mapped IPv6 addresses and deduplicates entries before encoding.
pub fn try_encode_dht_routers(routers: &[SocketAddr]) -> Result<Vec<u8>, WireError> {
    if routers.len() > MAX_PERSISTED_DHT_ROUTERS {
        return Err(WireError::LengthOverflow {
            len: routers.len(),
            max: MAX_PERSISTED_DHT_ROUTERS,
        });
    }
    let mut clean: Vec<SocketAddr> = Vec::with_capacity(routers.len());
    for &raw in routers {
        let addr = crate::transport_frame::canonical_peer_addr(raw);
        if addr.port() == 0 || !is_routable_dht_ip(&addr.ip()) {
            return Err(WireError::InvalidDiscriminant(0));
        }
        if !clean.contains(&addr) {
            clean.push(addr);
        }
    }
    Ok(encode_clean_dht_routers_bytes(&clean))
}

fn decode_dht_routers_inner(
    bytes: &[u8],
    allow_loopback: bool,
) -> Result<Vec<SocketAddr>, WireError> {
    if bytes.len() < 7 + 8 {
        return Err(WireError::LengthUnderflow {
            len: bytes.len(),
            min: 7 + 8,
        });
    }
    if bytes.len() > MAX_DHT_ROUTERS_FILE_BYTES {
        return Err(WireError::LengthOverflow {
            len: bytes.len(),
            max: MAX_DHT_ROUTERS_FILE_BYTES,
        });
    }
    if bytes[0..4] != DHT_ROUTERS_MAGIC {
        return Err(WireError::InvalidDiscriminant(bytes[0]));
    }
    if bytes[4] != DHT_ROUTERS_VERSION {
        return Err(WireError::InvalidDiscriminant(bytes[4]));
    }
    let payload_end = bytes.len() - 8;
    let body = &bytes[..payload_end];
    let expected = domain_hash(DHT_ROUTERS_CHECKSUM_DOMAIN, &[body]).0;
    if !ct_eq_slice(&bytes[payload_end..], &expected[..8]) {
        return Err(WireError::InvalidDiscriminant(0xff));
    }
    let count = usize::from(u16::from_le_bytes([body[5], body[6]]));
    if count > MAX_PERSISTED_DHT_ROUTERS {
        return Err(WireError::LengthOverflow {
            len: count,
            max: MAX_PERSISTED_DHT_ROUTERS,
        });
    }
    let addr_bytes = payload_end - 7;
    if count > addr_bytes / 7 {
        return Err(WireError::LengthUnderflow {
            len: addr_bytes,
            min: count.saturating_mul(7),
        });
    }
    let mut pos = 7usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let decoded = if allow_loopback {
            decode_socket_addr_allow_loopback(body, &mut pos)
        } else {
            decode_socket_addr(body, &mut pos)
        };
        let Some(raw) = decoded else {
            return Err(WireError::InvalidDiscriminant(1));
        };
        let addr = crate::transport_frame::canonical_peer_addr(raw);
        if addr.port() != 0 && is_routable_dht_ip(&addr.ip()) && !out.contains(&addr) {
            out.push(addr);
        }
    }
    if pos != payload_end {
        return Err(WireError::LengthOverflow {
            len: payload_end,
            max: pos,
        });
    }
    Ok(out)
}

/// Decodes a canonical `XDR1` router-cache blob (`dht_routers.bin`), failing closed on bad magic,
/// version, checksum, oversized length, count overflow, malformed/loopback address, or trailing
/// bytes. Zero panics and bounded allocations.
pub fn decode_dht_routers(bytes: &[u8]) -> Result<Vec<SocketAddr>, WireError> {
    decode_dht_routers_inner(bytes, false)
}

/// Like [`decode_dht_routers`], permitting loopback addresses (`127.0.0.0/8` / `::1`) for
/// deterministic local multi-node tests.
pub fn decode_dht_routers_allow_loopback(bytes: &[u8]) -> Result<Vec<SocketAddr>, WireError> {
    decode_dht_routers_inner(bytes, true)
}

// ── XCL1 LAN Rendezvous Frame ───────────────────────────────────────────────────────────────────

/// Computes the 16-byte chain tag for an `XCL1` LAN rendezvous frame.
#[must_use]
pub fn compute_lan_chain_tag(chain_id: &str, run: u32) -> [u8; 16] {
    let h = domain_hash(
        LAN_BEACON_TAG_DOMAIN,
        &[chain_id.as_bytes(), &run.to_le_bytes()],
    );
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&h.0[..16]);
    tag
}

/// Computes the 8-byte unkeyed integrity digest for an `XCL1` LAN rendezvous frame.
#[must_use]
pub fn compute_lan_mac(chain_id: &str, run: u32, header_and_body: &[u8]) -> [u8; 8] {
    let h = domain_hash(
        LAN_BEACON_MAC_DOMAIN,
        &[chain_id.as_bytes(), &run.to_le_bytes(), header_and_body],
    );
    let mut mac = [0u8; 8];
    mac.copy_from_slice(&h.0[..8]);
    mac
}

/// 102-byte local LAN discovery frame (`XCL1`) bound to `(chain_id, run)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LanRendezvousFrame {
    pub node_address: Address,
    pub static_x25519: [u8; 32],
    pub p2p_port: u16,
    pub nonce: u64,
}

impl LanRendezvousFrame {
    #[must_use]
    pub fn encode(&self, chain_id: &str, run: u32) -> [u8; LAN_FRAME_LEN] {
        let mut buf = [0u8; LAN_FRAME_LEN];
        buf[0..4].copy_from_slice(&LAN_RENDEZVOUS_MAGIC);
        buf[4..20].copy_from_slice(&compute_lan_chain_tag(chain_id, run));
        buf[20..52].copy_from_slice(self.node_address.as_bytes());
        buf[52..84].copy_from_slice(&self.static_x25519);
        buf[84..86].copy_from_slice(&self.p2p_port.to_le_bytes());
        buf[86..94].copy_from_slice(&self.nonce.to_le_bytes());
        let mac = compute_lan_mac(chain_id, run, &buf[..94]);
        buf[94..102].copy_from_slice(&mac);
        buf
    }

    #[must_use]
    pub fn decode(bytes: &[u8], expected_chain_id: &str, expected_run: u32) -> Option<Self> {
        if bytes.len() != LAN_FRAME_LEN || bytes[0..4] != LAN_RENDEZVOUS_MAGIC {
            return None;
        }
        let expected_tag = compute_lan_chain_tag(expected_chain_id, expected_run);
        if !ct_eq_slice(&bytes[4..20], &expected_tag) {
            return None;
        }
        let expected_mac = compute_lan_mac(expected_chain_id, expected_run, &bytes[..94]);
        if !ct_eq_slice(&bytes[94..102], &expected_mac) {
            return None;
        }
        let p2p_port = u16::from_le_bytes(bytes[84..86].try_into().ok()?);
        if p2p_port == 0 {
            return None;
        }
        Some(Self {
            node_address: Address::from_bytes(bytes[20..52].try_into().ok()?),
            static_x25519: bytes[52..84].try_into().ok()?,
            p2p_port,
            nonce: u64::from_le_bytes(bytes[86..94].try_into().ok()?),
        })
    }
}

// ── XCL2 Signed LAN Rendezvous Frame ────────────────────────────────────────────────────────────

/// Cryptographically authenticated LAN discovery beacon (`XCL2`) proving ownership of
/// `node_address` via an agile PQ signature over `(chain_id, run, node_address, static_x25519,
/// p2p_port, timestamp_unix, nonce)` (`[S3-09]`, `[CRIT-2]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedLanRendezvousFrame {
    pub node_address: Address,
    pub static_x25519: [u8; 32],
    pub p2p_port: u16,
    pub timestamp_unix: u64,
    pub nonce: u64,
    pub public_key: PublicKey,
    pub signature: Vec<u8>,
}

impl SignedLanRendezvousFrame {
    /// Fixed 137-byte header length preceding the agile PQ signature bytes.
    pub const FIXED_HEADER_LEN: usize = 4 + 16 + 32 + 32 + 2 + 8 + 8 + 1 + 32 + 2;

    /// Computes the canonical SHAKE256-256 signing digest covering every beacon field and
    /// `(chain_id, run)`.
    #[must_use]
    pub fn signing_digest(&self, chain_id: &str, run: u32) -> Hash32 {
        domain_hash_shake256_256(
            SIGNED_LAN_BEACON_DOMAIN,
            &[
                chain_id.as_bytes(),
                &run.to_le_bytes(),
                self.node_address.as_bytes(),
                &self.static_x25519,
                &self.p2p_port.to_le_bytes(),
                &self.timestamp_unix.to_le_bytes(),
                &self.nonce.to_le_bytes(),
                &[self.public_key.scheme as u8],
                self.public_key.merkle_root.as_bytes(),
            ],
        )
    }

    /// Creates and signs an `XCL2` LAN beacon using `kp`.
    #[must_use]
    pub fn sign(
        kp: &mut Keypair,
        chain_id: &str,
        run: u32,
        static_x25519: [u8; 32],
        p2p_port: u16,
        timestamp_unix: u64,
        nonce: u64,
    ) -> Option<Self> {
        if p2p_port == 0 {
            return None;
        }
        let mut frame = Self {
            node_address: kp.address(),
            static_x25519,
            p2p_port,
            timestamp_unix,
            nonce,
            public_key: kp.public_key(),
            signature: Vec::new(),
        };
        let digest = frame.signing_digest(chain_id, run);
        frame.signature = sign_agile_envelope(kp, digest.as_bytes()).ok()?;
        Some(frame)
    }

    /// Fallible, non-panicking `XCL2` wire encoder checking port, signature bounds, and
    /// [`MAX_SIGNED_LAN_BEACON_BYTES`].
    pub fn try_encode(&self, chain_id: &str, run: u32) -> Result<Vec<u8>, WireError> {
        if self.p2p_port == 0 {
            return Err(WireError::InvalidDiscriminant(0));
        }
        if self.signature.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        let max_sig = MAX_SIGNED_LAN_BEACON_BYTES
            .saturating_sub(Self::FIXED_HEADER_LEN)
            .min(usize::from(u16::MAX));
        if self.signature.len() > max_sig {
            return Err(WireError::LengthOverflow {
                len: self.signature.len(),
                max: max_sig,
            });
        }
        let sig_len =
            u16::try_from(self.signature.len()).map_err(|_| WireError::LengthOverflow {
                len: self.signature.len(),
                max: usize::from(u16::MAX),
            })?;
        let mut out = Vec::with_capacity(Self::FIXED_HEADER_LEN + self.signature.len());
        out.extend_from_slice(&SIGNED_LAN_BEACON_MAGIC);
        out.extend_from_slice(&compute_lan_chain_tag(chain_id, run));
        out.extend_from_slice(self.node_address.as_bytes());
        out.extend_from_slice(&self.static_x25519);
        out.extend_from_slice(&self.p2p_port.to_le_bytes());
        out.extend_from_slice(&self.timestamp_unix.to_le_bytes());
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.push(self.public_key.scheme as u8);
        out.extend_from_slice(self.public_key.merkle_root.as_bytes());
        out.extend_from_slice(&sig_len.to_le_bytes());
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Encodes this `XCL2` beacon into wire bytes bound to `(chain_id, run)`.
    #[must_use]
    pub fn encode(&self, chain_id: &str, run: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::FIXED_HEADER_LEN + self.signature.len());
        out.extend_from_slice(&SIGNED_LAN_BEACON_MAGIC);
        out.extend_from_slice(&compute_lan_chain_tag(chain_id, run));
        out.extend_from_slice(self.node_address.as_bytes());
        out.extend_from_slice(&self.static_x25519);
        out.extend_from_slice(&self.p2p_port.to_le_bytes());
        out.extend_from_slice(&self.timestamp_unix.to_le_bytes());
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.push(self.public_key.scheme as u8);
        out.extend_from_slice(self.public_key.merkle_root.as_bytes());
        let len = u16::try_from(self.signature.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.signature[..usize::from(len)]);
        out
    }

    /// Decodes and cryptographically verifies an `XCL2` LAN beacon for `(chain_id, run)` within
    /// `±SIGNED_LAN_BEACON_MAX_SKEW_SECS` of `now_unix`.
    #[must_use]
    pub fn decode_and_verify(
        bytes: &[u8],
        expected_chain_id: &str,
        expected_run: u32,
        now_unix: u64,
    ) -> Option<Self> {
        if bytes.len() < Self::FIXED_HEADER_LEN
            || bytes.len() > MAX_SIGNED_LAN_BEACON_BYTES
            || bytes[0..4] != SIGNED_LAN_BEACON_MAGIC
        {
            return None;
        }
        let expected_tag = compute_lan_chain_tag(expected_chain_id, expected_run);
        if !ct_eq_slice(&bytes[4..20], &expected_tag) {
            return None;
        }
        let node_address = Address::from_bytes(bytes[20..52].try_into().ok()?);
        let static_x25519: [u8; 32] = bytes[52..84].try_into().ok()?;
        if !xcr_crypto::is_canonical_high_order_x25519_point(&static_x25519) {
            return None;
        }
        let p2p_port = u16::from_le_bytes(bytes[84..86].try_into().ok()?);
        if p2p_port == 0 {
            return None;
        }
        let timestamp_unix = u64::from_le_bytes(bytes[86..94].try_into().ok()?);
        if timestamp_unix.abs_diff(now_unix) > SIGNED_LAN_BEACON_MAX_SKEW_SECS {
            return None;
        }
        let nonce = u64::from_le_bytes(bytes[94..102].try_into().ok()?);
        let scheme = SignatureScheme::from_u8(bytes[102])?;
        let merkle_root = Hash32(bytes[103..135].try_into().ok()?);
        let public_key = PublicKey {
            scheme,
            merkle_root,
        };
        if public_key.to_address() != node_address {
            return None;
        }
        let sig_len = usize::from(u16::from_le_bytes([bytes[135], bytes[136]]));
        if sig_len == 0 || Self::FIXED_HEADER_LEN.checked_add(sig_len)? != bytes.len() {
            return None;
        }
        let frame = Self {
            node_address,
            static_x25519,
            p2p_port,
            timestamp_unix,
            nonce,
            public_key,
            signature: bytes[Self::FIXED_HEADER_LEN..].to_vec(),
        };
        let digest = frame.signing_digest(expected_chain_id, expected_run);
        verify_agile_signature_bytes(
            &frame.public_key,
            digest.as_bytes(),
            &frame.signature,
            None,
            None,
        )
        .ok()?;
        Some(frame)
    }
}

// ── XCHP / XCPP UDP Hole-Punching Wire Codec ────────────────────────────────────────────────────

/// Derives a deterministic 64-bit hole-punch session nonce from `(relay_salt, counter, peer_a, peer_b)`.
#[must_use]
pub fn derive_hole_punch_nonce(
    relay_salt: &[u8; 32],
    counter: u64,
    peer_a: &Address,
    peer_b: &Address,
) -> u64 {
    let nonce_hash = domain_hash(
        HOLE_PUNCH_NONCE_DOMAIN,
        &[
            relay_salt,
            &counter.to_le_bytes(),
            peer_a.as_bytes(),
            peer_b.as_bytes(),
        ],
    );
    let (words, _) = nonce_hash.0.as_chunks::<8>();
    u64::from_le_bytes(words[0])
}

/// Coordinated 2-packet UDP hole-punch instruction (`XCHP`) and 53-byte probe (`XCPP`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HolePunchPlan {
    pub session_nonce: u64,
    pub target_peer: Address,
    pub target_static_x25519: [u8; 32],
    pub target_external_addr: SocketAddr,
    pub probe_packets: u8,
    pub retry_spacing_ms: u16,
}

impl HolePunchPlan {
    pub const DEFAULT_PROBE_PACKETS: u8 = 2;
    pub const MAX_PROBE_PACKETS: u8 = 8;
    pub const DEFAULT_RETRY_SPACING_MS: u16 = 25;

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(98);
        out.extend_from_slice(&HOLE_PUNCH_PLAN_MAGIC);
        out.extend_from_slice(&self.session_nonce.to_le_bytes());
        out.extend_from_slice(self.target_peer.as_bytes());
        out.extend_from_slice(&self.target_static_x25519);
        encode_socket_addr(&self.target_external_addr, &mut out);
        out.push(self.probe_packets);
        out.extend_from_slice(&self.retry_spacing_ms.to_le_bytes());
        out
    }

    fn decode_inner(bytes: &[u8], allow_loopback: bool) -> Option<Self> {
        if bytes.len() < 86 || bytes[0..4] != HOLE_PUNCH_PLAN_MAGIC {
            return None;
        }
        let session_nonce = u64::from_le_bytes(bytes[4..12].try_into().ok()?);
        let target_peer = Address::from_bytes(bytes[12..44].try_into().ok()?);
        let target_static_x25519: [u8; 32] = bytes[44..76].try_into().ok()?;
        let mut pos = 76usize;
        let target_external_addr = if allow_loopback {
            decode_socket_addr_allow_loopback(bytes, &mut pos)?
        } else {
            decode_socket_addr(bytes, &mut pos)?
        };
        let target_ok = target_external_addr.port() != 0
            && (is_public_ip(&target_external_addr.ip())
                || (allow_loopback && target_external_addr.ip().is_loopback()));
        let end = pos.checked_add(3)?;
        if !target_ok || end != bytes.len() {
            return None;
        }
        let probe_packets = *bytes.get(pos)?;
        if probe_packets == 0 || probe_packets > Self::MAX_PROBE_PACKETS {
            return None;
        }
        let spacing_start = pos.checked_add(1)?;
        let retry_spacing_ms = u16::from_le_bytes(bytes.get(spacing_start..end)?.try_into().ok()?);
        Some(Self {
            session_nonce,
            target_peer,
            target_static_x25519,
            target_external_addr,
            probe_packets,
            retry_spacing_ms,
        })
    }

    /// Decodes an `XCHP` hole-punch plan, requiring a globally routable public IP target.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        Self::decode_inner(bytes, false)
    }

    /// Like [`Self::decode`], permitting loopback targets for deterministic local tests.
    #[must_use]
    pub fn decode_allow_loopback(bytes: &[u8]) -> Option<Self> {
        Self::decode_inner(bytes, true)
    }

    /// Builds a 53-byte `XCPP` hole-punch probe payload (`seq in 0..probe_packets`).
    #[must_use]
    pub fn encode_probe_payload(
        &self,
        sender_address: &Address,
        seq: u8,
    ) -> [u8; HOLE_PUNCH_PROBE_LEN] {
        let mut buf = [0u8; HOLE_PUNCH_PROBE_LEN];
        buf[0..4].copy_from_slice(&HOLE_PUNCH_PROBE_MAGIC);
        buf[4..12].copy_from_slice(&self.session_nonce.to_le_bytes());
        buf[12..44].copy_from_slice(sender_address.as_bytes());
        buf[44] = seq;
        let tag = domain_hash(
            HOLE_PUNCH_PROBE_DOMAIN,
            &[&buf[..45], self.target_peer.as_bytes()],
        );
        buf[45..53].copy_from_slice(&tag.0[..8]);
        buf
    }

    /// The return-routability cookie echoed by a hole-punch probe (always `None` for `XCPP`).
    #[must_use]
    pub fn return_routability_cookie(payload: &[u8]) -> Option<[u8; 8]> {
        let _ = payload;
        None
    }

    /// Verifies an incoming 53-byte `XCPP` probe intended for `local_address`, failing closed when
    /// `expected_session_nonce` is `None`.
    #[must_use]
    pub fn verify_probe_payload(
        payload: &[u8],
        local_address: &Address,
        expected_session_nonce: Option<u64>,
    ) -> Option<(Address, u64, u8)> {
        let exp = expected_session_nonce?;
        if payload.len() != HOLE_PUNCH_PROBE_LEN || payload[0..4] != HOLE_PUNCH_PROBE_MAGIC {
            return None;
        }
        let nonce = u64::from_le_bytes(payload[4..12].try_into().ok()?);
        if nonce != exp {
            return None;
        }
        let sender = Address::from_bytes(payload[12..44].try_into().ok()?);
        let seq = payload[44];
        let expected_tag = domain_hash(
            HOLE_PUNCH_PROBE_DOMAIN,
            &[&payload[..45], local_address.as_bytes()],
        );
        if !ct_eq_slice(&payload[45..53], &expected_tag.0[..8]) {
            return None;
        }
        Some((sender, nonce, seq))
    }
}

// ── BEP-5 / BEP-32 KRPC Wire Codec ──────────────────────────────────────────────────────────────

/// Compact 26-byte BEP-5 IPv4 DHT routing contact (`[node_id: 20B][ipv4: 4B][port_be: 2B]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MainlineDhtNode {
    pub node_id: [u8; 20],
    pub addr: SocketAddrV4,
}

/// Compact 38-byte BEP-32 IPv6 DHT routing contact (`[node_id: 20B][ipv6: 16B][port_be: 2B]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MainlineDhtNode6 {
    pub node_id: [u8; 20],
    pub addr: SocketAddrV6,
}

/// Extracted peer endpoints, closer Kademlia DHT contacts, and announce write token from a KRPC packet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KrpcDecodedResponse {
    pub tx_id: Vec<u8>,
    pub query_method: Option<String>,
    pub responder_id: Option<[u8; 20]>,
    pub target_or_info_hash: Option<[u8; 20]>,
    pub peers: Vec<SocketAddr>,
    pub nodes: Vec<MainlineDhtNode>,
    pub nodes6: Vec<MainlineDhtNode6>,
    pub token: Option<Vec<u8>>,
    pub announced_port: Option<u16>,
    pub implied_port: bool,
}

fn format_u64_ascii(mut val: u64, buf: &mut [u8; 20]) -> &[u8] {
    if val == 0 {
        buf[19] = b'0';
        return &buf[19..20];
    }
    let mut pos = 20usize;
    while val > 0 {
        pos -= 1;
        buf[pos] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    &buf[pos..20]
}

#[inline]
fn push_bencode_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut num_buf = [0u8; 20];
    let s = format_u64_ascii(bytes.len() as u64, &mut num_buf);
    out.extend_from_slice(s);
    out.push(b':');
    out.extend_from_slice(bytes);
}

#[inline]
fn push_bencode_u64(out: &mut Vec<u8>, val: u64) {
    let mut num_buf = [0u8; 20];
    out.push(b'i');
    out.extend_from_slice(format_u64_ascii(val, &mut num_buf));
    out.push(b'e');
}

/// Encodes a BEP-5 `get_peers` KRPC query with canonically sorted dictionary keys.
#[must_use]
pub fn encode_get_peers(tx_id: &[u8], node_id: &[u8; 20], info_hash: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(104 + tx_id.len());
    out.push(b'd');
    push_bencode_bytes(&mut out, b"a");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, node_id);
    push_bencode_bytes(&mut out, b"info_hash");
    push_bencode_bytes(&mut out, info_hash);
    out.push(b'e');
    push_bencode_bytes(&mut out, b"q");
    push_bencode_bytes(&mut out, b"get_peers");
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"q");
    out.push(b'e');
    out
}

/// Encodes a BEP-5 `find_node` KRPC query with canonically sorted dictionary keys.
#[must_use]
pub fn encode_find_node(tx_id: &[u8], node_id: &[u8; 20], target: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(104 + tx_id.len());
    out.push(b'd');
    push_bencode_bytes(&mut out, b"a");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, node_id);
    push_bencode_bytes(&mut out, b"target");
    push_bencode_bytes(&mut out, target);
    out.push(b'e');
    push_bencode_bytes(&mut out, b"q");
    push_bencode_bytes(&mut out, b"find_node");
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"q");
    out.push(b'e');
    out
}

/// Encodes a BEP-5 `announce_peer` KRPC query with canonically sorted dictionary keys.
#[must_use]
pub fn encode_announce_peer(
    tx_id: &[u8],
    node_id: &[u8; 20],
    info_hash: &[u8; 20],
    port: u16,
    token: &[u8],
    implied_port: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(144 + tx_id.len() + token.len());
    out.push(b'd');
    push_bencode_bytes(&mut out, b"a");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, node_id);
    push_bencode_bytes(&mut out, b"implied_port");
    push_bencode_u64(&mut out, u64::from(implied_port));
    push_bencode_bytes(&mut out, b"info_hash");
    push_bencode_bytes(&mut out, info_hash);
    push_bencode_bytes(&mut out, b"port");
    push_bencode_u64(&mut out, u64::from(port));
    push_bencode_bytes(&mut out, b"token");
    push_bencode_bytes(&mut out, token);
    out.push(b'e');
    push_bencode_bytes(&mut out, b"q");
    push_bencode_bytes(&mut out, b"announce_peer");
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"q");
    out.push(b'e');
    out
}

/// Encodes a BEP-5 `get_peers` KRPC response carrying compact 6-byte IPv4 `values`, 26-byte `nodes`, and `token`.
#[must_use]
pub fn encode_get_peers_response(
    tx_id: &[u8],
    responder_id: &[u8; 20],
    peers: &[SocketAddrV4],
    nodes: &[MainlineDhtNode],
    token: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + peers.len() * 8 + nodes.len() * 26 + token.len());
    out.push(b'd');
    push_bencode_bytes(&mut out, b"r");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, responder_id);
    if !nodes.is_empty() {
        let mut packed_nodes = Vec::with_capacity(nodes.len() * 26);
        for n in nodes {
            packed_nodes.extend_from_slice(&n.node_id);
            packed_nodes.extend_from_slice(&n.addr.ip().octets());
            packed_nodes.extend_from_slice(&n.addr.port().to_be_bytes());
        }
        push_bencode_bytes(&mut out, b"nodes");
        push_bencode_bytes(&mut out, &packed_nodes);
    }
    if !token.is_empty() {
        push_bencode_bytes(&mut out, b"token");
        push_bencode_bytes(&mut out, token);
    }
    if !peers.is_empty() {
        push_bencode_bytes(&mut out, b"values");
        out.push(b'l');
        for peer in peers {
            let mut compact = [0u8; 6];
            compact[0..4].copy_from_slice(&peer.ip().octets());
            compact[4..6].copy_from_slice(&peer.port().to_be_bytes());
            push_bencode_bytes(&mut out, &compact);
        }
        out.push(b'e');
    }
    out.push(b'e');
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"r");
    out.push(b'e');
    out
}

/// Encodes a BEP-32 `get_peers` KRPC response carrying compact 18-byte IPv6 `values`, 38-byte `nodes6`, and `token`.
#[must_use]
pub fn encode_get_peers_response_v6(
    tx_id: &[u8],
    responder_id: &[u8; 20],
    peers: &[SocketAddrV6],
    nodes6: &[MainlineDhtNode6],
    token: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + peers.len() * 20 + nodes6.len() * 38 + token.len());
    out.push(b'd');
    push_bencode_bytes(&mut out, b"r");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, responder_id);
    if !nodes6.is_empty() {
        let mut packed = Vec::with_capacity(nodes6.len() * 38);
        for n in nodes6 {
            packed.extend_from_slice(&n.node_id);
            packed.extend_from_slice(&n.addr.ip().octets());
            packed.extend_from_slice(&n.addr.port().to_be_bytes());
        }
        push_bencode_bytes(&mut out, b"nodes6");
        push_bencode_bytes(&mut out, &packed);
    }
    if !token.is_empty() {
        push_bencode_bytes(&mut out, b"token");
        push_bencode_bytes(&mut out, token);
    }
    if !peers.is_empty() {
        push_bencode_bytes(&mut out, b"values");
        out.push(b'l');
        for peer in peers {
            let mut compact = [0u8; 18];
            compact[0..16].copy_from_slice(&peer.ip().octets());
            compact[16..18].copy_from_slice(&peer.port().to_be_bytes());
            push_bencode_bytes(&mut out, &compact);
        }
        out.push(b'e');
    }
    out.push(b'e');
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"r");
    out.push(b'e');
    out
}

/// Encodes a BEP-32 dual-stack `get_peers` KRPC query requesting both IPv4 (`"n4"`) and IPv6
/// (`"n6"`) compact nodes and peers (`C-32`).
#[must_use]
pub fn encode_get_peers_bep32(tx_id: &[u8], node_id: &[u8; 20], info_hash: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(144 + tx_id.len());
    out.push(b'd');
    push_bencode_bytes(&mut out, b"a");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, node_id);
    push_bencode_bytes(&mut out, b"info_hash");
    push_bencode_bytes(&mut out, info_hash);
    push_bencode_bytes(&mut out, b"want");
    out.push(b'l');
    push_bencode_bytes(&mut out, b"n4");
    push_bencode_bytes(&mut out, b"n6");
    out.push(b'e');
    out.push(b'e');
    push_bencode_bytes(&mut out, b"q");
    push_bencode_bytes(&mut out, b"get_peers");
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"q");
    out.push(b'e');
    out
}

/// Encodes a dual-stack BEP-5 + BEP-32 `get_peers` KRPC response carrying compact 6-byte IPv4
/// `values`, 18-byte IPv6 `values6`, 26-byte `nodes`, 38-byte `nodes6`, and `token` (`C-32`).
#[must_use]
pub fn encode_get_peers_response_dual(
    tx_id: &[u8],
    responder_id: &[u8; 20],
    peers_v4: &[SocketAddrV4],
    peers_v6: &[SocketAddrV6],
    nodes_v4: &[MainlineDhtNode],
    nodes_v6: &[MainlineDhtNode6],
    token: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        128 + peers_v4.len() * 8
            + peers_v6.len() * 20
            + nodes_v4.len() * 26
            + nodes_v6.len() * 38
            + token.len(),
    );
    out.push(b'd');
    push_bencode_bytes(&mut out, b"r");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, responder_id);
    if !nodes_v4.is_empty() {
        let mut packed = Vec::with_capacity(nodes_v4.len() * 26);
        for n in nodes_v4 {
            packed.extend_from_slice(&n.node_id);
            packed.extend_from_slice(&n.addr.ip().octets());
            packed.extend_from_slice(&n.addr.port().to_be_bytes());
        }
        push_bencode_bytes(&mut out, b"nodes");
        push_bencode_bytes(&mut out, &packed);
    }
    if !nodes_v6.is_empty() {
        let mut packed = Vec::with_capacity(nodes_v6.len() * 38);
        for n in nodes_v6 {
            packed.extend_from_slice(&n.node_id);
            packed.extend_from_slice(&n.addr.ip().octets());
            packed.extend_from_slice(&n.addr.port().to_be_bytes());
        }
        push_bencode_bytes(&mut out, b"nodes6");
        push_bencode_bytes(&mut out, &packed);
    }
    if !token.is_empty() {
        push_bencode_bytes(&mut out, b"token");
        push_bencode_bytes(&mut out, token);
    }
    if !peers_v4.is_empty() {
        push_bencode_bytes(&mut out, b"values");
        out.push(b'l');
        for peer in peers_v4 {
            let mut compact = [0u8; 6];
            compact[0..4].copy_from_slice(&peer.ip().octets());
            compact[4..6].copy_from_slice(&peer.port().to_be_bytes());
            push_bencode_bytes(&mut out, &compact);
        }
        out.push(b'e');
    }
    if !peers_v6.is_empty() {
        push_bencode_bytes(&mut out, b"values6");
        out.push(b'l');
        for peer in peers_v6 {
            let mut compact = [0u8; 18];
            compact[0..16].copy_from_slice(&peer.ip().octets());
            compact[16..18].copy_from_slice(&peer.port().to_be_bytes());
            push_bencode_bytes(&mut out, &compact);
        }
        out.push(b'e');
    }
    out.push(b'e');
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"r");
    out.push(b'e');
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BencodeVal<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    List(Vec<BencodeVal<'a>>),
    Dict(Vec<(&'a [u8], BencodeVal<'a>)>),
}

impl<'a> BencodeVal<'a> {
    fn get_bytes(&self, key: &[u8]) -> Option<&'a [u8]> {
        let Self::Dict(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| {
            if *k == key
                && let Self::Bytes(b) = v
            {
                Some(*b)
            } else {
                None
            }
        })
    }

    fn get_int(&self, key: &[u8]) -> Option<i64> {
        let Self::Dict(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| {
            if *k == key
                && let Self::Int(n) = v
            {
                Some(*n)
            } else {
                None
            }
        })
    }

    fn get_list(&self, key: &[u8]) -> Option<&[BencodeVal<'a>]> {
        let Self::Dict(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| {
            if *k == key
                && let Self::List(items) = v
            {
                Some(items.as_slice())
            } else {
                None
            }
        })
    }

    fn get_dict(&self, key: &[u8]) -> Option<&BencodeVal<'a>> {
        let Self::Dict(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| {
            if *k == key && matches!(v, Self::Dict(_)) {
                Some(v)
            } else {
                None
            }
        })
    }
}

fn parse_bencode_bytes<'a>(input: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let first = *input.get(*pos)?;
    if !first.is_ascii_digit() {
        return None;
    }
    let mut len = 0usize;
    let mut digits = 0usize;
    while let Some(&b) = input.get(*pos) {
        if !b.is_ascii_digit() {
            break;
        }
        let d = (b - b'0') as usize;
        if digits == 1 && len == 0 {
            return None;
        }
        len = len.checked_mul(10)?.checked_add(d)?;
        *pos = pos.checked_add(1)?;
        digits += 1;
        if digits > 6 || len > MAX_KRPC_PACKET_BYTES {
            return None;
        }
    }
    if input.get(*pos).copied() != Some(b':') {
        return None;
    }
    *pos = pos.checked_add(1)?;
    let end = pos.checked_add(len)?;
    let slice = input.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

fn parse_bencode_value<'a>(
    input: &'a [u8],
    pos: &mut usize,
    depth: usize,
    budget: &mut usize,
) -> Option<BencodeVal<'a>> {
    if depth > MAX_BENCODE_DEPTH || *budget == 0 {
        return None;
    }
    let tag = *input.get(*pos)?;
    *budget -= 1;
    match tag {
        b'i' => {
            *pos = pos.checked_add(1)?;
            let neg = if input.get(*pos).copied() == Some(b'-') {
                *pos = pos.checked_add(1)?;
                true
            } else {
                false
            };
            let first_digit = *input.get(*pos)?;
            if !first_digit.is_ascii_digit() {
                return None;
            }
            let mut acc = 0i64;
            let mut count = 0usize;
            while let Some(&b) = input.get(*pos) {
                if !b.is_ascii_digit() {
                    break;
                }
                let d = i64::from(b - b'0');
                acc = if neg {
                    acc.checked_mul(10)?.checked_sub(d)?
                } else {
                    acc.checked_mul(10)?.checked_add(d)?
                };
                *pos = pos.checked_add(1)?;
                count += 1;
                if count > 19 {
                    return None;
                }
            }
            if (neg && acc == 0) || (first_digit == b'0' && count > 1) {
                return None;
            }
            if input.get(*pos).copied() != Some(b'e') {
                return None;
            }
            *pos = pos.checked_add(1)?;
            Some(BencodeVal::Int(acc))
        }
        b'l' => {
            *pos = pos.checked_add(1)?;
            let mut items = Vec::new();
            while let Some(&b) = input.get(*pos) {
                if b == b'e' {
                    break;
                }
                items.push(parse_bencode_value(input, pos, depth + 1, budget)?);
            }
            if input.get(*pos).copied() != Some(b'e') {
                return None;
            }
            *pos = pos.checked_add(1)?;
            Some(BencodeVal::List(items))
        }
        b'd' => {
            *pos = pos.checked_add(1)?;
            let mut entries = Vec::new();
            while let Some(&b) = input.get(*pos) {
                if b == b'e' {
                    break;
                }
                if *budget == 0 {
                    return None;
                }
                *budget -= 1;
                let key = parse_bencode_bytes(input, pos)?;
                let val = parse_bencode_value(input, pos, depth + 1, budget)?;
                entries.push((key, val));
            }
            if input.get(*pos).copied() != Some(b'e') {
                return None;
            }
            *pos = pos.checked_add(1)?;
            Some(BencodeVal::Dict(entries))
        }
        b'0'..=b'9' => parse_bencode_bytes(input, pos).map(BencodeVal::Bytes),
        _ => None,
    }
}

fn is_acceptable_krpc_v4(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
    let loopback_disallowed = !allow_loopback && ip.is_loopback();
    !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ip.is_private()
        && !ip.is_link_local()
        && !is_cgnat
        && !loopback_disallowed
        && o[0] != 0
        && o[0] < 240
}

fn is_acceptable_krpc_v6(ip: Ipv6Addr, allow_loopback: bool) -> bool {
    if ip.to_ipv4_mapped().is_some() {
        return false;
    }
    let segs = ip.segments();
    let first = segs[0];
    let loopback_disallowed = !allow_loopback && ip.is_loopback();
    let is_teredo = first == 0x2001 && segs[1] == 0x0000;
    let is_6to4 = first == 0x2002;
    let is_nat64 = first == 0x0064 && segs[1] == 0xff9b;
    let is_discard = first == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
    let is_v4_compat = segs[0..6] == [0; 6] && !ip.is_loopback() && !ip.is_unspecified();
    !ip.is_unspecified()
        && !ip.is_multicast()
        && !loopback_disallowed
        && !is_teredo
        && !is_6to4
        && !is_nat64
        && !is_discard
        && !is_v4_compat
        && (first & 0xfe00) != 0xfc00
        && (first & 0xffc0) != 0xfe80
}

fn decode_krpc_inner(packet: &[u8], allow_loopback: bool) -> Option<KrpcDecodedResponse> {
    if packet.is_empty() || packet.len() > MAX_KRPC_PACKET_BYTES {
        return None;
    }
    let mut pos = 0usize;
    let mut budget = MAX_BENCODE_ITEMS;
    let root = parse_bencode_value(packet, &mut pos, 0, &mut budget)?;
    if pos != packet.len() {
        return None;
    }

    let tx_id = root.get_bytes(b"t")?.to_vec();
    let msg_type = root.get_bytes(b"y")?;
    let mut out = KrpcDecodedResponse {
        tx_id,
        ..KrpcDecodedResponse::default()
    };

    match msg_type {
        b"r" => {
            let r_dict = root.get_dict(b"r")?;
            if let Some(id_slice) = r_dict.get_bytes(b"id")
                && let Ok(id) = id_slice.try_into()
            {
                out.responder_id = Some(id);
            }
            if let Some(tok) = r_dict.get_bytes(b"token") {
                out.token = Some(tok.to_vec());
            }
            if let Some(vals) = r_dict.get_list(b"values") {
                for item in vals {
                    let BencodeVal::Bytes(b) = item else {
                        continue;
                    };
                    if b.len() == 6 {
                        let port = u16::from_be_bytes([b[4], b[5]]);
                        let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                        if port != 0 && is_acceptable_krpc_v4(ip, allow_loopback) {
                            let sa = SocketAddr::V4(SocketAddrV4::new(ip, port));
                            if !out.peers.contains(&sa) {
                                out.peers.push(sa);
                            }
                        }
                    } else if b.len() == 18 {
                        let ip_octets: [u8; 16] = b[0..16].try_into().ok()?;
                        let port = u16::from_be_bytes([b[16], b[17]]);
                        let ip = Ipv6Addr::from(ip_octets);
                        if port != 0 && is_acceptable_krpc_v6(ip, allow_loopback) {
                            let sa = SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0));
                            if !out.peers.contains(&sa) {
                                out.peers.push(sa);
                            }
                        }
                    }
                }
            }
            if let Some(vals6) = r_dict.get_list(b"values6") {
                for item in vals6 {
                    let BencodeVal::Bytes(b) = item else {
                        continue;
                    };
                    if b.len() == 18 {
                        let ip_octets: [u8; 16] = b[0..16].try_into().ok()?;
                        let port = u16::from_be_bytes([b[16], b[17]]);
                        let ip = Ipv6Addr::from(ip_octets);
                        if port != 0 && is_acceptable_krpc_v6(ip, allow_loopback) {
                            let sa = SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0));
                            if !out.peers.contains(&sa) {
                                out.peers.push(sa);
                            }
                        }
                    }
                }
            }
            if let Some(nodes_raw) = r_dict.get_bytes(b"nodes")
                && nodes_raw.len() % 26 == 0
            {
                for chunk in nodes_raw.as_chunks::<26>().0 {
                    let node_id: [u8; 20] = chunk[0..20].try_into().ok()?;
                    let ip = Ipv4Addr::new(chunk[20], chunk[21], chunk[22], chunk[23]);
                    let port = u16::from_be_bytes([chunk[24], chunk[25]]);
                    if port != 0 && is_acceptable_krpc_v4(ip, allow_loopback) {
                        out.nodes.push(MainlineDhtNode {
                            node_id,
                            addr: SocketAddrV4::new(ip, port),
                        });
                    }
                }
            }
            if let Some(nodes_raw) = r_dict.get_bytes(b"nodes6")
                && nodes_raw.len() % 38 == 0
            {
                for chunk in nodes_raw.as_chunks::<38>().0 {
                    let node_id: [u8; 20] = chunk[0..20].try_into().ok()?;
                    let octets: [u8; 16] = chunk[20..36].try_into().ok()?;
                    let ip = Ipv6Addr::from(octets);
                    let port = u16::from_be_bytes([chunk[36], chunk[37]]);
                    if port != 0 && is_acceptable_krpc_v6(ip, allow_loopback) {
                        out.nodes6.push(MainlineDhtNode6 {
                            node_id,
                            addr: SocketAddrV6::new(ip, port, 0, 0),
                        });
                    }
                }
            }
            Some(out)
        }
        b"q" => {
            let method = core::str::from_utf8(root.get_bytes(b"q")?).ok()?.to_owned();
            let a_dict = root.get_dict(b"a")?;
            if let Some(id_slice) = a_dict.get_bytes(b"id")
                && let Ok(id) = id_slice.try_into()
            {
                out.responder_id = Some(id);
            }
            if let Some(ih) = a_dict
                .get_bytes(b"info_hash")
                .or_else(|| a_dict.get_bytes(b"target"))
                && let Ok(arr) = ih.try_into()
            {
                out.target_or_info_hash = Some(arr);
            }
            if let Some(tok) = a_dict.get_bytes(b"token") {
                out.token = Some(tok.to_vec());
            }
            if let Some(port_val) = a_dict.get_int(b"port")
                && let Ok(p) = u16::try_from(port_val)
            {
                out.announced_port = Some(p);
            }
            out.implied_port = a_dict.get_int(b"implied_port") == Some(1);
            out.query_method = Some(method);
            Some(out)
        }
        _ => None,
    }
}

/// Safely parses a BEP-5/BEP-32 KRPC packet (`<= 8 KiB`), rejecting loopback/private/bogon peers.
#[must_use]
pub fn decode_krpc_peers_and_nodes(packet: &[u8]) -> Option<KrpcDecodedResponse> {
    decode_krpc_inner(packet, false)
}

/// Like [`decode_krpc_peers_and_nodes`], permitting loopback contacts for local tests.
#[must_use]
pub fn decode_krpc_peers_and_nodes_allow_loopback(packet: &[u8]) -> Option<KrpcDecodedResponse> {
    decode_krpc_inner(packet, true)
}

// ── Salted 64-Bit SipHash-2-4 Gossip Sketch Reconciliation (IFR-20) ────────────────────────────

/// Number of connected peers receiving immediate full-envelope push for low latency (`IFR-20`).
pub const EAGER_GOSSIP_FANOUT: usize = 3;

#[inline]
const fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);

    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;

    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;

    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Zero-dependency **SipHash-2-4** keyed PRF (`2` compression rounds, `4` finalization rounds).
#[must_use]
pub fn siphash24(k0: u64, k1: u64, msg: &[u8]) -> u64 {
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    let (chunks, rem) = msg.as_chunks::<8>();
    for chunk in chunks {
        let m = u64::from_le_bytes(*chunk);
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let mut last = ((msg.len() as u64) & 0xff) << 56;
    for (idx, &byte) in rem.iter().enumerate() {
        last |= (byte as u64) << (idx * 8);
    }
    v3 ^= last;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= last;

    v2 ^= 0xff;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

/// Derives symmetric per-link SipHash-2-4 keys `(k0, k1)` from `(peer_a, peer_b, epoch, salt_nonce)`.
#[must_use]
pub fn derive_link_sketch_keys(
    peer_a: &Address,
    peer_b: &Address,
    epoch: EpochId,
    salt_nonce: u64,
) -> (u64, u64) {
    let (lo, hi) = if peer_a.as_bytes() <= peer_b.as_bytes() {
        (peer_a, peer_b)
    } else {
        (peer_b, peer_a)
    };
    let digest = domain_hash(
        SKETCH_LINK_KEY_DOMAIN,
        &[
            lo.as_bytes(),
            hi.as_bytes(),
            &epoch.0.to_le_bytes(),
            &salt_nonce.to_le_bytes(),
        ],
    );
    let (words, _) = digest.0.as_chunks::<8>();
    let k0 = u64::from_le_bytes(words[0]);
    let k1 = u64::from_le_bytes(words[1]);
    (k0, k1)
}

/// Derives `(rotation_seed, initial_nonce)` deterministically for `local_peer` so distinct nodes
/// select diverse eager push neighborhoods.
#[must_use]
pub fn derive_sketch_rotation_seed(local_peer: &Address) -> (u64, u64) {
    let seed_hash = domain_hash(SKETCH_ROTATION_DOMAIN, &[local_peer.as_bytes()]);
    let (words, _) = seed_hash.0.as_chunks::<8>();
    let rotation_seed = u64::from_le_bytes(words[0]);
    let initial_nonce = u64::from_le_bytes(words[1]).max(1);
    (rotation_seed, initial_nonce)
}

/// Computes the 64-bit link-salted short ID of `item_id`.
#[inline]
#[must_use]
pub fn compute_short_id(k0: u64, k1: u64, item_id: &Hash32) -> u64 {
    siphash24(k0, k1, item_id.as_bytes())
}

/// Computes a fast order-independent fingerprint of `ids` at `epoch` for idle-link suppression.
#[must_use]
pub fn fingerprint_sketch_ids(epoch: EpochId, ids: &[Hash32]) -> u64 {
    let mut xor_acc = 0u64;
    let mut sum_acc = 0u64;
    for id in ids {
        let h = siphash24(0x5843_525f_534b_5443, epoch.0, id.as_bytes());
        xor_acc ^= h;
        sum_acc = sum_acc.wrapping_add(h.rotate_left(7));
    }
    xor_acc ^ sum_acc
}

/// Builds a bounded [`P2pMessage::GossipSketch`] carrying up to [`MAX_GOSSIP_SKETCH_IDS`] (`256`)
/// deduplicated 64-bit short IDs for the link `(local_peer, remote_peer)`.
#[must_use]
pub fn build_sketch(
    local_peer: &Address,
    remote_peer: &Address,
    kind: u8,
    epoch: EpochId,
    salt_nonce: u64,
    item_ids: &[Hash32],
) -> P2pMessage {
    let (k0, k1) = derive_link_sketch_keys(local_peer, remote_peer, epoch, salt_nonce);
    let mut seen = BTreeSet::new();
    let mut short_ids = Vec::with_capacity(item_ids.len().min(MAX_GOSSIP_SKETCH_IDS));
    for id in item_ids {
        if short_ids.len() >= MAX_GOSSIP_SKETCH_IDS {
            break;
        }
        let sid = compute_short_id(k0, k1, id);
        if seen.insert(sid) {
            short_ids.push(sid);
        }
    }
    P2pMessage::GossipSketch {
        kind,
        epoch,
        salt_nonce,
        short_ids,
    }
}

/// Returns the deduplicated 64-bit short IDs from `remote_short_ids` absent from `local_item_ids`.
#[must_use]
pub fn diff_incoming_sketch(
    local_peer: &Address,
    remote_peer: &Address,
    kind: u8,
    epoch: EpochId,
    salt_nonce: u64,
    remote_short_ids: &[u64],
    local_item_ids: &[Hash32],
) -> Vec<u64> {
    if (kind != GOSSIP_SKETCH_KIND_SHARES && kind != GOSSIP_SKETCH_KIND_CONTRACT_OPS)
        || remote_short_ids.is_empty()
    {
        return Vec::new();
    }
    let (k0, k1) = derive_link_sketch_keys(local_peer, remote_peer, epoch, salt_nonce);
    let local_short_ids: BTreeSet<u64> = local_item_ids
        .iter()
        .map(|id| compute_short_id(k0, k1, id))
        .collect();
    let mut seen = BTreeSet::new();
    let mut missing = Vec::new();
    for &sid in remote_short_ids.iter().take(MAX_GOSSIP_SKETCH_IDS) {
        if !local_short_ids.contains(&sid) && seen.insert(sid) {
            missing.push(sid);
        }
    }
    missing
}

/// Resolves `requested_short_ids` back to matching full [`Hash32`] item IDs from `local_item_ids`.
#[must_use]
pub fn resolve_requested_short_ids(
    local_peer: &Address,
    remote_peer: &Address,
    epoch: EpochId,
    salt_nonce: u64,
    requested_short_ids: &[u64],
    local_item_ids: &[Hash32],
) -> Vec<Hash32> {
    if requested_short_ids.is_empty() || local_item_ids.is_empty() {
        return Vec::new();
    }
    let (k0, k1) = derive_link_sketch_keys(local_peer, remote_peer, epoch, salt_nonce);
    let wanted: BTreeSet<u64> = requested_short_ids
        .iter()
        .copied()
        .take(MAX_GOSSIP_SKETCH_IDS)
        .collect();
    let mut seen_items = BTreeSet::new();
    let mut out = Vec::new();
    for id in local_item_ids {
        if out.len() >= MAX_GOSSIP_SKETCH_IDS {
            break;
        }
        if wanted.contains(&compute_short_id(k0, k1, id)) && seen_items.insert(*id) {
            out.push(*id);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendezvous_hashes_and_mainline_network_infohash() {
        let [today, yesterday] =
            active_rendezvous_info_hashes("xcr-mainnet-2027", 1, 20_000 * SECONDS_PER_UTC_DAY);
        assert_ne!(today, yesterday);
        assert_eq!(today, rendezvous_info_hash("xcr-mainnet-2027", 1, 20_000));

        assert!(network_dht_infohash(NetworkProfile::LocalDevnet).is_none());
        let main = network_dht_infohash(NetworkProfile::Mainnet).unwrap();
        let beta = network_dht_infohash(NetworkProfile::TestnetBeta).unwrap();
        assert_ne!(main, beta);
    }

    #[test]
    fn xcl1_lan_beacon_roundtrip_and_chain_isolation() {
        let frame = LanRendezvousFrame {
            node_address: Address::from_bytes([0x11; 32]),
            static_x25519: [0x22; 32],
            p2p_port: 9400,
            nonce: 0xdead_beef,
        };
        let wire = frame.encode("xcr-mainnet-2027", 1);
        assert_eq!(&wire[..4], &LAN_RENDEZVOUS_MAGIC);
        assert_eq!(
            LanRendezvousFrame::decode(&wire, "xcr-mainnet-2027", 1),
            Some(frame)
        );
        assert!(LanRendezvousFrame::decode(&wire, "xcr-testnet-beta-2027", 1).is_none());
        let mut tampered = wire;
        tampered[101] ^= 0x01;
        assert!(LanRendezvousFrame::decode(&tampered, "xcr-mainnet-2027", 1).is_none());
    }

    #[test]
    fn xchp_and_xcpp_hole_punch_roundtrip_and_fail_closed() {
        let target_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 9400));
        let plan = HolePunchPlan {
            session_nonce: derive_hole_punch_nonce(
                &[0x44; 32],
                1,
                &Address::from_bytes([1; 32]),
                &Address::from_bytes([2; 32]),
            ),
            target_peer: Address::from_bytes([2; 32]),
            target_static_x25519: [0x33; 32],
            target_external_addr: target_addr,
            probe_packets: HolePunchPlan::DEFAULT_PROBE_PACKETS,
            retry_spacing_ms: HolePunchPlan::DEFAULT_RETRY_SPACING_MS,
        };
        let encoded = plan.encode();
        assert_eq!(&encoded[..4], &HOLE_PUNCH_PLAN_MAGIC);
        assert_eq!(HolePunchPlan::decode(&encoded), Some(plan));

        let sender = Address::from_bytes([1; 32]);
        let probe = plan.encode_probe_payload(&sender, 0);
        assert_eq!(&probe[..4], &HOLE_PUNCH_PROBE_MAGIC);
        assert_eq!(HolePunchPlan::return_routability_cookie(&probe), None);
        // Unsolicited (`None`) fails closed
        assert!(HolePunchPlan::verify_probe_payload(&probe, &plan.target_peer, None).is_none());
        assert_eq!(
            HolePunchPlan::verify_probe_payload(
                &probe,
                &plan.target_peer,
                Some(plan.session_nonce)
            ),
            Some((sender, plan.session_nonce, 0))
        );
    }

    #[test]
    fn krpc_encode_decode_roundtrip_v4_and_v6() {
        let node_id = [0xaa; 20];
        let ih = [0xbb; 20];
        let q = encode_get_peers(b"t1", &node_id, &ih);
        let dq = decode_krpc_peers_and_nodes(&q).unwrap();
        assert_eq!(dq.query_method.as_deref(), Some("get_peers"));
        assert_eq!(dq.responder_id, Some(node_id));
        assert_eq!(dq.target_or_info_hash, Some(ih));

        let peer_v4 = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 9400);
        let node_v4 = MainlineDhtNode {
            node_id: [0xcc; 20],
            addr: SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 6881),
        };
        let resp = encode_get_peers_response(b"t1", &node_id, &[peer_v4], &[node_v4], b"tok");
        let dr = decode_krpc_peers_and_nodes(&resp).unwrap();
        assert_eq!(dr.peers, alloc::vec![SocketAddr::V4(peer_v4)]);
        assert_eq!(dr.nodes, alloc::vec![node_v4]);
        assert_eq!(dr.token.as_deref(), Some(b"tok".as_slice()));

        // Dual-stack BEP-32 query & response (IPv4 + IPv6 nodes & values/values6).
        let q_dual = encode_get_peers_bep32(b"t2", &node_id, &ih);
        let dq_dual = decode_krpc_peers_and_nodes(&q_dual).unwrap();
        assert_eq!(dq_dual.query_method.as_deref(), Some("get_peers"));
        assert_eq!(dq_dual.target_or_info_hash, Some(ih));

        let peer_v6 =
            SocketAddrV6::new(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1), 9400, 0, 0);
        let node_v6 = MainlineDhtNode6 {
            node_id: [0xdd; 20],
            addr: SocketAddrV6::new(Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, 1), 6881, 0, 0),
        };
        let dual_resp = encode_get_peers_response_dual(
            b"t2",
            &node_id,
            &[peer_v4],
            &[peer_v6],
            &[node_v4],
            &[node_v6],
            b"tok2",
        );
        let d_dual = decode_krpc_peers_and_nodes(&dual_resp).unwrap();
        assert!(d_dual.peers.contains(&SocketAddr::V4(peer_v4)));
        assert!(d_dual.peers.contains(&SocketAddr::V6(peer_v6)));
        assert_eq!(d_dual.nodes, alloc::vec![node_v4]);
        assert_eq!(d_dual.nodes6, alloc::vec![node_v6]);
    }

    #[test]
    fn sharded_dht_plan_fixes_midnight_cold_start_and_mandatory_shard_zero() {
        // 2027-01-01T00:00:00Z (`MAINNET_GENESIS_UNIX = 1_798_761_600`).
        let genesis_unix = 1_798_761_600u64;
        let genesis_day = genesis_unix / DHT_SHARD_EPOCH_SECS;
        assert_eq!(
            active_dht_utc_days(genesis_unix),
            alloc::vec![genesis_day, genesis_day - 1]
        );
        // 5 seconds before midnight: includes today, yesterday, AND tomorrow lookahead!
        assert_eq!(
            active_dht_utc_days(genesis_unix - 5),
            alloc::vec![genesis_day - 1, genesis_day - 2, genesis_day]
        );

        let plan_a = select_bootstrap_shard_plan(
            NetworkProfile::Mainnet,
            genesis_unix - 5,
            true,
            &[0x11; 32],
        );
        let plan_b =
            select_bootstrap_shard_plan(NetworkProfile::Mainnet, genesis_unix, true, &[0x99; 32]);
        // Both plans ALWAYS include mandatory shard `0` in announce AND query plans!
        assert_eq!(
            plan_a.announce_shard.map(|(s, _)| s),
            Some(MANDATORY_BOOTSTRAP_SHARD)
        );
        assert_eq!(
            plan_b.announce_shard.map(|(s, _)| s),
            Some(MANDATORY_BOOTSTRAP_SHARD)
        );
        assert!(
            plan_a
                .announce_shards
                .iter()
                .any(|(s, _)| *s == MANDATORY_BOOTSTRAP_SHARD)
        );
        assert!(
            plan_b
                .announce_shards
                .iter()
                .any(|(s, _)| *s == MANDATORY_BOOTSTRAP_SHARD)
        );
        // Secondary shard spreads load across `1..K`.
        assert!(
            plan_a
                .announce_shards
                .iter()
                .any(|(s, _)| *s >= 1 && *s < DHT_SHARD_COUNT_MAINNET)
        );
        assert!(
            plan_b
                .announce_shards
                .iter()
                .any(|(s, _)| *s >= 1 && *s < DHT_SHARD_COUNT_MAINNET)
        );
        // Node B starting at exact UTC midnight overlaps Node A's pre-midnight shard 0 announce!
        let a_shard0 = plan_a.announce_shards[0].1;
        assert!(
            plan_b
                .query_shards
                .iter()
                .any(|&(s, h)| s == 0 && h == a_shard0)
        );
        // Node A in pre-midnight lookahead overlaps Node B's post-midnight shard 0 announce!
        let b_shard0 = plan_b.announce_shards[0].1;
        assert!(
            plan_a
                .query_shards
                .iter()
                .any(|&(s, h)| s == 0 && h == b_shard0)
        );

        // IPv6 public classification restricts strictly to global unicast `2000::/3`.
        assert!(is_public_ip(&IpAddr::V6(Ipv6Addr::new(
            0x2606, 0x4700, 0, 0, 0, 0, 0, 1
        ))));
        assert!(!is_public_ip(&IpAddr::V6(Ipv6Addr::new(
            0x1000, 0, 0, 0, 0, 0, 0, 1
        ))));
        assert!(!is_public_ip(&IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0, 0, 0, 0, 0, 1
        ))));
    }

    #[test]
    fn sketch_reconciliation_roundtrip_and_rotation_seed() {
        let a = Address::from_bytes([0x01; 32]);
        let b = Address::from_bytes([0x02; 32]);
        assert_eq!(
            derive_link_sketch_keys(&a, &b, EpochId(5), 7),
            derive_link_sketch_keys(&b, &a, EpochId(5), 7)
        );
        let (seed, nonce) = derive_sketch_rotation_seed(&a);
        assert!(nonce >= 1);
        assert_eq!((seed, nonce), derive_sketch_rotation_seed(&a));

        let items_a = [
            Hash32::from_bytes([1; 32]),
            Hash32::from_bytes([2; 32]),
            Hash32::from_bytes([3; 32]),
        ];
        let items_b = [Hash32::from_bytes([1; 32])];
        let P2pMessage::GossipSketch { short_ids, .. } =
            build_sketch(&a, &b, GOSSIP_SKETCH_KIND_SHARES, EpochId(5), 7, &items_a)
        else {
            panic!("expected GossipSketch");
        };
        let missing = diff_incoming_sketch(
            &b,
            &a,
            GOSSIP_SKETCH_KIND_SHARES,
            EpochId(5),
            7,
            &short_ids,
            &items_b,
        );
        assert_eq!(missing.len(), 2);
        let resolved = resolve_requested_short_ids(&a, &b, EpochId(5), 7, &missing, &items_a);
        assert_eq!(resolved, alloc::vec![items_a[1], items_a[2]]);
    }

    #[test]
    fn signed_lan_rendezvous_xcl2_roundtrip_and_rejection() {
        let now_unix = 1_800_000_000u64;
        let valid_x25519 = xcr_crypto::x25519_basepoint(&[0x11; 32]);
        for scheme in [
            SignatureScheme::HybridSchnorr25519MlDsa65,
            SignatureScheme::SlhDsa256s,
        ] {
            let mut kp = Keypair::from_seed(scheme, [0x71; 32]);
            let frame = SignedLanRendezvousFrame::sign(
                &mut kp,
                "xcr-mainnet-2027",
                1,
                valid_x25519,
                9501,
                now_unix,
                42,
            )
            .expect("sign XCL2 beacon");
            let wire = frame
                .try_encode("xcr-mainnet-2027", 1)
                .expect("try_encode XCL2");
            assert_eq!(wire, frame.encode("xcr-mainnet-2027", 1));
            assert_eq!(&wire[..4], &SIGNED_LAN_BEACON_MAGIC);
            assert_eq!(
                SignedLanRendezvousFrame::decode_and_verify(&wire, "xcr-mainnet-2027", 1, now_unix),
                Some(frame.clone())
            );
            // Wrong chain_id, wrong run, stale timestamp, and tampered sig all fail closed.
            assert!(
                SignedLanRendezvousFrame::decode_and_verify(&wire, "xcr-testnet", 1, now_unix)
                    .is_none()
            );
            assert!(
                SignedLanRendezvousFrame::decode_and_verify(&wire, "xcr-mainnet-2027", 2, now_unix)
                    .is_none()
            );
            assert!(
                SignedLanRendezvousFrame::decode_and_verify(
                    &wire,
                    "xcr-mainnet-2027",
                    1,
                    now_unix + SIGNED_LAN_BEACON_MAX_SKEW_SECS + 1
                )
                .is_none()
            );
            let mut tampered = wire;
            let last = tampered.len() - 1;
            tampered[last] ^= 0x01;
            assert!(
                SignedLanRendezvousFrame::decode_and_verify(
                    &tampered,
                    "xcr-mainnet-2027",
                    1,
                    now_unix
                )
                .is_none()
            );
        }
        // `RA2-LOW-04`: Low-order & non-canonical X25519 points MUST fail closed even when validly signed!
        let mut kp_bad = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x73; 32]);
        let non_canonical = {
            let mut p = valid_x25519;
            p[31] |= 0x80;
            p
        };
        let mut low_order_one = [0u8; 32];
        low_order_one[0] = 1;
        for bad_point in [[0u8; 32], low_order_one, non_canonical] {
            let bad_frame = SignedLanRendezvousFrame::sign(
                &mut kp_bad,
                "xcr-mainnet-2027",
                1,
                bad_point,
                9501,
                now_unix,
                9,
            )
            .expect("sign bad-point frame");
            let wire = bad_frame.encode("xcr-mainnet-2027", 1);
            assert!(
                SignedLanRendezvousFrame::decode_and_verify(&wire, "xcr-mainnet-2027", 1, now_unix)
                    .is_none(),
                "low-order / non-canonical static_x25519 must be rejected by decode_and_verify"
            );
        }

        // Zero port refused by both sign() and try_encode().
        let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x72; 32]);
        assert!(
            SignedLanRendezvousFrame::sign(
                &mut kp,
                "xcr-mainnet-2027",
                1,
                valid_x25519,
                0,
                now_unix,
                1
            )
            .is_none()
        );
    }

    #[test]
    fn dyadic_dht_hierarchy_caps_tier0_announcers_at_1m_and_1b_nodes_and_walks_top_down() {
        assert_eq!(DHT_DYADIC_TIERS, 16);
        assert_eq!(DHT_TARGET_ANNOUNCERS_PER_SHARD, 128);
        assert_eq!(dyadic_tier_shard_count(0), 1);
        assert_eq!(dyadic_tier_shard_count(1), 2);
        assert_eq!(dyadic_tier_shard_count(15), 32_768);
        assert_eq!(dyadic_tier_shard_count(200), 32_768);

        let utc_day = 20_819u64;
        let node_a = Hash32(xcr_crypto::sha3_256(b"dyadic-node-a"));
        let node_b = Hash32(xcr_crypto::sha3_256(b"dyadic-node-b"));

        // Info-hashes are domain-separated across network, day, tier, and shard.
        let ih_main_t0 = dyadic_dht_infohash(NetworkProfile::Mainnet, utc_day, 0, 0);
        let ih_test_t0 = dyadic_dht_infohash(NetworkProfile::TestnetBeta, utc_day, 0, 0);
        let ih_main_t1_s0 = dyadic_dht_infohash(NetworkProfile::Mainnet, utc_day, 1, 0);
        let ih_main_t1_s1 = dyadic_dht_infohash(NetworkProfile::Mainnet, utc_day, 1, 1);
        let ih_main_prev = dyadic_dht_infohash(NetworkProfile::Mainnet, utc_day - 1, 0, 0);
        assert_ne!(ih_main_t0, ih_test_t0);
        assert_ne!(ih_main_t0, ih_main_t1_s0);
        assert_ne!(ih_main_t1_s0, ih_main_t1_s1);
        assert_ne!(ih_main_t0, ih_main_prev);
        // Distinct from legacy sharded hash on same day/shard.
        assert_ne!(
            Some(ih_main_t0),
            network_dht_shard_infohash(NetworkProfile::Mainnet, utc_day, 0)
        );

        // Cold bootstrap plan walks strictly top-down from tier 15 to tier 0 across [day, day - 1].
        let plan = dyadic_cold_bootstrap_query_plan(NetworkProfile::Mainnet, &node_a, utc_day);
        assert_eq!(plan.len(), usize::from(DHT_DYADIC_TIERS) * 2);
        assert_eq!(plan[0].1, 15);
        assert_eq!(plan[1].1, 15);
        assert_eq!(plan[plan.len() - 2].1, 0);
        assert_eq!(plan[plan.len() - 2].2, 0);
        assert_eq!(plan[plan.len() - 1].1, 0);
        assert_eq!(plan[plan.len() - 1].2, 0);
        for pair in plan.windows(2) {
            assert!(pair[0].1 >= pair[1].1, "plan must descend from tier 15..=0");
        }
        // Day 0 deduplicates prev_day == utc_day.
        let plan_day0 = dyadic_cold_bootstrap_query_plan(NetworkProfile::Mainnet, &node_a, 0);
        assert_eq!(plan_day0.len(), usize::from(DHT_DYADIC_TIERS));

        // Small Genesis swarm (N = 64): every node announces on every tier including tier 0.
        for tier in 0..DHT_DYADIC_TIERS {
            assert!(should_announce_dyadic_tier(&node_a, utc_day, tier, 64));
            assert!(should_announce_dyadic_tier(&node_b, utc_day, tier, 64));
        }

        // Empirical scale verification across 50,000 deterministic node IDs:
        // At N = 1_000_000 (sample fraction 1/20): expected ~6.4 hits -> scaled expected <= 256!
        // At N = 1_000_000_000: expected ~0.0064 hits on tier 0 (zero Shard-0 DDoS!) while
        // tier 15 (32,768 shards) scales proportionally (`4,194,304 / 10^9` -> ~210 hits in 50,000).
        let sample_size: u64 = 50_000;
        let mut hits_1m_t0 = 0u64;
        let mut hits_1b_t0 = 0u64;
        let mut hits_1b_t15 = 0u64;
        for i in 0..sample_size {
            let mut raw = [0u8; 32];
            raw[..8].copy_from_slice(&i.to_le_bytes());
            let nid = Hash32(raw);
            if should_announce_dyadic_tier(&nid, utc_day, 0, 1_000_000) {
                hits_1m_t0 += 1;
            }
            if should_announce_dyadic_tier(&nid, utc_day, 0, 1_000_000_000) {
                hits_1b_t0 += 1;
            }
            if should_announce_dyadic_tier(&nid, utc_day, 15, 1_000_000_000) {
                hits_1b_t15 += 1;
            }
        }
        let estimated_1m_tier0 = hits_1m_t0 * (1_000_000 / sample_size);
        assert!(
            estimated_1m_tier0 <= 256,
            "1M-node tier-0 announcer estimate {estimated_1m_tier0} exceeded 256 (raw hits={hits_1m_t0})"
        );
        // At 1B nodes, expected tier-0 announcers across the ENTIRE 1B swarm is 128 (so in 50,000
        // sampled nodes expected hits = 0.0064 -> strictly <= 2).
        assert!(
            hits_1b_t0 <= 2,
            "1B-node tier-0 sample hits {hits_1b_t0} unexpectedly high"
        );
        // At 1B nodes on tier 15 (32,768 shards), expected announcers across all 32,768 shards is
        // 128 * 32,768 = 4,194,304 -> in 50,000 sampled nodes expected ~210 (est per shard <= 256).
        let estimated_1b_t15_per_shard =
            (hits_1b_t15 * (1_000_000_000 / sample_size)) / u64::from(dyadic_tier_shard_count(15));
        assert!(
            (32..=256).contains(&estimated_1b_t15_per_shard),
            "1B-node tier-15 per-shard announcer estimate {estimated_1b_t15_per_shard} out of range (raw hits={hits_1b_t15})"
        );
    }

    #[test]
    fn xdr1_router_cache_roundtrip_canonicalization_and_rejection() {
        let v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 6881));
        let v4_mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(93, 184, 216, 34).to_ipv6_mapped(),
            6881,
            0,
            0,
        ));
        let v6 = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1),
            6881,
            0,
            0,
        ));
        let loopback = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 6881));
        let zero_port = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 0));
        let multicast = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 1), 6881));
        let class_e = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(240, 0, 0, 1), 6881));
        let teredo = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0x0000, 0, 0, 0, 0, 0, 1),
            6881,
            0,
            0,
        ));

        // `encode_dht_routers` filters invalid entries, canonicalizes IPv4-mapped IPv6, and deduplicates.
        let wire = encode_dht_routers(&[zero_port, v4, v4_mapped, multicast, class_e, teredo, v6]);
        assert_eq!(&wire[0..4], &DHT_ROUTERS_MAGIC);
        assert_eq!(wire[4], DHT_ROUTERS_VERSION);
        assert_eq!(u16::from_le_bytes([wire[5], wire[6]]), 2);
        let decoded = decode_dht_routers(&wire).expect("decode XDR1");
        assert_eq!(decoded, alloc::vec![v4, v6]);

        // `try_encode_dht_routers` matches bit-for-bit on valid inputs and rejects invalid/oversized inputs.
        assert_eq!(
            try_encode_dht_routers(&[v4, v4_mapped, v6]),
            Ok(wire.clone())
        );
        assert!(try_encode_dht_routers(&[zero_port]).is_err());
        assert!(try_encode_dht_routers(&[multicast]).is_err());
        assert!(try_encode_dht_routers(&[teredo]).is_err());
        let too_many: Vec<SocketAddr> = (0..=MAX_PERSISTED_DHT_ROUTERS)
            .map(|i| {
                SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(198, 51, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8),
                    6881,
                ))
            })
            .collect();
        assert_eq!(
            try_encode_dht_routers(&too_many),
            Err(WireError::LengthOverflow {
                len: MAX_PERSISTED_DHT_ROUTERS + 1,
                max: MAX_PERSISTED_DHT_ROUTERS,
            })
        );
        let capped = encode_dht_routers(&too_many);
        assert_eq!(
            decode_dht_routers(&capped).unwrap().len(),
            MAX_PERSISTED_DHT_ROUTERS
        );

        // Loopback rejected by production decoder, accepted by loopback test decoder.
        let lb_wire = try_encode_dht_routers(&[loopback]).expect("encode loopback");
        assert!(decode_dht_routers(&lb_wire).is_err());
        assert_eq!(
            decode_dht_routers_allow_loopback(&lb_wire),
            Ok(alloc::vec![loopback])
        );

        // Corrupt magic, version, checksum, truncation, trailing bytes, forged count bomb, oversized file fail closed.
        let mut bad_magic = wire.clone();
        bad_magic[0] = b'Z';
        assert!(decode_dht_routers(&bad_magic).is_err());

        let mut bad_ver = wire.clone();
        bad_ver[4] = 2;
        assert!(decode_dht_routers(&bad_ver).is_err());

        let mut bad_ck = wire.clone();
        let last = bad_ck.len() - 1;
        bad_ck[last] ^= 0x01;
        assert!(decode_dht_routers(&bad_ck).is_err());

        assert!(decode_dht_routers(&wire[..wire.len() - 1]).is_err());

        let mut trailing = wire.clone();
        trailing.push(0);
        assert!(decode_dht_routers(&trailing).is_err());

        // Validly checksummed forged count bomb (`count = 256` with 0 address bytes).
        let mut bomb_body = alloc::vec![b'X', b'D', b'R', b'1', DHT_ROUTERS_VERSION];
        bomb_body.extend_from_slice(&(MAX_PERSISTED_DHT_ROUTERS as u16).to_le_bytes());
        let bomb_ck = domain_hash(DHT_ROUTERS_CHECKSUM_DOMAIN, &[&bomb_body]).0;
        bomb_body.extend_from_slice(&bomb_ck[..8]);
        assert!(decode_dht_routers(&bomb_body).is_err());

        assert!(decode_dht_routers(&alloc::vec![0u8; MAX_DHT_ROUTERS_FILE_BYTES + 1]).is_err());
    }
}
