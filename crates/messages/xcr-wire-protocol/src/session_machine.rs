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

//! Pure, zero-I/O P2P peer admission, subnet bucketing, session rekey/nonce replay protection,
//! and bounded reliable-gossip retry state machines.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Enforces replay-window bounds, rekey thresholds, subnet caps,
//!   pre-authentication amplification limits, and reliable gossip deduplication with explicit
//!   `now_ms: u64` timestamps and deterministic `BTreeMap`/`BTreeSet`/`VecDeque` collections.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, SocketAddr};

use xcr_crypto::domain_hash;
use xcr_primitives::Hash32;

use crate::transport_frame::{PreauthByteCount, PreauthSend, canonical_peer_addr, is_unicast_peer};

/// Registered active domain tag for deterministic session rekey jitter derivation.
const SESSION_REKEY_JITTER_DOMAIN: &str = "XCR.P2P.SESSION_REKEY.V1";

// ── Default Admission, Session, & Gossip Constants ──────────────────────────────────────────────

/// Hard cap on concurrent established peer sessions (`xcr-node` default).
pub const MAX_ESTABLISHED_SESSIONS: usize = 2_048;
/// Dedicated outbound session reserve (`25%` of [`MAX_ESTABLISHED_SESSIONS`]) preventing inbound
/// floods from exhausting outbound peer connectivity.
pub const OUTBOUND_SESSION_RESERVE: usize = MAX_ESTABLISHED_SESSIONS / 4;
/// Maximum concurrent inbound sessions admitted without consuming [`OUTBOUND_SESSION_RESERVE`].
pub const MAX_INBOUND_SESSIONS: usize = MAX_ESTABLISHED_SESSIONS - OUTBOUND_SESSION_RESERVE;
/// Maximum concurrent sessions admitted from any single canonical IP address.
pub const MAX_SESSIONS_PER_IP: usize = 4;
/// Maximum concurrent outbound sessions admitted per IPv4 `/24` or IPv6 `/48` subnet (`S4-12`).
pub const MAX_OUTBOUND_SESSIONS_PER_SUBNET: usize = 4;
/// Maximum concurrent inbound sessions admitted per IPv4 `/24` or IPv6 `/48` subnet so CGNAT /
/// campus subscribers are not starved while outbound eclipse resistance stays strict (`S4-12`).
pub const MAX_INBOUND_SESSIONS_PER_SUBNET: usize = 16;
/// Default outbound per-subnet cap alias matching [`MAX_OUTBOUND_SESSIONS_PER_SUBNET`].
pub const MAX_PEER_SESSIONS_PER_SUBNET: usize = MAX_OUTBOUND_SESSIONS_PER_SUBNET;
/// Default accumulated misbehavior score at which a peer is banned.
pub const DEFAULT_BAN_SCORE_THRESHOLD: u32 = 100;
/// Default peer ban duration in milliseconds (`120` seconds).
pub const DEFAULT_BAN_DURATION_MS: u64 = 120_000;
/// Default cap on tracked peer penalty/ban entries.
pub const DEFAULT_MAX_PENALTY_ENTRIES: usize = 4_096;
/// Default cap on tracked pre-authentication amplification accounting entries.
pub const DEFAULT_MAX_PREAUTH_ENTRIES: usize = 4_096;

/// Sliding anti-replay window size in packets (matches `xcr_crypto::REPLAY_WINDOW_PACKETS`).
pub const SESSION_REPLAY_WINDOW_PACKETS: u64 = 1_024;
/// Default packet count threshold triggering mandatory session key rekey (`2^20`).
pub const DEFAULT_REKEY_PACKET_LIMIT: u64 = 1 << 20;
/// Default key age threshold triggering mandatory session key rekey (`1` hour).
pub const DEFAULT_REKEY_AGE_MS: u64 = 3_600_000;
/// Default session idle expiry in milliseconds (`600` seconds).
pub const DEFAULT_SESSION_IDLE_TIMEOUT_MS: u64 = 600_000;

/// Default retry interval for unacknowledged reliable gossip frames (`400 ms`).
pub const DEFAULT_GOSSIP_RETRY_MS: u64 = 400;
/// Default total transmission attempts before a reliable gossip entry expires.
pub const DEFAULT_GOSSIP_MAX_ATTEMPTS: u8 = 6;
/// Default global cap on unacknowledged reliable gossip entries (`65,536`, preventing 340 ms
/// overflow at `1,000+` TPS, `S4-13`).
pub const DEFAULT_MAX_PENDING_GOSSIP: usize = 65_536;
/// Default per-peer cap on unacknowledged reliable gossip entries.
pub const DEFAULT_MAX_PENDING_GOSSIP_PER_PEER: usize = 32;
/// Default cap on deduplicated inbound `(peer, msg_id)` history (`131,072`, `S4-13`).
pub const DEFAULT_SEEN_GOSSIP_CAP: usize = 131_072;

// ── Subnet Bucketing & Peer Admission Table ─────────────────────────────────────────────────────

/// Routing-prefix bucket for peer eclipse defence, unified 1:1 with
/// `xcr_consensus::IpSubnetBucket` (`S4-12`): IPv4 `/24` (including IPv4-mapped IPv6
/// `::ffff:a.b.c.d`) and IPv6 `/48` (avoiding `/32` consumer-ISP collateral DoS), with dedicated
/// `Unspecified` bucket and `Loopback` exemption.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IpSubnetBucket {
    Loopback,
    Unspecified,
    V4Slash24([u8; 3]),
    V6Slash48([u8; 6]),
}

impl From<xcr_consensus::IpSubnetBucket> for IpSubnetBucket {
    fn from(b: xcr_consensus::IpSubnetBucket) -> Self {
        match b {
            xcr_consensus::IpSubnetBucket::Loopback => Self::Loopback,
            xcr_consensus::IpSubnetBucket::Unspecified => Self::Unspecified,
            xcr_consensus::IpSubnetBucket::V4Slash24(v) => Self::V4Slash24(v),
            xcr_consensus::IpSubnetBucket::V6Slash48(v) => Self::V6Slash48(v),
        }
    }
}

impl From<IpSubnetBucket> for xcr_consensus::IpSubnetBucket {
    fn from(b: IpSubnetBucket) -> Self {
        match b {
            IpSubnetBucket::Loopback => Self::Loopback,
            IpSubnetBucket::Unspecified => Self::Unspecified,
            IpSubnetBucket::V4Slash24(v) => Self::V4Slash24(v),
            IpSubnetBucket::V6Slash48(v) => Self::V6Slash48(v),
        }
    }
}

impl IpSubnetBucket {
    /// Classifies `ip` into its canonical subnet bucket (`Loopback`, `Unspecified`, `V4Slash24`,
    /// or `V6Slash48`), delegating directly to `xcr_consensus::IpSubnetBucket::of_ip` (`S4-12`).
    #[must_use]
    pub fn of_ip(ip: IpAddr) -> Self {
        Self::from(xcr_consensus::IpSubnetBucket::of_ip(ip))
    }

    /// Classifies a socket address after unwrapping IPv4-mapped IPv6.
    #[must_use]
    pub fn of_socket(addr: SocketAddr) -> Self {
        Self::of_ip(canonical_peer_addr(addr).ip())
    }
}

/// Direction of a peer session admission request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PeerDirection {
    Inbound = 0,
    Outbound = 1,
}

const _: () = assert!(core::mem::size_of::<PeerDirection>() == 1);

/// Configuration caps and thresholds enforced by [`PeerAdmissionTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerAdmissionConfig {
    pub max_total_peers: usize,
    pub max_inbound_peers: usize,
    pub max_peers_per_ip: usize,
    /// Per-subnet cap enforced on outbound sessions (default [`MAX_OUTBOUND_SESSIONS_PER_SUBNET`] = `4`).
    pub max_peers_per_subnet: usize,
    /// Per-subnet cap enforced on inbound sessions (default [`MAX_INBOUND_SESSIONS_PER_SUBNET`] = `16`,
    /// `S4-12` CGNAT fairness).
    pub max_inbound_peers_per_subnet: usize,
    pub ban_threshold: u32,
    pub ban_duration_ms: u64,
    pub max_penalty_entries: usize,
    pub max_preauth_entries: usize,
}

impl Default for PeerAdmissionConfig {
    fn default() -> Self {
        Self {
            max_total_peers: MAX_ESTABLISHED_SESSIONS,
            max_inbound_peers: MAX_INBOUND_SESSIONS,
            max_peers_per_ip: MAX_SESSIONS_PER_IP,
            max_peers_per_subnet: MAX_OUTBOUND_SESSIONS_PER_SUBNET,
            max_inbound_peers_per_subnet: MAX_INBOUND_SESSIONS_PER_SUBNET,
            ban_threshold: DEFAULT_BAN_SCORE_THRESHOLD,
            ban_duration_ms: DEFAULT_BAN_DURATION_MS,
            max_penalty_entries: DEFAULT_MAX_PENALTY_ENTRIES,
            max_preauth_entries: DEFAULT_MAX_PREAUTH_ENTRIES,
        }
    }
}

/// Result of a successful [`PeerAdmissionTable::try_admit`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerAdmitOutcome {
    Admitted,
    AlreadyAdmitted,
}

/// Why [`PeerAdmissionTable::try_admit`] refused a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerAdmitError {
    InvalidAddress,
    Banned { until_ms: u64 },
    TotalCapacityFull,
    InboundCapacityFull,
    PerIpCapExceeded,
    SubnetCapExceeded(IpSubnetBucket),
}

impl fmt::Display for PeerAdmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress => f.write_str("peer socket address is not a routable unicast"),
            Self::Banned { until_ms } => write!(f, "peer is banned until {until_ms} ms"),
            Self::TotalCapacityFull => f.write_str("peer table reached total peer capacity"),
            Self::InboundCapacityFull => f.write_str("peer table reached inbound session capacity"),
            Self::PerIpCapExceeded => f.write_str("peer IP reached per-IP session cap"),
            Self::SubnetCapExceeded(b) => write!(f, "peer subnet {b:?} reached per-subnet cap"),
        }
    }
}

impl core::error::Error for PeerAdmitError {}

/// Outcome of recording peer misbehavior points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MisbehaviorVerdict {
    Warned { score: u32, remaining: u32 },
    Banned { score: u32, until_ms: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AdmittedPeerEntry {
    direction: PeerDirection,
    subnet: IpSubnetBucket,
    admitted_at_ms: u64,
    last_seen_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerPenaltyEntry {
    score: u32,
    banned_until_ms: Option<u64>,
    updated_at_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PreauthEntry {
    counts: PreauthByteCount,
    last_activity_ms: u64,
}

/// Pure Sans-I/O peer admission, subnet-bucket, misbehavior/ban, and pre-auth amplification table.
#[derive(Clone, Debug)]
pub struct PeerAdmissionTable {
    config: PeerAdmissionConfig,
    seeds: BTreeSet<SocketAddr>,
    active: BTreeMap<SocketAddr, AdmittedPeerEntry>,
    peer_identities: BTreeMap<SocketAddr, Hash32>,
    ip_counts: BTreeMap<IpAddr, usize>,
    outbound_subnet_counts: BTreeMap<IpSubnetBucket, usize>,
    inbound_subnet_counts: BTreeMap<IpSubnetBucket, usize>,
    inbound_count: usize,
    /// Pre-handshake penalties keyed by canonical [`IpAddr`] (IPv4-mapped IPv6 unwrapped to IPv4)
    /// so UDP source-port rotation cannot evade bans or evict legitimate bans (`07 HIGH-04`).
    penalties: BTreeMap<IpAddr, PeerPenaltyEntry>,
    /// Post-handshake authenticated-peer penalties keyed by cryptographic `peer_id` (`S4-02`),
    /// isolating CGNAT subscribers sharing one public IP from collateral IP-level blackholing.
    identity_penalties: BTreeMap<Hash32, PeerPenaltyEntry>,
    /// Keyed by canonical [`IpAddr`] so UDP source-port rotation shares one pre-auth
    /// amplification budget (`07 HIGH-04`).
    preauth: BTreeMap<IpAddr, PreauthEntry>,
}

impl Default for PeerAdmissionTable {
    fn default() -> Self {
        Self::new(PeerAdmissionConfig::default())
    }
}

impl PeerAdmissionTable {
    /// Creates an empty admission table with the given caps and ban thresholds.
    #[must_use]
    pub fn new(config: PeerAdmissionConfig) -> Self {
        Self {
            config,
            seeds: BTreeSet::new(),
            active: BTreeMap::new(),
            peer_identities: BTreeMap::new(),
            ip_counts: BTreeMap::new(),
            outbound_subnet_counts: BTreeMap::new(),
            inbound_subnet_counts: BTreeMap::new(),
            inbound_count: 0,
            penalties: BTreeMap::new(),
            identity_penalties: BTreeMap::new(),
            preauth: BTreeMap::new(),
        }
    }

    /// Registers an operator seed peer exempt from per-IP and per-subnet admission caps.
    pub fn add_seed_peer(&mut self, addr: SocketAddr) {
        self.seeds.insert(canonical_peer_addr(addr));
    }

    /// Returns whether `addr`'s canonical IP is currently under an active pre-handshake ban at `now_ms`.
    #[must_use]
    pub fn is_banned(&self, addr: SocketAddr, now_ms: u64) -> bool {
        let ip = canonical_peer_addr(addr).ip();
        self.penalties
            .get(&ip)
            .and_then(|p| p.banned_until_ms)
            .is_some_and(|until| now_ms < until)
    }

    /// Returns whether authenticated identity `peer_id` is currently banned at `now_ms` (`S4-02`).
    #[must_use]
    pub fn is_identity_banned(&self, peer_id: &Hash32, now_ms: u64) -> bool {
        self.identity_penalties
            .get(peer_id)
            .and_then(|p| p.banned_until_ms)
            .is_some_and(|until| now_ms < until)
    }

    /// Returns the authenticated identity `peer_id`'s current misbehavior score at `now_ms`
    /// (`0` after a ban has expired, `S4-02`).
    #[must_use]
    pub fn identity_misbehavior_score(&self, peer_id: &Hash32, now_ms: u64) -> u32 {
        let Some(entry) = self.identity_penalties.get(peer_id) else {
            return 0;
        };
        if let Some(until) = entry.banned_until_ms
            && now_ms >= until
        {
            return 0;
        }
        entry.score
    }

    /// Binds an established socket `addr` to its authenticated cryptographic `peer_id` after the
    /// handshake completes (`S4-02`). Rejects and evicts `addr` if `peer_id` is currently banned.
    pub fn bind_peer_identity(
        &mut self,
        addr: SocketAddr,
        peer_id: Hash32,
        now_ms: u64,
    ) -> Result<(), PeerAdmitError> {
        let canonical = canonical_peer_addr(addr);
        if let Some(entry) = self.identity_penalties.get(&peer_id).copied()
            && let Some(until_ms) = entry.banned_until_ms
        {
            if now_ms < until_ms {
                self.remove_peer(canonical);
                return Err(PeerAdmitError::Banned { until_ms });
            }
            self.identity_penalties.remove(&peer_id);
        }
        if self.active.contains_key(&canonical) {
            self.peer_identities.insert(canonical, peer_id);
        }
        Ok(())
    }

    /// Returns the peer IP's current misbehavior score at `now_ms` (`0` after a ban has expired).
    #[must_use]
    pub fn misbehavior_score(&self, addr: SocketAddr, now_ms: u64) -> u32 {
        let ip = canonical_peer_addr(addr).ip();
        let Some(entry) = self.penalties.get(&ip) else {
            return 0;
        };
        if let Some(until) = entry.banned_until_ms
            && now_ms >= until
        {
            return 0;
        }
        entry.score
    }

    /// Attempts to admit `addr` in `direction` at `now_ms`, enforcing unicast validation,
    /// active IP-level bans, total/inbound capacity, per-IP caps, and separate outbound/inbound
    /// IPv4 `/24` + IPv6 `/48` subnet caps (`S4-12`).
    pub fn try_admit(
        &mut self,
        addr: SocketAddr,
        direction: PeerDirection,
        now_ms: u64,
    ) -> Result<PeerAdmitOutcome, PeerAdmitError> {
        let canonical = canonical_peer_addr(addr);
        if !is_unicast_peer(&canonical) {
            return Err(PeerAdmitError::InvalidAddress);
        }
        let ip = canonical.ip();
        if let Some(entry) = self.penalties.get(&ip).copied()
            && let Some(until_ms) = entry.banned_until_ms
        {
            if now_ms < until_ms {
                return Err(PeerAdmitError::Banned { until_ms });
            }
            self.penalties.remove(&ip);
        }
        if let Some(existing) = self.active.get_mut(&canonical) {
            existing.last_seen_ms = existing.last_seen_ms.max(now_ms);
            return Ok(PeerAdmitOutcome::AlreadyAdmitted);
        }
        if self.active.len() >= self.config.max_total_peers {
            return Err(PeerAdmitError::TotalCapacityFull);
        }
        if direction == PeerDirection::Inbound
            && self.inbound_count >= self.config.max_inbound_peers
        {
            return Err(PeerAdmitError::InboundCapacityFull);
        }
        let subnet = IpSubnetBucket::of_ip(canonical.ip());
        let is_exempt = subnet == IpSubnetBucket::Loopback || self.seeds.contains(&canonical);
        if !is_exempt {
            let ip_used = self.ip_counts.get(&canonical.ip()).copied().unwrap_or(0);
            if ip_used >= self.config.max_peers_per_ip {
                return Err(PeerAdmitError::PerIpCapExceeded);
            }
            let (subnet_used, subnet_cap) = match direction {
                PeerDirection::Outbound => (
                    self.outbound_subnet_count(subnet),
                    self.config.max_peers_per_subnet,
                ),
                PeerDirection::Inbound => (
                    self.inbound_subnet_count(subnet),
                    self.config.max_inbound_peers_per_subnet,
                ),
            };
            if subnet_used >= subnet_cap {
                return Err(PeerAdmitError::SubnetCapExceeded(subnet));
            }
        }
        self.active.insert(
            canonical,
            AdmittedPeerEntry {
                direction,
                subnet,
                admitted_at_ms: now_ms,
                last_seen_ms: now_ms,
            },
        );
        match direction {
            PeerDirection::Inbound => {
                self.inbound_count = self.inbound_count.saturating_add(1);
                *self.inbound_subnet_counts.entry(subnet).or_insert(0) += 1;
            }
            PeerDirection::Outbound => {
                *self.outbound_subnet_counts.entry(subnet).or_insert(0) += 1;
            }
        }
        *self.ip_counts.entry(canonical.ip()).or_insert(0) += 1;
        Ok(PeerAdmitOutcome::Admitted)
    }

    /// Removes `addr` from the active peer table, freeing its IP and directional subnet slots.
    pub fn remove_peer(&mut self, addr: SocketAddr) -> bool {
        let canonical = canonical_peer_addr(addr);
        let Some(entry) = self.active.remove(&canonical) else {
            return false;
        };
        self.peer_identities.remove(&canonical);
        match entry.direction {
            PeerDirection::Inbound => {
                self.inbound_count = self.inbound_count.saturating_sub(1);
                if let Some(c) = self.inbound_subnet_counts.get_mut(&entry.subnet) {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        self.inbound_subnet_counts.remove(&entry.subnet);
                    }
                }
            }
            PeerDirection::Outbound => {
                if let Some(c) = self.outbound_subnet_counts.get_mut(&entry.subnet) {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        self.outbound_subnet_counts.remove(&entry.subnet);
                    }
                }
            }
        }
        if let Some(c) = self.ip_counts.get_mut(&canonical.ip()) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.ip_counts.remove(&canonical.ip());
            }
        }
        true
    }

    /// Records post-handshake misbehavior against authenticated `peer_id` at `addr` (`S4-02`).
    ///
    /// Unlike [`Self::record_misbehavior`], this NEVER installs an IP-level ban and NEVER evicts
    /// unrelated sessions sharing `addr`'s public IP (preventing CGNAT collateral blackholing).
    /// When `ban_threshold` is reached, `peer_id` is banned for `ban_duration_ms` and only `addr`
    /// (plus any other sockets explicitly bound to `peer_id`) is evicted.
    pub fn record_identity_misbehavior(
        &mut self,
        peer_id: &Hash32,
        addr: SocketAddr,
        points: u32,
        now_ms: u64,
    ) -> MisbehaviorVerdict {
        let mut entry = match self.identity_penalties.get(peer_id).copied() {
            Some(existing) if existing.banned_until_ms.is_some_and(|u| now_ms >= u) => {
                PeerPenaltyEntry {
                    score: 0,
                    banned_until_ms: None,
                    updated_at_ms: now_ms,
                }
            }
            Some(existing) => existing,
            None => PeerPenaltyEntry {
                score: 0,
                banned_until_ms: None,
                updated_at_ms: now_ms,
            },
        };
        entry.score = entry.score.saturating_add(points);
        entry.updated_at_ms = now_ms;

        if !self.identity_penalties.contains_key(peer_id)
            && self.config.max_penalty_entries > 0
            && self.identity_penalties.len() >= self.config.max_penalty_entries
        {
            self.prune_expired_bans(now_ms);
            if self.identity_penalties.len() >= self.config.max_penalty_entries
                && let Some(evict_key) = self
                    .identity_penalties
                    .iter()
                    .min_by_key(|(k, v)| {
                        (v.banned_until_ms.is_some(), v.score, v.updated_at_ms, *k)
                    })
                    .map(|(k, _)| *k)
            {
                self.identity_penalties.remove(&evict_key);
            }
        }

        let threshold = self.config.ban_threshold.max(1);
        if entry.score >= threshold {
            let until_ms = now_ms.saturating_add(self.config.ban_duration_ms);
            entry.banned_until_ms = Some(
                entry
                    .banned_until_ms
                    .map_or(until_ms, |prev| prev.max(until_ms)),
            );
            self.identity_penalties.insert(*peer_id, entry);
            let canonical = canonical_peer_addr(addr);
            self.remove_peer(canonical);
            let bound_to_peer: Vec<SocketAddr> = self
                .peer_identities
                .iter()
                .filter_map(|(&sa, id)| (id == peer_id).then_some(sa))
                .collect();
            for sa in bound_to_peer {
                self.remove_peer(sa);
            }
            return MisbehaviorVerdict::Banned {
                score: entry.score,
                until_ms: entry.banned_until_ms.unwrap_or(until_ms),
            };
        }
        self.identity_penalties.insert(*peer_id, entry);
        MisbehaviorVerdict::Warned {
            score: entry.score,
            remaining: threshold.saturating_sub(entry.score),
        }
    }

    /// Adds `points` to `addr`'s canonical IP misbehavior score at `now_ms`. Once the score
    /// reaches `ban_threshold`, all active sockets from that IP are evicted and the IP is banned
    /// for `ban_duration_ms`.
    pub fn record_misbehavior(
        &mut self,
        addr: SocketAddr,
        points: u32,
        now_ms: u64,
    ) -> MisbehaviorVerdict {
        let ip = canonical_peer_addr(addr).ip();
        let mut entry = match self.penalties.get(&ip).copied() {
            Some(existing) if existing.banned_until_ms.is_some_and(|u| now_ms >= u) => {
                PeerPenaltyEntry {
                    score: 0,
                    banned_until_ms: None,
                    updated_at_ms: now_ms,
                }
            }
            Some(existing) => existing,
            None => PeerPenaltyEntry {
                score: 0,
                banned_until_ms: None,
                updated_at_ms: now_ms,
            },
        };
        entry.score = entry.score.saturating_add(points);
        entry.updated_at_ms = now_ms;

        if !self.penalties.contains_key(&ip)
            && self.config.max_penalty_entries > 0
            && self.penalties.len() >= self.config.max_penalty_entries
        {
            self.prune_expired_bans(now_ms);
            if self.penalties.len() >= self.config.max_penalty_entries
                && let Some(evict_key) = self
                    .penalties
                    .iter()
                    .min_by_key(|(k, v)| {
                        (v.banned_until_ms.is_some(), v.score, v.updated_at_ms, *k)
                    })
                    .map(|(k, _)| *k)
            {
                self.penalties.remove(&evict_key);
            }
        }

        let threshold = self.config.ban_threshold.max(1);
        if entry.score >= threshold {
            let until_ms = now_ms.saturating_add(self.config.ban_duration_ms);
            entry.banned_until_ms = Some(
                entry
                    .banned_until_ms
                    .map_or(until_ms, |prev| prev.max(until_ms)),
            );
            self.penalties.insert(ip, entry);
            let to_evict: Vec<SocketAddr> = self
                .active
                .keys()
                .copied()
                .filter(|sa| sa.ip() == ip)
                .collect();
            for sa in to_evict {
                self.remove_peer(sa);
            }
            return MisbehaviorVerdict::Banned {
                score: entry.score,
                until_ms: entry.banned_until_ms.unwrap_or(until_ms),
            };
        }
        self.penalties.insert(ip, entry);
        MisbehaviorVerdict::Warned {
            score: entry.score,
            remaining: threshold.saturating_sub(entry.score),
        }
    }

    /// Removes all IP and identity bans that have expired by `now_ms`, returning how many entries
    /// were cleared.
    pub fn prune_expired_bans(&mut self, now_ms: u64) -> usize {
        let before = self.penalties.len() + self.identity_penalties.len();
        self.penalties
            .retain(|_, p| !p.banned_until_ms.is_some_and(|until| now_ms >= until));
        self.identity_penalties
            .retain(|_, p| !p.banned_until_ms.is_some_and(|until| now_ms >= until));
        before.saturating_sub(self.penalties.len() + self.identity_penalties.len())
    }

    /// Notes `nbytes` received from an unauthenticated source `addr`'s canonical IP at `now_ms`.
    pub fn note_preauth_received(&mut self, addr: SocketAddr, nbytes: u64, now_ms: u64) {
        let ip = canonical_peer_addr(addr).ip();
        self.ensure_preauth_capacity(&ip);
        let entry = self.preauth.entry(ip).or_insert(PreauthEntry {
            counts: PreauthByteCount::default(),
            last_activity_ms: now_ms,
        });
        entry.counts.note_received(nbytes);
        entry.last_activity_ms = entry.last_activity_ms.max(now_ms);
    }

    /// Checks and accounts for an outbound pre-authentication datagram of `outgoing` bytes to
    /// `addr`'s canonical IP under [`PreauthByteCount`]'s amplification bounds.
    pub fn allow_preauth_send(
        &mut self,
        addr: SocketAddr,
        outgoing: u64,
        kind: PreauthSend,
        now_ms: u64,
    ) -> bool {
        let canonical = canonical_peer_addr(addr);
        if self.is_banned(canonical, now_ms) {
            return false;
        }
        let ip = canonical.ip();
        self.ensure_preauth_capacity(&ip);
        let entry = self.preauth.entry(ip).or_insert(PreauthEntry {
            counts: PreauthByteCount::default(),
            last_activity_ms: now_ms,
        });
        entry.last_activity_ms = entry.last_activity_ms.max(now_ms);
        entry.counts.allow(outgoing, kind)
    }

    /// Clears pre-authentication amplification state for `addr`'s canonical IP once a session is
    /// established.
    pub fn clear_preauth(&mut self, addr: SocketAddr) -> bool {
        self.preauth
            .remove(&canonical_peer_addr(addr).ip())
            .is_some()
    }

    /// Returns the tracked pre-authentication byte counters for `addr`'s canonical IP, if any.
    #[must_use]
    pub fn preauth_counts(&self, addr: SocketAddr) -> Option<PreauthByteCount> {
        self.preauth
            .get(&canonical_peer_addr(addr).ip())
            .map(|e| e.counts)
    }

    fn ensure_preauth_capacity(&mut self, incoming: &IpAddr) {
        if self.preauth.contains_key(incoming) || self.config.max_preauth_entries == 0 {
            return;
        }
        while self.preauth.len() >= self.config.max_preauth_entries {
            let Some(oldest) = self
                .preauth
                .iter()
                .min_by_key(|(k, v)| (v.last_activity_ms, *k))
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.preauth.remove(&oldest);
        }
    }

    /// Total number of currently admitted peers.
    #[must_use]
    pub fn active_len(&self) -> usize {
        self.active.len()
    }

    /// Number of currently admitted inbound peers.
    #[must_use]
    pub const fn inbound_len(&self) -> usize {
        self.inbound_count
    }

    /// Number of currently admitted outbound peers.
    #[must_use]
    pub fn outbound_len(&self) -> usize {
        self.active.len().saturating_sub(self.inbound_count)
    }

    /// Returns `true` if `addr` is currently admitted.
    #[must_use]
    pub fn contains(&self, addr: SocketAddr) -> bool {
        self.active.contains_key(&canonical_peer_addr(addr))
    }

    /// Total number of currently admitted peers (outbound + inbound) in `bucket`.
    #[must_use]
    pub fn subnet_count(&self, bucket: IpSubnetBucket) -> usize {
        self.outbound_subnet_count(bucket)
            .saturating_add(self.inbound_subnet_count(bucket))
    }

    /// Number of currently admitted outbound peers in `bucket`.
    #[must_use]
    pub fn outbound_subnet_count(&self, bucket: IpSubnetBucket) -> usize {
        self.outbound_subnet_counts
            .get(&bucket)
            .copied()
            .unwrap_or(0)
    }

    /// Number of currently admitted inbound peers in `bucket`.
    #[must_use]
    pub fn inbound_subnet_count(&self, bucket: IpSubnetBucket) -> usize {
        self.inbound_subnet_counts
            .get(&bucket)
            .copied()
            .unwrap_or(0)
    }

    /// Timestamp when `addr` was admitted, if currently active.
    #[must_use]
    pub fn admitted_at_ms(&self, addr: SocketAddr) -> Option<u64> {
        self.active
            .get(&canonical_peer_addr(addr))
            .map(|e| e.admitted_at_ms)
    }
}

// ── Session Rekey Policy & Nonce / Replay Guard ─────────────────────────────────────────────────

/// Reason why a session must rekey before sending additional packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RekeyReason {
    PacketLimitReached,
    KeyAgeElapsed,
}

/// Errors produced by [`SessionNonceGuard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionGuardError {
    IdleExpired,
    NonceExhausted,
    RekeyRequired(RekeyReason),
    InvalidZeroNonce,
    ReplayOutOfWindow,
    ReplayDuplicate,
}

impl fmt::Display for SessionGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdleExpired => f.write_str("session expired due to inactivity"),
            Self::NonceExhausted => f.write_str("session 64-bit transmit nonce space exhausted"),
            Self::RekeyRequired(RekeyReason::PacketLimitReached) => {
                f.write_str("session reached packet rekey limit")
            }
            Self::RekeyRequired(RekeyReason::KeyAgeElapsed) => {
                f.write_str("session reached key age rekey limit")
            }
            Self::InvalidZeroNonce => f.write_str("session packet nonce 0 is invalid"),
            Self::ReplayOutOfWindow => f.write_str("packet nonce falls behind the replay window"),
            Self::ReplayDuplicate => f.write_str("packet nonce was already accepted"),
        }
    }
}

impl core::error::Error for SessionGuardError {}

/// Policy parameters governing mandatory session rekey and idle expiry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionRekeyPolicy {
    pub max_packets_per_key: u64,
    pub max_key_age_ms: u64,
    pub idle_timeout_ms: u64,
}

impl Default for SessionRekeyPolicy {
    fn default() -> Self {
        Self {
            max_packets_per_key: DEFAULT_REKEY_PACKET_LIMIT,
            max_key_age_ms: DEFAULT_REKEY_AGE_MS,
            idle_timeout_ms: DEFAULT_SESSION_IDLE_TIMEOUT_MS,
        }
    }
}

impl SessionRekeyPolicy {
    /// Checks whether a session with `packets_since_rekey` sent under a key established at
    /// `key_born_ms` must rekey at `now_ms`.
    #[must_use]
    pub const fn needs_rekey(
        &self,
        packets_since_rekey: u64,
        key_born_ms: u64,
        now_ms: u64,
    ) -> Option<RekeyReason> {
        if self.max_packets_per_key > 0 && packets_since_rekey >= self.max_packets_per_key {
            return Some(RekeyReason::PacketLimitReached);
        }
        if self.max_key_age_ms > 0 && now_ms.saturating_sub(key_born_ms) >= self.max_key_age_ms {
            return Some(RekeyReason::KeyAgeElapsed);
        }
        None
    }

    /// Returns `true` when inactivity since `last_activity_ms` reached `idle_timeout_ms`.
    #[must_use]
    pub const fn is_idle_expired(&self, last_activity_ms: u64, now_ms: u64) -> bool {
        self.idle_timeout_ms > 0 && now_ms.saturating_sub(last_activity_ms) >= self.idle_timeout_ms
    }
}

/// Pure Sans-I/O monotonic send-nonce allocator, 1,024-packet sliding receive replay window,
/// proactive jittered soft-rekey scheduler (`S4-03`), mandatory hard rekey gate, and session idle
/// timeout guard.
///
/// # Examples
///
/// ```
/// use xcr_wire_protocol::session_machine::{SessionNonceGuard, SessionRekeyPolicy};
///
/// let mut guard = SessionNonceGuard::new(SessionRekeyPolicy::default(), 1_000);
/// let n1 = guard.next_send_nonce(1_010).unwrap();
/// let n2 = guard.next_send_nonce(1_020).unwrap();
/// assert_eq!((n1, n2), (1, 2));
/// assert!(guard.check_rx_nonce(1).is_ok());
/// guard.accept_rx_nonce(1, 1_030).unwrap();
/// assert!(guard.check_rx_nonce(1).is_err());
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct SessionNonceGuard {
    policy: SessionRekeyPolicy,
    soft_rekey_age_ms: u64,
    soft_rekey_packets: u64,
    jitter_seed: Option<[u8; 32]>,
    next_tx_nonce: u64,
    packets_since_rekey: u64,
    rekey_epoch: u64,
    key_born_ms: u64,
    last_activity_ms: u64,
    highest_rx_nonce: u64,
    rx_window_bitmap: [u64; 16],
}

impl SessionNonceGuard {
    const fn compute_soft_rekey_packets(max_packets: u64) -> u64 {
        if max_packets == 0 {
            return 0;
        }
        let raw = ((max_packets as u128).saturating_mul(75) / 100) as u64;
        if raw == 0 {
            1
        } else if max_packets > 1 && raw >= max_packets {
            max_packets - 1
        } else {
            raw
        }
    }

    const fn compute_soft_rekey_age_ms(max_age_ms: u64, pct: u64) -> u64 {
        if max_age_ms == 0 {
            return 0;
        }
        let clamped_pct = if pct < 75 {
            75
        } else if pct > 90 {
            90
        } else {
            pct
        };
        let raw = ((max_age_ms as u128).saturating_mul(clamped_pct as u128) / 100) as u64;
        if raw == 0 {
            1
        } else if max_age_ms > 1 && raw >= max_age_ms {
            max_age_ms - 1
        } else {
            raw
        }
    }

    fn jitter_pct_for_epoch(session_seed: &[u8; 32], rekey_epoch: u64) -> u64 {
        let digest = domain_hash(
            SESSION_REKEY_JITTER_DOMAIN,
            &[b"soft-jitter", session_seed, &rekey_epoch.to_le_bytes()],
        );
        let raw = u64::from_le_bytes([
            digest.0[0],
            digest.0[1],
            digest.0[2],
            digest.0[3],
            digest.0[4],
            digest.0[5],
            digest.0[6],
            digest.0[7],
        ]);
        75 + (raw % 16)
    }

    /// Initializes a guard for a freshly established session at `now_ms` with deterministic baseline
    /// `75%` soft-rekey thresholds.
    #[must_use]
    pub const fn new(policy: SessionRekeyPolicy, now_ms: u64) -> Self {
        Self {
            policy,
            soft_rekey_age_ms: Self::compute_soft_rekey_age_ms(policy.max_key_age_ms, 75),
            soft_rekey_packets: Self::compute_soft_rekey_packets(policy.max_packets_per_key),
            jitter_seed: None,
            next_tx_nonce: 1,
            packets_since_rekey: 0,
            rekey_epoch: 0,
            key_born_ms: now_ms,
            last_activity_ms: now_ms,
            highest_rx_nonce: 0,
            rx_window_bitmap: [0u64; 16],
        }
    }

    /// Initializes a guard with deterministic `75%..=90%` jittered `soft_rekey_age_ms` derived
    /// from `session_seed` (`session_id` or `peer_seed`, `S4-03`), preventing synchronized rekey
    /// storms across fleets while initiating background re-handshake before `needs_rekey` blocks.
    #[must_use]
    pub fn new_with_jitter(
        policy: SessionRekeyPolicy,
        now_ms: u64,
        session_seed: [u8; 32],
    ) -> Self {
        let pct = Self::jitter_pct_for_epoch(&session_seed, 0);
        Self {
            policy,
            soft_rekey_age_ms: Self::compute_soft_rekey_age_ms(policy.max_key_age_ms, pct),
            soft_rekey_packets: Self::compute_soft_rekey_packets(policy.max_packets_per_key),
            jitter_seed: Some(session_seed),
            next_tx_nonce: 1,
            packets_since_rekey: 0,
            rekey_epoch: 0,
            key_born_ms: now_ms,
            last_activity_ms: now_ms,
            highest_rx_nonce: 0,
            rx_window_bitmap: [0u64; 16],
        }
    }

    /// Proactive soft-rekey age threshold in milliseconds (`75%..=90%` of `max_key_age_ms`).
    #[must_use]
    pub const fn soft_rekey_age_ms(&self) -> u64 {
        self.soft_rekey_age_ms
    }

    /// Proactive soft-rekey packet threshold (`75%` of `max_packets_per_key`).
    #[must_use]
    pub const fn soft_rekey_packets(&self) -> u64 {
        self.soft_rekey_packets
    }

    /// Returns `true` when the session should initiate a background proactive re-handshake
    /// (`75%..=90%` of key age or `75%` of packet budget), BEFORE hard fail-closed
    /// [`Self::needs_rekey`] blocks `next_send_nonce` (`S4-03`).
    #[must_use]
    pub const fn soft_rekey_due(&self, now_ms: u64) -> bool {
        if self.soft_rekey_packets > 0 && self.packets_since_rekey >= self.soft_rekey_packets {
            return true;
        }
        if self.soft_rekey_age_ms > 0
            && now_ms.saturating_sub(self.key_born_ms) >= self.soft_rekey_age_ms
        {
            return true;
        }
        self.needs_rekey(now_ms).is_some()
    }

    /// Returns whether the session is idle-expired at `now_ms`.
    #[must_use]
    pub const fn is_idle(&self, now_ms: u64) -> bool {
        self.policy.is_idle_expired(self.last_activity_ms, now_ms)
    }

    /// Returns the reason the session must rekey at `now_ms`, if any.
    #[must_use]
    pub const fn needs_rekey(&self, now_ms: u64) -> Option<RekeyReason> {
        self.policy
            .needs_rekey(self.packets_since_rekey, self.key_born_ms, now_ms)
    }

    /// Allocates the next strictly monotonic non-zero send nonce, refusing if the session is
    /// idle-expired, requires a rekey, or exhausted its 64-bit nonce space.
    pub fn next_send_nonce(&mut self, now_ms: u64) -> Result<u64, SessionGuardError> {
        if self.is_idle(now_ms) {
            return Err(SessionGuardError::IdleExpired);
        }
        if let Some(reason) = self.needs_rekey(now_ms) {
            return Err(SessionGuardError::RekeyRequired(reason));
        }
        let nonce = self.next_tx_nonce;
        if nonce == 0 {
            return Err(SessionGuardError::NonceExhausted);
        }
        self.next_tx_nonce = nonce.checked_add(1).unwrap_or(0);
        self.packets_since_rekey = self.packets_since_rekey.saturating_add(1);
        self.last_activity_ms = self.last_activity_ms.max(now_ms);
        Ok(nonce)
    }

    /// Checks whether inbound `nonce` passes the 1,024-packet sliding anti-replay window without
    /// mutating state (call before AEAD decryption).
    pub fn check_rx_nonce(&self, nonce: u64) -> Result<(), SessionGuardError> {
        if nonce == 0 {
            return Err(SessionGuardError::InvalidZeroNonce);
        }
        if nonce <= self.highest_rx_nonce {
            let delta = self.highest_rx_nonce - nonce;
            if delta >= SESSION_REPLAY_WINDOW_PACKETS {
                return Err(SessionGuardError::ReplayOutOfWindow);
            }
            let word = (delta >> 6) as usize;
            let bit = delta & 63;
            if ((self.rx_window_bitmap[word] >> bit) & 1) == 1 {
                return Err(SessionGuardError::ReplayDuplicate);
            }
        }
        Ok(())
    }

    /// Records an authenticated inbound `nonce` into the 1,024-packet sliding anti-replay window
    /// and refreshes session activity at `now_ms`.
    pub fn accept_rx_nonce(&mut self, nonce: u64, now_ms: u64) -> Result<(), SessionGuardError> {
        if self.is_idle(now_ms) {
            return Err(SessionGuardError::IdleExpired);
        }
        self.check_rx_nonce(nonce)?;
        if nonce > self.highest_rx_nonce {
            let shift = nonce - self.highest_rx_nonce;
            if shift >= SESSION_REPLAY_WINDOW_PACKETS {
                self.rx_window_bitmap = [0u64; 16];
                self.rx_window_bitmap[0] = 1;
            } else {
                let word_shift = (shift >> 6) as usize;
                let bit_shift = (shift & 63) as u32;
                for i in (0..16).rev() {
                    if i < word_shift {
                        self.rx_window_bitmap[i] = 0;
                    } else {
                        let mut v = self.rx_window_bitmap[i - word_shift] << bit_shift;
                        if bit_shift > 0 && i > word_shift {
                            v |= self.rx_window_bitmap[i - word_shift - 1] >> (64 - bit_shift);
                        }
                        self.rx_window_bitmap[i] = v;
                    }
                }
                self.rx_window_bitmap[0] |= 1;
            }
            self.highest_rx_nonce = nonce;
        } else {
            let delta = self.highest_rx_nonce - nonce;
            self.rx_window_bitmap[(delta >> 6) as usize] |= 1u64 << (delta & 63);
        }
        self.last_activity_ms = self.last_activity_ms.max(now_ms);
        Ok(())
    }

    /// Records completion of a symmetric key ratchet at `now_ms`, advancing `rekey_epoch` and
    /// resetting per-key packet/age counters (and re-jittering `soft_rekey_age_ms` when seeded)
    /// while keeping `next_tx_nonce` strictly monotonic.
    pub fn complete_rekey(&mut self, now_ms: u64) {
        self.rekey_epoch = self.rekey_epoch.saturating_add(1);
        self.packets_since_rekey = 0;
        self.key_born_ms = now_ms;
        self.last_activity_ms = self.last_activity_ms.max(now_ms);
        if let Some(seed) = self.jitter_seed {
            let pct = Self::jitter_pct_for_epoch(&seed, self.rekey_epoch);
            self.soft_rekey_age_ms =
                Self::compute_soft_rekey_age_ms(self.policy.max_key_age_ms, pct);
        }
    }

    /// Current rekey epoch counter.
    #[must_use]
    pub const fn rekey_epoch(&self) -> u64 {
        self.rekey_epoch
    }

    /// Number of packets sent since the current key was established.
    #[must_use]
    pub const fn packets_since_rekey(&self) -> u64 {
        self.packets_since_rekey
    }

    /// Highest authenticated receive nonce accepted so far.
    #[must_use]
    pub const fn highest_rx_nonce(&self) -> u64 {
        self.highest_rx_nonce
    }

    /// Most recent send or receive timestamp recorded by this guard.
    #[must_use]
    pub const fn last_activity_ms(&self) -> u64 {
        self.last_activity_ms
    }

    /// Next send nonce to be allocated (`None` if the 64-bit nonce space is exhausted).
    #[must_use]
    pub const fn peek_next_tx_nonce(&self) -> Option<u64> {
        if self.next_tx_nonce == 0 {
            None
        } else {
            Some(self.next_tx_nonce)
        }
    }
}

// ── Bounded Deduplicated Reliable-Gossip Retry Queue ────────────────────────────────────────────

/// Configuration bounds for [`GossipRetryQueue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GossipRetryConfig {
    pub retry_interval_ms: u64,
    pub max_attempts: u8,
    pub max_pending_total: usize,
    pub max_pending_per_peer: usize,
    pub max_seen_inbound: usize,
}

impl Default for GossipRetryConfig {
    fn default() -> Self {
        Self {
            retry_interval_ms: DEFAULT_GOSSIP_RETRY_MS,
            max_attempts: DEFAULT_GOSSIP_MAX_ATTEMPTS,
            max_pending_total: DEFAULT_MAX_PENDING_GOSSIP,
            max_pending_per_peer: DEFAULT_MAX_PENDING_GOSSIP_PER_PEER,
            max_seen_inbound: DEFAULT_SEEN_GOSSIP_CAP,
        }
    }
}

/// Entry tracked in [`GossipRetryQueue`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingGossipItem {
    pub msg_id: u64,
    pub target_peer: SocketAddr,
    pub payload: Vec<u8>,
    pub attempts: u8,
    pub next_retry_ms: u64,
}

/// Action emitted by [`GossipRetryQueue::poll_due`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GossipRetryAction {
    Resend {
        msg_id: u64,
        target_peer: SocketAddr,
        payload: Vec<u8>,
        attempt: u8,
    },
    Exhausted {
        msg_id: u64,
        target_peer: SocketAddr,
    },
}

/// Pure Sans-I/O bounded deduplicated reliable-gossip outbox tracking
/// `(msg_id, target_peer, attempts, next_retry_ms)` with deterministic eviction and ack removal.
#[derive(Clone, Debug)]
pub struct GossipRetryQueue {
    config: GossipRetryConfig,
    pending: BTreeMap<(SocketAddr, u64), PendingGossipItem>,
    seen_inbound: BTreeSet<(SocketAddr, u64)>,
    seen_inbound_order: VecDeque<(SocketAddr, u64)>,
}

impl Default for GossipRetryQueue {
    fn default() -> Self {
        Self::new(GossipRetryConfig::default())
    }
}

impl GossipRetryQueue {
    /// Creates an empty retry queue with the given bounds.
    #[must_use]
    pub fn new(config: GossipRetryConfig) -> Self {
        Self {
            config,
            pending: BTreeMap::new(),
            seen_inbound: BTreeSet::new(),
            seen_inbound_order: VecDeque::new(),
        }
    }

    /// Enqueues an initially-sent reliable gossip copy for `(target_peer, msg_id)` at `now_ms`.
    ///
    /// Returns `false` if `(target_peer, msg_id)` is already queued or if the queue capacity is 0.
    /// Evicts deterministically by `(next_retry_ms, target_peer, msg_id)` when per-peer or global
    /// limits are reached.
    pub fn enqueue(
        &mut self,
        msg_id: u64,
        target_peer: SocketAddr,
        payload: Vec<u8>,
        now_ms: u64,
    ) -> bool {
        if self.config.max_pending_total == 0 || self.config.max_pending_per_peer == 0 {
            return false;
        }
        let target_peer = canonical_peer_addr(target_peer);
        let key = (target_peer, msg_id);
        if self.pending.contains_key(&key) {
            return false;
        }
        let peer_range = (target_peer, 0)..=(target_peer, u64::MAX);
        let peer_count = self.pending.range(peer_range.clone()).count();
        if peer_count >= self.config.max_pending_per_peer
            && let Some(oldest_for_peer) = self
                .pending
                .range(peer_range)
                .min_by_key(|((_, id), item)| (item.next_retry_ms, *id))
                .map(|(k, _)| *k)
        {
            self.pending.remove(&oldest_for_peer);
        }
        while self.pending.len() >= self.config.max_pending_total {
            let Some(oldest) = self
                .pending
                .iter()
                .min_by_key(|((peer, id), item)| (item.next_retry_ms, *peer, *id))
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.pending.remove(&oldest);
        }
        let next_retry_ms = now_ms.saturating_add(self.config.retry_interval_ms);
        self.pending.insert(
            key,
            PendingGossipItem {
                msg_id,
                target_peer,
                payload,
                attempts: 1,
                next_retry_ms,
            },
        );
        true
    }

    /// Removes `(target_peer, msg_id)` upon receiving a peer acknowledgement.
    pub fn ack(&mut self, target_peer: SocketAddr, msg_id: u64) -> bool {
        let key = (canonical_peer_addr(target_peer), msg_id);
        self.pending.remove(&key).is_some()
    }

    /// Drops all pending gossip entries queued for `target_peer`, returning how many were removed.
    pub fn remove_peer(&mut self, target_peer: SocketAddr) -> usize {
        let target_peer = canonical_peer_addr(target_peer);
        let keys: Vec<(SocketAddr, u64)> = self
            .pending
            .range((target_peer, 0)..=(target_peer, u64::MAX))
            .map(|(k, _)| *k)
            .collect();
        let removed = keys.len();
        for k in keys {
            self.pending.remove(&k);
        }
        removed
    }

    /// Evaluates due retries at `now_ms`, emitting `Resend` actions for entries below
    /// `max_attempts` and `Exhausted` actions (removing them) for entries that used all attempts.
    pub fn poll_due(&mut self, now_ms: u64) -> Vec<GossipRetryAction> {
        let mut actions = Vec::new();
        let mut exhausted_keys = Vec::new();
        let max_attempts = self.config.max_attempts.max(1);
        for (&key, item) in &mut self.pending {
            if now_ms < item.next_retry_ms {
                continue;
            }
            if item.attempts >= max_attempts {
                exhausted_keys.push(key);
                actions.push(GossipRetryAction::Exhausted {
                    msg_id: item.msg_id,
                    target_peer: item.target_peer,
                });
            } else {
                item.attempts = item.attempts.saturating_add(1);
                item.next_retry_ms = now_ms.saturating_add(self.config.retry_interval_ms);
                actions.push(GossipRetryAction::Resend {
                    msg_id: item.msg_id,
                    target_peer: item.target_peer,
                    payload: item.payload.clone(),
                    attempt: item.attempts,
                });
            }
        }
        for key in exhausted_keys {
            self.pending.remove(&key);
        }
        actions
    }

    /// Deduplicates an inbound `(from_peer, msg_id)` delivery. Returns `true` on first delivery
    /// and `false` for retransmitted duplicates.
    pub fn record_inbound_delivery(&mut self, from_peer: SocketAddr, msg_id: u64) -> bool {
        if self.config.max_seen_inbound == 0 {
            return false;
        }
        let key = (canonical_peer_addr(from_peer), msg_id);
        if !self.seen_inbound.insert(key) {
            return false;
        }
        self.seen_inbound_order.push_back(key);
        while self.seen_inbound_order.len() > self.config.max_seen_inbound {
            if let Some(old) = self.seen_inbound_order.pop_front() {
                self.seen_inbound.remove(&old);
            }
        }
        true
    }

    /// Number of unacknowledged outbound gossip entries currently tracked.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Returns the tracked pending item for `(target_peer, msg_id)`, if present.
    #[must_use]
    pub fn get_pending(&self, target_peer: SocketAddr, msg_id: u64) -> Option<&PendingGossipItem> {
        self.pending
            .get(&(canonical_peer_addr(target_peer), msg_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port))
    }

    fn v6(segments: [u16; 8], port: u16) -> SocketAddr {
        SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(
                segments[0],
                segments[1],
                segments[2],
                segments[3],
                segments[4],
                segments[5],
                segments[6],
                segments[7],
            ),
            port,
            0,
            0,
        ))
    }

    #[test]
    fn peer_admission_enforces_ipv4_slash24_and_ipv6_slash48_caps_and_exempts_loopback_and_seeds() {
        let mut table = PeerAdmissionTable::new(PeerAdmissionConfig {
            max_total_peers: 32,
            max_inbound_peers: 24,
            max_peers_per_ip: 2,
            max_peers_per_subnet: 3,
            max_inbound_peers_per_subnet: 3,
            ..PeerAdmissionConfig::default()
        });

        let seed = v4(203, 0, 113, 99, 9730);
        table.add_seed_peer(seed);

        // First 3 distinct hosts in 203.0.113.0/24 (mixing IPv4 and ::ffff:-mapped IPv6) succeed.
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(203, 0, 113, 3).to_ipv6_mapped(),
            9730,
            0,
            0,
        ));
        assert_eq!(
            table.try_admit(v4(203, 0, 113, 1, 9730), PeerDirection::Inbound, 100),
            Ok(PeerAdmitOutcome::Admitted)
        );
        assert_eq!(
            table.try_admit(v4(203, 0, 113, 2, 9730), PeerDirection::Inbound, 100),
            Ok(PeerAdmitOutcome::Admitted)
        );
        assert_eq!(
            table.try_admit(mapped, PeerDirection::Inbound, 100),
            Ok(PeerAdmitOutcome::Admitted)
        );
        assert_eq!(
            table.subnet_count(IpSubnetBucket::V4Slash24([203, 0, 113])),
            3
        );

        // 4th host in the same /24 is refused.
        assert_eq!(
            table.try_admit(v4(203, 0, 113, 4, 9730), PeerDirection::Inbound, 100),
            Err(PeerAdmitError::SubnetCapExceeded(
                IpSubnetBucket::V4Slash24([203, 0, 113])
            ))
        );
        // Neighboring /24 (203.0.114.0/24) is admitted cleanly.
        assert_eq!(
            table.try_admit(v4(203, 0, 114, 1, 9730), PeerDirection::Inbound, 100),
            Ok(PeerAdmitOutcome::Admitted)
        );
        // Seed peer inside the saturated /24 is exempt.
        assert_eq!(
            table.try_admit(seed, PeerDirection::Outbound, 100),
            Ok(PeerAdmitOutcome::Admitted)
        );

        // IPv6 /48 cap (`S4-12`): 3 hosts in 2001:db8:abcd::/48 admitted, 4th rejected,
        // while neighboring /48 (2001:db8:abce::/48, same /32 ISP!) is admitted cleanly.
        for host in 1..=3u16 {
            assert_eq!(
                table.try_admit(
                    v6([0x2001, 0x0db8, 0xabcd, host, 0, 0, 0, 1], 9730),
                    PeerDirection::Outbound,
                    100
                ),
                Ok(PeerAdmitOutcome::Admitted)
            );
        }
        assert_eq!(
            table.try_admit(
                v6([0x2001, 0x0db8, 0xabcd, 4, 0, 0, 0, 1], 9730),
                PeerDirection::Outbound,
                100
            ),
            Err(PeerAdmitError::SubnetCapExceeded(
                IpSubnetBucket::V6Slash48([0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd])
            ))
        );
        assert_eq!(
            table.try_admit(
                v6([0x2001, 0x0db8, 0xabce, 1, 0, 0, 0, 1], 9730),
                PeerDirection::Outbound,
                100
            ),
            Ok(PeerAdmitOutcome::Admitted)
        );

        // Loopback peers are exempt from subnet and per-IP caps.
        for port in 9800..9806u16 {
            assert_eq!(
                table.try_admit(v4(127, 0, 0, 1, port), PeerDirection::Inbound, 100),
                Ok(PeerAdmitOutcome::Admitted)
            );
        }
    }

    #[test]
    fn peer_admission_enforces_inbound_reserve_bans_expiry_and_preauth_amplification() {
        let mut table = PeerAdmissionTable::new(PeerAdmissionConfig {
            max_total_peers: 4,
            max_inbound_peers: 2,
            max_peers_per_ip: 4,
            max_peers_per_subnet: 4,
            max_inbound_peers_per_subnet: 4,
            ban_threshold: 50,
            ban_duration_ms: 10_000,
            max_penalty_entries: 16,
            max_preauth_entries: 4,
        });

        let p1 = v4(198, 51, 100, 1, 9730);
        let p2 = v4(198, 51, 101, 1, 9730);
        let p3 = v4(198, 51, 102, 1, 9730);
        let p4 = v4(198, 51, 103, 1, 9730);

        // Port 0 and broadcast are rejected.
        assert_eq!(
            table.try_admit(v4(198, 51, 100, 1, 0), PeerDirection::Inbound, 1_000),
            Err(PeerAdmitError::InvalidAddress)
        );
        assert_eq!(
            table.try_admit(v4(255, 255, 255, 255, 9730), PeerDirection::Inbound, 1_000),
            Err(PeerAdmitError::InvalidAddress)
        );

        // Inbound cap is 2 while total cap is 4 (2 reserved for outbound).
        assert_eq!(
            table.try_admit(p1, PeerDirection::Inbound, 1_000),
            Ok(PeerAdmitOutcome::Admitted)
        );
        assert_eq!(
            table.try_admit(p2, PeerDirection::Inbound, 1_000),
            Ok(PeerAdmitOutcome::Admitted)
        );
        assert_eq!(
            table.try_admit(p3, PeerDirection::Inbound, 1_000),
            Err(PeerAdmitError::InboundCapacityFull)
        );
        assert_eq!(
            table.try_admit(p3, PeerDirection::Outbound, 1_000),
            Ok(PeerAdmitOutcome::Admitted)
        );
        assert_eq!(
            table.try_admit(p4, PeerDirection::Outbound, 1_000),
            Ok(PeerAdmitOutcome::Admitted)
        );
        assert_eq!(
            table.try_admit(v4(198, 51, 104, 1, 9730), PeerDirection::Outbound, 1_000),
            Err(PeerAdmitError::TotalCapacityFull)
        );

        // Misbehavior score accumulates and bans + evicts at threshold.
        assert_eq!(
            table.record_misbehavior(p1, 20, 2_000),
            MisbehaviorVerdict::Warned {
                score: 20,
                remaining: 30
            }
        );
        assert!(table.contains(p1));
        assert_eq!(
            table.record_misbehavior(p1, 30, 2_500),
            MisbehaviorVerdict::Banned {
                score: 50,
                until_ms: 12_500
            }
        );
        assert!(!table.contains(p1));
        assert!(table.is_banned(p1, 12_499));
        assert_eq!(
            table.try_admit(p1, PeerDirection::Inbound, 12_499),
            Err(PeerAdmitError::Banned { until_ms: 12_500 })
        );
        // Pre-auth send refused while banned.
        assert!(!table.allow_preauth_send(p1, 20, PreauthSend::RetryCookie, 12_499));

        // Once ban expires at 12_500, peer can be re-admitted cleanly.
        assert!(!table.is_banned(p1, 12_500));
        assert_eq!(table.misbehavior_score(p1, 12_500), 0);
        assert_eq!(
            table.try_admit(p1, PeerDirection::Inbound, 12_500),
            Ok(PeerAdmitOutcome::Admitted)
        );

        // Pre-auth amplification accounting via transport_frame::PreauthByteCount.
        let unauth = v4(192, 0, 2, 10, 9730);
        assert!(table.allow_preauth_send(unauth, 20, PreauthSend::RetryCookie, 13_000));
        assert!(!table.allow_preauth_send(unauth, 20, PreauthSend::RetryCookie, 13_000));
        table.note_preauth_received(unauth, 100, 13_010);
        assert!(table.allow_preauth_send(unauth, 280, PreauthSend::Handshake, 13_020));
        assert!(!table.allow_preauth_send(unauth, 1, PreauthSend::Handshake, 13_030));
        assert!(table.clear_preauth(unauth));

        // 07 HIGH-04 regression: UDP source-port rotation & IPv4-mapped IPv6 CANNOT evade bans
        // or reset pre-auth amplification budgets, and banning evicts all sockets on that IP.
        let attacker_a = v4(203, 0, 113, 5, 9730);
        let attacker_b = v4(203, 0, 113, 5, 9731);
        let attacker_v6_mapped = v6([0, 0, 0, 0, 0, 0xffff, 0xcb00, 0x7105], 9732);
        let mut ip_table = PeerAdmissionTable::new(PeerAdmissionConfig {
            max_total_peers: 8,
            max_inbound_peers: 8,
            max_peers_per_ip: 4,
            max_peers_per_subnet: 8,
            max_inbound_peers_per_subnet: 8,
            ban_threshold: 50,
            ban_duration_ms: 10_000,
            max_penalty_entries: 4,
            max_preauth_entries: 4,
        });
        assert_eq!(
            ip_table.try_admit(attacker_a, PeerDirection::Inbound, 1_000),
            Ok(PeerAdmitOutcome::Admitted)
        );
        assert_eq!(
            ip_table.try_admit(attacker_b, PeerDirection::Inbound, 1_000),
            Ok(PeerAdmitOutcome::Admitted)
        );
        assert!(matches!(
            ip_table.record_misbehavior(attacker_a, 50, 2_000),
            MisbehaviorVerdict::Banned { .. }
        ));
        assert!(!ip_table.contains(attacker_a));
        assert!(!ip_table.contains(attacker_b));
        assert!(ip_table.is_banned(attacker_b, 2_001));
        assert!(ip_table.is_banned(attacker_v6_mapped, 2_001));
        assert_eq!(
            ip_table.try_admit(attacker_b, PeerDirection::Inbound, 2_001),
            Err(PeerAdmitError::Banned { until_ms: 12_000 })
        );
        assert_eq!(
            ip_table.try_admit(attacker_v6_mapped, PeerDirection::Inbound, 2_001),
            Err(PeerAdmitError::Banned { until_ms: 12_000 })
        );

        // Source-port rotation shares the same pre-auth amplification bucket per canonical IP.
        let unauth_p1 = v4(192, 0, 2, 55, 40_001);
        let unauth_p2 = v4(192, 0, 2, 55, 40_002);
        let unauth_v6 = v6([0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0237], 40_003);
        assert!(ip_table.allow_preauth_send(unauth_p1, 20, PreauthSend::RetryCookie, 3_000));
        assert!(!ip_table.allow_preauth_send(unauth_p2, 20, PreauthSend::RetryCookie, 3_000));
        assert!(!ip_table.allow_preauth_send(unauth_v6, 20, PreauthSend::RetryCookie, 3_000));
    }

    #[test]
    fn session_nonce_guard_enforces_monotonic_send_replay_window_rekey_and_idle_timeout() {
        let policy = SessionRekeyPolicy {
            max_packets_per_key: 3,
            max_key_age_ms: 5_000,
            idle_timeout_ms: 2_000,
        };
        let mut guard = SessionNonceGuard::new(policy, 1_000);

        // 3 packets succeed monotonically, 4th triggers mandatory rekey by packet limit.
        assert_eq!(guard.next_send_nonce(1_100), Ok(1));
        assert_eq!(guard.next_send_nonce(1_200), Ok(2));
        assert_eq!(guard.next_send_nonce(1_300), Ok(3));
        assert_eq!(
            guard.next_send_nonce(1_400),
            Err(SessionGuardError::RekeyRequired(
                RekeyReason::PacketLimitReached
            ))
        );

        // Rekeying resets packet counter & key age while keeping send nonces monotonic.
        guard.complete_rekey(1_400);
        assert_eq!(guard.rekey_epoch(), 1);
        assert_eq!(guard.next_send_nonce(1_500), Ok(4));

        // Advancing key age >= 5_000ms (with periodic rx keeping session non-idle) triggers key-age rekey.
        assert_eq!(guard.accept_rx_nonce(10, 3_000), Ok(()));
        assert_eq!(guard.accept_rx_nonce(11, 4_500), Ok(()));
        assert_eq!(guard.accept_rx_nonce(12, 6_000), Ok(()));
        assert_eq!(
            guard.next_send_nonce(6_400),
            Err(SessionGuardError::RekeyRequired(RekeyReason::KeyAgeElapsed))
        );
        guard.complete_rekey(6_400);
        assert_eq!(guard.next_send_nonce(6_500), Ok(5));

        // Replay window rejects 0, duplicates, and nonces >= 1,024 behind highest.
        assert_eq!(
            guard.accept_rx_nonce(0, 6_600),
            Err(SessionGuardError::InvalidZeroNonce)
        );
        assert_eq!(
            guard.accept_rx_nonce(10, 6_600),
            Err(SessionGuardError::ReplayDuplicate)
        );
        // Out-of-order nonce inside window succeeds once, then rejected as duplicate.
        assert_eq!(guard.accept_rx_nonce(1, 6_600), Ok(()));
        assert_eq!(
            guard.accept_rx_nonce(1, 6_600),
            Err(SessionGuardError::ReplayDuplicate)
        );
        assert_eq!(guard.accept_rx_nonce(1_500, 6_700), Ok(()));
        assert_eq!(
            guard.accept_rx_nonce(1_500 - SESSION_REPLAY_WINDOW_PACKETS, 6_700),
            Err(SessionGuardError::ReplayOutOfWindow)
        );
        assert_eq!(
            guard.accept_rx_nonce(1_500 - SESSION_REPLAY_WINDOW_PACKETS + 1, 6_700),
            Ok(())
        );

        // Idle timeout fires once inactivity >= 2_000ms.
        assert!(guard.is_idle(8_700));
        assert_eq!(
            guard.next_send_nonce(8_700),
            Err(SessionGuardError::IdleExpired)
        );
        assert_eq!(
            guard.accept_rx_nonce(1_501, 8_700),
            Err(SessionGuardError::IdleExpired)
        );

        // 64-bit tx nonce exhaustion never wraps back to 0 or 1.
        let mut exhausted = SessionNonceGuard::new(
            SessionRekeyPolicy {
                max_packets_per_key: 0,
                max_key_age_ms: 0,
                idle_timeout_ms: 0,
            },
            0,
        );
        exhausted.next_tx_nonce = u64::MAX;
        assert_eq!(exhausted.next_send_nonce(1), Ok(u64::MAX));
        assert_eq!(exhausted.peek_next_tx_nonce(), None);
        assert_eq!(
            exhausted.next_send_nonce(2),
            Err(SessionGuardError::NonceExhausted)
        );
    }

    #[test]
    fn gossip_retry_queue_deduplicates_evicts_deterministically_acks_and_expires() {
        let mut queue = GossipRetryQueue::new(GossipRetryConfig {
            retry_interval_ms: 400,
            max_attempts: 3,
            max_pending_total: 3,
            max_pending_per_peer: 2,
            max_seen_inbound: 2,
        });

        let p1 = v4(198, 51, 100, 1, 9730);
        let p2 = v4(198, 51, 100, 2, 9730);

        // Duplicate enqueue for same (peer, msg_id) is ignored.
        assert!(queue.enqueue(1, p1, vec![1], 100));
        assert!(!queue.enqueue(1, p1, vec![1], 150));
        assert!(queue.enqueue(2, p1, vec![2], 200));
        // 3rd entry for p1 evicts oldest for p1 (msg_id 1).
        assert!(queue.enqueue(3, p1, vec![3], 300));
        assert!(queue.get_pending(p1, 1).is_none());
        assert!(queue.get_pending(p1, 2).is_some());
        assert!(queue.get_pending(p1, 3).is_some());

        // Ack removes entry immediately.
        assert!(queue.ack(p1, 2));
        assert!(!queue.ack(p1, 2));

        // Poll due retries and exhaustion at max_attempts = 3.
        assert!(queue.poll_due(699).is_empty());
        assert_eq!(
            queue.poll_due(700),
            vec![GossipRetryAction::Resend {
                msg_id: 3,
                target_peer: p1,
                payload: vec![3],
                attempt: 2,
            }]
        );
        assert_eq!(
            queue.poll_due(1_100),
            vec![GossipRetryAction::Resend {
                msg_id: 3,
                target_peer: p1,
                payload: vec![3],
                attempt: 3,
            }]
        );
        assert_eq!(
            queue.poll_due(1_500),
            vec![GossipRetryAction::Exhausted {
                msg_id: 3,
                target_peer: p1,
            }]
        );
        assert_eq!(queue.pending_len(), 0);

        // Global cap evicts oldest across peers deterministically.
        assert!(queue.enqueue(10, p1, vec![10], 100));
        assert!(queue.enqueue(11, p1, vec![11], 200));
        assert!(queue.enqueue(20, p2, vec![20], 300));
        assert!(queue.enqueue(21, p2, vec![21], 400));
        assert_eq!(queue.pending_len(), 3);
        assert!(queue.get_pending(p1, 10).is_none());

        // Inbound dedup is bounded by max_seen_inbound = 2.
        assert!(queue.record_inbound_delivery(p1, 100));
        assert!(!queue.record_inbound_delivery(p1, 100));
        assert!(queue.record_inbound_delivery(p1, 101));
        assert!(queue.record_inbound_delivery(p1, 102)); // evicts 100
        assert!(queue.record_inbound_delivery(p1, 100));

        // High-TPS default capacities (`S4-13`).
        assert_eq!(DEFAULT_MAX_PENDING_GOSSIP, 65_536);
        assert_eq!(DEFAULT_SEEN_GOSSIP_CAP, 131_072);
    }

    #[test]
    fn post_handshake_identity_ban_does_not_blackhole_cgnat_neighbors_and_directional_subnet_caps()
    {
        let mut table = PeerAdmissionTable::default();
        // Default directional CGNAT subnet caps (`S4-12`): outbound = 4, inbound = 16.
        for host in 1..=MAX_INBOUND_SESSIONS_PER_SUBNET as u8 {
            assert_eq!(
                table.try_admit(v4(203, 0, 113, host, 9730), PeerDirection::Inbound, 100),
                Ok(PeerAdmitOutcome::Admitted)
            );
        }
        assert_eq!(
            table.try_admit(
                v4(
                    203,
                    0,
                    113,
                    (MAX_INBOUND_SESSIONS_PER_SUBNET + 1) as u8,
                    9730
                ),
                PeerDirection::Inbound,
                100
            ),
            Err(PeerAdmitError::SubnetCapExceeded(
                IpSubnetBucket::V4Slash24([203, 0, 113])
            ))
        );
        // Outbound cap stays strict at 4 in a separate /24.
        for host in 1..=MAX_OUTBOUND_SESSIONS_PER_SUBNET as u8 {
            assert_eq!(
                table.try_admit(v4(198, 51, 100, host, 9730), PeerDirection::Outbound, 100),
                Ok(PeerAdmitOutcome::Admitted)
            );
        }
        assert_eq!(
            table.try_admit(
                v4(
                    198,
                    51,
                    100,
                    (MAX_OUTBOUND_SESSIONS_PER_SUBNET + 1) as u8,
                    9730
                ),
                PeerDirection::Outbound,
                100
            ),
            Err(PeerAdmitError::SubnetCapExceeded(
                IpSubnetBucket::V4Slash24([198, 51, 100])
            ))
        );

        // `S4-02`: Two subscribers behind the exact same CGNAT public IPv4 (203.0.114.50).
        let alice = v4(203, 0, 114, 50, 40_001);
        let bob = v4(203, 0, 114, 50, 40_002);
        let charlie = v4(203, 0, 114, 50, 40_003);
        let alice_id = Hash32([0xaa; 32]);
        let bob_id = Hash32([0xbb; 32]);
        assert_eq!(
            table.try_admit(alice, PeerDirection::Inbound, 1_000),
            Ok(PeerAdmitOutcome::Admitted)
        );
        assert_eq!(
            table.try_admit(bob, PeerDirection::Inbound, 1_000),
            Ok(PeerAdmitOutcome::Admitted)
        );
        assert_eq!(table.bind_peer_identity(alice, alice_id, 1_000), Ok(()));
        assert_eq!(table.bind_peer_identity(bob, bob_id, 1_000), Ok(()));

        // Alice misbehaves post-handshake -> Alice's identity & socket are banned/evicted,
        // while Bob on the SAME IP remains connected and Charlie on the SAME IP is admitted!
        assert!(matches!(
            table.record_identity_misbehavior(&alice_id, alice, 100, 2_000),
            MisbehaviorVerdict::Banned { .. }
        ));
        assert!(table.is_identity_banned(&alice_id, 2_001));
        assert!(!table.contains(alice));
        assert!(!table.is_banned(bob, 2_001));
        assert!(!table.is_identity_banned(&bob_id, 2_001));
        assert!(table.contains(bob));
        assert_eq!(
            table.try_admit(charlie, PeerDirection::Inbound, 2_001),
            Ok(PeerAdmitOutcome::Admitted)
        );
        // Re-binding banned alice_id on a new port is rejected and evicts the socket.
        let alice_new_port = v4(203, 0, 114, 50, 40_004);
        assert_eq!(
            table.try_admit(alice_new_port, PeerDirection::Inbound, 2_002),
            Ok(PeerAdmitOutcome::Admitted)
        );
        assert!(matches!(
            table.bind_peer_identity(alice_new_port, alice_id, 2_002),
            Err(PeerAdmitError::Banned { .. })
        ));
        assert!(!table.contains(alice_new_port));
    }

    #[test]
    fn session_nonce_guard_proactive_soft_rekey_triggers_before_hard_block_with_jitter() {
        let policy = SessionRekeyPolicy {
            max_packets_per_key: 100,
            max_key_age_ms: 10_000,
            idle_timeout_ms: 60_000,
        };
        let mut distinct_soft_ages = BTreeSet::new();
        for seed_byte in 0u8..64 {
            let g = SessionNonceGuard::new_with_jitter(policy, 1_000, [seed_byte; 32]);
            assert!((7_500..=9_000).contains(&g.soft_rekey_age_ms()));
            assert_eq!(g.soft_rekey_packets(), 75);
            distinct_soft_ages.insert(g.soft_rekey_age_ms());
        }
        assert!(
            distinct_soft_ages.len() >= 8,
            "expected spread across 75%..=90%, got {distinct_soft_ages:?}"
        );

        let mut guard = SessionNonceGuard::new_with_jitter(policy, 1_000, [0x42; 32]);
        let soft_age = guard.soft_rekey_age_ms();
        assert!(!guard.soft_rekey_due(1_000 + soft_age - 1));
        assert!(guard.soft_rekey_due(1_000 + soft_age));
        // Soft rekey is due, yet hard `needs_rekey` is STILL None so `next_send_nonce` does NOT block!
        assert_eq!(guard.needs_rekey(1_000 + soft_age), None);
        assert_eq!(guard.next_send_nonce(1_000 + soft_age), Ok(1));

        // Packet-based soft rekey at 75% (75 packets) triggers before hard block at 100 packets.
        let mut pkt_guard = SessionNonceGuard::new(policy, 0);
        for i in 1..=74u64 {
            assert_eq!(pkt_guard.next_send_nonce(i), Ok(i));
            assert!(!pkt_guard.soft_rekey_due(i));
        }
        assert_eq!(pkt_guard.next_send_nonce(75), Ok(75));
        assert!(pkt_guard.soft_rekey_due(75));
        assert_eq!(pkt_guard.needs_rekey(75), None);
        assert_eq!(pkt_guard.next_send_nonce(76), Ok(76));
    }
}
