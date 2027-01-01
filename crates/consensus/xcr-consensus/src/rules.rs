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

//! **Protocol rules by epoch (`RuleSchedule`)**.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Unilateral edits or mutating historical `RuleEntry` rows fork mainnet;
//!   protocol rule changes are safe ONLY by appending a governed `RuleEntry` with future `Activation`.
//!
//! Every consensus check that a future upgrade might change asks for the rules in force at an
//! epoch ([`RuleSchedule::rules_at`]) instead of reading a constant. An upgrade adds a new
//! [`RuleEntry`] to a network's table with its [`Activation`], and nodes running that release
//! switch at the same epoch, while replaying older history keeps the older rules. See
//! `docs/UPGRADES.md` for the process.
//!
//! Only rules an upgrade may change live here. Constitutional values (the emission schedule and
//! maximum supply, the 0% premine, and the absence of freeze or clawback; see
//! `xcr_sdk::check_poll_parameter`) are never part of a rule table. Other constants
//! that no upgrade has needed yet stay where they are, and move into [`ProtocolRules`] in the
//! release that first changes them.

use alloc::vec::Vec;
use xcr_ponc::PoncVmConfig;
use xcr_primitives::{BITS_PER_CREDIT, DigestWidth, EpochId, MIN_BASE_FEE_BITS};

use crate::{DEFAULT_COMMITTEE_MEMBERS, MAX_COMMITTEE_MEMBERS, NetworkProfile};

/// Width (`255`) of the 8-bit protocol-version byte carried in the top byte of
/// `ComputeShare::signal_bits`:
/// - `0`: unspecified / legacy share (treated as Genesis `v1`, never wraps).
/// - `1`: permanently reserved for Genesis `v1` (never wraps, so abandoned Genesis launch rigs
///   can never resurrect as future versions at `v193..=v65535`, `MD-03`).
/// - `2..=255`: 254-version sliding ring for `v2..=v65535` with window
///   `[active_version - 249, active_version + 4]` (`<= 4` future lookahead, `S2-1.2`, `MD-03`).
pub const SIGNAL_VERSION_MAX: u16 = 255;

/// Backward lag horizon (`249` protocol versions behind `active_version`) covered by the compact
/// 254-slot sliding ring `2..=255` (`249 >> DEFAULT_ZOMBIE_VERSION_LAG + 64`, with future
/// lookahead bounded strictly to `<= 4` versions, `S2-1.2`, `MD-03`).
const SIGNAL_VERSION_WINDOW_LAG: u32 = 249;

/// Maximum future lookahead (`4` protocol versions ahead of `active_version`) covered by
/// [`decode_signal_version_relative`] (`MD-03`).
const SIGNAL_VERSION_RING_WIDTH: u32 = 254;

/// Bootstrap circuit-breaker sunset horizon (`788,400` epochs = 18 months at 60 s/epoch).
/// [`Activation::PauseModule`] entries are strictly forbidden after this epoch.
pub const BOOTSTRAP_SUNSET_EPOCHS: u64 = 788_400;

/// Hard upper ceiling on any bootstrap sunset extension (`1,051,200` epochs = 24 months at 60 s/epoch).
pub const MAX_BOOTSTRAP_SUNSET_EPOCHS: u64 = 1_051_200;

/// Reserved core module IDs (`0..16`: base transfers, emission, quorum) that
/// [`Activation::PauseModule`] is strictly forbidden from ever pausing.
pub const fn is_core_module(module_id: u16) -> bool {
    module_id < 16
}

/// Strictly enumerated non-core peripheral modules permitted as targets of pre-sunset
/// [`Activation::PauseModule`]. Every other `ProtocolRules` field (base fees, emission, supply
/// line, quorum/committee bounds, PoNC VM/difficulty, seal-clock, signature rules, cancel/legacy
/// windows, lane capacities, state commitment width) is unconditionally immutable under
/// `PauseModule` (`HIGH-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum PausableModule {
    ShieldedPoolDeposits = 16,
    EdgeRelayRewards = 17,
    RecursiveZkFold = 18,
    FastPoolSpends = 19,
    KeyRotation = 20,
}

impl PausableModule {
    #[inline]
    pub const fn from_module_id(module_id: u16) -> Option<Self> {
        match module_id {
            16 => Some(Self::ShieldedPoolDeposits),
            17 => Some(Self::EdgeRelayRewards),
            18 => Some(Self::RecursiveZkFold),
            19 => Some(Self::FastPoolSpends),
            20 => Some(Self::KeyRotation),
            _ => None,
        }
    }

    #[inline]
    pub const fn module_id(self) -> u16 {
        self as u16
    }

    /// Applies a strict `enabled -> paused` (`true -> false`) transition for `self` on `rules`.
    /// Returns `None` if the module is already paused/off so `PauseModule` can NEVER be abused
    /// to re-enable a module or act as a no-op smuggling entry (`HIGH-03`).
    #[must_use]
    pub const fn apply_pause(self, mut rules: ProtocolRules) -> Option<ProtocolRules> {
        match self {
            Self::ShieldedPoolDeposits => {
                if !rules.shielded_pool_deposits {
                    return None;
                }
                rules.shielded_pool_deposits = false;
            }
            Self::EdgeRelayRewards => {
                if !rules.edge_relay_rewards {
                    return None;
                }
                rules.edge_relay_rewards = false;
            }
            Self::RecursiveZkFold => {
                if !rules.recursive_zk_fold_enabled {
                    return None;
                }
                rules.recursive_zk_fold_enabled = false;
            }
            Self::FastPoolSpends => {
                if !rules.fast_pool_spends {
                    return None;
                }
                rules.fast_pool_spends = false;
            }
            Self::KeyRotation => {
                if !rules.key_rotation.enabled {
                    return None;
                }
                rules.key_rotation = KeyRotationRules::OFF;
            }
        }
        Some(rules)
    }
}

/// Signal bits at or above this one are not deployment bits: the top byte of a share's
/// `signal_bits` carries the highest protocol version its miner's release knows
/// ([`RuleSchedule::share_signal_bits_at`]). Deployments use bits `0..24`.
pub const SIGNAL_VERSION_SHIFT: u32 = 24;

/// Encodes protocol `version` (`0..=u16::MAX`) into the compact 8-bit top byte of
/// `ComputeShare::signal_bits` (`0` = unspecified; `1` = permanently reserved for Genesis `v1`;
/// `2..=255` = `((version - 2) % 254) + 2` for `v2..=v65535`, `S2-1.2`, `MD-03`).
///
/// - Exact identity for ALL `v0..=v255` (100% wire-compatible with pre-v256 releases).
/// - Permanently isolates Genesis `v1` (`1`) from the `v2..=v65535` ring so abandoned launch rigs
///   can never alias a live future version (`v193`, `v255`, `v256`, ...).
/// - Independent of the caller's `active_version` so an outdated lagging miner that does not know
///   about future versions encodes the exact residue validators unwrap against the live chain's
///   `active_version` via [`decode_signal_version_relative`].
#[inline]
pub const fn encode_signal_version_relative(version: u16, _active_version: u16) -> u8 {
    if version <= 1 {
        return version as u8;
    }
    ((((version as u32) - 2) % SIGNAL_VERSION_RING_WIDTH) + 2) as u8
}

/// Decodes the 8-bit top byte `encoded` of `ComputeShare::signal_bits` against the chain's
/// current `active_version` (`1..=u16::MAX`), unwrapping `2..=255` across the 254-version sliding
/// window `[max(2, active_version - 249), min(u16::MAX, lo + 253)]` (`<= 4` future lookahead,
/// `S2-1.2`, `MD-03`).
///
/// - `encoded == 0` always returns `0` (unspecified/legacy miner, treated as Genesis `v1`).
/// - `encoded == 1` always returns `1` (Genesis `v1`, never wraps forward into future versions).
/// - For `active_version <= 251`, every `encoded in 0..=255` returns `encoded as u16` verbatim.
/// - For `v255 -> v256 -> v1000 -> v65535`, distinguishes lagging miners up to `249` versions
///   behind and future-upgrade miners up to `4` versions ahead of `active_version`.
#[inline]
pub const fn decode_signal_version_relative(encoded: u8, active_version: u16) -> u16 {
    if encoded <= 1 {
        return encoded as u16;
    }
    let r = (encoded as u32) - 2;
    let active = active_version as u32;
    let raw_lo = if active > SIGNAL_VERSION_WINDOW_LAG + 2 {
        active - SIGNAL_VERSION_WINDOW_LAG
    } else {
        2
    };
    let max_lo = (u16::MAX as u32) - (SIGNAL_VERSION_RING_WIDTH - 1);
    let lo = if raw_lo > max_lo { max_lo } else { raw_lo };
    let lo_rem = (lo - 2) % SIGNAL_VERSION_RING_WIDTH;
    let offset = if r >= lo_rem {
        r - lo_rem
    } else {
        SIGNAL_VERSION_RING_WIDTH - lo_rem + r
    };
    (lo + offset) as u16
}

/// The raw top-byte protocol version carried in `signal_bits` (`0..=255`).
///
/// For `active_version <= 192`, this equals [`signalled_protocol_version_at`]. Past `v255`,
/// callers evaluating zombie-lag decay MUST use [`signalled_protocol_version_at`] (or
/// [`decode_signal_version_relative`]) so `v256..=v65535` are unwrapped cleanly (`S2-1.2`).
pub const fn signalled_protocol_version(signal_bits: u32) -> u16 {
    (signal_bits >> SIGNAL_VERSION_SHIFT) as u16
}

/// Decodes the full `u16` protocol version carried in `signal_bits` relative to `active_version`
/// via [`decode_signal_version_relative`] (`S2-1.2`).
#[inline]
pub const fn signalled_protocol_version_at(signal_bits: u32, active_version: u16) -> u16 {
    decode_signal_version_relative((signal_bits >> SIGNAL_VERSION_SHIFT) as u8, active_version)
}

/// Upper bound for decoding committee and validator-bundle lists from peers and disk. Every
/// rule table keeps `max_committee_members` at or below it ([`RuleSchedule::check`]), so raising
/// the committee cap past this also means raising this bound in the same release.
pub const COMMITTEE_DECODE_BOUND: usize = 1_024;

/// Number of initial 60-second epochs (`0..60`, the first hour from Mainnet genesis) during which
/// every PoNC-verified candidate enters committee selection and voting with equal `1`-seat weight
/// while mining payouts stay proportional to verified work.
pub const LAUNCH_EQUAL_SEAT_EPOCHS: u64 = 60;

/// Leading zero bits required on Mainnet PoNC `CpuVm` share digests from Epoch 0 (`13` zero bits),
/// requiring sustained memory-hard CPU work during launch hour while silence decay still protects
/// sparse startup meshes.
pub const MAINNET_GENESIS_CPU_ZERO_BITS: u32 = 13;

/// The values of every upgradeable consensus rule at one protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolRules {
    /// Protocol version: `1` at genesis, `+1` for each later entry in a network's table.
    pub version: u16,
    /// Smallest fee, in bits, any transaction or contract call may pay when `elastic_fee_rooms`
    /// is disabled.
    ///
    /// When `elastic_fee_rooms` is enabled (Mainnet Genesis), all three dynamic congestion lanes
    /// floor at `xcr_primitives::ELASTIC_FEE_FLOOR_BITS` (`1_000_000 bits = 10^-6 XCR`).
    pub min_base_fee_bits: u128,
    /// Largest committee that votes on finality in one epoch.
    pub max_committee_members: usize,
    /// Leading zero bits a `CpuVm` PoNC share digest needs.
    pub min_cpu_zero_bits: u32,
    /// Memory-hard PoNC CPU VM profile miners and validators run.
    pub ponc_vm: PoncVmConfig,
    /// Accounts must use a quantum-safe (hybrid) spend key to register or be gossiped.
    pub hybrid_accounts_only: bool,
    /// Advisory polls (polls, votes, delegation) are accepted. They change no rule. Mainnet
    /// never has it: Mainnet's monetary/fee/quorum/Genesis-feature rules are permanently frozen
    /// at Epoch 0 (`check_frozen_mainnet_constitution_report`), permitting only narrowly-scoped
    /// monotonic cryptographic-defense ratchets via compute + holder signalled upgrades.
    pub polls_enabled: bool,
    /// Largest offline allowance, in bits: money an account locks so that only payments signed
    /// offline can spend it (`docs/OFFLINE.md`). `0` turns offline allowances off. It caps what
    /// anyone can lose by accepting one offline payment.
    pub max_offline_allowance_bits: u128,
    /// Limits on the cancel window a sender may put on a cancellable send.
    pub cancel_window: CancelWindowRules,
    /// A share's rewards go only where its miner chose. A share whose work commits to a reward
    /// address (`xcr_ponc::ComputeShare::reward`) pays only the key with that address, and a
    /// share that commits to none pays only its author's own key. Without it, reward-bound shares
    /// are refused and any reward key may be named next to a share.
    pub reward_bound_shares: bool,
    /// Bounds on inactivity and live-veto grace epochs for `LegacySplitPolicy` plans.
    pub legacy_window: LegacyWindowRules,
    /// Whether P2P fiat escrows may use the legacy dev/testnet hardcoded demo mediator key.
    /// Always `false` on Mainnet so no public constant can ever co-sign an escrow.
    pub demo_fiat_mediator_enabled: bool,
    /// Whether `WorkProof::RecursiveZkState` shares are accepted into the Epoch Share-DAG.
    /// `true` at genesis on Mainnet (`MAINNET_TABLE`), verified cryptographically by
    /// `CanonicalZkFoldVerifier` (`C-01`) and capped strictly at `max_zk_work_share_bps: 3_000`
    /// (30%). Opt-in on TestnetBeta and LocalDevnet.
    pub recursive_zk_fold_enabled: bool,
    /// Whether autonomous per-epoch `Q8.8` Share-DAG difficulty scaling & Dead-Man silence decay
    /// (consensus-level Q8.8 difficulty rules) are active (`docs/LONG_TERM_SUSTAINABILITY.md` §3).
    pub dynamic_ponc_difficulty: bool,
    /// Maximum basis-point share (`0..=10_000`) of epoch settlement & committee weight that
    /// `RecursiveZkState` proofs may claim when CPU miners participate (`3_000` = `30%` on Mainnet).
    pub max_zk_work_share_bps: u16,
    /// When the network frees an `@name.xcr` handle held by an abandoned wallet, and whether an
    /// owner may release one (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
    pub handle_expiry: HandleExpiryRules,
    /// A vault emergency cancel or legacy-claim veto may be signed by a stateless hybrid guardian
    /// key (Schnorr + ML-DSA-65, `xcr_sdk::guardian_keys::StatelessGuardianKey`) as well as by a
    /// stateful `WOTS+` one (`docs/LONG_TERM_SUSTAINABILITY.md` #20).
    pub stateless_guardian_keys: bool,
    /// How long, in epochs after an estate is distributed, each named heir has to claim their
    /// share before the shares nobody claimed go to the heirs who did, pro rata
    /// (`docs/LONG_TERM_SUSTAINABILITY.md` #19, `CascadingEstateEscrow`). `0`: off, and every
    /// share stays where it was paid.
    pub heir_claim_window_epochs: u64,
    /// When the shielded pool's note tree is full (`2^32` notes), the next note starts a new
    /// tree (an era) instead of the pool refusing it; the full tree's root stays an accepted
    /// anchor, so its notes stay spendable (`MultiEraNoteForest`,
    /// `docs/LONG_TERM_SUSTAINABILITY.md` #17). Without it, a full tree stops the pool.
    pub pool_note_eras: bool,
    /// Each seal's time moves past the previous seal's by at least a second and at most three
    /// epoch lengths, and a seal dated exactly at that cap may lag the clocks (consensus time
    /// catching up after a halt); proposers date seals the same way (`judge_seal`,
    /// `docs/CONSENSUS_PONC.md` §4.2.5, `docs/LONG_TERM_SUSTAINABILITY.md` #10). Without it a
    /// seal's time only may not go back, and a quorum with spoofed clocks can move it any distance.
    pub seal_time_cap: bool,
    /// Shielded-pool deposits are accepted: a pool transaction that moves XCR in from an Account
    /// (`docs/ZK_COMPLIANCE.md` §3). `true` at genesis on Mainnet (`MAINNET_TABLE`), TestnetBeta,
    /// and LocalDevnet, and toggleable by later signalled rule entries. Spends inside the pool and
    /// withdrawals from it are never gated by this: a note that exists can always be spent.
    pub shielded_pool_deposits: bool,
    /// Whether an account may change its key in place, and the limits on a change
    /// (`docs/KEY_ROTATION_PLAN.md`, `docs/FORMAL_SPECIFICATION.md` §8.5). Mainnet launches with
    /// [`KeyRotationRules::DEPLOYMENT`] at genesis (`MAINNET_TABLE`); TestnetBeta and LocalDevnet
    /// launch with [`KeyRotationRules::OFF`] and can activate it via a signalled upgrade
    /// (`docs/UPGRADES.md` §3).
    pub key_rotation: KeyRotationRules,
    /// Each seal records its compute and fees in the ledger, and the ledger records the epoch
    /// the release keys retire at once the Phase 2 thresholds are met
    /// (`xcr_state::release_handover`, `docs/UPGRADES.md` §11). The node updater takes the
    /// handover from the ledger, so a node that joins from a snapshot knows it too.
    pub records_release_handover: bool,
    /// Shielded-pool spends are final when the committee certifies their nullifiers in one
    /// round trip, and every epoch seal must list every pool spend its committee voted for
    /// (`docs/CONSENSUS_PONC.md` §4.3.1). Without it a pool spend is a contract operation that
    /// confirms at the seal.
    pub fast_pool_spends: bool,
    /// Network-set 1-year fee supply line (`docs/SUPPLY_MANAGEMENT.md`, `docs/SELF_REGULATION.md`
    /// `SR-01`, `SR-07`, `SR-08`): fees burn at the seal above `L = A` (`525,600`-epoch moving
    /// fee sum) against live non-archived supply, relieving `O` up to `unreplenished_archived`
    /// when `S_live < L` and rationing the Security Endurance Pool over `3Y` during droughts.
    pub supply_line: bool,
    /// Three orthogonal congestion fee rooms (`fast_pay`, `contract_seal`, `shielded_pool`) that
    /// step independently by `+/-12.5%` and floor at `ELASTIC_FEE_FLOOR_BITS` (`1_000_000 bits`
    /// = `10^-6 XCR`) in quiet eras (`docs/SELF_REGULATION.md` `SR-06`).
    pub elastic_fee_rooms: bool,
    /// Cap for ordered epoch-sealed contract operations per seal (default `256`).
    pub seal_lane_capacity: u32,
    /// Cap for shielded-pool spends per seal (default `3_072`).
    pub shielded_lane_capacity: u32,
    /// Cap for 1-RTT fast-path Account payments per epoch (default `8_672`).
    pub fast_path_lane_capacity: u32,
    /// Staggered 3-cohort committee rotation (`14` online incumbents kept + `7` drawn) with a
    /// `3`-epoch PoNC warmup streak preference (`docs/SELF_REGULATION.md` `SR-03`), guaranteeing
    /// `> 33.3%` cross-epoch overlap (`docs/CONSENSUS_PONC.md` §4.2.2) and preventing launch stalls.
    pub cohort_committee_rotation: bool,
    /// Number of initial epochs (`0..launch_equal_seat_epochs`) where committee lottery tickets
    /// and voting seats are equalized to `1` per verified PoNC worker (`0` disables equalization).
    /// Epoch mining payouts remain proportional to raw verified PoNC work.
    pub launch_equal_seat_epochs: u64,
    /// State-hygiene, namespace Dutch-decay, DEX minimum-liquidity, empty-account archival, and
    /// early-cancellation bond retention rules (`docs/SELF_REGULATION.md` `SR-09`..`SR-15`, `SR-19`).
    pub state_hygiene: StateHygieneRules,
    /// Whether verified `EdgeRelay` forwarding shares and receipt-backed forwarding-pool splits
    /// (`ForwardingPhi`) are active (`CLAIM-MINE-02`). `true` at genesis on Mainnet
    /// (`MAINNET_TABLE`), `false` at genesis on TestnetBeta and LocalDevnet where it can be
    /// activated via a signalled rule entry.
    pub edge_relay_rewards: bool,
    /// Whether quorum-certified 3-round BFT DAG wave ordering (`DagOrderCertificate`) is active
    /// for shared contract operations (`CLAIM-CONS-01`).
    pub certified_bft_dag_ordering: bool,
    /// Whether epoch seals compute and record the smoothed verified work-per-credit EMA rate
    /// (`WorkPerCreditEma`, `CLAIM-SAFE-06`, `CLAIM-SAFE-24`).
    pub records_work_rate: bool,
    /// Whether seal certificates require signed validator clock samples (`reported_unix`) and
    /// `judge_seal` anchors seal timestamps to the prior committee's certified median-time-past
    /// (`CLAIM-SAFE-10b`).
    pub median_seal_clock: bool,
    /// Cryptographic digest width of ledger state commitments attested in seal precommits
    /// (`CLAIM-SAFE-14`). `DigestWidth::Bits256` at genesis on every network (`CLAIM-GEN-02`);
    /// widens cleanly to `Bits384` or `Bits512` through a later rule entry.
    pub state_commitment_width: DigestWidth,
    /// Number of epochs after a shielded-pool note era retires during which its per-era nullifiers
    /// stay live in hot state before archival/revival enforcement (`EX-05`). `525,600` (1 year) on
    /// Mainnet and TestnetBeta; `64` on LocalDevnet for fast integration tests.
    pub retired_era_nullifier_grace_epochs: u64,
    /// Whether the governed quantum/emergency shielded-pool sunset is active (`CR-10`). `false` at
    /// genesis on every network; activates ONLY via a future governed rule entry (never via
    /// `PauseModule`).
    pub pq_pool_sunset_active: bool,
}

impl ProtocolRules {
    /// Whether fees wait whole for the epoch seal instead of burning `15%` when charged.
    #[inline]
    pub const fn seals_take_burn(&self) -> bool {
        self.supply_line
    }

    /// Effective minimum fee floor (in bits) applied to sealed operations: `1` bit when
    /// [`Self::elastic_fee_rooms`] is enabled, otherwise [`Self::min_base_fee_bits`].
    #[inline]
    pub const fn effective_sealed_min_fee_bits(&self) -> u128 {
        if self.elastic_fee_rooms {
            1
        } else {
            self.min_base_fee_bits
        }
    }

    /// Effective floor discriminator passed to `xcr_state_transition::charge_split`: `1` when
    /// [`Self::supply_line`] defers fee burns to the epoch seal, and `0` when fees burn `15%`
    /// immediately at charge time.
    #[inline]
    pub const fn effective_legacy_floor_bps(&self) -> u16 {
        if self.supply_line { 1 } else { 0 }
    }
}

/// Long-horizon state, DEX, namespace, and archival rules (`docs/SELF_REGULATION.md` §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateHygieneRules {
    /// Refundable XCR bond (in bits) locked inside each resting limit order, refunded in full on
    /// complete fill and subject to `early_cancel_retention_bps` on early cancellation (`0` disables order bonds).
    pub order_storage_bond_bits: u128,
    /// Minimum fee / state bond (in bits) required to create a new permanent token entry.
    pub token_issue_bond_bits: u128,
    /// LP shares permanently locked to `Address::ZERO` on initial liquidity pool creation to
    /// prevent first-depositor share-inflation attacks (`0` disables).
    pub minimum_lp_liquidity: u64,
    /// Launch Dutch-decay window in epochs (`50x -> 1x` over `43,200` epochs = 30 days) for
    /// scarce 3–4 character `@name.xcr` handles (`0` disables).
    pub launch_handle_dutch_epochs: u64,
    /// Inactivity horizon in epochs (`25 years = 13,140,000`) after which a handle held only by
    /// `< 0.01 XCR` dust with zero signed activity expires (`0` disables).
    pub dust_handle_max_dormancy_epochs: u64,
    /// Inactivity horizon in epochs (`25 years = 13,140,000`) after which untouched Accounts
    /// without active vaults/legacy locks are compacted at daily checkpoints (`0` disables).
    pub account_archive_dormancy_epochs: u64,
    /// Basis points (`0..=10_000`) of `order_storage_bond_bits` retained as a network fee when an
    /// unfilled resting order is cancelled early (`100` = `1%` on Mainnet, `0` disables).
    pub early_cancel_retention_bps: u16,
    /// Inactivity horizon in epochs (`30 days = 43,200`) after which untouched zero-balance
    /// Accounts without active contracts or handles are eligible for empty-account archival (`0` disables).
    pub empty_account_archival_epochs: u64,
}

impl StateHygieneRules {
    /// Disabled: used on local development networks and legacy v1 practice rules so unit tests
    /// run with zero extra bonds or launch multipliers unless explicitly enabled.
    pub const OFF: Self = Self {
        order_storage_bond_bits: 0,
        token_issue_bond_bits: 0,
        minimum_lp_liquidity: 0,
        launch_handle_dutch_epochs: 0,
        dust_handle_max_dormancy_epochs: 0,
        account_archive_dormancy_epochs: 0,
        early_cancel_retention_bps: 0,
        empty_account_archival_epochs: 0,
    };

    /// Mainnet and v2 practice network century state-hygiene parameters (12-decimal `Amount` bits).
    pub const MAINNET: Self = Self {
        order_storage_bond_bits: BITS_PER_CREDIT / 100, // 0.01 XCR refundable resting-order bond
        token_issue_bond_bits: BITS_PER_CREDIT,         // 1.00 XCR permanent token creation floor
        minimum_lp_liquidity: 1_000,                    // 1,000 LP shares locked to Address::ZERO
        launch_handle_dutch_epochs: 43_200, // 30-day 50x -> 1x scarce handle Dutch decay
        dust_handle_max_dormancy_epochs: 13_140_000, // 25-year dust handle expiry
        account_archive_dormancy_epochs: 13_140_000, // 25-year daily checkpoint archival
        early_cancel_retention_bps: 100,    // 1% early-cancellation bond retention
        empty_account_archival_epochs: 43_200, // 30-day empty-account archival
    };

    /// Whether any state-hygiene rule is active under this configuration.
    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.order_storage_bond_bits != 0
            || self.token_issue_bond_bits != 0
            || self.minimum_lp_liquidity != 0
            || self.launch_handle_dutch_epochs != 0
            || self.dust_handle_max_dormancy_epochs != 0
            || self.account_archive_dormancy_epochs != 0
            || self.early_cancel_retention_bps != 0
            || self.empty_account_archival_epochs != 0
    }
}

/// In-place key changes (`docs/KEY_ROTATION_PLAN.md`).
///
/// While [`Self::enabled`] is off, nodes refuse every key change and escape-key registration,
/// no key record exists, and every check of "may this key act for this address" is exactly
/// "this key hashes to this address".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRotationRules {
    /// Key changes and escape-key registrations are accepted.
    pub enabled: bool,
    /// Only key changes signed by the account's escape key are accepted: a change signed by the
    /// outgoing key is refused. For the day hybrid signatures can be forged, when a forger's
    /// routine key change would otherwise beat the owner's (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 7). An account can opt into the same rule for itself when it registers its
    /// escape key.
    pub escape_signed_only: bool,
    /// How many epochs before the epoch a key-change certificate names it may already run.
    pub max_future_epochs: u64,
    /// How many epochs after the epoch a certificate names it may still run.
    pub max_age_epochs: u64,
}

impl KeyRotationRules {
    /// No key changes: every network's rules until a signalled upgrade switches them on.
    pub const OFF: Self = Self {
        enabled: false,
        escape_signed_only: false,
        max_future_epochs: 0,
        max_age_epochs: 0,
    };
    /// What the key-rotation deployment switches on: key changes signed by the outgoing key or
    /// the escape key, a certificate running from one hour (60 epochs) before the epoch it
    /// names to one day (1,440 epochs) after it.
    pub const DEPLOYMENT: Self = Self {
        enabled: true,
        escape_signed_only: false,
        max_future_epochs: 60,
        max_age_epochs: 1_440,
    };
    /// [`Self::DEPLOYMENT`] with only escape-signed key changes: what a later deployment
    /// switches on if hybrid signatures are found forgeable.
    pub const ESCAPE_SIGNED_ONLY: Self = Self {
        escape_signed_only: true,
        ..Self::DEPLOYMENT
    };
}

/// What a node answers, and a wallet says, when a shielded-pool deposit is refused because
/// [`ProtocolRules::shielded_pool_deposits`] is disabled on a non-Mainnet test network (Mainnet
/// ships with `shielded_pool_deposits = true` at Genesis).
pub const SHIELDED_DEPOSITS_CLOSED: &str = "shielded deposits are disabled by this network's current protocol rules (spending and \
     withdrawing notes that exist still work)";

/// The heirs' claim window Mainnet launches with: two years of one-minute epochs, the same
/// value as `xcr_state::DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS`.
pub const HEIR_CLAIM_WINDOW_EPOCHS: u64 = 1_051_200;

/// How `@name.xcr` handles return to the open namespace (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
///
/// A handle stays with its wallet until the owner releases it. The network frees it only when
/// the wallet holding it has no XCR in its Account or Savings Vault **and** has shown no signed
/// activity for `dormancy_epochs + grace_epochs`. A wallet with funds, including one kept in
/// cold storage, keeps its handle indefinitely without renewing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleExpiryRules {
    /// Epochs without signed activity after which an empty wallet's handle becomes due to be
    /// freed. `0` turns handle expiry and release requests off (the practice network's genesis
    /// rules, which predate them).
    pub dormancy_epochs: u64,
    /// Further epochs after `dormancy_epochs` before the handle is actually freed, so an owner
    /// who returns at the last moment, or a payment on its way, still keeps it.
    pub grace_epochs: u64,
}

impl HandleExpiryRules {
    /// No expiry and no release request: the practice network before its second rule entry.
    pub const OFF: Self = Self {
        dormancy_epochs: 0,
        grace_epochs: 0,
    };
    /// Five years of dormancy (`2,628,000` epochs, `DEFAULT_HANDLE_LEASE_EPOCHS`) plus a 30-day
    /// grace period (`43,200` epochs).
    pub const FIVE_YEARS: Self = Self {
        dormancy_epochs: 2_628_000,
        grace_epochs: 43_200,
    };

    /// Whether handles can be released and freed under these rules.
    #[inline]
    pub const fn is_on(&self) -> bool {
        self.dormancy_epochs != 0
    }

    /// Epochs without signed activity, grace included, before an empty wallet's handle is freed.
    #[inline]
    pub const fn total_epochs(&self) -> u64 {
        self.dormancy_epochs.saturating_add(self.grace_epochs)
    }
}

/// Allowed inactivity and live-cancel grace epoch bounds for multi-recipient `LegacySplitPolicy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyWindowRules {
    pub min_inactivity_epochs: u64,
    pub max_inactivity_epochs: u64,
    pub min_grace_epochs: u64,
    pub max_grace_epochs: u64,
}

impl LegacyWindowRules {
    /// Practice network (`TestnetBeta` v1): 30 days to 5 years inactivity, 30 to 90 days live-veto grace.
    pub const PUBLIC: Self = Self {
        min_inactivity_epochs: 43_200,
        max_inactivity_epochs: 2_628_000,
        min_grace_epochs: 43_200,
        max_grace_epochs: 129_600,
    };
    /// Mainnet generational cold-storage horizon (`docs/LONG_TERM_SUSTAINABILITY.md` #19):
    /// 30 days to **25 years** (`13,140,000` epochs) inactivity, 30 to 180 days live-veto grace.
    pub const MAINNET_GENERATIONAL: Self = Self {
        min_inactivity_epochs: 43_200,
        max_inactivity_epochs: 13_140_000,
        min_grace_epochs: 43_200,
        max_grace_epochs: 259_200,
    };
    /// Local development network: short windows (from 2 epochs) so integration tests exercise full
    /// inactivity, live owner veto, and multi-recipient percentage sweeps in seconds.
    pub const LOCAL: Self = Self {
        min_inactivity_epochs: 2,
        max_inactivity_epochs: 2_628_000,
        min_grace_epochs: 2,
        max_grace_epochs: 129_600,
    };
}

/// How long a cancellable send may stay cancellable, and when it settles afterwards.
///
/// A cancellable send carries an absolute deadline signed by the sender. The sender may cancel
/// before the deadline, checked by the node that receives the cancel against its own clock. The
/// payment then settles by itself, on every node, `settle_grace_secs` after the deadline. The gap
/// absorbs clock differences between nodes and gossip delay, so a cancel accepted anywhere
/// reaches every node before any of them settles: cancel and settle never both happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CancelWindowRules {
    /// Shortest window a sender may choose, in seconds.
    pub min_secs: u64,
    /// Longest window a sender may choose, in seconds.
    pub max_secs: u64,
    /// Time from the cancel deadline to settlement, in seconds. It is also the clock difference
    /// a node tolerates when it checks a new send's deadline, and when it takes a cancel from a
    /// peer.
    pub settle_grace_secs: u64,
}

impl CancelWindowRules {
    /// Mainnet and the practice network: 10 minutes to 24 hours, settling 5 minutes after the
    /// deadline.
    pub const PUBLIC: Self = Self {
        min_secs: 600,
        max_secs: 86_400,
        settle_grace_secs: 300,
    };
    /// A local development network: windows of a few seconds, so tests can wait them out.
    pub const LOCAL: Self = Self {
        min_secs: 3,
        max_secs: 86_400,
        settle_grace_secs: 2,
    };
}

/// When a [`RuleEntry`] takes effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activation {
    /// The network's first entry, in force from epoch 0.
    Genesis,
    /// In force from `epoch`. Forbidden on Mainnet (use [`Self::Signalled`] or pre-sunset
    /// [`Self::PauseModule`]); allowed only on `TestnetBeta` and `LocalDevnet`.
    Fixed {
        epoch: EpochId,
        reason: &'static str,
    },
    /// Pre-sunset pause-only circuit breaker: may disable a single peripheral module
    /// (`!is_core_module(module_id)`) and is valid ONLY when `epoch.0 <= BOOTSTRAP_SUNSET_EPOCHS`.
    /// Never allowed to alter base transfers, emission, quorum fraction, or committee cap.
    PauseModule {
        epoch: EpochId,
        module_id: u16,
        reason: &'static str,
    },
    /// Activates through miner signalling on `bit`: `>= 85%` of compute over `window_epochs`
    /// from `start_epoch`, then `grace_epochs` (`docs/UPGRADES.md` §3, Phase B).
    Signalled {
        bit: u8,
        start_epoch: EpochId,
        window_epochs: u64,
        grace_epochs: u64,
    },
}

/// Live tally state of a [`Activation::Signalled`] rule entry across Share-DAG epochs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalledDeploymentStatus {
    /// Before `start_epoch`, or no shares recorded yet.
    Pending {
        bit: u8,
        version: u16,
        start_epoch: EpochId,
        window_end_epoch: EpochId,
    },
    /// Inside `[start_epoch .. start_epoch + window_epochs)`.
    Signaling {
        bit: u8,
        version: u16,
        yes_weight: u128,
        total_weight: u128,
        window_end_epoch: EpochId,
    },
    /// Achieved `>= 85.00%` (`8,500 bps`) over its window; activates at `activates_at`.
    LockedIn {
        bit: u8,
        version: u16,
        achieved_bps: u64,
        activates_at: EpochId,
    },
    /// Window closed below `85.00%`; never takes effect.
    Failed {
        bit: u8,
        version: u16,
        achieved_bps: u64,
    },
}

/// One protocol version in a network's table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleEntry {
    pub activation: Activation,
    pub rules: ProtocolRules,
}

/// Genesis rules shared by every network, before the per-network differences.
const V1_BASE: ProtocolRules = ProtocolRules {
    version: 1,
    min_base_fee_bits: MIN_BASE_FEE_BITS,
    max_committee_members: DEFAULT_COMMITTEE_MEMBERS,
    min_cpu_zero_bits: 3,
    ponc_vm: PoncVmConfig::devnet_profile(),
    hybrid_accounts_only: false,
    polls_enabled: true,
    max_offline_allowance_bits: MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS,
    cancel_window: CancelWindowRules::PUBLIC,
    reward_bound_shares: true,
    legacy_window: LegacyWindowRules::PUBLIC,
    demo_fiat_mediator_enabled: true,
    recursive_zk_fold_enabled: false,
    dynamic_ponc_difficulty: false,
    max_zk_work_share_bps: 10_000,
    handle_expiry: HandleExpiryRules::OFF,
    stateless_guardian_keys: false,
    heir_claim_window_epochs: 0,
    pool_note_eras: false,
    seal_time_cap: false,
    key_rotation: KeyRotationRules::OFF,
    shielded_pool_deposits: true,
    records_release_handover: false,
    fast_pool_spends: false,
    supply_line: false,
    elastic_fee_rooms: false,
    seal_lane_capacity: DEFAULT_SEAL_LANE_CAPACITY,
    shielded_lane_capacity: DEFAULT_SHIELDED_LANE_CAPACITY,
    fast_path_lane_capacity: DEFAULT_FAST_PATH_LANE_CAPACITY,
    cohort_committee_rotation: false,
    launch_equal_seat_epochs: 0,
    state_hygiene: StateHygieneRules::OFF,
    edge_relay_rewards: false,
    certified_bft_dag_ordering: false,
    records_work_rate: false,
    median_seal_clock: false,
    state_commitment_width: DigestWidth::Bits256,
    retired_era_nullifier_grace_epochs: DEFAULT_RETIRED_ERA_NULLIFIER_GRACE_EPOCHS,
    pq_pool_sunset_active: false,
};

/// Default retired-era nullifier archival grace period (`525,600` epochs = 365 × 1,440 = 1 year,
/// `EX-05`).
pub const DEFAULT_RETIRED_ERA_NULLIFIER_GRACE_EPOCHS: u64 = 525_600;

/// Fast local-devnet retired-era nullifier archival grace period (`64` epochs, `EX-05`).
pub const DEVNET_RETIRED_ERA_NULLIFIER_GRACE_EPOCHS: u64 = 64;

/// Genesis default seal-lane capacity (`ProtocolRules::seal_lane_capacity`).
pub const DEFAULT_SEAL_LANE_CAPACITY: u32 = 256;
/// Genesis default shielded-lane capacity (`ProtocolRules::shielded_lane_capacity`).
pub const DEFAULT_SHIELDED_LANE_CAPACITY: u32 = 3_072;
/// Genesis default fast-path lane capacity (`ProtocolRules::fast_path_lane_capacity`).
pub const DEFAULT_FAST_PATH_LANE_CAPACITY: u32 = 8_672;

/// The epoch from which the practice network runs its rule version 2: its seals take the fee
/// burn under the supply line (`supply_line`), handles can be
/// released and freed (`handle_expiry`), stateless hybrid guardian keys are accepted
/// (`stateless_guardian_keys`), a full pool note tree starts a new era (`pool_note_eras`), seal
/// times move by a floor and a cap (`seal_time_cap`), unclaimed estate shares go to the heirs who
/// claimed theirs (`heir_claim_window_epochs`), and pool spends are confirmed by committee vote
/// (`fast_pool_spends`). Every practice node must run a release that knows it by then.
pub const PRACTICE_RULES_V2_EPOCH: EpochId = EpochId(1_000_000);

/// The offline allowance cap every network launches with: 100 XCR (at 12 decimal places).
pub const MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS: u128 = 100 * BITS_PER_CREDIT;

static MAINNET_TABLE: &[RuleEntry] = &[RuleEntry {
    activation: Activation::Genesis,
    rules: ProtocolRules {
        min_cpu_zero_bits: MAINNET_GENESIS_CPU_ZERO_BITS,
        ponc_vm: PoncVmConfig::laptop_l3_profile(),
        hybrid_accounts_only: true,
        polls_enabled: false,
        legacy_window: LegacyWindowRules::MAINNET_GENERATIONAL,
        demo_fiat_mediator_enabled: false,
        recursive_zk_fold_enabled: true,
        dynamic_ponc_difficulty: true,
        max_zk_work_share_bps: 3_000,
        handle_expiry: HandleExpiryRules::FIVE_YEARS,
        stateless_guardian_keys: true,
        heir_claim_window_epochs: HEIR_CLAIM_WINDOW_EPOCHS,
        pool_note_eras: true,
        seal_time_cap: true,
        key_rotation: KeyRotationRules::DEPLOYMENT,
        shielded_pool_deposits: true,
        records_release_handover: true,
        fast_pool_spends: true,
        supply_line: true,
        elastic_fee_rooms: true,
        cohort_committee_rotation: true,
        launch_equal_seat_epochs: LAUNCH_EQUAL_SEAT_EPOCHS,
        state_hygiene: StateHygieneRules::MAINNET,
        edge_relay_rewards: true,
        certified_bft_dag_ordering: true,
        records_work_rate: true,
        median_seal_clock: true,
        state_commitment_width: DigestWidth::Bits256,
        retired_era_nullifier_grace_epochs: DEFAULT_RETIRED_ERA_NULLIFIER_GRACE_EPOCHS,
        pq_pool_sunset_active: false,
        ..V1_BASE
    },
}];

static TESTNET_TABLE: &[RuleEntry] = &[
    RuleEntry {
        activation: Activation::Genesis,
        rules: V1_BASE,
    },
    RuleEntry {
        activation: Activation::Fixed {
            epoch: PRACTICE_RULES_V2_EPOCH,
            reason: "practice network: fees burn at the seal under the supply line, \
                     handles can be released and freed, \
                     stateless guardian keys work, the pool rolls to new note-tree eras, seal \
                     times move by at most three epochs, unclaimed estate shares go to the heirs \
                     who claimed, and pool spends are confirmed by committee vote, as on Mainnet",
        },
        rules: ProtocolRules {
            version: 2,
            handle_expiry: HandleExpiryRules::FIVE_YEARS,
            stateless_guardian_keys: true,
            heir_claim_window_epochs: HEIR_CLAIM_WINDOW_EPOCHS,
            pool_note_eras: true,
            seal_time_cap: true,
            fast_pool_spends: true,
            supply_line: true,
            elastic_fee_rooms: true,
            cohort_committee_rotation: true,
            state_hygiene: StateHygieneRules::MAINNET,
            edge_relay_rewards: false,
            certified_bft_dag_ordering: true,
            records_work_rate: true,
            median_seal_clock: true,
            state_commitment_width: DigestWidth::Bits256,
            ..V1_BASE
        },
    },
];

static DEVNET_TABLE: &[RuleEntry] = &[RuleEntry {
    activation: Activation::Genesis,
    rules: ProtocolRules {
        cancel_window: CancelWindowRules::LOCAL,
        legacy_window: LegacyWindowRules::LOCAL,
        handle_expiry: HandleExpiryRules::FIVE_YEARS,
        stateless_guardian_keys: true,
        heir_claim_window_epochs: HEIR_CLAIM_WINDOW_EPOCHS,
        pool_note_eras: true,
        records_release_handover: true,
        seal_time_cap: true,
        fast_pool_spends: true,
        edge_relay_rewards: false,
        certified_bft_dag_ordering: true,
        records_work_rate: true,
        median_seal_clock: true,
        state_commitment_width: DigestWidth::Bits256,
        retired_era_nullifier_grace_epochs: DEVNET_RETIRED_ERA_NULLIFIER_GRACE_EPOCHS,
        pq_pool_sunset_active: false,
        ..V1_BASE
    },
}];

/// A network's rule table, answering which rules apply at an epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSchedule {
    network: NetworkProfile,
    entries: Vec<RuleEntry>,
    /// Per-entry tally `(yes_weight, total_weight, locked_in_activates_at, closed_failed_bps)`
    /// indexed by rule `version`.
    tallies: alloc::collections::BTreeMap<u16, (u128, u128, Option<EpochId>, Option<u64>)>,
    /// Per-entry holder consent tallies `(HolderTally, pool_value_at_snapshot)` indexed by `version` (`CONS-13`).
    holder_tallies: alloc::collections::BTreeMap<u16, (crate::holder_consent::HolderTally, u128)>,
    /// Highest epoch already tallied into `tallies`, preventing double-counting on duplicate seals.
    last_tallied_epoch: Option<EpochId>,
    /// Precomputed deterministic step-function timeline `(activates_at, effective_rules)` derived
    /// strictly from `(entries, tallies)` so [`Self::rules_at`] and [`Self::effective_rules_at`]
    /// are guaranteed 100% identical at every `EpochId` (`A2-HIGH-05`).
    effective_timeline: Vec<(EpochId, ProtocolRules)>,
}

/// One signalled deployment's tally, as the ledger stores it (`docs/UPGRADES.md` §3, §9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalTallyRow {
    pub version: u16,
    pub yes_weight: u128,
    pub total_weight: u128,
    pub locked_at: Option<EpochId>,
    pub failed_bps: Option<u64>,
}

impl RuleSchedule {
    /// The rule table this release defines for `network`.
    ///
    /// ```
    /// use xcr_consensus::{NetworkProfile, RuleSchedule};
    /// use xcr_primitives::EpochId;
    ///
    /// let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
    /// assert_eq!(mainnet.check(), Ok(()));
    /// let r0 = mainnet.rules_at(EpochId(0));
    /// assert!(r0.recursive_zk_fold_enabled);
    /// assert!(r0.shielded_pool_deposits);
    /// ```
    pub fn for_network(network: NetworkProfile) -> Self {
        let table = match network {
            NetworkProfile::Mainnet => MAINNET_TABLE,
            NetworkProfile::TestnetBeta => TESTNET_TABLE,
            NetworkProfile::LocalDevnet => DEVNET_TABLE,
        };
        let mut schedule = Self {
            network,
            entries: table.to_vec(),
            tallies: alloc::collections::BTreeMap::new(),
            holder_tallies: alloc::collections::BTreeMap::new(),
            last_tallied_epoch: None,
            effective_timeline: Vec::new(),
        };
        schedule.rebuild_effective_timeline();
        debug_assert!(schedule.check().is_ok(), "{:?}", schedule.check());
        schedule
    }

    /// Recomputes `self.effective_timeline` deterministically from `(self.entries, self.tallies)`
    /// so [`Self::rules_at`] and [`Self::effective_rules_at`] always return bit-identical rules
    /// even when `PauseModule` entries follow locked-in `Signalled` upgrades (`A2-HIGH-05`).
    fn rebuild_effective_timeline(&mut self) {
        let mut boundaries: Vec<EpochId> = Vec::with_capacity(self.entries.len() + 1);
        boundaries.push(EpochId(0));
        for entry in &self.entries[1..] {
            match entry.activation {
                Activation::Fixed { epoch: at, .. } => boundaries.push(at),
                Activation::PauseModule { epoch: at, .. } if at.0 <= BOOTSTRAP_SUNSET_EPOCHS => {
                    boundaries.push(at);
                }
                Activation::Signalled { .. } => {
                    if let Some((_, _, Some(at), _)) = self.tallies.get(&entry.rules.version) {
                        boundaries.push(*at);
                    }
                }
                Activation::Genesis | Activation::PauseModule { .. } => {}
            }
        }
        boundaries.sort_unstable();
        boundaries.dedup();
        self.effective_timeline = boundaries
            .into_iter()
            .map(|ep| (ep, self.compute_effective_rules_at(ep)))
            .collect();
    }

    fn compute_effective_rules_at(&self, epoch: EpochId) -> ProtocolRules {
        let mut current = self.entries[0].rules;
        let mut unconditional_base = self.entries[0].rules;
        for entry in &self.entries[1..] {
            match entry.activation {
                Activation::Fixed { epoch: at, .. } => {
                    unconditional_base = entry.rules;
                    if epoch >= at {
                        current = entry.rules;
                    }
                }
                Activation::PauseModule {
                    epoch: at,
                    module_id,
                    ..
                } => {
                    if at.0 <= BOOTSTRAP_SUNSET_EPOCHS
                        && let Some(module) = PausableModule::from_module_id(module_id)
                        && let Some(mut expected) = module.apply_pause(unconditional_base)
                    {
                        expected.version = entry.rules.version;
                        if entry.rules == expected {
                            unconditional_base = entry.rules;
                            if epoch >= at
                                && let Some(mut paused) = module.apply_pause(current)
                            {
                                paused.version = entry.rules.version;
                                current = paused;
                            }
                        }
                    }
                }
                Activation::Signalled { .. } => {
                    if let Some((_, _, Some(at), _)) = self.tallies.get(&entry.rules.version)
                        && epoch >= *at
                    {
                        current = entry.rules;
                    }
                }
                Activation::Genesis => {}
            }
        }
        current
    }

    pub fn network(&self) -> NetworkProfile {
        self.network
    }

    pub fn entries(&self) -> &[RuleEntry] {
        &self.entries
    }

    /// Whether any entry this release knows accepts shielded-pool deposits
    /// ([`ProtocolRules::shielded_pool_deposits`]). `false` means deposits stay closed on this
    /// network at every epoch, so a wallet can say so before it proves anything.
    pub fn shielded_pool_deposits_scheduled(&self) -> bool {
        self.entries.iter().any(|e| e.rules.shielded_pool_deposits)
    }

    /// Adds a fixed-epoch entry that changes the latest rules with `change`, for multi-node
    /// upgrade tests on a local devnet or testnet. Refused on mainnet, and for an epoch not
    /// after every existing fixed activation.
    pub fn with_local_test_activation(
        mut self,
        epoch: EpochId,
        change: impl FnOnce(&mut ProtocolRules),
    ) -> Result<Self, &'static str> {
        if self.network == NetworkProfile::Mainnet {
            return Err("test activations are refused on mainnet");
        }
        let Some(last) = self.entries.last() else {
            return Err("rule table is empty");
        };
        if let Some(prev) = last_fixed_epoch(&self.entries)
            && epoch <= prev
        {
            return Err("test activation epoch must come after every existing activation");
        }
        let mut rules = last.rules;
        rules.version = last.rules.version + 1;
        change(&mut rules);
        rules.version = last.rules.version + 1;
        self.entries.push(RuleEntry {
            activation: Activation::Fixed {
                epoch,
                reason: "local test activation",
            },
            rules,
        });
        self.check()?;
        self.rebuild_effective_timeline();
        Ok(self)
    }

    /// Adds a signalled test deployment (`bit < 24`) on a local devnet or testnet. Refused on
    /// mainnet (real mainnet deployments live in `MAINNET_TABLE`).
    #[cfg(any(test, feature = "release-suite"))]
    pub fn with_local_test_signalled_activation(
        mut self,
        bit: u8,
        start_epoch: EpochId,
        window_epochs: u64,
        grace_epochs: u64,
        change: impl FnOnce(&mut ProtocolRules),
    ) -> Result<Self, &'static str> {
        if self.network == NetworkProfile::Mainnet {
            return Err("test activations are refused on mainnet");
        }
        if u32::from(bit) >= SIGNAL_VERSION_SHIFT || window_epochs == 0 {
            return Err("signal bit must be 0..23 and window_epochs >= 1");
        }
        let Some(last) = self.entries.last() else {
            return Err("rule table is empty");
        };
        let mut rules = last.rules;
        rules.version = last.rules.version + 1;
        change(&mut rules);
        rules.version = last.rules.version + 1;
        self.entries.push(RuleEntry {
            activation: Activation::Signalled {
                bit,
                start_epoch,
                window_epochs,
                grace_epochs,
            },
            rules,
        });
        self.check()?;
        self.rebuild_effective_timeline();
        Ok(self)
    }

    /// Returns the `u32` signal bitmask this release sets on PoNC compute shares mined in `epoch`:
    /// every known [`Activation::Signalled`] deployment whose signalling window covers `epoch`.
    pub fn active_signal_bits_at(&self, epoch: EpochId) -> u32 {
        let mut mask = 0u32;
        for entry in &self.entries[1..] {
            if let Activation::Signalled {
                bit,
                start_epoch,
                window_epochs,
                ..
            } = entry.activation
                && u32::from(bit) < SIGNAL_VERSION_SHIFT
                && epoch >= start_epoch
                && epoch.0 < start_epoch.0.saturating_add(window_epochs)
            {
                mask |= 1u32 << bit;
            }
        }
        mask
    }

    /// The `signal_bits` this release puts on a share it mines in `epoch`: the deployment bits
    /// of [`Self::active_signal_bits_at`], with the highest protocol version this release knows
    /// ([`Self::max_known_version`]) encoded via [`encode_signal_version_relative`] in the top
    /// byte, so the tally accurately tracks zombie-lag decay from `v1` past `v255` to `v65535`
    /// (`docs/LONG_TERM_SUSTAINABILITY.md` #11, `S2-1.2`).
    pub fn share_signal_bits_at(&self, epoch: EpochId) -> u32 {
        let active = self.rules_at(epoch).version;
        let encoded = encode_signal_version_relative(self.max_known_version(), active);
        self.active_signal_bits_at(epoch) | (u32::from(encoded) << SIGNAL_VERSION_SHIFT)
    }

    /// Whether this release's table has a signalled deployment. While it has none, no tally is
    /// kept and seals change no ledger state for signalling.
    pub fn has_signalled_deployment(&self) -> bool {
        self.entries
            .iter()
            .any(|entry| matches!(entry.activation, Activation::Signalled { .. }))
    }

    /// The tally a node writes into its ledger after a seal, and reads back after a restart or
    /// a catch-up. Rows are in version order.
    pub fn signal_tally_snapshot(&self) -> (Option<EpochId>, Vec<SignalTallyRow>) {
        let rows = self
            .tallies
            .iter()
            .map(
                |(&version, &(yes_weight, total_weight, locked_at, failed_bps))| SignalTallyRow {
                    version,
                    yes_weight,
                    total_weight,
                    locked_at,
                    failed_bps,
                },
            )
            .collect();
        (self.last_tallied_epoch, rows)
    }

    /// Restores a tally written by [`Self::signal_tally_snapshot`]. Replaces whatever this
    /// schedule had counted.
    pub fn install_signal_tally(&mut self, last_epoch: Option<EpochId>, rows: &[SignalTallyRow]) {
        self.last_tallied_epoch = last_epoch;
        self.tallies.clear();
        for row in rows {
            self.tallies.insert(
                row.version,
                (
                    row.yes_weight,
                    row.total_weight,
                    row.locked_at,
                    row.failed_bps,
                ),
            );
        }
        self.rebuild_effective_timeline();
    }

    /// Holder-consent tallies as the ledger stores them after seals (`docs/UPGRADES.md` §12).
    pub fn holder_tally_snapshot(&self) -> Vec<crate::holder_consent::HolderTallyRow> {
        self.holder_tallies
            .iter()
            .map(|(&version, (tally, pool))| tally.to_row(version, *pool))
            .collect()
    }

    /// Restores holder tallies written by [`Self::holder_tally_snapshot`].
    pub fn install_holder_tally(&mut self, rows: &[crate::holder_consent::HolderTallyRow]) {
        self.holder_tallies.clear();
        for row in rows {
            self.holder_tallies.insert(
                row.version,
                (
                    crate::holder_consent::HolderTally::from_row(row),
                    row.pool_value_at_snapshot,
                ),
            );
        }
    }

    /// Records a verified private coin-holder consent signal (`docs/UPGRADES.md` §12 item 3) for
    /// signalled deployment `version` against the **authoritative** `authoritative_pool_value`
    /// supplied by `LedgerState` (`CONS-13`). Rejects mismatches and `value > authoritative_pool_value`.
    pub fn record_holder_signal(
        &mut self,
        version: u16,
        nullifier: [u8; 32],
        value: u128,
        yes: bool,
        pool_value_at_snapshot: u128,
        authoritative_pool_value: u128,
    ) -> bool {
        if authoritative_pool_value == 0 || pool_value_at_snapshot != authoritative_pool_value {
            return false;
        }
        if let Some((tally, frozen_pool)) = self.holder_tallies.get_mut(&version) {
            // S1-03: If this tally entry was initialized first by a transparent holder signal,
            // `*frozen_pool` is `0` (shielded denominator not yet pinned). Allow the first valid
            // shielded signal to pin `*frozen_pool = authoritative_pool_value` instead of locking
            // out shielded signals!
            if *frozen_pool != 0 && *frozen_pool != authoritative_pool_value {
                return false;
            }
            let ok = tally.count_with_snapshot(
                nullifier,
                value,
                yes,
                pool_value_at_snapshot,
                authoritative_pool_value,
            );
            if ok && *frozen_pool == 0 {
                *frozen_pool = authoritative_pool_value;
            }
            return ok;
        }
        let mut tally = crate::holder_consent::HolderTally::default();
        if tally.count_with_snapshot(
            nullifier,
            value,
            yes,
            pool_value_at_snapshot,
            authoritative_pool_value,
        ) {
            self.holder_tallies
                .insert(version, (tally, authoritative_pool_value));
            true
        } else {
            false
        }
    }

    /// Records a sealed holder signal whose STARK was already verified against the authoritative
    /// `authoritative_pool_value` from `LedgerState`.
    pub fn record_sealed_holder_signal(
        &mut self,
        signal: &crate::holder_consent::SealedHolderSignal,
        authoritative_pool_value: u128,
    ) -> bool {
        self.record_holder_signal(
            signal.version,
            signal.signal_nullifier,
            signal.value,
            signal.choice.is_yes(),
            signal.pool_value_at_snapshot,
            authoritative_pool_value,
        )
    }

    /// Records a verified transparent snapshot-weighted holder signal for deployment `version`
    /// against the authoritative `authoritative_supply_at_snapshot` from `LedgerState`.
    pub fn record_transparent_holder_signal(
        &mut self,
        signal: &crate::holder_consent::TransparentHolderSignal,
        authoritative_supply_at_snapshot: u128,
    ) -> bool {
        let had_entry = self.holder_tallies.contains_key(&signal.version);
        let entry = self
            .holder_tallies
            .entry(signal.version)
            .or_insert_with(|| (crate::holder_consent::HolderTally::default(), 0));
        let ok = entry
            .0
            .count_transparent_signal(signal, authoritative_supply_at_snapshot);
        if !ok && !had_entry {
            self.holder_tallies.remove(&signal.version);
        }
        ok
    }

    /// Tallies verified Share-DAG `(weight, signal_bits)` pairs from sealed `epoch` (`Phase B` of
    /// `docs/UPGRADES.md` §3). Idempotent per monotonically advancing `epoch`.
    ///
    /// A share whose miner runs a release more than
    /// [`DEFAULT_ZOMBIE_VERSION_LAG`](crate::governance::DEFAULT_ZOMBIE_VERSION_LAG) protocol
    /// versions behind the version in force (including `version == 0` shares naming no version,
    /// treated as genesis `version == 1` per `CONS-13`) counts with its weight halved for each
    /// further version ([`effective_governance_weight`](crate::governance::effective_governance_weight)),
    /// so compute left unattended on an old release cannot veto an upgrade for ever. Its
    /// rewards are untouched. Holder refusal (`HolderTally::refuses`, `CONS-13`) vetoes lock-in.
    pub fn record_epoch_share_signals(
        &mut self,
        epoch: EpochId,
        share_weights_and_bits: &[(u64, u32)],
    ) {
        self.record_epoch_share_signals_with_holders(
            epoch,
            share_weights_and_bits,
            &alloc::collections::BTreeMap::new(),
        );
    }

    /// [`Self::record_epoch_share_signals`] with an explicit external map of `(HolderTally, snapshot_pool_value)`
    /// per deployment `version` in addition to any signals recorded via [`Self::record_holder_signal`].
    pub fn record_epoch_share_signals_with_holders(
        &mut self,
        epoch: EpochId,
        share_weights_and_bits: &[(u64, u32)],
        external_holders: &alloc::collections::BTreeMap<
            u16,
            (&crate::holder_consent::HolderTally, u128),
        >,
    ) {
        if self.last_tallied_epoch.is_some_and(|last| epoch <= last) {
            return;
        }
        self.last_tallied_epoch = Some(epoch);
        // Fast path: skip allocating/cloning `share_weights_and_bits` when no signalled deployment
        // is active or awaiting close at `epoch`.
        let has_active_signalled = self.entries[1..].iter().any(|entry| {
            matches!(
                entry.activation,
                Activation::Signalled { bit, start_epoch, .. }
                    if u32::from(bit) < SIGNAL_VERSION_SHIFT && epoch >= start_epoch
            )
        });
        if !has_active_signalled {
            return;
        }
        // S2-1.2: Use the full `u16` active version (`v1..=v65535`) and unwrap the top signal byte
        // via `signalled_protocol_version_at` so zombie-lag decay works across 1,000+ years past v255.
        let active_version = self.rules_at(epoch).version;
        let share_weights_and_bits: Vec<(u64, u32)> = share_weights_and_bits
            .iter()
            .map(|&(weight, bits)| {
                // CONS-13 + MD-03: Treat `signalled_protocol_version == 0` as Genesis v1
                // (non-upgraded), and treat any decoded version strictly `> active_version + 1`
                // as stale (`weight / 8`, NOT `lag == 0` 100% weight) so wrapped or spoofed
                // future versions can never resurrect stale miners at full weight.
                let eff_weight = match signalled_protocol_version_at(bits, active_version) {
                    0 => crate::governance::effective_governance_weight(
                        weight,
                        1,
                        active_version,
                        crate::governance::DEFAULT_ZOMBIE_VERSION_LAG,
                    ),
                    v if v > active_version.saturating_add(1) => weight / 8,
                    v => crate::governance::effective_governance_weight(
                        weight,
                        v,
                        active_version,
                        crate::governance::DEFAULT_ZOMBIE_VERSION_LAG,
                    ),
                };
                (eff_weight, bits)
            })
            .collect();
        let total_epoch_weight: u128 = share_weights_and_bits
            .iter()
            .map(|(w, _)| u128::from(*w))
            .sum();

        for entry in &self.entries[1..] {
            let Activation::Signalled {
                bit,
                start_epoch,
                window_epochs,
                grace_epochs,
            } = entry.activation
            else {
                continue;
            };
            if u32::from(bit) >= SIGNAL_VERSION_SHIFT || epoch < start_epoch {
                continue;
            }
            let end_epoch = start_epoch.0.saturating_add(window_epochs);
            let slot = self
                .tallies
                .entry(entry.rules.version)
                .or_insert((0, 0, None, None));
            if slot.2.is_some() || slot.3.is_some() {
                continue;
            }
            if epoch >= start_epoch && epoch.0 < end_epoch {
                let mask = 1u32 << bit;
                let yes_epoch: u128 = share_weights_and_bits
                    .iter()
                    .filter(|(_, bits)| (*bits & mask) != 0)
                    .map(|(w, _)| u128::from(*w))
                    .sum();
                slot.0 = slot.0.saturating_add(yes_epoch);
                slot.1 = slot.1.saturating_add(total_epoch_weight);
            }
            if epoch.0.saturating_add(1) >= end_epoch && epoch >= start_epoch {
                let bps = compute_bps_u128(slot.0, slot.1);
                let holder_veto = self
                    .holder_tallies
                    .get(&entry.rules.version)
                    .is_some_and(|(tally, snap)| tally.refuses(*snap))
                    || external_holders
                        .get(&entry.rules.version)
                        .is_some_and(|(tally, snap)| tally.refuses(*snap));
                if slot.1 > 0 && bps >= crate::governance::SUPERMAJORITY_COMPUTE_BPS && !holder_veto
                {
                    slot.2 = Some(EpochId(end_epoch.saturating_add(grace_epochs)));
                } else {
                    slot.3 = Some(bps);
                }
            }
        }
        self.rebuild_effective_timeline();
    }

    /// Reports the status of every [`Activation::Signalled`] deployment in this schedule.
    pub fn signalled_statuses(&self, current_epoch: EpochId) -> Vec<SignalledDeploymentStatus> {
        let mut out = Vec::new();
        for entry in &self.entries[1..] {
            let Activation::Signalled {
                bit,
                start_epoch,
                window_epochs,
                ..
            } = entry.activation
            else {
                continue;
            };
            let end_epoch = EpochId(start_epoch.0.saturating_add(window_epochs));
            let (yes, total, locked, failed) = self
                .tallies
                .get(&entry.rules.version)
                .copied()
                .unwrap_or((0, 0, None, None));
            if let Some(activates_at) = locked {
                let achieved_bps = if total == 0 {
                    10_000
                } else {
                    compute_bps_u128(yes, total)
                };
                out.push(SignalledDeploymentStatus::LockedIn {
                    bit,
                    version: entry.rules.version,
                    achieved_bps,
                    activates_at,
                });
            } else if let Some(achieved_bps) = failed {
                out.push(SignalledDeploymentStatus::Failed {
                    bit,
                    version: entry.rules.version,
                    achieved_bps,
                });
            } else if current_epoch >= start_epoch && current_epoch < end_epoch && total > 0 {
                out.push(SignalledDeploymentStatus::Signaling {
                    bit,
                    version: entry.rules.version,
                    yes_weight: yes,
                    total_weight: total,
                    window_end_epoch: end_epoch,
                });
            } else {
                out.push(SignalledDeploymentStatus::Pending {
                    bit,
                    version: entry.rules.version,
                    start_epoch,
                    window_end_epoch: end_epoch,
                });
            }
        }
        out
    }

    /// The rules in force at `epoch`: the composed effective [`ProtocolRules`] accounting for
    /// `Genesis`, `Fixed`, locked-in `Signalled`, and valid pre-sunset `PauseModule` entries.
    ///
    /// Guaranteed 100% aligned with [`Self::effective_rules_at`] at every `epoch` (`A2-HIGH-05`),
    /// never leaking fields from failed or pending `Signalled` entries (`HIGH-03`) and never
    /// letting a locked-in `Signalled` entry silently bypass a subsequent `PauseModule`.
    pub fn rules_at(&self, epoch: EpochId) -> &ProtocolRules {
        let idx = self
            .effective_timeline
            .partition_point(|&(at, _)| at <= epoch)
            .saturating_sub(1);
        &self.effective_timeline[idx].1
    }

    /// Computes the exact effective owned [`ProtocolRules`] in force at `epoch`, guaranteed
    /// bit-identical to `*self.rules_at(epoch)` (`A2-HIGH-05`).
    pub fn effective_rules_at(&self, epoch: EpochId) -> ProtocolRules {
        *self.rules_at(epoch)
    }

    /// Fixed or locked-in signalled activations still ahead of `epoch`, as `(version, activation epoch)`.
    pub fn upcoming(&self, epoch: EpochId) -> Vec<(u16, EpochId)> {
        self.entries
            .iter()
            .filter_map(|e| match e.activation {
                Activation::Fixed { epoch: at, .. } | Activation::PauseModule { epoch: at, .. }
                    if at > epoch =>
                {
                    Some((e.rules.version, at))
                }
                Activation::Signalled { .. } => {
                    let (_, _, Some(at), _) = self.tallies.get(&e.rules.version).copied()? else {
                        return None;
                    };
                    (at > epoch).then_some((e.rules.version, at))
                }
                Activation::Genesis | Activation::Fixed { .. } | Activation::PauseModule { .. } => {
                    None
                }
            })
            .collect()
    }

    /// The highest protocol version this release knows for its network, active or not.
    pub fn max_known_version(&self) -> u16 {
        self.entries.last().map_or(1, |e| e.rules.version)
    }

    /// The largest committee any entry allows, for bounding decoded committee lists.
    pub fn max_committee_bound(&self) -> usize {
        self.entries
            .iter()
            .map(|e| e.rules.max_committee_members)
            .max()
            .unwrap_or(MAX_COMMITTEE_MEMBERS)
    }

    /// Upper bound on `max_committee_members` at `epoch` when historical intermediate epochs were
    /// skipped via `SealProof::Handover` before snapshot `signal_tally` installation (`CONS-08`):
    /// accommodates both constitutional `MAX_COMMITTEE_MEMBERS` and any [`Activation::Signalled`]
    /// entry in `self.entries` whose earliest possible activation `start + window + grace <= epoch`.
    pub fn max_signalled_committee_bound_at(&self, epoch: EpochId) -> usize {
        let mut bound = self
            .rules_at(epoch)
            .max_committee_members
            .max(MAX_COMMITTEE_MEMBERS);
        for entry in &self.entries[1..] {
            if let Activation::Signalled {
                start_epoch,
                window_epochs,
                grace_epochs,
                ..
            } = entry.activation
            {
                let earliest = start_epoch
                    .0
                    .saturating_add(window_epochs)
                    .saturating_add(grace_epochs);
                if epoch.0 >= earliest {
                    bound = bound.max(entry.rules.max_committee_members);
                }
            }
        }
        bound.min(COMMITTEE_DECODE_BOUND)
    }

    /// Checks the table's shape: genesis first and only first, versions `1, 2, 3, ...`, and
    /// fixed activation epochs strictly increasing.
    pub fn check(&self) -> Result<(), &'static str> {
        let Some(first) = self.entries.first() else {
            return Err("rule table is empty");
        };
        if first.activation != Activation::Genesis || first.rules.version != 1 {
            return Err("rule table must start with a version-1 genesis entry");
        }
        if self.entries.iter().any(|e| {
            e.rules.max_committee_members == 0
                || e.rules.max_committee_members > COMMITTEE_DECODE_BOUND
        }) {
            return Err("committee cap must be between 1 and COMMITTEE_DECODE_BOUND");
        }
        if self.entries.iter().any(|e| {
            let w = e.rules.cancel_window;
            w.min_secs == 0 || w.min_secs > w.max_secs || w.settle_grace_secs == 0
        }) {
            return Err("cancel windows need 0 < min <= max and a non-zero settle grace");
        }
        if self.entries.iter().any(|e| {
            let l = e.rules.legacy_window;
            l.min_inactivity_epochs == 0
                || l.min_inactivity_epochs > l.max_inactivity_epochs
                || l.min_grace_epochs == 0
                || l.min_grace_epochs > l.max_grace_epochs
        }) {
            return Err("legacy windows need 0 < min <= max for both inactivity and grace");
        }
        if self.network == NetworkProfile::Mainnet
            && self.entries.iter().any(|e| {
                e.rules.max_zk_work_share_bps
                    > crate::upgrade_weight_freeze::MAINNET_MAX_ZK_WORK_SHARE_BPS
            })
        {
            return Err("max_zk_work_share_bps must be at most 3_000 (30%) on Mainnet");
        }
        if self
            .entries
            .iter()
            .any(|e| e.rules.max_zk_work_share_bps > 10_000)
        {
            return Err("max_zk_work_share_bps must be at most 10_000");
        }
        if self
            .entries
            .iter()
            .any(|e| e.rules.state_hygiene.early_cancel_retention_bps > 10_000)
        {
            return Err("early_cancel_retention_bps must be at most 10_000");
        }
        if self.entries.iter().any(|e| {
            let h = e.rules.handle_expiry;
            h.is_on() && h.grace_epochs == 0
        }) {
            return Err("handle expiry needs a grace period");
        }
        if self
            .entries
            .iter()
            .any(|e| e.rules.retired_era_nullifier_grace_epochs == 0)
        {
            return Err("retired_era_nullifier_grace_epochs must be at least 1");
        }
        let mut prev_fixed: Option<EpochId> = None;
        let mut last_unconditional_idx: usize = 0;
        let mut signal_windows: Vec<(u8, u64, u64)> = Vec::new();
        for (i, entry) in self.entries.iter().enumerate().skip(1) {
            if entry.rules.version as usize != i + 1 {
                return Err("rule versions must count up by one from genesis");
            }
            match entry.activation {
                Activation::Genesis => return Err("only the first entry may be genesis"),
                Activation::Fixed { epoch, .. } => {
                    if self.network == NetworkProfile::Mainnet {
                        return Err(
                            "Activation::Fixed is forbidden on Mainnet; only precommitted crypto-defense Signalled ratchets are allowed",
                        );
                    }
                    if prev_fixed.is_some_and(|p| epoch <= p) {
                        return Err("fixed activation epochs must strictly increase");
                    }
                    prev_fixed = Some(epoch);
                    last_unconditional_idx = i;
                }
                Activation::PauseModule {
                    epoch, module_id, ..
                } => {
                    if self.network == NetworkProfile::Mainnet {
                        return Err(
                            "Activation::PauseModule is forbidden on Mainnet (`C-02` / Frozen Mainnet Genesis Feature Invariant)",
                        );
                    }
                    if epoch.0 > BOOTSTRAP_SUNSET_EPOCHS {
                        return Err(
                            "PauseModule is only valid at or before BOOTSTRAP_SUNSET_EPOCHS",
                        );
                    }
                    if is_core_module(module_id) {
                        return Err(
                            "PauseModule cannot target core transfer/emission/quorum modules",
                        );
                    }
                    let Some(module) = PausableModule::from_module_id(module_id) else {
                        return Err("PauseModule must name a known pausable peripheral module");
                    };
                    // Compare strictly against the latest unconditional baseline (`Genesis`,
                    // `Fixed`, or prior `PauseModule`), NEVER against an intervening `Signalled`
                    // entry that might fail or still be pending (`HIGH-03`).
                    let base_rules = self.entries[last_unconditional_idx].rules;
                    let Some(mut expected) = module.apply_pause(base_rules) else {
                        return Err(
                            "PauseModule may only transition an enabled peripheral module from enabled to disabled",
                        );
                    };
                    expected.version = entry.rules.version;
                    if entry.rules != expected {
                        return Err(
                            "PauseModule may only disable the exact named peripheral module and cannot alter any other field",
                        );
                    }
                    if prev_fixed.is_some_and(|p| epoch <= p) {
                        return Err("fixed/pause activation epochs must strictly increase");
                    }
                    prev_fixed = Some(epoch);
                    last_unconditional_idx = i;
                }
                Activation::Signalled {
                    bit,
                    start_epoch,
                    window_epochs,
                    ..
                } => {
                    if u32::from(bit) >= SIGNAL_VERSION_SHIFT {
                        return Err(
                            "signal bit must be less than 24 (the top byte is the version)",
                        );
                    }
                    if window_epochs == 0 {
                        return Err("a signalling window must be at least one epoch");
                    }
                    let end = start_epoch.0.saturating_add(window_epochs);
                    if signal_windows
                        .iter()
                        .any(|&(b, s, e)| b == bit && start_epoch.0 < e && s < end)
                    {
                        return Err("overlapping signalled deployments cannot reuse the same bit");
                    }
                    signal_windows.push((bit, start_epoch.0, end));
                }
            }
        }
        Ok(())
    }
}

/// Overflow-safe `floor(yes * 10_000 / total)` in basis points (`0..=10_000`).
fn compute_bps_u128(yes: u128, total: u128) -> u64 {
    crate::governance::compute_bps_u128(yes, total)
}

fn last_fixed_epoch(entries: &[RuleEntry]) -> Option<EpochId> {
    entries.iter().rev().find_map(|e| match e.activation {
        Activation::Fixed { epoch, .. } | Activation::PauseModule { epoch, .. } => Some(epoch),
        Activation::Genesis | Activation::Signalled { .. } => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [NetworkProfile; 3] = [
        NetworkProfile::Mainnet,
        NetworkProfile::TestnetBeta,
        NetworkProfile::LocalDevnet,
    ];

    #[test]
    fn every_network_table_is_well_formed() {
        for net in ALL {
            assert_eq!(RuleSchedule::for_network(net).check(), Ok(()), "{net:?}");
        }
    }

    /// Guards against a release changing genesis rules by accident: version 1 must stay what the
    /// network launched with. A deliberate change is a new entry, never an edit to this one.
    #[test]
    fn genesis_rules_match_launch_values() {
        let main = *RuleSchedule::for_network(NetworkProfile::Mainnet).rules_at(EpochId(0));
        assert_eq!(
            main,
            ProtocolRules {
                version: 1,
                min_base_fee_bits: MIN_BASE_FEE_BITS,
                max_committee_members: DEFAULT_COMMITTEE_MEMBERS,
                min_cpu_zero_bits: MAINNET_GENESIS_CPU_ZERO_BITS,
                ponc_vm: PoncVmConfig::laptop_l3_profile(),
                hybrid_accounts_only: true,
                polls_enabled: false,
                // Added before genesis with offline allowances (`docs/OFFLINE.md`): 100 XCR.
                max_offline_allowance_bits: 100 * BITS_PER_CREDIT,
                cancel_window: CancelWindowRules {
                    min_secs: 600,
                    max_secs: 86_400,
                    settle_grace_secs: 300,
                },
                reward_bound_shares: true,
                legacy_window: LegacyWindowRules::MAINNET_GENERATIONAL,
                demo_fiat_mediator_enabled: false,
                recursive_zk_fold_enabled: true,
                dynamic_ponc_difficulty: true,
                max_zk_work_share_bps: 3_000,
                // Added before genesis (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
                handle_expiry: HandleExpiryRules::FIVE_YEARS,
                stateless_guardian_keys: true,
                // Added before genesis (`docs/LONG_TERM_SUSTAINABILITY.md` #19): two years.
                heir_claim_window_epochs: 1_051_200,
                // Added before genesis (`docs/LONG_TERM_SUSTAINABILITY.md` #17).
                pool_note_eras: true,
                // Added before genesis (`docs/LONG_TERM_SUSTAINABILITY.md` #10).
                seal_time_cap: true,
                key_rotation: KeyRotationRules::DEPLOYMENT,
                shielded_pool_deposits: true,
                // Added before genesis by Sam's decision of 2026-12-04 (`docs/UPGRADES.md` §11).
                records_release_handover: true,
                // Added before genesis with private payments (`docs/CONSENSUS_PONC.md` §4.3.1).
                fast_pool_spends: true,
                supply_line: true,
                elastic_fee_rooms: true,
                seal_lane_capacity: DEFAULT_SEAL_LANE_CAPACITY,
                shielded_lane_capacity: DEFAULT_SHIELDED_LANE_CAPACITY,
                fast_path_lane_capacity: DEFAULT_FAST_PATH_LANE_CAPACITY,
                cohort_committee_rotation: true,
                launch_equal_seat_epochs: LAUNCH_EQUAL_SEAT_EPOCHS,
                state_hygiene: StateHygieneRules::MAINNET,
                edge_relay_rewards: true,
                certified_bft_dag_ordering: true,
                records_work_rate: true,
                median_seal_clock: true,
                state_commitment_width: DigestWidth::Bits256,
                retired_era_nullifier_grace_epochs: DEFAULT_RETIRED_ERA_NULLIFIER_GRACE_EPOCHS,
                pq_pool_sunset_active: false,
            }
        );
        assert_eq!(main.seal_lane_capacity, 256);
        assert_eq!(main.shielded_lane_capacity, 3_072);
        assert_eq!(main.fast_path_lane_capacity, 8_672);
        for net in [NetworkProfile::TestnetBeta, NetworkProfile::LocalDevnet] {
            let r = *RuleSchedule::for_network(net).rules_at(EpochId(0));
            let cancel_window = if net == NetworkProfile::LocalDevnet {
                CancelWindowRules::LOCAL
            } else {
                CancelWindowRules::PUBLIC
            };
            let legacy_window = if net == NetworkProfile::LocalDevnet {
                LegacyWindowRules::LOCAL
            } else {
                LegacyWindowRules::PUBLIC
            };
            // The practice network launched without handle expiry; it arrives with its second
            // entry. A local devnet has no history to keep.
            let handle_expiry = if net == NetworkProfile::LocalDevnet {
                HandleExpiryRules::FIVE_YEARS
            } else {
                HandleExpiryRules::OFF
            };
            assert_eq!(
                r,
                ProtocolRules {
                    min_cpu_zero_bits: 3,
                    ponc_vm: PoncVmConfig::devnet_profile(),
                    hybrid_accounts_only: false,
                    polls_enabled: true,
                    cancel_window,
                    legacy_window,
                    demo_fiat_mediator_enabled: true,
                    recursive_zk_fold_enabled: false,
                    dynamic_ponc_difficulty: false,
                    max_zk_work_share_bps: 10_000,
                    handle_expiry,
                    stateless_guardian_keys: net == NetworkProfile::LocalDevnet,
                    heir_claim_window_epochs: if net == NetworkProfile::LocalDevnet {
                        HEIR_CLAIM_WINDOW_EPOCHS
                    } else {
                        0
                    },
                    pool_note_eras: net == NetworkProfile::LocalDevnet,
                    seal_time_cap: net == NetworkProfile::LocalDevnet,
                    key_rotation: KeyRotationRules::OFF,
                    // The practice network and local devnets keep the pool open, so it stays
                    // exercised.
                    shielded_pool_deposits: true,
                    records_release_handover: net == NetworkProfile::LocalDevnet,
                    // A development network has private payments from genesis; the practice
                    // network takes them in its version 2.
                    fast_pool_spends: net == NetworkProfile::LocalDevnet,
                    supply_line: false,
                    elastic_fee_rooms: false,
                    cohort_committee_rotation: false,
                    launch_equal_seat_epochs: 0,
                    state_hygiene: StateHygieneRules::OFF,
                    edge_relay_rewards: false,
                    certified_bft_dag_ordering: net == NetworkProfile::LocalDevnet,
                    records_work_rate: net == NetworkProfile::LocalDevnet,
                    median_seal_clock: net == NetworkProfile::LocalDevnet,
                    state_commitment_width: DigestWidth::Bits256,
                    retired_era_nullifier_grace_epochs: if net == NetworkProfile::LocalDevnet {
                        DEVNET_RETIRED_ERA_NULLIFIER_GRACE_EPOCHS
                    } else {
                        DEFAULT_RETIRED_ERA_NULLIFIER_GRACE_EPOCHS
                    },
                    pq_pool_sunset_active: false,
                    ..main
                }
            );
        }
    }

    #[test]
    fn mainnet_genesis_enforces_13_bit_cpu_floor_and_60_epoch_equal_seat_window() {
        let main = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let r0 = main.rules_at(EpochId(0));
        assert_eq!(MAINNET_GENESIS_CPU_ZERO_BITS, 13);
        assert_eq!(LAUNCH_EQUAL_SEAT_EPOCHS, 60);
        assert_eq!(r0.min_cpu_zero_bits, 13);
        assert_eq!(r0.launch_equal_seat_epochs, 60);

        for net in [NetworkProfile::TestnetBeta, NetworkProfile::LocalDevnet] {
            let s = RuleSchedule::for_network(net);
            for entry in s.entries() {
                assert_eq!(entry.rules.launch_equal_seat_epochs, 0, "{net:?}");
            }
        }
    }

    /// The practice network gains handle release and expiry with its second entry, and keeps
    /// them off before it.
    #[test]
    fn the_practice_network_gets_handle_expiry_with_its_second_entry() {
        let s = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        let before = *s.rules_at(EpochId(PRACTICE_RULES_V2_EPOCH.0 - 1));
        let after = *s.rules_at(PRACTICE_RULES_V2_EPOCH);
        assert_eq!((before.version, after.version), (1, 2));
        assert!(!before.handle_expiry.is_on());
        assert_eq!(after.handle_expiry, HandleExpiryRules::FIVE_YEARS);
        assert!(!before.stateless_guardian_keys && after.stateless_guardian_keys);
        assert_eq!(
            (
                before.heir_claim_window_epochs,
                after.heir_claim_window_epochs
            ),
            (0, HEIR_CLAIM_WINDOW_EPOCHS)
        );
        assert!(!before.pool_note_eras && after.pool_note_eras);
        assert!(!before.seal_time_cap && after.seal_time_cap);
        assert!(!before.certified_bft_dag_ordering && after.certified_bft_dag_ordering);
        assert!(!before.records_work_rate && after.records_work_rate);
        assert!(!before.median_seal_clock && after.median_seal_clock);
        assert!(!before.edge_relay_rewards && !after.edge_relay_rewards);
        assert_eq!(
            (before.state_commitment_width, after.state_commitment_width),
            (DigestWidth::Bits256, DigestWidth::Bits256)
        );
    }

    #[test]
    fn batch_1b_rules_preserve_genesis_guards_and_widen_cleanly_via_schedule() {
        for net in ALL {
            let s = RuleSchedule::for_network(net);
            for entry in s.entries() {
                assert_eq!(
                    entry.rules.edge_relay_rewards,
                    net == NetworkProfile::Mainnet,
                    "{net:?}"
                );
                assert_eq!(
                    entry.rules.state_commitment_width,
                    DigestWidth::Bits256,
                    "{net:?}"
                );
            }
        }
        let s = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(5), |r| {
                r.edge_relay_rewards = true;
                r.state_commitment_width = DigestWidth::Bits384;
            })
            .unwrap()
            .with_local_test_activation(EpochId(10), |r| {
                r.state_commitment_width = DigestWidth::Bits512;
            })
            .unwrap();
        assert!(!s.rules_at(EpochId(4)).edge_relay_rewards);
        assert_eq!(
            s.rules_at(EpochId(4)).state_commitment_width,
            DigestWidth::Bits256
        );
        assert!(s.rules_at(EpochId(5)).edge_relay_rewards);
        assert_eq!(
            s.rules_at(EpochId(5)).state_commitment_width,
            DigestWidth::Bits384
        );
        assert_eq!(
            s.rules_at(EpochId(10)).state_commitment_width,
            DigestWidth::Bits512
        );
    }

    /// Proves CLAIM-PRIV-04: shielded-pool deposits are open at genesis on every network and can
    /// still be toggled by a later rule entry on local test schedules.
    #[test]
    fn shielded_pool_deposits_are_open_at_genesis_and_toggleable_via_schedule() {
        for net in ALL {
            let s = RuleSchedule::for_network(net);
            assert!(s.shielded_pool_deposits_scheduled(), "{net:?}");
            for e in s.entries() {
                assert!(
                    e.rules.shielded_pool_deposits,
                    "{net:?} v{}",
                    e.rules.version
                );
            }
        }
        // A later entry can still toggle shielded deposits from its activation epoch.
        let s = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(10), |r| r.shielded_pool_deposits = false)
            .unwrap()
            .with_local_test_activation(EpochId(20), |r| r.shielded_pool_deposits = true)
            .unwrap();
        assert!(!s.rules_at(EpochId(19)).shielded_pool_deposits);
        assert!(s.rules_at(EpochId(20)).shielded_pool_deposits);
    }

    /// The practice network is live, so private payments reach it as a new entry at a future
    /// epoch, never by changing the rules it started with.
    #[test]
    fn the_practice_network_takes_private_payments_at_a_future_epoch() {
        let s = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        let before = s.rules_at(EpochId(PRACTICE_RULES_V2_EPOCH.0 - 1));
        assert!(!before.fast_pool_spends);
        assert_eq!(before.version, 1);
        let after = s.rules_at(PRACTICE_RULES_V2_EPOCH);
        assert!(after.fast_pool_spends);
        assert_eq!(
            *after,
            ProtocolRules {
                version: 2,
                handle_expiry: HandleExpiryRules::FIVE_YEARS,
                stateless_guardian_keys: true,
                heir_claim_window_epochs: HEIR_CLAIM_WINDOW_EPOCHS,
                pool_note_eras: true,
                seal_time_cap: true,
                fast_pool_spends: true,
                supply_line: true,
                elastic_fee_rooms: true,
                cohort_committee_rotation: true,
                state_hygiene: StateHygieneRules::MAINNET,
                edge_relay_rewards: false,
                certified_bft_dag_ordering: true,
                records_work_rate: true,
                median_seal_clock: true,
                state_commitment_width: DigestWidth::Bits256,
                ..*before
            }
        );
    }

    #[test]
    fn fixed_activation_applies_from_its_epoch_onwards() {
        let s = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(100), |r| r.min_base_fee_bits = 500)
            .unwrap()
            .with_local_test_activation(EpochId(200), |r| r.max_committee_members = 15)
            .unwrap();
        assert_eq!(s.rules_at(EpochId(0)).version, 1);
        assert_eq!(s.rules_at(EpochId(99)).min_base_fee_bits, MIN_BASE_FEE_BITS);
        let at100 = s.rules_at(EpochId(100));
        assert_eq!((at100.version, at100.min_base_fee_bits), (2, 500));
        assert_eq!(s.rules_at(EpochId(199)).max_committee_members, 21);
        let at200 = s.rules_at(EpochId(200));
        assert_eq!(
            (
                at200.version,
                at200.min_base_fee_bits,
                at200.max_committee_members
            ),
            (3, 500, 15)
        );
        assert_eq!(
            s.upcoming(EpochId(50)),
            vec![(2, EpochId(100)), (3, EpochId(200))]
        );
        assert_eq!(s.upcoming(EpochId(100)), vec![(3, EpochId(200))]);
        assert!(s.upcoming(EpochId(200)).is_empty());
        assert_eq!(s.max_known_version(), 3);
    }

    #[test]
    fn test_activations_are_refused_on_mainnet_and_out_of_order() {
        assert!(
            RuleSchedule::for_network(NetworkProfile::Mainnet)
                .with_local_test_activation(EpochId(10), |_| {})
                .is_err()
        );
        let s = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(10), |_| {})
            .unwrap();
        assert!(
            s.clone()
                .with_local_test_activation(EpochId(10), |_| {})
                .is_err()
        );
        assert!(s.with_local_test_activation(EpochId(9), |_| {}).is_err());
    }

    #[test]
    fn a_test_change_cannot_forge_the_version() {
        let s = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(5), |r| r.version = 40)
            .unwrap();
        assert_eq!(s.rules_at(EpochId(5)).version, 2);
    }

    #[test]
    fn signalled_entries_stay_pending() {
        let mut s = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let mut rules = *s.rules_at(EpochId(0));
        rules.version = 2;
        rules.min_base_fee_bits = 999;
        s.entries.push(RuleEntry {
            activation: Activation::Signalled {
                bit: 0,
                start_epoch: EpochId(1),
                window_epochs: 10,
                grace_epochs: 10,
            },
            rules,
        });
        assert_eq!(s.check(), Ok(()));
        assert_eq!(s.rules_at(EpochId(1_000_000)).version, 1);
        assert!(s.upcoming(EpochId(0)).is_empty());
        assert_eq!(s.max_known_version(), 2);
    }

    #[test]
    fn phase_b_signalled_deployment_locks_in_at_85_percent_and_activates_after_grace() {
        let mut s = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_signalled_activation(3, EpochId(5), 4, 3, |r| {
                r.min_base_fee_bits = 777;
            })
            .unwrap();
        assert_eq!(s.active_signal_bits_at(EpochId(4)), 0);
        assert_eq!(s.active_signal_bits_at(EpochId(5)), 1 << 3);
        assert_eq!(s.active_signal_bits_at(EpochId(8)), 1 << 3);
        assert_eq!(s.active_signal_bits_at(EpochId(9)), 0);

        // Epochs 5..=8 (`4` epochs): 90% of Share-DAG weight sets bit 3 (`>= 85%`):
        for ep in 5..=8 {
            s.record_epoch_share_signals(EpochId(ep), &[(900, 1 << 3), (100, 0)]);
        }
        // Locked in at end of epoch 8 (`end_epoch = 9`), activating at `9 + 3 = 12`:
        assert_eq!(s.upcoming(EpochId(9)), vec![(2, EpochId(12))]);
        assert_eq!(s.rules_at(EpochId(11)).version, 1);
        assert_eq!(s.rules_at(EpochId(12)).version, 2);
        assert_eq!(s.rules_at(EpochId(12)).min_base_fee_bits, 777);

        // A restart in the middle of the window keeps what was counted and does not count it again.
        let (last, rows) = s.signal_tally_snapshot();
        assert_eq!(last, Some(EpochId(8)));
        let mut restarted = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_signalled_activation(3, EpochId(5), 4, 3, |r| {
                r.min_base_fee_bits = 777;
            })
            .unwrap();
        let (mid_last, mid_rows) = {
            let mut mid = restarted.clone();
            for ep in 5..=6 {
                mid.record_epoch_share_signals(EpochId(ep), &[(900, 1 << 3), (100, 0)]);
            }
            mid.signal_tally_snapshot()
        };
        restarted.install_signal_tally(mid_last, &mid_rows);
        for ep in 5..=8 {
            restarted.record_epoch_share_signals(EpochId(ep), &[(900, 1 << 3), (100, 0)]);
        }
        assert_eq!(restarted.signal_tally_snapshot(), (last, rows));
        assert_eq!(restarted.rules_at(EpochId(12)).min_base_fee_bits, 777);

        // Below 85% (`80%`) fails and never activates:
        let mut failed = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_signalled_activation(2, EpochId(1), 2, 2, |r| {
                r.min_base_fee_bits = 888;
            })
            .unwrap();
        failed.record_epoch_share_signals(EpochId(1), &[(800, 1 << 2), (200, 0)]);
        failed.record_epoch_share_signals(EpochId(2), &[(800, 1 << 2), (200, 0)]);
        assert!(failed.upcoming(EpochId(3)).is_empty());
        assert_eq!(failed.rules_at(EpochId(100)).version, 1);
    }

    /// Proves CLAIM-SAFE-04b: Mainnet launches with [`KeyRotationRules::DEPLOYMENT`]; practice and
    /// local devnets start with [`KeyRotationRules::OFF`] and can activate it via a signalled
    /// deployment at 85%.
    #[test]
    fn key_rotation_is_enabled_on_mainnet_and_signallable_on_devnet() {
        let main = RuleSchedule::for_network(NetworkProfile::Mainnet);
        assert_eq!(
            main.rules_at(EpochId(0)).key_rotation,
            KeyRotationRules::DEPLOYMENT
        );
        for net in [NetworkProfile::TestnetBeta, NetworkProfile::LocalDevnet] {
            let s = RuleSchedule::for_network(net);
            for entry in s.entries() {
                assert_eq!(entry.rules.key_rotation, KeyRotationRules::OFF, "{net:?}");
            }
        }
        let mut s = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_signalled_activation(7, EpochId(10), 4, 2, |r| {
                r.key_rotation = KeyRotationRules::DEPLOYMENT;
            })
            .unwrap();
        for ep in 10..=13 {
            s.record_epoch_share_signals(EpochId(ep), &[(900, 1 << 7), (100, 0)]);
        }
        assert!(!s.rules_at(EpochId(15)).key_rotation.enabled);
        assert!(s.rules_at(EpochId(16)).key_rotation.enabled);
        assert!(!s.rules_at(EpochId(16)).key_rotation.escape_signed_only);
        let mut failed = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_signalled_activation(7, EpochId(10), 4, 2, |r| {
                r.key_rotation = KeyRotationRules::DEPLOYMENT;
            })
            .unwrap();
        for ep in 10..=13 {
            failed.record_epoch_share_signals(EpochId(ep), &[(800, 1 << 7), (200, 0)]);
        }
        assert!(!failed.rules_at(EpochId(1_000)).key_rotation.enabled);
        assert_eq!(
            KeyRotationRules::ESCAPE_SIGNED_ONLY,
            KeyRotationRules {
                escape_signed_only: true,
                ..KeyRotationRules::DEPLOYMENT
            }
        );
    }

    #[test]
    fn shares_carry_the_release_version_in_the_top_signal_byte() {
        let s = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_signalled_activation(3, EpochId(5), 4, 3, |_| {})
            .unwrap();
        assert_eq!(
            s.share_signal_bits_at(EpochId(4)),
            2 << SIGNAL_VERSION_SHIFT
        );
        assert_eq!(
            s.share_signal_bits_at(EpochId(5)),
            (2 << SIGNAL_VERSION_SHIFT) | 1 << 3
        );
        assert_eq!(
            signalled_protocol_version(s.share_signal_bits_at(EpochId(5))),
            2
        );
        // The top byte is not a deployment bit.
        let devnet = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        assert!(
            devnet
                .with_local_test_signalled_activation(24, EpochId(5), 4, 3, |_| {})
                .is_err()
        );
    }

    #[test]
    fn malformed_tables_are_rejected() {
        let mut s = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let mut rules = *s.rules_at(EpochId(0));
        rules.version = 3;
        s.entries.push(RuleEntry {
            activation: Activation::Fixed {
                epoch: EpochId(1),
                reason: "skips a version",
            },
            rules,
        });
        assert!(s.check().is_err());
        let mut g = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let mut rules = *g.rules_at(EpochId(0));
        rules.version = 2;
        g.entries.push(RuleEntry {
            activation: Activation::Genesis,
            rules,
        });
        assert!(g.check().is_err());
    }

    #[test]
    fn protocol_rules_effective_sealed_min_fee_and_legacy_floor_match_schedule() {
        let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let m0 = mainnet.rules_at(EpochId(0));
        assert!(m0.elastic_fee_rooms);
        assert!(m0.supply_line);
        assert_eq!(m0.effective_sealed_min_fee_bits(), 1);
        assert_eq!(m0.effective_legacy_floor_bps(), 1);

        let testnet = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        let t0 = testnet.rules_at(EpochId(0));
        assert!(!t0.elastic_fee_rooms);
        assert!(!t0.supply_line);
        assert_eq!(t0.effective_sealed_min_fee_bits(), t0.min_base_fee_bits);
        assert_eq!(t0.effective_sealed_min_fee_bits(), MIN_BASE_FEE_BITS);
        assert_eq!(t0.effective_legacy_floor_bps(), 0);

        let t2 = testnet.rules_at(PRACTICE_RULES_V2_EPOCH);
        assert!(t2.elastic_fee_rooms);
        assert!(t2.supply_line);
        assert_eq!(t2.effective_sealed_min_fee_bits(), 1);
        assert_eq!(t2.effective_legacy_floor_bps(), 1);

        let devnet = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let d0 = devnet.rules_at(EpochId(0));
        assert!(!d0.elastic_fee_rooms);
        assert!(!d0.supply_line);
        assert_eq!(d0.effective_sealed_min_fee_bits(), d0.min_base_fee_bits);
        assert_eq!(d0.effective_legacy_floor_bps(), 0);

        // Custom `min_base_fee_bits` is preserved when `elastic_fee_rooms` is false and
        // overridden to `1` when `elastic_fee_rooms` is true.
        let mut custom = *d0;
        custom.min_base_fee_bits = 42_000;
        assert_eq!(custom.effective_sealed_min_fee_bits(), 42_000);
        custom.elastic_fee_rooms = true;
        assert_eq!(custom.effective_sealed_min_fee_bits(), 1);
        custom.supply_line = true;
        assert_eq!(custom.effective_legacy_floor_bps(), 1);
    }

    #[test]
    fn high03_pause_module_guards_all_fields_binds_module_id_and_ignores_failed_signalled() {
        // `C-02`: Mainnet unconditionally forbids `Activation::PauseModule` (all Genesis features
        // stay enabled on Mainnet).
        let mut mainnet_paused = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let mut mp = *mainnet_paused.rules_at(EpochId(0));
        mp.version = 2;
        mp.edge_relay_rewards = false;
        mainnet_paused.entries.push(RuleEntry {
            activation: Activation::PauseModule {
                epoch: EpochId(100),
                module_id: PausableModule::EdgeRelayRewards.module_id(),
                reason: "forbidden on mainnet",
            },
            rules: mp,
        });
        assert!(
            mainnet_paused.check().is_err(),
            "C-02: Mainnet RuleSchedule::check must reject Activation::PauseModule"
        );

        // 1. Valid PauseModule on LocalDevnet transitions ONLY the named peripheral toggle true -> false.
        let mut valid_sched = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        valid_sched.entries[0].rules.edge_relay_rewards = true;
        let mut paused = *valid_sched.rules_at(EpochId(0));
        paused.version = 2;
        paused.edge_relay_rewards = false;
        valid_sched.entries.push(RuleEntry {
            activation: Activation::PauseModule {
                epoch: EpochId(100),
                module_id: PausableModule::EdgeRelayRewards.module_id(),
                reason: "pause edge relay during incident",
            },
            rules: paused,
        });
        valid_sched.rebuild_effective_timeline();
        assert_eq!(valid_sched.check(), Ok(()));
        assert!(valid_sched.rules_at(EpochId(99)).edge_relay_rewards);
        assert!(!valid_sched.rules_at(EpochId(100)).edge_relay_rewards);
        assert_eq!(
            *valid_sched.rules_at(EpochId(100)),
            valid_sched.effective_rules_at(EpochId(100))
        );

        // 2. Sneaking ANY other field change (e.g. min_cpu_zero_bits, hybrid_accounts_only,
        //    seal_time_cap, or a different peripheral toggle) MUST fail `check()`!
        for mutate in [
            |r: &mut ProtocolRules| r.min_cpu_zero_bits = r.min_cpu_zero_bits.wrapping_add(1),
            |r: &mut ProtocolRules| r.hybrid_accounts_only = !r.hybrid_accounts_only,
            |r: &mut ProtocolRules| r.seal_time_cap = !r.seal_time_cap,
            |r: &mut ProtocolRules| r.median_seal_clock = !r.median_seal_clock,
            |r: &mut ProtocolRules| r.reward_bound_shares = !r.reward_bound_shares,
            // Wrong toggle for module 17!
            |r: &mut ProtocolRules| r.shielded_pool_deposits = !r.shielded_pool_deposits,
            |r: &mut ProtocolRules| r.seal_lane_capacity = r.seal_lane_capacity.wrapping_add(1),
        ] {
            let mut tampered = valid_sched.clone();
            mutate(&mut tampered.entries[1].rules);
            assert!(
                tampered.check().is_err(),
                "PauseModule must reject mutating any un-targeted field"
            );
        }

        // 3. Unknown module_id or core module_id or false -> true un-pause MUST fail `check()`.
        let mut unknown_mod = valid_sched.clone();
        unknown_mod.entries[1].activation = Activation::PauseModule {
            epoch: EpochId(100),
            module_id: 99,
            reason: "unknown",
        };
        assert!(unknown_mod.check().is_err());

        let mut core_mod = valid_sched.clone();
        core_mod.entries[1].activation = Activation::PauseModule {
            epoch: EpochId(100),
            module_id: 0,
            reason: "core",
        };
        assert!(core_mod.check().is_err());

        // Attempting to re-enable (false -> true) or pause an already-disabled module fails.
        let mut double_pause = valid_sched.clone();
        let mut p3 = double_pause.entries[1].rules;
        p3.version = 3;
        double_pause.entries.push(RuleEntry {
            activation: Activation::PauseModule {
                epoch: EpochId(200),
                module_id: PausableModule::EdgeRelayRewards.module_id(),
                reason: "already paused",
            },
            rules: p3,
        });
        assert!(double_pause.check().is_err());

        // 4. PauseModule after a FAILED Signalled entry MUST NOT inherit the failed Signalled fields!
        let mut with_failed_sig = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        with_failed_sig.entries[0].rules.edge_relay_rewards = true;
        let base = *with_failed_sig.rules_at(EpochId(0));
        let mut sig_rules = base;
        sig_rules.version = 2;
        sig_rules.min_base_fee_bits = 9_999;
        with_failed_sig.entries.push(RuleEntry {
            activation: Activation::Signalled {
                bit: 1,
                start_epoch: EpochId(10),
                window_epochs: 2,
                grace_epochs: 2,
            },
            rules: sig_rules,
        });

        // A malicious PauseModule attempting to inherit `sig_rules` (min_base_fee_bits = 9_999)
        // is rejected by `check()` AND ignored by `rules_at` / `effective_rules_at`!
        let mut smuggling = with_failed_sig.clone();
        let mut smuggled_rules = sig_rules;
        smuggled_rules.version = 3;
        smuggled_rules.edge_relay_rewards = false;
        smuggling.entries.push(RuleEntry {
            activation: Activation::PauseModule {
                epoch: EpochId(50),
                module_id: PausableModule::EdgeRelayRewards.module_id(),
                reason: "smuggle failed signalled fee",
            },
            rules: smuggled_rules,
        });
        assert!(smuggling.check().is_err());
        // Fail the signalled vote (0% support):
        smuggling.record_epoch_share_signals(EpochId(10), &[(100, 0)]);
        smuggling.record_epoch_share_signals(EpochId(11), &[(100, 0)]);
        assert_eq!(
            smuggling.rules_at(EpochId(50)).min_base_fee_bits,
            base.min_base_fee_bits
        );
        assert_eq!(
            smuggling.effective_rules_at(EpochId(50)).min_base_fee_bits,
            base.min_base_fee_bits
        );

        // Clean PauseModule inheriting strictly from unconditional baseline passes `check()` and
        // preserves base `min_base_fee_bits` when the signalled entry fails, AND composes cleanly
        // via `effective_rules_at` when the signalled entry succeeds!
        let mut clean = with_failed_sig.clone();
        let mut clean_pause = base;
        clean_pause.version = 3;
        clean_pause.edge_relay_rewards = false;
        clean.entries.push(RuleEntry {
            activation: Activation::PauseModule {
                epoch: EpochId(50),
                module_id: PausableModule::EdgeRelayRewards.module_id(),
                reason: "clean pause",
            },
            rules: clean_pause,
        });
        assert_eq!(clean.check(), Ok(()));
        let mut clean_fail = clean.clone();
        clean_fail.record_epoch_share_signals(EpochId(10), &[(100, 0)]);
        clean_fail.record_epoch_share_signals(EpochId(11), &[(100, 0)]);
        assert_eq!(
            clean_fail.rules_at(EpochId(50)).min_base_fee_bits,
            base.min_base_fee_bits
        );
        assert!(!clean_fail.rules_at(EpochId(50)).edge_relay_rewards);

        let mut clean_pass = clean;
        clean_pass.record_epoch_share_signals(EpochId(10), &[(100, 1 << 1)]);
        clean_pass.record_epoch_share_signals(EpochId(11), &[(100, 1 << 1)]);
        let eff = clean_pass.effective_rules_at(EpochId(50));
        assert_eq!(eff.min_base_fee_bits, 9_999);
        assert!(!eff.edge_relay_rewards);
        // A2-HIGH-05: `rules_at` and `effective_rules_at` MUST stay 100% aligned even when
        // `PauseModule` activates after a locked-in `Signalled` upgrade!
        assert_eq!(*clean_pass.rules_at(EpochId(50)), eff);
        assert_eq!(
            *clean_pass.rules_at(EpochId(14)),
            clean_pass.effective_rules_at(EpochId(14))
        );
        assert_eq!(
            *clean_pass.rules_at(EpochId(0)),
            clean_pass.effective_rules_at(EpochId(0))
        );
    }

    #[test]
    fn s1_03_early_transparent_signal_does_not_lock_out_shielded_signals_or_dilute_veto() {
        use crate::holder_consent::{HolderChoiceWire, TransparentHolderSignal};
        use xcr_primitives::{Address, Amount};

        let mut sched = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_signalled_activation(5, EpochId(20), 2, 2, |r| {
                r.min_base_fee_bits = 777;
            })
            .unwrap();
        let target_ver = sched.max_known_version();
        let pool_value = 1_000_000u128;
        let huge_transparent_supply = 500_000_000_000u128;

        // 1. An attacker submits a 1-bit transparent Yes signal FIRST (before any shielded signal).
        let early_transparent = TransparentHolderSignal {
            voter: Address::from_bytes([0xde; 32]),
            proposal: [0x42; 32],
            version: target_ver,
            choice: HolderChoiceWire::Yes,
            snapshot_balance: Amount::from_bits(1),
            snapshot_epoch: EpochId(0),
            signature: vec![0x01; 4],
        };
        assert!(
            sched.record_transparent_holder_signal(&early_transparent, huge_transparent_supply)
        );

        // 2. Subsequent shielded signal MUST NOT be locked out by `*frozen_pool == 0`!
        assert!(
            sched.record_holder_signal(
                target_ver, [0xaa; 32],
                150_000, // 15% of shielded pool >= 10% refusal threshold
                false, pool_value, pool_value,
            ),
            "early transparent signal must NOT lock out subsequent shielded holder signals"
        );

        // 3. A conflicting pool value after initialization MUST still be rejected!
        assert!(!sched.record_holder_signal(
            target_ver,
            [0xbb; 32],
            10_000,
            true,
            pool_value + 1,
            pool_value + 1,
        ));

        // 4. Even with 100% compute support AND the 1-bit transparent Yes vote, the 15% shielded
        //    veto MUST block lock-in!
        let yes_bits = (u32::from(target_ver) << SIGNAL_VERSION_SHIFT) | (1 << 5);
        sched.record_epoch_share_signals(EpochId(20), &[(1_000, yes_bits)]);
        sched.record_epoch_share_signals(EpochId(21), &[(1_000, yes_bits)]);
        assert_ne!(
            sched.rules_at(EpochId(100)).min_base_fee_bits,
            777,
            "1-bit transparent vote must NEVER defeat a >= 10% shielded holder veto"
        );
    }

    #[test]
    fn s2_12_signal_version_relative_scales_across_v255_v256_v1000_and_v65535() {
        // 1. Exact identity for v1..=v255 at active_version <= 192, and 0 stays 0.
        assert_eq!(encode_signal_version_relative(0, 1), 0);
        assert_eq!(decode_signal_version_relative(0, 1), 0);
        assert_eq!(decode_signal_version_relative(0, 1_000), 0);
        for v in 1..=255u16 {
            let enc = encode_signal_version_relative(v, 100);
            assert_eq!(enc, v as u8);
            assert_eq!(decode_signal_version_relative(enc, 100), v);
        }

        // 2. Seamless rollover at v255 -> v256 -> v260 -> v1000 -> v65535 without active-version
        //    coupling, with bounded future lookahead `<= 4` (`[active - 249, active + 4]`, `MD-03`).
        for active in [255u16, 256, 260, 510, 511, 1_000, 10_000, 65_535] {
            let min_v = active.saturating_sub(249).max(2);
            let max_v = active.saturating_add(4);
            for miner_v in [
                active,
                active.saturating_sub(1),
                active.saturating_sub(3),
                active.saturating_sub(4),
                active.saturating_sub(10),
                active.saturating_sub(70).max(min_v),
                min_v,
                active.saturating_add(1),
                max_v,
            ] {
                if miner_v < min_v || miner_v > max_v || miner_v <= 1 {
                    continue;
                }
                // Miner encodes with its OWN active version (not knowing future `active`!).
                let enc = encode_signal_version_relative(miner_v, miner_v);
                assert!(enc >= 2);
                let decoded = decode_signal_version_relative(enc, active);
                assert_eq!(
                    decoded, miner_v,
                    "active={active} miner_v={miner_v} enc={enc} decoded={decoded}"
                );
            }
            // Genesis v1 (`encoded == 1`) NEVER wraps forward at any active version!
            assert_eq!(decode_signal_version_relative(1, active), 1);
        }

        // 3. End-to-end RuleSchedule zombie-lag decay at v260 and v1000:
        //    Build a schedule with 1,000 versions (v1..=v1000) and verify that at v1000 a v990
        //    zombie miner (lag = 10 -> shift 7 -> weight/128) decays properly while a v1000 miner
        //    keeps 100% weight, letting an 85% signalled v1001 upgrade lock in cleanly!
        let mut sched = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let base_rules = *sched.rules_at(EpochId(0));
        for v in 2..=1_000u16 {
            let mut r = base_rules;
            r.version = v;
            sched.entries.push(RuleEntry {
                activation: Activation::Fixed {
                    epoch: EpochId(u64::from(v)),
                    reason: "century version progression test",
                },
                rules: r,
            });
        }
        let mut r1001 = base_rules;
        r1001.version = 1_001;
        r1001.min_base_fee_bits = 1_001;
        sched.entries.push(RuleEntry {
            activation: Activation::Signalled {
                bit: 2,
                start_epoch: EpochId(1_010),
                window_epochs: 2,
                grace_epochs: 2,
            },
            rules: r1001,
        });
        sched.rebuild_effective_timeline();
        assert_eq!(sched.check(), Ok(()));
        assert_eq!(sched.rules_at(EpochId(1_010)).version, 1_000);

        let upgraded_bits = sched.share_signal_bits_at(EpochId(1_010));
        assert_eq!(signalled_protocol_version_at(upgraded_bits, 1_000), 1_001);
        assert_ne!(upgraded_bits & (1 << 2), 0);

        // Zombie miner stuck at v990 (encodes relative to v990, no signal bit 2):
        let zombie_v990_bits =
            u32::from(encode_signal_version_relative(990, 990)) << SIGNAL_VERSION_SHIFT;
        assert_eq!(signalled_protocol_version_at(zombie_v990_bits, 1_000), 990);

        // Raw weights: 100 upgraded YES vs 1,000 zombie v990 NO!
        // Because lag = 10 > 3, zombie weight decays by >> 7 (1000 >> 7 = 7), so upgraded compute
        // is 100 / 107 = 93.45% >= 85% and locks in cleanly!
        sched.record_epoch_share_signals(
            EpochId(1_010),
            &[(100, upgraded_bits), (1_000, zombie_v990_bits)],
        );
        sched.record_epoch_share_signals(
            EpochId(1_011),
            &[(100, upgraded_bits), (1_000, zombie_v990_bits)],
        );
        assert_eq!(sched.rules_at(EpochId(1_014)).min_base_fee_bits, 1_001);
    }

    #[test]
    fn md03_abandoned_genesis_v1_zombie_never_gets_full_weight_and_future_versions_decay() {
        // Check that abandoned Genesis v1 shares (both `encoded == 1` and legacy `encoded == 0`)
        // NEVER get 100% weight (`lag == 0`) once `active_version >= 5`, specifically including
        // the formerly vulnerable `193, 200, 250, 255, 256, 300, 500` active versions!
        let genesis_v1_bits =
            u32::from(encode_signal_version_relative(1, 1)) << SIGNAL_VERSION_SHIFT;
        assert_eq!(genesis_v1_bits, 1 << SIGNAL_VERSION_SHIFT);

        for active in [5u16, 10, 193, 200, 250, 252, 254, 255, 256, 300, 500, 1_000] {
            assert_eq!(signalled_protocol_version_at(genesis_v1_bits, active), 1);
            assert_eq!(signalled_protocol_version_at(0, active), 0);

            let mut sched = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
            let base = *sched.rules_at(EpochId(0));
            for v in 2..=active {
                let mut r = base;
                r.version = v;
                sched.entries.push(RuleEntry {
                    activation: Activation::Fixed {
                        epoch: EpochId(u64::from(v)),
                        reason: "md03 version progression",
                    },
                    rules: r,
                });
            }
            let target_ver = active + 1;
            let mut next_r = base;
            next_r.version = target_ver;
            next_r.min_base_fee_bits = 42_424;
            let start = EpochId(u64::from(active) + 10);
            sched.entries.push(RuleEntry {
                activation: Activation::Signalled {
                    bit: 1,
                    start_epoch: start,
                    window_epochs: 1,
                    grace_epochs: 1,
                },
                rules: next_r,
            });
            sched.rebuild_effective_timeline();
            assert_eq!(sched.check(), Ok(()));
            assert_eq!(sched.rules_at(start).version, active);

            let live_yes_bits = sched.share_signal_bits_at(start);
            // 1000 live YES vs 200 Genesis v1 NO: if Genesis v1 got 100% weight (lag == 0),
            // support would be 1000 / 1200 = 83.33% < 85% and FAIL! Because Genesis v1 decays
            // strictly (< 100% weight -> <= 100 at active=5 and 0 at active>=68), support is
            // >= 1000 / 1100 = 90.9% >= 85% and MUST lock in!
            sched.record_epoch_share_signals(
                start,
                &[(1_000, live_yes_bits), (200, genesis_v1_bits)],
            );
            let (_, rows) = sched.signal_tally_snapshot();
            let row = rows.iter().find(|r| r.version == target_ver).unwrap();
            assert!(
                row.total_weight < 1_200,
                "active={active}: Genesis v1 must NEVER receive 100% weight (total={})",
                row.total_weight
            );
            if active >= 68 {
                assert_eq!(
                    row.total_weight, 1_000,
                    "active={active}: Genesis v1 must decay completely to 0 weight"
                );
            }
            assert_eq!(
                sched.rules_at(EpochId(start.0 + 2)).min_base_fee_bits,
                42_424,
                "active={active}: abandoned Genesis v1 must not veto live upgrade"
            );
        }

        // Any decoded version strictly `> active_version + 1` (e.g. `v2` wrapped to `256` at
        // `active = 252`, or a spoofed `active + 3` header) MUST be penalized as stale (`w / 8`),
        // NOT granted 100% weight!
        let active = 252u16;
        let v2_bits = u32::from(encode_signal_version_relative(2, 2)) << SIGNAL_VERSION_SHIFT;
        assert_eq!(
            signalled_protocol_version_at(v2_bits, active),
            256,
            "v2 wraps to active+4=256 at active=252"
        );
        let mut sched = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let base = *sched.rules_at(EpochId(0));
        for v in 2..=active {
            let mut r = base;
            r.version = v;
            sched.entries.push(RuleEntry {
                activation: Activation::Fixed {
                    epoch: EpochId(u64::from(v)),
                    reason: "md03 future lookahead check",
                },
                rules: r,
            });
        }
        let mut r253 = base;
        r253.version = 253;
        r253.min_base_fee_bits = 55_555;
        let start = EpochId(300);
        sched.entries.push(RuleEntry {
            activation: Activation::Signalled {
                bit: 2,
                start_epoch: start,
                window_epochs: 1,
                grace_epochs: 1,
            },
            rules: r253,
        });
        sched.rebuild_effective_timeline();
        let live_yes = sched.share_signal_bits_at(start);
        sched.record_epoch_share_signals(start, &[(1_000, live_yes), (800, v2_bits)]);
        let (_, rows) = sched.signal_tally_snapshot();
        let row = rows.iter().find(|r| r.version == 253).unwrap();
        // `800 / 8 == 100` stale penalty, so total = `1_000 + 100 = 1_100` (90.9% >= 85% -> locks in!).
        assert_eq!(row.total_weight, 1_100);
        assert_eq!(row.yes_weight, 1_000);
        assert_eq!(sched.rules_at(EpochId(302)).min_base_fee_bits, 55_555);
    }

    #[test]
    fn ex05_and_cr10_protocol_rules_hooks_respect_genesis_defaults_validation_and_pause_immutability()
     {
        let main = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let m0 = main.rules_at(EpochId(0));
        assert_eq!(m0.retired_era_nullifier_grace_epochs, 525_600);
        assert!(!m0.pq_pool_sunset_active);

        let dev = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let d0 = dev.rules_at(EpochId(0));
        assert_eq!(
            d0.retired_era_nullifier_grace_epochs,
            DEVNET_RETIRED_ERA_NULLIFIER_GRACE_EPOCHS
        );
        assert!(!d0.pq_pool_sunset_active);

        // Zero retired-era nullifier grace is rejected by `check()`.
        let bad_grace = dev.clone().with_local_test_activation(EpochId(5), |r| {
            r.retired_era_nullifier_grace_epochs = 0;
        });
        assert!(bad_grace.is_err());

        // `pq_pool_sunset_active` activates cleanly via governed `Activation::Signalled`!
        let mut sunset_sched = dev
            .with_local_test_signalled_activation(6, EpochId(10), 2, 1, |r| {
                r.pq_pool_sunset_active = true;
                r.retired_era_nullifier_grace_epochs = 128;
            })
            .unwrap();
        let yes_bits = sunset_sched.share_signal_bits_at(EpochId(10));
        sunset_sched.record_epoch_share_signals(EpochId(10), &[(1_000, yes_bits)]);
        sunset_sched.record_epoch_share_signals(EpochId(11), &[(1_000, yes_bits)]);
        assert!(!sunset_sched.rules_at(EpochId(12)).pq_pool_sunset_active);
        assert!(sunset_sched.rules_at(EpochId(13)).pq_pool_sunset_active);
        assert_eq!(
            sunset_sched
                .rules_at(EpochId(13))
                .retired_era_nullifier_grace_epochs,
            128
        );

        // `PauseModule` MUST NOT be allowed to smuggle `pq_pool_sunset_active = true` or mutate
        // `retired_era_nullifier_grace_epochs`!
        let mut smuggle_sunset = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let mut tampered = *smuggle_sunset.rules_at(EpochId(0));
        tampered.version = 2;
        tampered.edge_relay_rewards = false;
        tampered.pq_pool_sunset_active = true;
        smuggle_sunset.entries.push(RuleEntry {
            activation: Activation::PauseModule {
                epoch: EpochId(100),
                module_id: PausableModule::EdgeRelayRewards.module_id(),
                reason: "smuggle sunset",
            },
            rules: tampered,
        });
        assert!(smuggle_sunset.check().is_err());
    }
}
