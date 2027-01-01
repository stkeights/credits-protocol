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

//! Network profiles, seed-node regions, and Bitcoin-anchored `VerifiableGenesisBeacon`.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use xcr_crypto::domain_hash;
use xcr_primitives::{ChainDomain, EpochId, Hash32, MonetaryPhase};

use crate::btc_genesis::{
    BitcoinCheckpoint, BitcoinGenesisChainProof, BitcoinHeaderRules,
    GENESIS_CROSSING_CONFIRMATIONS, GenesisCrossing, verify_mainnet_genesis_chain,
    verify_mainnet_genesis_chain_with_crossing,
};

/// Canonical Mainnet `Epoch 0` Fair-Launch unlock timestamp:
/// **Friday, 1 January 2027 at `00:00:00 UTC` (`1,798,761,600` Unix seconds)** — New Year's Day 2027 (`∀` — "For All").
/// Chain ID is `xcr-mainnet-2027`.
pub const MAINNET_GENESIS_UNIX: u64 = 1_798_761_600;

/// Human-readable ISO-8601 UTC for [`MAINNET_GENESIS_UNIX`].
pub const MAINNET_GENESIS_ISO8601: &str = "2027-01-01T00:00:00Z";

/// Minimum open mining window (`1,800` s = 30 minutes) after the Bitcoin 6th-confirmation unlock
/// before `Epoch 0` may be sealed on Mainnet (`[LB-2]`). Prevents 3 Sybils with a local Bitcoin
/// node from snap-sealing Epoch 0+1 before honest nodes discover peers and mine.
pub const MAINNET_MIN_GENESIS_OPEN_SECS: u64 = 1_800;

/// Minimum open mining window (`120` s = 2 minutes) before `Epoch 0` may be sealed on TestnetBeta
/// (`[LB-2]`).
pub const TESTNET_MIN_GENESIS_OPEN_SECS: u64 = 120;

/// Deterministic Genesis Convergence Window on Mainnet (`60` epochs = 1 hour) during which
/// zero-seed isolated islands converge onto the strictly heavier physical-PoNC-work chain rooted
/// at the same `ChainDomain` + Bitcoin genesis checkpoint (`[LB-1]`).
pub const MAINNET_GENESIS_CONVERGENCE_EPOCHS: u64 = 60;

/// Deterministic Genesis Convergence Window on TestnetBeta (`10` epochs = 10 minutes) (`[LB-1]`).
pub const TESTNET_GENESIS_CONVERGENCE_EPOCHS: u64 = 10;

/// Domain-separated network profiles isolating Testnet/Devnet test coins from Mainnet `XCR`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkProfile {
    Mainnet = 0,
    TestnetBeta = 1,
    LocalDevnet = 2,
}

impl NetworkProfile {
    pub const fn chain_id(self) -> &'static str {
        match self {
            Self::Mainnet => "xcr-mainnet-2027",
            Self::TestnetBeta => "xcr-testnet-beta-2027",
            Self::LocalDevnet => "xcr-devnet-local",
        }
    }

    /// Which run of this network a node is on. The practice network can be started again from
    /// epoch 0 when a release changes too much to upgrade it in place
    /// ([`PRACTICE_NETWORK_RUN`]); mainnet is only ever on its first run. A node refuses a data
    /// folder from another run.
    pub const fn run(self) -> u32 {
        match self {
            Self::TestnetBeta => PRACTICE_NETWORK_RUN,
            Self::Mainnet | Self::LocalDevnet => 1,
        }
    }

    /// Computes this network's genesis hash for an explicit practice-network `run` (`BI-H09`),
    /// allowing `xcr-core` to launch future `TestnetBeta` runs without mutating read-only
    /// `xcr-protocol`. `Mainnet` and `LocalDevnet` are always pinned to run `1`.
    pub fn genesis_hash_with_run(self, run: u32) -> Hash32 {
        let effective_run = match self {
            Self::TestnetBeta => run.max(1),
            Self::Mainnet | Self::LocalDevnet => 1,
        };
        let checkpoint = match self {
            Self::Mainnet => crate::btc_genesis::MAINNET_BTC_GENESIS_CHECKPOINT
                .map_or(Hash32::ZERO, |c| c.block_hash()),
            Self::TestnetBeta | Self::LocalDevnet => Hash32::ZERO,
        };
        let launch_unix = match self {
            Self::Mainnet => MAINNET_GENESIS_UNIX,
            Self::TestnetBeta | Self::LocalDevnet => 0,
        };
        domain_hash(
            "XCR.GENESIS.V1",
            &[
                self.chain_id().as_bytes(),
                &effective_run.to_le_bytes(),
                &launch_unix.to_le_bytes(),
                checkpoint.as_bytes(),
            ],
        )
    }

    /// The hash naming this network's genesis: its chain id, its run and, for mainnet, the
    /// launch time and the pinned Bitcoin checkpoint its `Epoch 0` is seeded after
    /// ([`crate::MAINNET_BTC_GENESIS_CHECKPOINT`]). Everything in it is fixed before the network
    /// starts, so a wallet that has never been online computes the same value as every node.
    pub fn genesis_hash(self) -> Hash32 {
        self.genesis_hash_with_run(self.run())
    }

    /// [`ChainDomain`] for an explicit practice-network `run` (`BI-H09`). `Mainnet` and
    /// `LocalDevnet` always ignore `run` and remain pinned to run `1`.
    pub fn chain_domain_with_run(self, run: u32) -> ChainDomain {
        ChainDomain::new(self.chain_id(), self.genesis_hash_with_run(run))
    }

    /// What every signature on this network commits to ([`ChainDomain`]): the chain id and
    /// [`Self::genesis_hash`]. A signature made for another network, or for an earlier run of
    /// this one, never verifies here.
    pub fn chain_domain(self) -> ChainDomain {
        self.chain_domain_with_run(self.run())
    }

    /// Canonical consensus epoch interval in milliseconds (`60_000` ms on Mainnet and
    /// TestnetBeta; `1_000` ms on LocalDevnet).
    pub const fn epoch_interval_ms(self) -> u64 {
        match self {
            Self::Mainnet | Self::TestnetBeta => 60_000,
            Self::LocalDevnet => 1_000,
        }
    }

    /// Canonical consensus epoch interval in whole seconds (`60` s on Mainnet and TestnetBeta;
    /// `1` s on LocalDevnet).
    pub const fn epoch_interval_secs(self) -> u64 {
        self.epoch_interval_ms() / 1_000
    }

    /// Minimum distinct peers required to form a genesis quorum (`3` on Mainnet and TestnetBeta;
    /// `1` on LocalDevnet so a lone development daemon can seal epochs).
    pub const fn min_genesis_quorum_peers(self) -> usize {
        match self {
            Self::Mainnet | Self::TestnetBeta => 3,
            Self::LocalDevnet => 1,
        }
    }

    /// Minimum open mining duration (seconds) after the Bitcoin genesis unlock (`btc_6th_conf_time`
    /// or [`MAINNET_GENESIS_UNIX`]) before `Epoch 0` may be legally sealed (`[LB-2]`):
    /// `1,800` s (30 min) on Mainnet, `120` s on TestnetBeta, `0` s on LocalDevnet.
    pub const fn min_genesis_open_secs(self) -> u64 {
        match self {
            Self::Mainnet => MAINNET_MIN_GENESIS_OPEN_SECS,
            Self::TestnetBeta => TESTNET_MIN_GENESIS_OPEN_SECS,
            Self::LocalDevnet => 0,
        }
    }

    /// Number of initial epochs (`epoch <= genesis_convergence_epochs()`) during which disjoint
    /// zero-seed islands anchored to the same `ChainDomain` + Bitcoin checkpoint converge
    /// deterministically onto the strictly heavier cumulative physical-PoNC-work chain (`[LB-1]`):
    /// `60` epochs on Mainnet, `10` on TestnetBeta, `0` on LocalDevnet (configurable via
    /// `SealChain::with_genesis_convergence_epochs`).
    pub const fn genesis_convergence_epochs(self) -> u64 {
        match self {
            Self::Mainnet => MAINNET_GENESIS_CONVERGENCE_EPOCHS,
            Self::TestnetBeta => TESTNET_GENESIS_CONVERGENCE_EPOCHS,
            Self::LocalDevnet => 0,
        }
    }

    /// Whether operators or local tests may override consensus parameters such as epoch cadence,
    /// genesis quorum size, or rule schedules (`false` on public Mainnet and TestnetBeta; `true`
    /// on LocalDevnet).
    pub const fn allows_operator_consensus_overrides(self) -> bool {
        match self {
            Self::Mainnet | Self::TestnetBeta => false,
            Self::LocalDevnet => true,
        }
    }
}

/// The practice network's current run. Run 2 started fresh with per-network wallet keys, the
/// Hello handshake, framed catch-up sync and reward-bound shares (`docs/UPGRADES.md`); run 1's
/// chain and balances were left behind. Run 3 started fresh without the original RingCT shielded
/// pool, whose transactions and state-root inputs were removed (`docs/QUANTUM_READINESS.md`
/// §6.7). Run 4 started fresh with epochs sealed only by committee certificate
/// (`docs/CONSENSUS_PONC.md` §4.2), which nodes of earlier runs cannot follow. Run 5 started
/// fresh with contract operations run only in the order a seal lists them (§4.2.1): the seal
/// itself changed, and nodes no longer take operations from each other any other way. Raise
/// this only when the practice network restarts.
pub const PRACTICE_NETWORK_RUN: u32 = 5;

/// Pre-launch standby gate ensuring distributed Mainnet binaries cannot mine `Epoch 0` early.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GenesisStandbyStatus {
    StandbyCountdown {
        target_unix: u64,
        seconds_remaining: u64,
    },
    AwaitingPublicBeacon {
        target_unix: u64,
    },
    ReadyToLaunch(VerifiableGenesisBeacon),
}

/// Publicly auditable Genesis ceremony anchor proving nobody could pre-mine Epoch 0 in secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiableGenesisBeacon {
    /// Publicly verifiable external randomness anchor (first Bitcoin block mined >= [`MAINNET_GENESIS_UNIX`]).
    pub external_randomness_hex: String,
    /// Contemporaneous public timestamp headline proving non-retroactive seed generation.
    pub public_headline: String,
    /// UTC launch timestamp (`RFC 3339` or Unix seconds).
    pub launch_timestamp_unix: u64,
}

impl VerifiableGenesisBeacon {
    /// Evaluates whether the **1 January 2027 (`1,798,761,600` UTC)** launch window has arrived
    /// and whether the public external randomness beacon has been observed.
    pub fn evaluate_genesis_standby(
        current_unix_secs: u64,
        external_randomness_hex: Option<&str>,
        public_headline: Option<&str>,
    ) -> GenesisStandbyStatus {
        if current_unix_secs < MAINNET_GENESIS_UNIX {
            return GenesisStandbyStatus::StandbyCountdown {
                target_unix: MAINNET_GENESIS_UNIX,
                seconds_remaining: MAINNET_GENESIS_UNIX - current_unix_secs,
            };
        }
        match (
            external_randomness_hex
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            public_headline.map(str::trim).filter(|s| !s.is_empty()),
        ) {
            (Some(rand_hex), Some(headline)) => {
                GenesisStandbyStatus::ReadyToLaunch(VerifiableGenesisBeacon {
                    external_randomness_hex: rand_hex.to_owned(),
                    public_headline: headline.to_owned(),
                    launch_timestamp_unix: MAINNET_GENESIS_UNIX,
                })
            }
            _ => GenesisStandbyStatus::AwaitingPublicBeacon {
                target_unix: MAINNET_GENESIS_UNIX,
            },
        }
    }
    /// Builds the beacon for a crossing block that a header-chain proof has already been
    /// verified to select. The headline is for people only; the seed never depends on it.
    fn from_crossing(crossing: &GenesisCrossing, target_unix: u64) -> Self {
        let hex = crossing.block_hash.to_hex();
        let headline = format!(
            "{MAINNET_GENESIS_ISO8601} BTC {hex} (height={}, t={}) — Credits (XCR) Serverless Fair Genesis",
            crossing.height, crossing.time
        );
        Self {
            external_randomness_hex: hex,
            public_headline: headline,
            launch_timestamp_unix: target_unix,
        }
    }

    /// Verifies a Bitcoin header chain against the checkpoint and rules given and builds the
    /// beacon from its crossing block (`crate::btc_genesis`). This is the verifier with every
    /// input spelled out, for tests and tools. A Mainnet node never calls it: it only uses
    /// [`Self::from_mainnet_bitcoin_chain`].
    pub fn from_bitcoin_header_chain(
        current_unix_secs: u64,
        proof: &BitcoinGenesisChainProof,
        checkpoint: &BitcoinCheckpoint,
        rules: &BitcoinHeaderRules,
    ) -> Result<(Self, GenesisCrossing), &'static str> {
        if current_unix_secs < MAINNET_GENESIS_UNIX {
            return Err("Mainnet Genesis window (2027-01-01T00:00:00Z) has not opened yet");
        }
        let crossing = proof.verify_from_checkpoint(
            checkpoint,
            rules,
            MAINNET_GENESIS_UNIX,
            current_unix_secs,
        )?;
        Ok((
            Self::from_crossing(&crossing, MAINNET_GENESIS_UNIX),
            crossing,
        ))
    }

    /// The only way a Mainnet node unlocks `Epoch 0`: a Bitcoin header chain that starts at the
    /// compiled-in checkpoint, follows Bitcoin Mainnet's difficulty rules, and buries the first
    /// block of 2027 under six more. Every proof that passes gives the same beacon.
    pub fn from_mainnet_bitcoin_chain(
        current_unix_secs: u64,
        proof: &BitcoinGenesisChainProof,
    ) -> Result<(Self, GenesisCrossing), &'static str> {
        let crossing = verify_mainnet_genesis_chain(proof, current_unix_secs)?;
        Ok((
            Self::from_crossing(&crossing, MAINNET_GENESIS_UNIX),
            crossing,
        ))
    }

    /// Same as [`Self::from_mainnet_bitcoin_chain`], optionally pinning an externally stored
    /// `expected_crossing` hash so post-launch nodes never need to mutate read-only `xcr-protocol`
    /// (`C-31`, `MED-01`).
    pub fn from_mainnet_bitcoin_chain_with_crossing(
        current_unix_secs: u64,
        proof: &BitcoinGenesisChainProof,
        expected_crossing: Option<&Hash32>,
    ) -> Result<(Self, GenesisCrossing), &'static str> {
        let crossing = verify_mainnet_genesis_chain_with_crossing(
            proof,
            current_unix_secs,
            expected_crossing,
        )?;
        Ok((
            Self::from_crossing(&crossing, MAINNET_GENESIS_UNIX),
            crossing,
        ))
    }

    /// Deterministically derives the unpredictable `Epoch 0` PoNC VM seed strictly from the
    /// canonical lowercase external randomness anchor and launch timestamp (never from free-form
    /// `public_headline` text, so all peers verifying the same Bitcoin block derive bit-identical
    /// `epoch0_seed`s with zero coordination).
    pub fn derive_epoch0_seed(&self) -> Hash32 {
        let canonical_anchor = self.external_randomness_hex.trim().to_ascii_lowercase();
        domain_hash(
            "XCR.GENESIS.FAIR_LAUNCH_BEACON.V2",
            &[
                canonical_anchor.as_bytes(),
                &self.launch_timestamp_unix.to_le_bytes(),
            ],
        )
    }

    /// The header chain the local-devnet genesis-standby rehearsal installs.
    ///
    /// Easy proof-of-work on a checkpoint dated before [`DEVNET_REHEARSAL_GENESIS_UNIX`].
    /// Mainnet never reads it: [`Self::from_mainnet_bitcoin_chain`] still requires the pinned
    /// checkpoint and the compiled genesis window.
    pub fn devnet_rehearsal_genesis_proof() -> BitcoinGenesisChainProof {
        devnet_rehearsal_materials().1
    }

    /// Verifies `proof` against the devnet rehearsal checkpoint. A node on LocalDevnet uses this
    /// only when the rehearsal flag is set. It does not unlock Mainnet.
    pub fn verify_devnet_rehearsal_genesis_chain(
        current_unix_secs: u64,
        proof: &BitcoinGenesisChainProof,
    ) -> Result<(Self, GenesisCrossing), &'static str> {
        if current_unix_secs < DEVNET_REHEARSAL_GENESIS_UNIX {
            return Err("devnet genesis-standby rehearsal window has not opened");
        }
        let crossing = proof.verify_from_checkpoint(
            &devnet_rehearsal_materials().0,
            &DEVNET_REHEARSAL_HEADER_RULES,
            DEVNET_REHEARSAL_GENESIS_UNIX,
            current_unix_secs,
        )?;
        Ok((
            Self::from_crossing(&crossing, DEVNET_REHEARSAL_GENESIS_UNIX),
            crossing,
        ))
    }

    /// Audits that a network state satisfies the Constitutional Zero-Premine Fair Launch invariant.
    #[must_use]
    pub fn verify_zero_premine(&self, phase: &MonetaryPhase) -> bool {
        if self.external_randomness_hex.trim().is_empty() || self.public_headline.trim().is_empty()
        {
            return false;
        }
        matches!(
            phase,
            MonetaryPhase::Phase1Bootstrap {
                epoch: EpochId(0),
                circulating_supply,
                total_burned,
            } if circulating_supply.is_zero() && total_burned.is_zero()
        )
    }
}

/// Launch time of the local-devnet genesis-standby rehearsal: 1 January 2024, 00:00:00 UTC.
/// It is in the past so a rehearsal can run before the Mainnet window.
pub const DEVNET_REHEARSAL_GENESIS_UNIX: u64 = 1_704_067_200;

const DEVNET_REHEARSAL_HEADER_RULES: BitcoinHeaderRules = BitcoinHeaderRules {
    pow_limit_bits: 0x207f_ffff,
    min_zero_bits: 0,
};

fn compute_devnet_rehearsal_materials() -> (BitcoinCheckpoint, BitcoinGenesisChainProof) {
    let g = DEVNET_REHEARSAL_GENESIS_UNIX;
    let t = |offset: i64| (g as i64 + offset) as u32;
    let checkpoint = BitcoinCheckpoint::mine_rehearsal_internal(
        480 * crate::BITCOIN_RETARGET_INTERVAL + 500,
        t(-86_400),
        t(-86_400 - 500 * 600),
        0x2000_ffff,
        0,
        0xD1,
    );
    let mut times = alloc::vec![t(-600), t(60)];
    for i in 0..GENESIS_CROSSING_CONFIRMATIONS as i64 {
        times.push(t(600 + 600 * i));
    }
    let proof = BitcoinGenesisChainProof::mine_onto_rehearsal_internal(
        &checkpoint,
        &DEVNET_REHEARSAL_HEADER_RULES,
        &[],
        &times,
        0xD2,
    );
    (checkpoint, proof)
}

fn devnet_rehearsal_materials() -> (BitcoinCheckpoint, BitcoinGenesisChainProof) {
    compute_devnet_rehearsal_materials()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devnet_rehearsal_chain_verifies_and_mainnet_still_refuses_it() {
        let proof = VerifiableGenesisBeacon::devnet_rehearsal_genesis_proof();
        let now = DEVNET_REHEARSAL_GENESIS_UNIX + 86_400;
        let (beacon, crossing) =
            VerifiableGenesisBeacon::verify_devnet_rehearsal_genesis_chain(now, &proof)
                .expect("rehearsal chain verifies");
        assert!(!beacon.external_randomness_hex.is_empty());
        assert!(u64::from(crossing.time) >= DEVNET_REHEARSAL_GENESIS_UNIX);
        let again = VerifiableGenesisBeacon::verify_devnet_rehearsal_genesis_chain(now, &proof)
            .expect("rehearsal chain verifies again")
            .0;
        assert_eq!(beacon.derive_epoch0_seed(), again.derive_epoch0_seed());
        assert!(verify_mainnet_genesis_chain(&proof, now).is_err());
        let mut damaged = proof;
        damaged.headers[0][10] ^= 0xff;
        assert!(
            VerifiableGenesisBeacon::verify_devnet_rehearsal_genesis_chain(now, &damaged).is_err()
        );
    }

    #[test]
    fn network_profile_canonical_consensus_rules_are_pinned() {
        const {
            assert!(NetworkProfile::Mainnet.epoch_interval_ms() == 60_000);
            assert!(NetworkProfile::Mainnet.epoch_interval_secs() == 60);
            assert!(NetworkProfile::Mainnet.min_genesis_quorum_peers() == 3);
            assert!(!NetworkProfile::Mainnet.allows_operator_consensus_overrides());

            assert!(NetworkProfile::TestnetBeta.epoch_interval_ms() == 60_000);
            assert!(NetworkProfile::TestnetBeta.epoch_interval_secs() == 60);
            assert!(NetworkProfile::TestnetBeta.min_genesis_quorum_peers() == 3);
            assert!(!NetworkProfile::TestnetBeta.allows_operator_consensus_overrides());

            assert!(NetworkProfile::LocalDevnet.epoch_interval_ms() == 1_000);
            assert!(NetworkProfile::LocalDevnet.epoch_interval_secs() == 1);
            assert!(NetworkProfile::LocalDevnet.min_genesis_quorum_peers() == 1);
            assert!(NetworkProfile::LocalDevnet.allows_operator_consensus_overrides());
        }

        for (profile, ms, secs, quorum, overrides) in [
            (NetworkProfile::Mainnet, 60_000, 60, 3, false),
            (NetworkProfile::TestnetBeta, 60_000, 60, 3, false),
            (NetworkProfile::LocalDevnet, 1_000, 1, 1, true),
        ] {
            assert_eq!(profile.epoch_interval_ms(), ms);
            assert_eq!(profile.epoch_interval_secs(), secs);
            assert_eq!(profile.min_genesis_quorum_peers(), quorum);
            assert_eq!(profile.allows_operator_consensus_overrides(), overrides);
        }
    }

    #[test]
    fn bih09_configurable_practice_network_run_isolates_testnet_without_touching_mainnet() {
        assert_eq!(PRACTICE_NETWORK_RUN, 5);
        assert_eq!(
            NetworkProfile::TestnetBeta.genesis_hash(),
            NetworkProfile::TestnetBeta.genesis_hash_with_run(PRACTICE_NETWORK_RUN)
        );
        assert_eq!(
            NetworkProfile::TestnetBeta.chain_domain(),
            NetworkProfile::TestnetBeta.chain_domain_with_run(PRACTICE_NETWORK_RUN)
        );
        // Future practice-network runs produce distinct domain-separated hashes without mutating protocol code.
        assert_ne!(
            NetworkProfile::TestnetBeta.genesis_hash_with_run(5),
            NetworkProfile::TestnetBeta.genesis_hash_with_run(6)
        );
        assert_ne!(
            NetworkProfile::TestnetBeta.chain_domain_with_run(5),
            NetworkProfile::TestnetBeta.chain_domain_with_run(6)
        );
        // Mainnet and LocalDevnet are strictly invariant to `run` (always pinned to run 1).
        assert_eq!(
            NetworkProfile::Mainnet.genesis_hash_with_run(1),
            NetworkProfile::Mainnet.genesis_hash_with_run(99)
        );
        assert_eq!(
            NetworkProfile::Mainnet.chain_domain_with_run(1),
            NetworkProfile::Mainnet.chain_domain_with_run(99)
        );
        assert_eq!(
            NetworkProfile::LocalDevnet.genesis_hash_with_run(1),
            NetworkProfile::LocalDevnet.genesis_hash_with_run(99)
        );
    }
}
