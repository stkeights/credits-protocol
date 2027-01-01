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

//! Pure `no_std` light-client header, committee-continuity, and genesis-seal verifier
//! (`Boundary Audit P2.3` / `Wallet Audit M3`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Genesis seal domain tags (`XCR.LIGHT.GENESIS_SEAL.V1/V2`), committee
//!   root derivation (`XCR.MESH.COMMITTEE.V1`), and sequential header transition checks bind
//!   mobile/browser/WASM wallets to quorum-certified epochs without trusting RPC nodes.
//!
//! [`LightClientVerifier`] intentionally does **not** implement `Default` so production wallets
//! on Mainnet/TestnetBeta can never silently boot with `expected_committee_root: None`. Production
//! callers must use [`LightClientVerifier::from_pinned_genesis`],
//! [`LightClientVerifier::from_pinned_genesis_for_chain`], or
//! [`LightClientVerifier::for_network`]; only local devnets/tests may call
//! [`LightClientVerifier::new_unpinned_for_devnet`].

use alloc::vec::Vec;
use core::fmt;

use xcr_consensus::{NetworkProfile, QuorumCommittee};
use xcr_crypto::{PublicKey, domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};
use xcr_state::{EpochStateHeader, StateInclusionProof, StateLeaf, SuccinctEpochProof};

/// Domain tag for legacy V1 chain-agnostic light-client genesis seal.
pub const LIGHT_GENESIS_SEAL_V1_DOMAIN: &str = "XCR.LIGHT.GENESIS_SEAL.V1";

/// Domain tag for V2 chain-domain-bound light-client genesis seal.
pub const LIGHT_GENESIS_SEAL_V2_DOMAIN: &str = "XCR.LIGHT.GENESIS_SEAL.V2";

/// Computes the canonical V1 light-client genesis seal (`"XCR.LIGHT.GENESIS_SEAL.V1"`).
pub fn genesis_seal_v1() -> Hash32 {
    domain_hash(LIGHT_GENESIS_SEAL_V1_DOMAIN, &[])
}

/// Computes the canonical V2 chain-domain-bound light-client genesis seal
/// (`"XCR.LIGHT.GENESIS_SEAL.V2"` over `(chain_id, genesis_hash)`).
pub fn genesis_seal_v2(chain: &ChainDomain) -> Hash32 {
    domain_hash(
        LIGHT_GENESIS_SEAL_V2_DOMAIN,
        &[chain.chain_id.as_bytes(), chain.genesis_hash.as_bytes()],
    )
}

/// Canonical `XCR.MESH.COMMITTEE.V1` commitment matching `EpochStateHeader::next_committee_root`
/// and [`crate::seal::committee_root`].
pub fn committee_root(committee: &QuorumCommittee) -> Hash32 {
    crate::seal::committee_root(committee)
}

/// Verification failures raised by [`LightClientVerifier`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LightClientError {
    EpochOverflow,
    NonSequentialEpoch {
        expected: EpochId,
        actual: EpochId,
    },
    BrokenParentHeaderLink,
    BrokenParentStateRoot,
    BrokenCommitteeContinuity {
        expected: Hash32,
        actual: Hash32,
    },
    InvalidEpochTransitionProof,
    /// Production networks (`Mainnet`, `TestnetBeta`) require a non-zero pinned Epoch-1 committee
    /// root and never permit unpinned genesis bootstrapping (`Wallet Audit M3`).
    UnpinnedGenesisDisallowed(NetworkProfile),
}

impl fmt::Display for LightClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EpochOverflow => f.write_str("light client epoch overflow"),
            Self::NonSequentialEpoch { expected, actual } => write!(
                f,
                "non-sequential epoch: expected {}, got {}",
                expected.0, actual.0
            ),
            Self::BrokenParentHeaderLink => f.write_str("broken parent header link"),
            Self::BrokenParentStateRoot => f.write_str("broken parent state root"),
            Self::BrokenCommitteeContinuity { .. } => {
                f.write_str("broken committee root continuity")
            }
            Self::InvalidEpochTransitionProof => f.write_str("invalid epoch transition proof"),
            Self::UnpinnedGenesisDisallowed(net) => {
                write!(f, "unpinned light-client genesis is disallowed on {net:?}")
            }
        }
    }
}

impl core::error::Error for LightClientError {}

/// Ultra-lightweight `no_std` client verifier (~200 bytes RAM) suitable for phones, hardware
/// wallets, NFC cards, and WASM.
///
/// Does **not** implement `Default` (`Wallet Audit M3`): production callers must pin a non-zero
/// `expected_committee_root` via [`Self::from_pinned_genesis`],
/// [`Self::from_pinned_genesis_for_chain`], or [`Self::for_network`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LightClientVerifier {
    pub latest_epoch: EpochId,
    pub latest_header_hash: Hash32,
    pub latest_state_root: Hash32,
    pub inductive_chain_seal: Hash32,
    pub circulating_supply: Amount,
    pub expected_committee_root: Option<Hash32>,
    pub verified_headers_bytes: usize,
}

impl LightClientVerifier {
    /// Initializes at Constitutional Fair-Launch Genesis (`Epoch 0`, `0 XCR`) with a mandatory
    /// non-zero `expected_committee_root` for Epoch 1 (`XCR.LIGHT.GENESIS_SEAL.V1`).
    ///
    /// Rejects `Hash32::ZERO` because an unpinned committee root would allow an untrusted RPC to
    /// bootstrap the light client onto a forged committee.
    pub fn from_pinned_genesis(expected_committee_root: Hash32) -> Result<Self, LightClientError> {
        if expected_committee_root == Hash32::ZERO {
            return Err(LightClientError::BrokenCommitteeContinuity {
                expected: Hash32::ZERO,
                actual: Hash32::ZERO,
            });
        }
        Ok(Self {
            latest_epoch: EpochId(0),
            latest_header_hash: Hash32::ZERO,
            latest_state_root: Hash32::ZERO,
            inductive_chain_seal: genesis_seal_v1(),
            circulating_supply: Amount::ZERO,
            expected_committee_root: Some(expected_committee_root),
            verified_headers_bytes: 0,
        })
    }

    /// Initializes at Genesis bound to `chain` (`XCR.LIGHT.GENESIS_SEAL.V2`), pinning the
    /// required non-zero Epoch-1 `expected_committee_root` so no untrusted RPC can bootstrap the
    /// client onto a forged validator committee or cross-chain replay headers.
    ///
    /// Rejects `Hash32::ZERO`.
    pub fn from_pinned_genesis_for_chain(
        chain: &ChainDomain,
        expected_committee_root: Hash32,
    ) -> Result<Self, LightClientError> {
        if expected_committee_root == Hash32::ZERO {
            return Err(LightClientError::BrokenCommitteeContinuity {
                expected: Hash32::ZERO,
                actual: Hash32::ZERO,
            });
        }
        Ok(Self {
            latest_epoch: EpochId(0),
            latest_header_hash: Hash32::ZERO,
            latest_state_root: Hash32::ZERO,
            inductive_chain_seal: genesis_seal_v2(chain),
            circulating_supply: Amount::ZERO,
            expected_committee_root: Some(expected_committee_root),
            verified_headers_bytes: 0,
        })
    }

    /// Network-enforced constructor (`Wallet Audit M3`):
    /// - On [`NetworkProfile::Mainnet`] and [`NetworkProfile::TestnetBeta`], strictly requires
    ///   `Some(non_zero_root)` and returns [`LightClientError::UnpinnedGenesisDisallowed`] when
    ///   `None` is passed.
    /// - On [`NetworkProfile::LocalDevnet`], pins `root` when provided or falls back to
    ///   [`Self::new_unpinned_for_devnet`] when `None`.
    pub fn for_network(
        network: NetworkProfile,
        expected_committee_root: Option<Hash32>,
    ) -> Result<Self, LightClientError> {
        match (network, expected_committee_root) {
            (NetworkProfile::Mainnet | NetworkProfile::TestnetBeta, None) => {
                Err(LightClientError::UnpinnedGenesisDisallowed(network))
            }
            (_, Some(root)) => Self::from_pinned_genesis_for_chain(&network.chain_domain(), root),
            (NetworkProfile::LocalDevnet, None) => Ok(Self::new_unpinned_for_devnet()),
        }
    }

    /// Explicit unpinned constructor strictly for ephemeral local devnets and unit tests
    /// (`expected_committee_root: None`, `XCR.LIGHT.GENESIS_SEAL.V1`).
    ///
    /// **NEVER** use this on Mainnet or TestnetBeta: without a pinned Epoch-1 committee root, an
    /// untrusted RPC can bootstrap the client onto a rogue self-signed committee.
    pub fn new_unpinned_for_devnet() -> Self {
        Self {
            latest_epoch: EpochId(0),
            latest_header_hash: Hash32::ZERO,
            latest_state_root: Hash32::ZERO,
            inductive_chain_seal: genesis_seal_v1(),
            circulating_supply: Amount::ZERO,
            expected_committee_root: None,
            verified_headers_bytes: 0,
        }
    }

    /// Returns `true` iff this verifier currently pins a non-empty expected committee root.
    pub const fn is_pinned(&self) -> bool {
        self.expected_committee_root.is_some()
    }

    /// Canonical `XCR.MESH.COMMITTEE.V1` commitment matching `EpochStateHeader::next_committee_root`.
    pub fn committee_root(committee: &QuorumCommittee) -> Hash32 {
        committee_root(committee)
    }

    /// Verifies a `204-byte` [`EpochStateHeader`] + [`SuccinctEpochProof`] against `committee`
    /// and advances the verifier's trusted state root without downloading epoch transactions.
    pub fn verify_and_advance(
        &mut self,
        header: &EpochStateHeader,
        proof: &SuccinctEpochProof,
        committee: &QuorumCommittee,
    ) -> Result<(), LightClientError> {
        let next_epoch = self
            .latest_epoch
            .0
            .checked_add(1)
            .ok_or(LightClientError::EpochOverflow)?;
        let expected_epoch = EpochId(next_epoch);
        if header.epoch != expected_epoch {
            return Err(LightClientError::NonSequentialEpoch {
                expected: expected_epoch,
                actual: header.epoch,
            });
        }
        if committee.epoch != header.epoch {
            return Err(LightClientError::NonSequentialEpoch {
                expected: header.epoch,
                actual: committee.epoch,
            });
        }
        if header.prev_header_hash != self.latest_header_hash {
            return Err(LightClientError::BrokenParentHeaderLink);
        }
        if header.prev_state_root != self.latest_state_root {
            return Err(LightClientError::BrokenParentStateRoot);
        }
        let actual_committee_root = Self::committee_root(committee);
        if let Some(expected) = self.expected_committee_root
            && actual_committee_root != expected
        {
            return Err(LightClientError::BrokenCommitteeContinuity {
                expected,
                actual: actual_committee_root,
            });
        }
        if header.next_committee_root == Hash32::ZERO {
            return Err(LightClientError::BrokenCommitteeContinuity {
                expected: actual_committee_root,
                actual: Hash32::ZERO,
            });
        }

        let dir: Vec<(Address, PublicKey, u64)> = committee
            .members()
            .iter()
            .map(|m| (m.address, m.public_key, m.weight))
            .collect();

        if !proof.verify_transition(
            &self.inductive_chain_seal,
            self.circulating_supply,
            header,
            &dir,
            committee.quorum_threshold(),
        ) {
            return Err(LightClientError::InvalidEpochTransitionProof);
        }

        self.latest_epoch = header.epoch;
        self.latest_header_hash = header.header_hash();
        self.latest_state_root = header.new_state_root;
        self.inductive_chain_seal = proof.inductive_chain_seal;
        self.circulating_supply = header.circulating_supply;
        self.expected_committee_root = Some(header.next_committee_root);
        self.verified_headers_bytes = self
            .verified_headers_bytes
            .saturating_add(EpochStateHeader::WIRE_LEN);
        Ok(())
    }

    /// Cryptographically verifies an account leaf against `self.latest_state_root`.
    #[must_use]
    pub fn verify_account(&self, leaf: &StateLeaf, inclusion_proof: &StateInclusionProof) -> bool {
        inclusion_proof.verify(leaf, &self.latest_state_root)
    }

    /// Alias for [`Self::verify_account`] matching `MobileLightClient::verify_my_account`.
    #[must_use]
    pub fn verify_my_account(
        &self,
        leaf: &StateLeaf,
        inclusion_proof: &StateInclusionProof,
    ) -> bool {
        self.verify_account(leaf, inclusion_proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use xcr_consensus::QuorumMember;
    use xcr_crypto::{Keypair, Scalar, SignatureScheme};
    use xcr_state::AuthenticatedStateTree;

    fn mk_committee(epoch: u64, base_seed: u8) -> (QuorumCommittee, Vec<(Address, Keypair)>) {
        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [base_seed; 32]);
        let v2 = Keypair::from_seed(SignatureScheme::Ed25519, [base_seed + 1; 32]);
        let v3 = Keypair::from_seed(SignatureScheme::Ed25519, [base_seed + 2; 32]);
        let committee = QuorumCommittee::new(
            EpochId(epoch),
            vec![
                QuorumMember {
                    address: v1.address(),
                    public_key: v1.public_key(),
                    weight: 100,
                    wan_rtt_ms: 100,
                },
                QuorumMember {
                    address: v2.address(),
                    public_key: v2.public_key(),
                    weight: 100,
                    wan_rtt_ms: 100,
                },
                QuorumMember {
                    address: v3.address(),
                    public_key: v3.public_key(),
                    weight: 100,
                    wan_rtt_ms: 100,
                },
            ],
        );
        let signers = vec![(v1.address(), v1), (v2.address(), v2), (v3.address(), v3)];
        (committee, signers)
    }

    #[test]
    fn pinned_genesis_required_for_mainnet_and_testnet_and_rejects_zero_root() {
        let mainnet_chain = NetworkProfile::Mainnet.chain_domain();
        let (c1, _) = mk_committee(1, 1);
        let c1_root = committee_root(&c1);
        assert_eq!(c1_root, crate::seal::committee_root(&c1));

        // Zero root is always rejected.
        assert_eq!(
            LightClientVerifier::from_pinned_genesis(Hash32::ZERO),
            Err(LightClientError::BrokenCommitteeContinuity {
                expected: Hash32::ZERO,
                actual: Hash32::ZERO,
            })
        );
        assert_eq!(
            LightClientVerifier::from_pinned_genesis_for_chain(&mainnet_chain, Hash32::ZERO),
            Err(LightClientError::BrokenCommitteeContinuity {
                expected: Hash32::ZERO,
                actual: Hash32::ZERO,
            })
        );

        // Mainnet and TestnetBeta strictly forbid unpinned genesis (`None`).
        assert_eq!(
            LightClientVerifier::for_network(NetworkProfile::Mainnet, None),
            Err(LightClientError::UnpinnedGenesisDisallowed(
                NetworkProfile::Mainnet
            ))
        );
        assert_eq!(
            LightClientVerifier::for_network(NetworkProfile::TestnetBeta, None),
            Err(LightClientError::UnpinnedGenesisDisallowed(
                NetworkProfile::TestnetBeta
            ))
        );

        // Mainnet and TestnetBeta succeed with a non-zero pinned committee root (V2 chain seal).
        let main_lc = LightClientVerifier::for_network(NetworkProfile::Mainnet, Some(c1_root))
            .expect("pinned mainnet");
        assert!(main_lc.is_pinned());
        assert_eq!(main_lc.expected_committee_root, Some(c1_root));
        assert_eq!(
            main_lc.inductive_chain_seal,
            genesis_seal_v2(&mainnet_chain)
        );
        assert_ne!(main_lc.inductive_chain_seal, genesis_seal_v1());

        // `from_pinned_genesis` uses V1 seal and pins root.
        let v1_pinned =
            LightClientVerifier::from_pinned_genesis(c1_root).expect("pinned v1 genesis");
        assert!(v1_pinned.is_pinned());
        assert_eq!(v1_pinned.inductive_chain_seal, genesis_seal_v1());

        // LocalDevnet permits explicit unpinned genesis.
        let dev_unpinned =
            LightClientVerifier::for_network(NetworkProfile::LocalDevnet, None).unwrap();
        assert_eq!(dev_unpinned, LightClientVerifier::new_unpinned_for_devnet());
        assert!(!dev_unpinned.is_pinned());
    }

    #[test]
    fn pinned_and_unpinned_verifiers_enforce_committee_continuity_and_account_proofs() {
        let (c1, mut s1) = mk_committee(1, 11);
        let (c2, mut s2) = mk_committee(2, 21);
        let (rogue, mut s_rogue) = mk_committee(1, 31);
        let (c_wrong_epoch, _) = mk_committee(9, 11);

        let c1_root = LightClientVerifier::committee_root(&c1);
        let c2_root = LightClientVerifier::committee_root(&c2);
        let chain = NetworkProfile::Mainnet.chain_domain();

        let mut pinned =
            LightClientVerifier::from_pinned_genesis_for_chain(&chain, c1_root).unwrap();

        let alice = Address::from_bytes([0xaa; 32]);
        let tree = AuthenticatedStateTree::build(vec![StateLeaf {
            address: alice,
            public_key: PublicKey {
                scheme: SignatureScheme::Ed25519,
                merkle_root: Hash32::ZERO,
            },
            balance: Amount::from_credits(100).unwrap(),
            nonce: 0,
            daily_limit: Amount::from_credits(250).unwrap(),
            daily_spent: Amount::ZERO,
            current_day: 0,
            last_touched_epoch: EpochId(0),
            key_record_commitment: Hash32::ZERO,
        }]);

        // Rogue Epoch-1 committee is rejected immediately on pinned client!
        let rogue_hdr = EpochStateHeader {
            epoch: EpochId(1),
            prev_header_hash: Hash32::ZERO,
            prev_state_root: Hash32::ZERO,
            new_state_root: tree.root(),
            shard_roots_merkle: Hash32::from_bytes([0x11; 32]),
            circulating_supply: Amount::from_credits(100).unwrap(),
            total_burned: Amount::ZERO,
            verified_tx_count: 1,
            next_committee_root: c2_root,
        };
        let rogue_proof = SuccinctEpochProof::prove_epoch_transition(
            &pinned.inductive_chain_seal,
            Amount::ZERO,
            Scalar::ZERO,
            Amount::from_credits(100).unwrap(),
            Amount::ZERO,
            Scalar::from_u64(5),
            &rogue_hdr,
            &mut s_rogue,
        )
        .unwrap();
        assert_eq!(
            pinned.verify_and_advance(&rogue_hdr, &rogue_proof, &rogue),
            Err(LightClientError::BrokenCommitteeContinuity {
                expected: c1_root,
                actual: LightClientVerifier::committee_root(&rogue),
            })
        );

        // Zero next_committee_root is rejected.
        let zero_next_hdr = EpochStateHeader {
            next_committee_root: Hash32::ZERO,
            ..rogue_hdr.clone()
        };
        let zero_next_proof = SuccinctEpochProof::prove_epoch_transition(
            &pinned.inductive_chain_seal,
            Amount::ZERO,
            Scalar::ZERO,
            Amount::from_credits(100).unwrap(),
            Amount::ZERO,
            Scalar::from_u64(5),
            &zero_next_hdr,
            &mut s1,
        )
        .unwrap();
        assert_eq!(
            pinned.verify_and_advance(&zero_next_hdr, &zero_next_proof, &c1),
            Err(LightClientError::BrokenCommitteeContinuity {
                expected: c1_root,
                actual: Hash32::ZERO,
            })
        );

        // Committee epoch mismatch is rejected.
        let hdr1 = rogue_hdr;
        let proof1 = SuccinctEpochProof::prove_epoch_transition(
            &pinned.inductive_chain_seal,
            Amount::ZERO,
            Scalar::ZERO,
            Amount::from_credits(100).unwrap(),
            Amount::ZERO,
            Scalar::from_u64(7),
            &hdr1,
            &mut s1,
        )
        .unwrap();
        assert_eq!(
            pinned.verify_and_advance(&hdr1, &proof1, &c_wrong_epoch),
            Err(LightClientError::NonSequentialEpoch {
                expected: EpochId(1),
                actual: EpochId(9),
            })
        );

        // Honest Epoch-1 transition advances and verifies Alice's account leaf.
        pinned.verify_and_advance(&hdr1, &proof1, &c1).unwrap();
        assert_eq!(pinned.latest_epoch, EpochId(1));
        assert_eq!(pinned.expected_committee_root, Some(c2_root));
        assert_eq!(pinned.verified_headers_bytes, EpochStateHeader::WIRE_LEN);

        let (honest_leaf, branch) = tree.prove(&alice).unwrap();
        assert!(pinned.verify_account(&honest_leaf, &branch));
        assert!(pinned.verify_my_account(&honest_leaf, &branch));
        let spoofed_leaf = StateLeaf {
            balance: Amount::ZERO,
            ..honest_leaf
        };
        assert!(!pinned.verify_account(&spoofed_leaf, &branch));

        // Honest Epoch-2 transition advances cleanly, and Epoch u64::MAX rejects overflow.
        let hdr2 = EpochStateHeader {
            epoch: EpochId(2),
            prev_header_hash: hdr1.header_hash(),
            prev_state_root: hdr1.new_state_root,
            new_state_root: Hash32::from_bytes([0x42; 32]),
            shard_roots_merkle: Hash32::from_bytes([0x22; 32]),
            circulating_supply: Amount::from_credits(150).unwrap(),
            total_burned: Amount::ZERO,
            verified_tx_count: 1,
            next_committee_root: Hash32::from_bytes([0x33; 32]),
        };
        let proof2 = SuccinctEpochProof::prove_epoch_transition(
            &pinned.inductive_chain_seal,
            hdr1.circulating_supply,
            Scalar::from_u64(7),
            Amount::from_credits(50).unwrap(),
            Amount::ZERO,
            Scalar::from_u64(9),
            &hdr2,
            &mut s2,
        )
        .unwrap();
        pinned.verify_and_advance(&hdr2, &proof2, &c2).unwrap();
        assert_eq!(pinned.latest_epoch, EpochId(2));

        pinned.latest_epoch = EpochId(u64::MAX);
        assert_eq!(
            pinned.verify_and_advance(&hdr2, &proof2, &c2),
            Err(LightClientError::EpochOverflow)
        );
    }
}
