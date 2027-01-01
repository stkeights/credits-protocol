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

//! What a Mainnet node does with a Bitcoin genesis proof (`xcr_consensus::btc_genesis`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Bitcoin genesis-proof verification and canonical crossing-block
//!   selection fix the Mainnet `Epoch 0` seed; unilateral edits unlock divergent chains.
//!
//! A node in genesis standby unlocks `Epoch 0` from the first proof that verifies. From then on
//! its seed is fixed: a later proof is compared with what the node already has and never
//! replaces it. Since every proof that verifies selects the same Bitcoin block, the first one a
//! node sees is as good as any other.

use xcr_consensus::{BitcoinGenesisChainProof, GenesisCrossing, VerifiableGenesisBeacon};
use xcr_primitives::Hash32;

/// The proof a node unlocked `Epoch 0` with, kept to hand to peers still in standby.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisUnlock {
    /// The proof in its shortest form (`BitcoinGenesisChainProof::canonical`).
    pub proof: BitcoinGenesisChainProof,
    /// Hash of the Bitcoin block the proof selects.
    pub crossing_hash: Hash32,
}

/// What a verified genesis proof means for the node it was given to.
#[derive(Debug, PartialEq, Eq)]
pub enum GenesisProofVerdict {
    /// The node was in standby: start `Epoch 0` from `beacon` and keep `unlock`.
    Unlock {
        beacon: VerifiableGenesisBeacon,
        crossing: GenesisCrossing,
        unlock: GenesisUnlock,
    },
    /// The node had already left standby, so the proof changes nothing. `same_block` is `false`
    /// when the node knows which Bitcoin block it started from and the proof selects another.
    AlreadyUnlocked { same_block: bool },
}

/// Verifies `proof` and decides what it does to a node.
///
/// `verify` is `VerifiableGenesisBeacon::from_mainnet_bitcoin_chain` in the node, which has no
/// other verifier; tests pass one built on a synthetic checkpoint. A proof that fails to verify
/// is an error whether or not the node is in standby, so the caller can say why.
pub fn judge_genesis_proof(
    standby_locked: bool,
    unlocked: Option<&GenesisUnlock>,
    proof: &BitcoinGenesisChainProof,
    verify: impl FnOnce(
        &BitcoinGenesisChainProof,
    ) -> Result<(VerifiableGenesisBeacon, GenesisCrossing), &'static str>,
) -> Result<GenesisProofVerdict, &'static str> {
    let (beacon, crossing) = verify(proof)?;
    if !standby_locked {
        return Ok(GenesisProofVerdict::AlreadyUnlocked {
            same_block: unlocked.is_none_or(|u| u.crossing_hash == crossing.block_hash),
        });
    }
    Ok(GenesisProofVerdict::Unlock {
        beacon,
        crossing,
        unlock: GenesisUnlock {
            proof: proof.canonical(&crossing),
            crossing_hash: crossing.block_hash,
        },
    })
}

/// Convenience wrapper over [`judge_genesis_proof`] using the canonical Mainnet Bitcoin genesis
/// verifier (`VerifiableGenesisBeacon::from_mainnet_bitcoin_chain`).
pub fn judge_mainnet_genesis_proof(
    standby_locked: bool,
    unlocked: Option<&GenesisUnlock>,
    now_unix: u64,
    proof: &BitcoinGenesisChainProof,
) -> Result<GenesisProofVerdict, &'static str> {
    judge_genesis_proof(standby_locked, unlocked, proof, |p| {
        VerifiableGenesisBeacon::from_mainnet_bitcoin_chain(now_unix, p)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::{
        BitcoinCheckpoint, BitcoinHeaderRules, GENESIS_CROSSING_CONFIRMATIONS, MAINNET_GENESIS_UNIX,
    };

    const G: u64 = MAINNET_GENESIS_UNIX;
    const NOW: u64 = G + 3 * 3_600;
    const RULES: BitcoinHeaderRules = BitcoinHeaderRules {
        pow_limit_bits: 0x207f_ffff,
        min_zero_bits: 0,
    };

    fn t(offset: i64) -> u32 {
        (G as i64 + offset) as u32
    }

    fn checkpoint() -> BitcoinCheckpoint {
        BitcoinCheckpoint::mine_for_test(
            967_000,
            t(-86_400),
            t(-86_400 - 300_000),
            0x2000_ffff,
            0,
            1,
        )
    }

    fn times(before: usize, after: usize) -> Vec<u32> {
        let mut out: Vec<u32> = (0..before).map(|i| t(-600 * (before - i) as i64)).collect();
        out.push(t(45));
        out.extend((0..after).map(|i| t(600 * (i as i64 + 1))));
        out
    }

    fn verifier(
        cp: BitcoinCheckpoint,
    ) -> impl Fn(
        &BitcoinGenesisChainProof,
    ) -> Result<(VerifiableGenesisBeacon, GenesisCrossing), &'static str> {
        move |p| VerifiableGenesisBeacon::from_bitcoin_header_chain(NOW, p, &cp, &RULES)
    }

    #[test]
    fn standby_node_unlocks_and_an_unlocked_node_never_changes() {
        let cp = checkpoint();
        let common = BitcoinGenesisChainProof::mine_for_test(&cp, &RULES, &times(2, 0)[..2], 2);
        let first = BitcoinGenesisChainProof::mine_onto_for_test(
            &cp,
            &RULES,
            &common.headers,
            &times(0, 9),
            0xa0,
        );

        let Ok(GenesisProofVerdict::Unlock {
            beacon,
            crossing,
            unlock,
        }) = judge_genesis_proof(true, None, &first, verifier(cp))
        else {
            panic!("a valid proof must unlock a node in standby");
        };
        assert_eq!(crossing.index, 2);
        assert_eq!(unlock.crossing_hash, crossing.block_hash);
        assert_eq!(unlock.proof.len(), 3 + GENESIS_CROSSING_CONFIRMATIONS);
        assert_eq!(unlock.proof.headers, first.headers[..unlock.proof.len()]);
        let seed = beacon.derive_epoch0_seed();

        for again in [&first, &unlock.proof] {
            assert_eq!(
                judge_genesis_proof(false, Some(&unlock), again, verifier(cp)),
                Ok(GenesisProofVerdict::AlreadyUnlocked { same_block: true })
            );
        }

        let rival = BitcoinGenesisChainProof::mine_onto_for_test(
            &cp,
            &RULES,
            &common.headers,
            &times(0, 6),
            0xb0,
        );
        let (rival_beacon, _) = verifier(cp)(&rival).unwrap();
        assert_ne!(rival_beacon.derive_epoch0_seed(), seed);
        assert_eq!(
            judge_genesis_proof(false, Some(&unlock), &rival, verifier(cp)),
            Ok(GenesisProofVerdict::AlreadyUnlocked { same_block: false })
        );
        assert_eq!(
            judge_genesis_proof(false, None, &rival, verifier(cp)),
            Ok(GenesisProofVerdict::AlreadyUnlocked { same_block: true })
        );

        let mut broken = first.clone();
        broken.headers[1][5] ^= 1;
        assert!(judge_genesis_proof(true, None, &broken, verifier(cp)).is_err());
        assert!(judge_genesis_proof(false, Some(&unlock), &broken, verifier(cp)).is_err());
        assert!(judge_mainnet_genesis_proof(true, None, NOW, &first).is_err());
    }
}
