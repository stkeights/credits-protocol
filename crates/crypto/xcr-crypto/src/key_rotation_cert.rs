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

//! Decoupled in-place account key-rotation certificate (`KeyRotationCert`, `RotationAuth`)
//! verified by outgoing spend key or pre-committed `ForsFewTime` escape root plus new-key PoP.

use xcr_primitives::{Address, ChainDomain, EpochId, Hash32};

use crate::fors::{ForsFewTimePublicKey, ForsFewTimeSignature};
use crate::{
    HybridKeyBundle, HybridKeyBundle87, PublicKey, Signature, chain_domain_hash, ct_eq_slice,
};

const KEY_ROTATION_DOMAIN: &str = "XCR.ACCOUNT.KEY_ROTATION.V2";

/// Borrowed stored public-key bundle for routine outgoing-key rotation verification.
///
/// Accounts whose outgoing spending key is a hybrid ML-DSA-65 or ML-DSA-87 key can supply their
/// previously published bundle so routine rotation signatures need not re-embed it on the wire.
/// Pure hash-based keys ([`crate::SignatureScheme::SlhDsa`]) carry their 32-byte public key
/// directly in [`PublicKey::merkle_root`] and verify with `None`.
#[derive(Clone, Copy, Debug)]
pub enum StoredKeyBundle<'a> {
    /// Stored Schnorr25519 + ML-DSA-65 bundle (`SignatureScheme::HybridSchnorr25519MlDsa65`).
    Hybrid65(&'a HybridKeyBundle),
    /// Stored Schnorr25519 + ML-DSA-87 bundle (`SignatureScheme::HybridMlDsa87`).
    Hybrid87(&'a HybridKeyBundle87),
}

/// Authorisation mode of a [`KeyRotationCert`]: signed either by the account's outgoing spending
/// key (routine rotation) or by a pre-committed post-lattice [`ForsFewTimePublicKey`] escape root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotationAuth {
    OutgoingSpendKey(Signature),
    PostLatticeEscape {
        escape_pubkey: ForsFewTimePublicKey,
        escape_sig: ForsFewTimeSignature,
    },
}

/// Decoupled in-place account key-rotation certificate (`docs/LONG_TERM_SUSTAINABILITY.md` #4):
/// rotates `account` (`address:...`) to `new_pubkey` at `generation` without changing `account`'s
/// address, requiring proof of possession from `new_pubkey` plus authorisation from either the
/// outgoing spend key or a pre-registered `ForsFewTime` post-lattice escape root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRotationCert {
    pub account: Address,
    pub generation: u32,
    pub previous_pubkey: PublicKey,
    pub new_pubkey: PublicKey,
    pub effective_epoch: EpochId,
    pub auth: RotationAuth,
    pub new_key_pop_sig: Signature,
}

impl KeyRotationCert {
    /// What both keys sign: this rotation on the network `chain`.
    pub fn signing_digest(
        chain: &ChainDomain,
        account: &Address,
        generation: u32,
        previous_pubkey: &PublicKey,
        new_pubkey: &PublicKey,
        effective_epoch: EpochId,
    ) -> Hash32 {
        chain_domain_hash(
            KEY_ROTATION_DOMAIN,
            chain,
            &[
                account.as_bytes(),
                &generation.to_le_bytes(),
                &[previous_pubkey.scheme as u8],
                previous_pubkey.merkle_root.as_bytes(),
                &[new_pubkey.scheme as u8],
                new_pubkey.merkle_root.as_bytes(),
                &effective_epoch.0.to_le_bytes(),
            ],
        )
    }

    /// Verifies monotonic `generation == expected_generation`, `previous_pubkey == current_pubkey`,
    /// distinct post-quantum-safe `new_pubkey`, proof-of-possession by `new_pubkey`, and
    /// authorisation by either `current_pubkey` or `registered_escape_root`.
    ///
    /// Delegates to [`Self::verify_with_stored_bundle`] with `stored_bundle = None`.
    #[must_use]
    pub fn verify(
        &self,
        chain: &ChainDomain,
        expected_generation: u32,
        current_pubkey: &PublicKey,
        registered_escape_root: Option<&Hash32>,
    ) -> bool {
        self.verify_with_stored_bundle(
            chain,
            expected_generation,
            current_pubkey,
            registered_escape_root,
            None,
        )
    }

    /// Like [`Self::verify`], additionally accepting an optional `stored_bundle` for the outgoing
    /// ML-DSA-65 hybrid key so routine rotations need not re-embed the 1,984-byte bundle.
    ///
    /// For rotations from [`crate::SignatureScheme::HybridMlDsa87`] (using a stored
    /// [`HybridKeyBundle87`]) or [`crate::SignatureScheme::SlhDsa`], use
    /// [`Self::verify_with_stored_bundle_any`].
    #[must_use]
    pub fn verify_with_stored_bundle(
        &self,
        chain: &ChainDomain,
        expected_generation: u32,
        current_pubkey: &PublicKey,
        registered_escape_root: Option<&Hash32>,
        stored_bundle: Option<&HybridKeyBundle>,
    ) -> bool {
        self.verify_with_stored_bundle_any(
            chain,
            expected_generation,
            current_pubkey,
            registered_escape_root,
            stored_bundle.map(StoredKeyBundle::Hybrid65),
        )
    }

    /// Like [`Self::verify`], additionally accepting any stored outgoing hybrid key bundle
    /// ([`StoredKeyBundle::Hybrid65`] for `HybridSchnorr25519MlDsa65` or
    /// [`StoredKeyBundle::Hybrid87`] for `HybridMlDsa87`), while verifying `SlhDsa` and
    /// bundle-embedded outgoing signatures when `stored_bundle` is `None`.
    ///
    /// Accepts any PQ-safe target scheme (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`,
    /// `HybridMultisig`, `SlhDsa`), and under [`RotationAuth::PostLatticeEscape`] explicitly
    /// accepts post-lattice hash-based targets ([`crate::SignatureScheme::is_post_lattice_safe`])
    /// so accounts can rotate off lattices.
    #[must_use]
    pub fn verify_with_stored_bundle_any(
        &self,
        chain: &ChainDomain,
        expected_generation: u32,
        current_pubkey: &PublicKey,
        registered_escape_root: Option<&Hash32>,
        stored_bundle: Option<StoredKeyBundle<'_>>,
    ) -> bool {
        let target_allowed = match &self.auth {
            RotationAuth::OutgoingSpendKey(_) => self.new_pubkey.scheme().is_pq_safe(),
            RotationAuth::PostLatticeEscape { .. } => {
                self.new_pubkey.scheme().is_pq_safe()
                    || self.new_pubkey.scheme().is_post_lattice_safe()
            }
        };
        if self.generation == 0
            || self.generation != expected_generation
            || &self.previous_pubkey != current_pubkey
            || self.new_pubkey == self.previous_pubkey
            || !target_allowed
        {
            return false;
        }
        let digest = Self::signing_digest(
            chain,
            &self.account,
            self.generation,
            &self.previous_pubkey,
            &self.new_pubkey,
            self.effective_epoch,
        );
        if !self
            .new_pubkey
            .verify(digest.as_bytes(), &self.new_key_pop_sig)
        {
            return false;
        }
        match &self.auth {
            RotationAuth::OutgoingSpendKey(sig) => {
                current_pubkey.verify_account_spend_any(digest.as_bytes(), sig, stored_bundle, None)
            }
            RotationAuth::PostLatticeEscape {
                escape_pubkey,
                escape_sig,
            } => {
                registered_escape_root
                    .is_some_and(|r| ct_eq_slice(r.as_bytes(), escape_pubkey.root.as_bytes()))
                    && escape_pubkey.verify(digest.as_bytes(), escape_sig)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fors::{FORS_SIGNATURE_BYTES, ForsFewTimeKeypair, MAX_FORS_ESCAPE_SIGNATURES};
    use crate::{Keypair, SignatureScheme};

    #[test]
    fn fors_pure_hash_stateless_signature_and_post_lattice_key_rotation_verify() {
        let mut escape_kp = ForsFewTimeKeypair::from_seed([0x42; 32]);
        let pk = escape_kp.public_key();
        let sig = escape_kp.sign(b"century-escape-payload").unwrap();
        let encoded = sig.to_bytes();
        assert_eq!(encoded.len(), FORS_SIGNATURE_BYTES);
        let decoded = ForsFewTimeSignature::from_bytes(&encoded).unwrap();
        assert!(pk.verify(b"century-escape-payload", &decoded));
        assert!(!pk.verify(b"tampered-payload", &decoded));

        // Decoupled key rotation preserves `account` Address across key/algorithm generations:
        let mut old_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let mut new_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
        let permanent_addr = old_kp.address();

        let digest1 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &permanent_addr,
            1,
            &old_kp.public_key(),
            &new_kp.public_key(),
            EpochId(100),
        );
        let cert_routine = KeyRotationCert {
            account: permanent_addr,
            generation: 1,
            previous_pubkey: old_kp.public_key(),
            new_pubkey: new_kp.public_key(),
            effective_epoch: EpochId(100),
            auth: RotationAuth::OutgoingSpendKey(
                old_kp
                    .sign_publishing_key_bundle(digest1.as_bytes())
                    .unwrap(),
            ),
            new_key_pop_sig: new_kp
                .sign_publishing_key_bundle(digest1.as_bytes())
                .unwrap(),
        };
        assert!(cert_routine.verify(&crate::TEST_CHAIN, 1, &old_kp.public_key(), None));

        // Post-lattice escape rotation (`generation = 2`) using `ForsFewTime` root alone:
        let mut third_kp =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x33; 32]);
        let digest2 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &permanent_addr,
            2,
            &new_kp.public_key(),
            &third_kp.public_key(),
            EpochId(500_000),
        );
        let cert_escape = KeyRotationCert {
            account: permanent_addr,
            generation: 2,
            previous_pubkey: new_kp.public_key(),
            new_pubkey: third_kp.public_key(),
            effective_epoch: EpochId(500_000),
            auth: RotationAuth::PostLatticeEscape {
                escape_pubkey: pk,
                escape_sig: escape_kp.sign(digest2.as_bytes()).unwrap(),
            },
            new_key_pop_sig: third_kp
                .sign_publishing_key_bundle(digest2.as_bytes())
                .unwrap(),
        };
        assert!(cert_escape.verify(&crate::TEST_CHAIN, 2, &new_kp.public_key(), Some(&pk.root)));
        // Wrong escape root must fail:
        assert!(!cert_escape.verify(
            &crate::TEST_CHAIN,
            2,
            &new_kp.public_key(),
            Some(&Hash32::from_bytes([9; 32]))
        ));

        // Routine rotation using a stored outgoing bundle (no embedded bundle in `OutgoingSpendKey`)
        // targeting `HybridMlDsa87`:
        let mut cat5_kp = Keypair::from_seed(SignatureScheme::HybridMlDsa87, [0x44; 32]);
        let digest3 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &permanent_addr,
            3,
            &third_kp.public_key(),
            &cat5_kp.public_key(),
            EpochId(500_001),
        );
        let cert_stored = KeyRotationCert {
            account: permanent_addr,
            generation: 3,
            previous_pubkey: third_kp.public_key(),
            new_pubkey: cat5_kp.public_key(),
            effective_epoch: EpochId(500_001),
            auth: RotationAuth::OutgoingSpendKey(third_kp.sign(digest3.as_bytes())),
            new_key_pop_sig: cat5_kp
                .sign_publishing_key_bundle(digest3.as_bytes())
                .unwrap(),
        };
        assert!(!cert_stored.verify(&crate::TEST_CHAIN, 3, &third_kp.public_key(), None));
        assert!(cert_stored.verify_with_stored_bundle(
            &crate::TEST_CHAIN,
            3,
            &third_kp.public_key(),
            None,
            third_kp.hybrid_key_bundle(),
        ));

        // Real post-lattice escape rotation (`generation = 4`) off lattices to SLH-DSA-SHAKE-128f:
        let mut slh_kp = Keypair::from_slh_dsa_seed(crate::SlhDsaParams::SHAKE_128F, [0x55; 48]);
        assert_eq!(slh_kp.public_key().scheme(), SignatureScheme::SlhDsa);
        let digest4 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &permanent_addr,
            4,
            &cat5_kp.public_key(),
            &slh_kp.public_key(),
            EpochId(900_000),
        );
        let pop4 = slh_kp.sign(digest4.as_bytes());
        assert_eq!(Signature::from_bytes(&pop4.to_bytes()), Some(pop4.clone()));
        let cert_slh = KeyRotationCert {
            account: permanent_addr,
            generation: 4,
            previous_pubkey: cat5_kp.public_key(),
            new_pubkey: slh_kp.public_key(),
            effective_epoch: EpochId(900_000),
            auth: RotationAuth::PostLatticeEscape {
                escape_pubkey: pk,
                escape_sig: escape_kp.sign(digest4.as_bytes()).unwrap(),
            },
            new_key_pop_sig: pop4,
        };
        assert!(cert_slh.verify(&crate::TEST_CHAIN, 4, &cat5_kp.public_key(), Some(&pk.root)));
        assert!(slh_kp.try_clone().is_some());
    }

    #[test]
    fn key_rotation_cert_verifies_hybrid87_stored_bundle_and_slh_dsa_outgoing() {
        let mut cat5_old = Keypair::from_seed(SignatureScheme::HybridMlDsa87, [0x91; 32]);
        let mut cat5_new = Keypair::from_seed(SignatureScheme::HybridMlDsa87, [0x92; 32]);
        let mut slh_kp = Keypair::from_slh_dsa_seed(crate::SlhDsaParams::SHAKE_128F, [0x93; 48]);
        let mut slh_next = Keypair::from_slh_dsa_seed(crate::SlhDsaParams::SHAKE_128F, [0x94; 48]);
        let account = cat5_old.address();

        // 1. Routine rotation FROM HybridMlDsa87 (omitting bundle) TO HybridMlDsa87 using
        //    StoredKeyBundle::Hybrid87:
        let digest1 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &account,
            1,
            &cat5_old.public_key(),
            &cat5_new.public_key(),
            EpochId(200),
        );
        let cert_h87_to_h87 = KeyRotationCert {
            account,
            generation: 1,
            previous_pubkey: cat5_old.public_key(),
            new_pubkey: cat5_new.public_key(),
            effective_epoch: EpochId(200),
            auth: RotationAuth::OutgoingSpendKey(cat5_old.sign(digest1.as_bytes())),
            new_key_pop_sig: cat5_new
                .sign_publishing_key_bundle(digest1.as_bytes())
                .unwrap(),
        };
        // Without stored Hybrid87 bundle it must fail:
        assert!(!cert_h87_to_h87.verify(&crate::TEST_CHAIN, 1, &cat5_old.public_key(), None));
        // Wrong Hybrid87 bundle must fail:
        assert!(
            !cert_h87_to_h87.verify_with_stored_bundle_any(
                &crate::TEST_CHAIN,
                1,
                &cat5_old.public_key(),
                None,
                cat5_new
                    .hybrid_key_bundle87()
                    .map(StoredKeyBundle::Hybrid87),
            )
        );
        // Matching stored Hybrid87 bundle must verify cleanly:
        assert!(
            cert_h87_to_h87.verify_with_stored_bundle_any(
                &crate::TEST_CHAIN,
                1,
                &cat5_old.public_key(),
                None,
                cat5_old
                    .hybrid_key_bundle87()
                    .map(StoredKeyBundle::Hybrid87),
            )
        );

        // 2. Routine rotation FROM HybridMlDsa87 (omitting bundle) TO SlhDsa:
        let digest2 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &account,
            2,
            &cat5_new.public_key(),
            &slh_kp.public_key(),
            EpochId(201),
        );
        let cert_h87_to_slh = KeyRotationCert {
            account,
            generation: 2,
            previous_pubkey: cat5_new.public_key(),
            new_pubkey: slh_kp.public_key(),
            effective_epoch: EpochId(201),
            auth: RotationAuth::OutgoingSpendKey(cat5_new.sign(digest2.as_bytes())),
            new_key_pop_sig: slh_kp.sign(digest2.as_bytes()),
        };
        assert!(
            cert_h87_to_slh.verify_with_stored_bundle_any(
                &crate::TEST_CHAIN,
                2,
                &cat5_new.public_key(),
                None,
                cat5_new
                    .hybrid_key_bundle87()
                    .map(StoredKeyBundle::Hybrid87),
            )
        );

        // 3. Routine rotation FROM SlhDsa TO SlhDsa (no stored bundle needed):
        let digest3 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &account,
            3,
            &slh_kp.public_key(),
            &slh_next.public_key(),
            EpochId(202),
        );
        let cert_slh_to_slh = KeyRotationCert {
            account,
            generation: 3,
            previous_pubkey: slh_kp.public_key(),
            new_pubkey: slh_next.public_key(),
            effective_epoch: EpochId(202),
            auth: RotationAuth::OutgoingSpendKey(slh_kp.sign(digest3.as_bytes())),
            new_key_pop_sig: slh_next.sign(digest3.as_bytes()),
        };
        assert!(cert_slh_to_slh.verify_with_stored_bundle_any(
            &crate::TEST_CHAIN,
            3,
            &slh_kp.public_key(),
            None,
            None,
        ));
    }

    #[test]
    fn key_rotation_cert_rejects_downgrade_to_classical_schemes() {
        assert_eq!(MAX_FORS_ESCAPE_SIGNATURES, 8);
        let mut escape_kp = ForsFewTimeKeypair::from_seed([0x77; 32]);
        let escape_pk = escape_kp.public_key();
        let mut old_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x81; 32]);
        let account = old_kp.address();

        for classical_scheme in [
            SignatureScheme::Ed25519,
            SignatureScheme::AccountSchnorr25519,
        ] {
            let mut classical_kp = Keypair::from_seed(classical_scheme, [0x82; 32]);
            let digest = KeyRotationCert::signing_digest(
                &crate::TEST_CHAIN,
                &account,
                1,
                &old_kp.public_key(),
                &classical_kp.public_key(),
                EpochId(10),
            );
            let routine_downgrade = KeyRotationCert {
                account,
                generation: 1,
                previous_pubkey: old_kp.public_key(),
                new_pubkey: classical_kp.public_key(),
                effective_epoch: EpochId(10),
                auth: RotationAuth::OutgoingSpendKey(
                    old_kp
                        .sign_publishing_key_bundle(digest.as_bytes())
                        .unwrap(),
                ),
                new_key_pop_sig: classical_kp.sign(digest.as_bytes()),
            };
            assert!(
                !routine_downgrade.verify(&crate::TEST_CHAIN, 1, &old_kp.public_key(), None),
                "routine rotation to {classical_scheme:?} must be rejected"
            );

            let escape_downgrade = KeyRotationCert {
                auth: RotationAuth::PostLatticeEscape {
                    escape_pubkey: escape_pk,
                    escape_sig: escape_kp.sign(digest.as_bytes()).unwrap(),
                },
                ..routine_downgrade
            };
            assert!(
                !escape_downgrade.verify(
                    &crate::TEST_CHAIN,
                    1,
                    &old_kp.public_key(),
                    Some(&escape_pk.root),
                ),
                "escape rotation to {classical_scheme:?} must be rejected"
            );
        }
    }

    #[test]
    fn id09_hybrid87_bundle_fallback_parity_and_account_spend_any_cross_suite_rejection() {
        let mut h65 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xa1; 32]);
        let mut h87 = Keypair::from_seed(SignatureScheme::HybridMlDsa87, [0xa2; 32]);
        let mut slh = Keypair::from_slh_dsa_seed(crate::SlhDsaParams::SHAKE_128F, [0xa3; 48]);
        let msg = b"id09-suite-agile-spend";

        let sig65 = h65.sign(msg);
        let sig87 = h87.sign(msg);
        let sig87_pub = h87.sign_publishing_key_bundle(msg).unwrap();
        let sig_slh = slh.sign(msg);
        assert!(sig87.hybrid_key_bundle87().is_none());
        assert_eq!(sig87_pub.hybrid_key_bundle87(), h87.hybrid_key_bundle87());

        let b65 = h65.hybrid_key_bundle().unwrap();
        let b87 = h87.hybrid_key_bundle87().unwrap();

        // `verify_with_key_bundle87` matches `verify_with_key_bundle` fallback parity for non-Hybrid87.
        assert!(
            slh.public_key()
                .verify_with_key_bundle87(msg, &sig_slh, b87, None)
        );
        assert!(slh.public_key().verify_with_key_bundle(msg, &sig_slh, b65));

        // `verify_account_spend_any` accepts matching bundles & rejects cross-suite bundle mismatches.
        assert!(h65.public_key().verify_account_spend_any(
            msg,
            &sig65,
            Some(StoredKeyBundle::Hybrid65(b65)),
            None
        ));
        assert!(h87.public_key().verify_account_spend_any(
            msg,
            &sig87,
            Some(StoredKeyBundle::Hybrid87(b87)),
            None
        ));
        assert!(
            slh.public_key()
                .verify_account_spend_any(msg, &sig_slh, None, None)
        );
        assert!(!h65.public_key().verify_account_spend_any(
            msg,
            &sig65,
            Some(StoredKeyBundle::Hybrid87(b87)),
            None
        ));
        assert!(!h87.public_key().verify_account_spend_any(
            msg,
            &sig87_pub,
            Some(StoredKeyBundle::Hybrid65(b65)),
            None
        ));
    }

    #[test]
    fn da_p1_tg4_key_rotation_slh_dsa_256s_routine_escape_and_tamper_rejection() {
        let mut escape_kp = ForsFewTimeKeypair::from_seed([0xd1; 32]);
        let escape_pk = escape_kp.public_key();

        let mut h65 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xd2; 32]);
        let mut slh256_a = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xd3; 32]);
        let mut slh256_b = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xd4; 32]);
        let mut slh256_c = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xd5; 32]);
        let mut slh256_d = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xd6; 32]);
        assert_eq!(slh256_a.public_key().scheme(), SignatureScheme::SlhDsa256s);
        let account = h65.address();

        // 1. Routine rotation: Hybrid65 (stored bundle) -> SlhDsa256s:
        let d1 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &account,
            1,
            &h65.public_key(),
            &slh256_a.public_key(),
            EpochId(1_000),
        );
        let cert_h65_to_256s = KeyRotationCert {
            account,
            generation: 1,
            previous_pubkey: h65.public_key(),
            new_pubkey: slh256_a.public_key(),
            effective_epoch: EpochId(1_000),
            auth: RotationAuth::OutgoingSpendKey(h65.sign(d1.as_bytes())),
            new_key_pop_sig: slh256_a.sign(d1.as_bytes()),
        };
        let b65 = h65.hybrid_key_bundle().unwrap();
        assert!(!cert_h65_to_256s.verify(&crate::TEST_CHAIN, 1, &h65.public_key(), None));
        assert!(cert_h65_to_256s.verify_with_stored_bundle_any(
            &crate::TEST_CHAIN,
            1,
            &h65.public_key(),
            None,
            Some(StoredKeyBundle::Hybrid65(b65)),
        ));

        // 2. FORS post-lattice escape rotation: Hybrid65 -> SlhDsa256s:
        let d1_esc = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &account,
            1,
            &h65.public_key(),
            &slh256_b.public_key(),
            EpochId(1_001),
        );
        let cert_h65_escape_256s = KeyRotationCert {
            account,
            generation: 1,
            previous_pubkey: h65.public_key(),
            new_pubkey: slh256_b.public_key(),
            effective_epoch: EpochId(1_001),
            auth: RotationAuth::PostLatticeEscape {
                escape_pubkey: escape_pk,
                escape_sig: escape_kp.sign(d1_esc.as_bytes()).unwrap(),
            },
            new_key_pop_sig: slh256_b.sign(d1_esc.as_bytes()),
        };
        assert!(cert_h65_escape_256s.verify(
            &crate::TEST_CHAIN,
            1,
            &h65.public_key(),
            Some(&escape_pk.root),
        ));

        // 3. Routine rotation: SlhDsa256s -> SlhDsa256s (no stored bundle needed):
        let d2 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &account,
            2,
            &slh256_a.public_key(),
            &slh256_c.public_key(),
            EpochId(2_000),
        );
        let cert_256s_to_256s = KeyRotationCert {
            account,
            generation: 2,
            previous_pubkey: slh256_a.public_key(),
            new_pubkey: slh256_c.public_key(),
            effective_epoch: EpochId(2_000),
            auth: RotationAuth::OutgoingSpendKey(slh256_a.sign(d2.as_bytes())),
            new_key_pop_sig: slh256_c.sign(d2.as_bytes()),
        };
        assert!(cert_256s_to_256s.verify_with_stored_bundle_any(
            &crate::TEST_CHAIN,
            2,
            &slh256_a.public_key(),
            None,
            None,
        ));

        // 4. FORS post-lattice escape rotation: SlhDsa256s -> SlhDsa256s:
        let d3 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &account,
            3,
            &slh256_c.public_key(),
            &slh256_d.public_key(),
            EpochId(3_000),
        );
        let cert_256s_escape_256s = KeyRotationCert {
            account,
            generation: 3,
            previous_pubkey: slh256_c.public_key(),
            new_pubkey: slh256_d.public_key(),
            effective_epoch: EpochId(3_000),
            auth: RotationAuth::PostLatticeEscape {
                escape_pubkey: escape_pk,
                escape_sig: escape_kp.sign(d3.as_bytes()).unwrap(),
            },
            new_key_pop_sig: slh256_d.sign(d3.as_bytes()),
        };
        assert!(cert_256s_escape_256s.verify(
            &crate::TEST_CHAIN,
            3,
            &slh256_c.public_key(),
            Some(&escape_pk.root),
        ));

        // 5. `verify_account_spend_any` directly on `SlhDsa256s` + tamper rejection:
        let spend_msg = b"slh-dsa-256s-account-spend";
        let sig_256s = slh256_c.sign(spend_msg);
        assert!(
            slh256_c
                .public_key()
                .verify_account_spend_any(spend_msg, &sig_256s, None, None)
        );
        assert!(!slh256_c.public_key().verify_account_spend_any(
            b"tampered-spend",
            &sig_256s,
            None,
            None
        ));
        assert!(
            !slh256_d
                .public_key()
                .verify_account_spend_any(spend_msg, &sig_256s, None, None)
        );

        // 6. Comprehensive tamper rejection across routine & escape certs:
        // Wrong expected generation / generation == 0:
        assert!(!cert_256s_to_256s.verify(&crate::TEST_CHAIN, 3, &slh256_a.public_key(), None));
        let mut gen0 = cert_256s_to_256s.clone();
        gen0.generation = 0;
        assert!(!gen0.verify(&crate::TEST_CHAIN, 0, &slh256_a.public_key(), None));

        // Mutated effective_epoch, account, chain domain, or self-rotation (new == previous):
        let mut bad_epoch = cert_256s_to_256s.clone();
        bad_epoch.effective_epoch = EpochId(2_001);
        assert!(!bad_epoch.verify(&crate::TEST_CHAIN, 2, &slh256_a.public_key(), None));

        let mut bad_account = cert_256s_to_256s.clone();
        bad_account.account = slh256_d.address();
        assert!(!bad_account.verify(&crate::TEST_CHAIN, 2, &slh256_a.public_key(), None));

        let other_chain = ChainDomain::new("xcr-other-net", Hash32([0xee; 32]));
        assert!(!cert_256s_to_256s.verify(&other_chain, 2, &slh256_a.public_key(), None));

        let mut self_rot = cert_256s_to_256s.clone();
        self_rot.new_pubkey = self_rot.previous_pubkey;
        assert!(!self_rot.verify(&crate::TEST_CHAIN, 2, &slh256_a.public_key(), None));

        // Mutated PoP signature (flip 1 bit in SLH-DSA-256s signature bytes):
        let mut bad_pop = cert_256s_to_256s.clone();
        let mut pop_bytes = bad_pop.new_key_pop_sig.to_bytes();
        let last = pop_bytes.len() - 1;
        pop_bytes[last] ^= 0x01;
        bad_pop.new_key_pop_sig = Signature::from_bytes(&pop_bytes).unwrap();
        assert!(!bad_pop.verify(&crate::TEST_CHAIN, 2, &slh256_a.public_key(), None));

        // Mutated OutgoingSpendKey signature:
        let mut bad_auth = cert_256s_to_256s.clone();
        if let RotationAuth::OutgoingSpendKey(ref mut sig) = bad_auth.auth {
            let mut sb = sig.to_bytes();
            let idx = sb.len() - 1;
            sb[idx] ^= 0x01;
            *sig = Signature::from_bytes(&sb).unwrap();
        }
        assert!(!bad_auth.verify(&crate::TEST_CHAIN, 2, &slh256_a.public_key(), None));

        // Mutated escape root or missing escape root on PostLatticeEscape:
        assert!(!cert_256s_escape_256s.verify(&crate::TEST_CHAIN, 3, &slh256_c.public_key(), None));
        let mut bad_root = escape_pk.root;
        bad_root.0[0] ^= 0x01;
        assert!(!cert_256s_escape_256s.verify(
            &crate::TEST_CHAIN,
            3,
            &slh256_c.public_key(),
            Some(&bad_root),
        ));
        let mut bad_esc_sig = cert_256s_escape_256s;
        if let RotationAuth::PostLatticeEscape {
            ref mut escape_sig, ..
        } = bad_esc_sig.auth
        {
            let mut eb = escape_sig.to_bytes();
            eb[0] ^= 0x01;
            *escape_sig = ForsFewTimeSignature::from_bytes(&eb).unwrap();
        }
        assert!(!bad_esc_sig.verify(
            &crate::TEST_CHAIN,
            3,
            &slh256_c.public_key(),
            Some(&escape_pk.root),
        ));
    }
}
