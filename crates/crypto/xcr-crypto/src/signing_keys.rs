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

//! Polymorphic account signing keys (`SignatureScheme`, `PublicKey`, `Signature`, `Keypair`)
//! dispatching across Schnorr25519, stateful WOTS+/Merkle, Hybrid Schnorr+ML-DSA-65, and Multisig.

use alloc::boxed::Box;
use alloc::vec::Vec;
use xcr_primitives::{Address, Hash32};

use crate::domain_hash::domain_hash;
use crate::edwards25519::{EdwardsPoint, Scalar};
use crate::hash_sig_reserve::{
    SLH_DSA_256S_ACCOUNT_CONTEXT, SLH_DSA_256S_SIG_WITH_PK_BYTES, SLH_DSA_ACCOUNT_CONTEXT,
    verify_hash_signature, verify_hash_signature_256s,
};
use crate::hd_derivation::{KeyPurpose, MasterSeed};
use crate::hybrid::{
    HYBRID_SIGNATURE_BYTES, HYBRID_SIGNATURE_WITH_KEY_BYTES, HYBRID87_ML_DSA_SIG_BYTES,
    HYBRID87_SIGNATURE_BYTES, HYBRID87_SIGNATURE_WITH_KEY_BYTES, HybridKeyBundle,
    HybridKeyBundle87,
};
use crate::multisig::MultisigPolicy;
use crate::os_random::{os_random_16, os_random_32, os_random_fill};
use crate::prepared_cache::PreparedKeyCache;
use crate::schnorr25519::{schnorr_sign_hedged, schnorr_verify};
use crate::slh_dsa::{
    SLH_DSA_256S_SEED_BYTES, SLH_DSA_SEED_BYTES, SLH_DSA_SHAKE_128F_SIG_BYTES,
    SLH_DSA_SHAKE_128S_SIG_BYTES, SLH_DSA_SHAKE_256S_SIG_BYTES, SlhDsa256sPublicKey,
    SlhDsa256sSecretKey, SlhDsaParams, SlhDsaPublicKey, SlhDsaSecretKey,
};
use crate::wots_merkle::{
    MERKLE_HEIGHT, OneTimeLeafStore, OneTimeSignError, WOTS_CHAINS, WOTS_MAX_SIGNATURES,
    WOTS_SIGNATURE_BYTES, build_wots_merkle_tree, sign_wots_merkle, verify_wots_merkle,
};
use crate::zeroize::zeroize_bytes;
use crate::{hybrid, multisig};

/// Suite-agile single-signer signature ceiling (`36,864` bytes), accommodating `SLH-DSA-SHAKE-256s`
/// (`29,857 B` = `tag (1) || pk (64) || sig (29,792)`), `HybridMlDsa87` (`7,317 B`),
/// `SLH-DSA-SHAKE-128f` (`17,089 B`), `SLH-DSA-SHAKE-128s` (`7,857 B`), and `HybridMlDsa65`
/// (`5,359 B`) across consensus, validator, relay, archival, and release verification (`[E-04]`).
pub const MAX_AGILE_SIG_BYTES: usize = xcr_primitives::MAX_AGILE_SIG_BYTES;

/// Exact canonical wire byte length of a self-contained `SLH-DSA-SHAKE-256s` (`0x07`) signature
/// (`tag (1) || pk (64) || sig (29,792) = 29,857` bytes).
pub const SLH_DSA_256S_WIRE_SIG_BYTES: usize = 1 + SLH_DSA_256S_SIG_WITH_PK_BYTES;

const _: () = {
    assert!(MAX_AGILE_SIG_BYTES >= SLH_DSA_256S_WIRE_SIG_BYTES);
    assert!(MAX_AGILE_SIG_BYTES >= HYBRID87_SIGNATURE_WITH_KEY_BYTES);
    assert!(MAX_AGILE_SIG_BYTES >= HYBRID_SIGNATURE_WITH_KEY_BYTES);
    assert!(MAX_AGILE_SIG_BYTES >= max_signature_bytes_for_scheme(SignatureScheme::SlhDsa));
    assert!(SLH_DSA_256S_WIRE_SIG_BYTES == 29_857);
    assert!(core::mem::size_of::<SigSuiteId>() == 1);
    assert!(core::mem::size_of::<SignatureScheme>() == 1);
};

/// Leapfrog `Q-01` signature suite identifiers for cryptographic agility across hybrid,
/// hash-based, and session-scoped signature families.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SigSuiteId {
    HybridMlDsa65 = 0x01,
    HybridMlDsa87 = 0x02,
    SlhDsaShake128s = 0x03,
    RpoXmss = 0x04,
    ReservedFnDsa = 0x05,
    P256WebAuthnSession = 0x06,
    SlhDsaShake256s = 0x07,
}

impl SigSuiteId {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::HybridMlDsa65),
            0x02 => Some(Self::HybridMlDsa87),
            0x03 => Some(Self::SlhDsaShake128s),
            0x04 => Some(Self::RpoXmss),
            0x05 => Some(Self::ReservedFnDsa),
            0x06 => Some(Self::P256WebAuthnSession),
            0x07 => Some(Self::SlhDsaShake256s),
            _ => None,
        }
    }

    /// `true` for root-account post-quantum-safe suites (`0x01..=0x04 | 0x07`).
    #[inline]
    pub const fn is_root_pq_safe(self) -> bool {
        matches!(
            self,
            Self::HybridMlDsa65
                | Self::HybridMlDsa87
                | Self::SlhDsaShake128s
                | Self::RpoXmss
                | Self::SlhDsaShake256s
        )
    }

    /// `true` for pure hash-based suites (`0x03 | 0x04 | 0x07`) that survive a lattice break.
    #[inline]
    pub const fn is_hash_based(self) -> bool {
        matches!(
            self,
            Self::SlhDsaShake128s | Self::RpoXmss | Self::SlhDsaShake256s
        )
    }

    /// `true` for hardware-enclave session-only suites (`0x06`) that must never own a root account.
    #[inline]
    pub const fn is_session_only(self) -> bool {
        matches!(self, Self::P256WebAuthnSession)
    }

    /// Maps an account-capable suite identifier to its corresponding [`SignatureScheme`].
    #[inline]
    pub const fn to_signature_scheme(self) -> Option<SignatureScheme> {
        match self {
            Self::HybridMlDsa65 => Some(SignatureScheme::HybridSchnorr25519MlDsa65),
            Self::HybridMlDsa87 => Some(SignatureScheme::HybridMlDsa87),
            Self::SlhDsaShake128s => Some(SignatureScheme::SlhDsa),
            Self::SlhDsaShake256s => Some(SignatureScheme::SlhDsa256s),
            Self::RpoXmss | Self::ReservedFnDsa | Self::P256WebAuthnSession => None,
        }
    }
}

/// Multi-scheme account abstraction tags built into Credits from Genesis.
///
/// The numeric wire IDs are stable; only the Rust names were corrected (see
/// `docs/QUANTUM_READINESS.md` §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SignatureScheme {
    /// `Spending Account` key: Schnorr over edwards25519 (Curve25519) with SHA-256 challenges.
    ///
    /// Formerly named `PasskeyP256`. It never used NIST P-256, so it cannot be held in a
    /// FaceID / TouchID secure enclave (those only support P-256). Not quantum-safe.
    AccountSchnorr25519 = 1,
    /// Node & validator identity: Schnorr over edwards25519 with SHA-256 challenges.
    ///
    /// This is *not* RFC 8032 EdDSA and is not interoperable with standard Ed25519 libraries.
    /// Not quantum-safe.
    Ed25519 = 2,
    /// Stateful hash-based signatures: WOTS+ (`w = 16`) one-time keys under a height-10 Merkle
    /// tree, giving [`WOTS_MAX_SIGNATURES`] signatures per key. Quantum-resistant **only while
    /// no one-time key is ever reused**, which is why signing goes through
    /// [`Keypair::sign_one_time`] and a durable [`OneTimeLeafStore`].
    ///
    /// Formerly named `HybridPqMlDsa65`. It never contained ML-DSA.
    WotsPlusMerkle = 3,
    /// Quantum-safe account key (`docs/QUANTUM_READINESS.md` D2 and D4): Schnorr over edwards25519
    /// **and** ML-DSA-65 (FIPS 204). A signature is valid only if **both** halves verify, so
    /// breaking it needs both a classical break of the curve and a break of ML-DSA (or a bug in
    /// our ML-DSA code is backstopped by today's classical security).
    ///
    /// The on-chain [`PublicKey`] holds only the 32-byte commitment
    /// [`HybridKeyBundle::commitment`]; the 1,984-byte [`HybridKeyBundle`] is published once
    /// (embedded in a signature, typically on first spend) and kept in chain state.
    HybridSchnorr25519MlDsa65 = 4,
    /// k-of-n multisig account (`docs/QUANTUM_READINESS.md` item 10, replacing FROST): the key's
    /// `merkle_root` commits to a [`MultisigPolicy`] of hybrid member keys, and a spend carries
    /// exactly `k` separate member hybrid signatures ([`Signature::Multisig`]). There is no
    /// single secret key for this scheme.
    HybridMultisig = 5,
    /// Stateless hash-based post-lattice signature (`SLH-DSA-SHAKE-128s`, FIPS 205, `Q-01` `0x03`).
    SlhDsa = 6,
    /// Higher-security hybrid account key (`Q-01` `0x02`): Schnorr25519 **and** ML-DSA-87
    /// (FIPS 204 Category 5).
    HybridMlDsa87 = 7,
    /// Stateless hash-based NIST Level-5 post-lattice signature (`SLH-DSA-SHAKE-256s`, FIPS 205,
    /// `SigSuiteId = 0x07`). On-chain [`PublicKey::merkle_root`] holds the 32-byte commitment
    /// [`SlhDsa256sPublicKey::commitment`].
    SlhDsa256s = 8,
}

impl SignatureScheme {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::AccountSchnorr25519),
            2 => Some(Self::Ed25519),
            3 => Some(Self::WotsPlusMerkle),
            4 => Some(Self::HybridSchnorr25519MlDsa65),
            5 => Some(Self::HybridMultisig),
            6 => Some(Self::SlhDsa),
            7 => Some(Self::HybridMlDsa87),
            8 => Some(Self::SlhDsa256s),
            _ => None,
        }
    }

    /// Returns the Leapfrog `Q-01` [`SigSuiteId`] corresponding to this account scheme, if any.
    #[inline]
    pub const fn sig_suite_id(self) -> Option<SigSuiteId> {
        match self {
            Self::HybridSchnorr25519MlDsa65 => Some(SigSuiteId::HybridMlDsa65),
            Self::HybridMlDsa87 => Some(SigSuiteId::HybridMlDsa87),
            Self::SlhDsa => Some(SigSuiteId::SlhDsaShake128s),
            Self::SlhDsa256s => Some(SigSuiteId::SlhDsaShake256s),
            Self::AccountSchnorr25519
            | Self::Ed25519
            | Self::WotsPlusMerkle
            | Self::HybridMultisig => None,
        }
    }

    /// `true` for the stateless post-quantum account schemes mainnet accepts (D1 / `Q-01`):
    /// hybrid ML-DSA-65/87, hybrid multisig, or stateless hash-based SLH-DSA (128s/128f/256s).
    pub const fn is_quantum_safe_account(self) -> bool {
        matches!(
            self,
            Self::HybridSchnorr25519MlDsa65
                | Self::HybridMultisig
                | Self::SlhDsa
                | Self::HybridMlDsa87
                | Self::SlhDsa256s
        )
    }

    /// `true` iff this scheme is post-quantum safe for stateless account ownership, rejecting
    /// classical-only schemes and stateful `WotsPlusMerkle`.
    #[inline]
    pub const fn is_pq_safe(self) -> bool {
        self.is_quantum_safe_account()
    }

    /// `true` iff this scheme is stateless and pure hash-based (survives a hypothetical lattice
    /// break), suitable as a `PostLatticeEscape` rotation target.
    #[inline]
    pub const fn is_post_lattice_safe(self) -> bool {
        matches!(self, Self::SlhDsa | Self::SlhDsa256s)
    }
}

/// Verifiable asymmetric public key bound to an unfreezable Layer-1 `Address`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub scheme: SignatureScheme,
    pub merkle_root: Hash32,
}

impl PublicKey {
    /// Builds a [`SignatureScheme::SlhDsa`] public key from a 32-byte FIPS 205 [`SlhDsaPublicKey`].
    #[inline]
    #[must_use]
    pub const fn from_slh_dsa(pk: SlhDsaPublicKey) -> Self {
        Self {
            scheme: SignatureScheme::SlhDsa,
            merkle_root: Hash32(pk.to_bytes()),
        }
    }

    /// Builds a [`SignatureScheme::SlhDsa256s`] public key committing to a 64-byte FIPS 205
    /// [`SlhDsa256sPublicKey`] (`SigSuiteId = 0x07`).
    #[inline]
    #[must_use]
    pub fn from_slh_dsa_256s(pk: &SlhDsa256sPublicKey) -> Self {
        Self {
            scheme: SignatureScheme::SlhDsa256s,
            merkle_root: pk.commitment(),
        }
    }

    #[inline]
    pub const fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    pub fn to_address(&self) -> Address {
        let tag = [self.scheme as u8];
        let digest = domain_hash("XCR.ACCOUNT.ADDR.V1", &[&tag, self.merkle_root.as_bytes()]);
        Address(digest.0)
    }

    /// Verifies `signature` against `message` using ONLY public key material (zero secret state).
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        match signature {
            Signature::FastSchnorr { scheme, sig64 } => {
                if *scheme != self.scheme
                    || !matches!(
                        *scheme,
                        SignatureScheme::AccountSchnorr25519 | SignatureScheme::Ed25519
                    )
                {
                    return false;
                }
                schnorr_verify(self.merkle_root.as_bytes(), message, sig64)
            }
            Signature::Hybrid {
                sig64,
                ml_dsa_sig,
                key_bundle,
            } => {
                // Without an embedded bundle the full key material lives in chain state: use
                // `verify_with_key_bundle` instead.
                let Some(bundle) = key_bundle else {
                    return false;
                };
                self.scheme == SignatureScheme::HybridSchnorr25519MlDsa65
                    && hybrid::verify_hybrid(&self.merkle_root, bundle, message, sig64, ml_dsa_sig)
            }
            Signature::Hybrid87 {
                sig64,
                ml_dsa_sig,
                key_bundle,
            } => {
                let Some(bundle) = key_bundle else {
                    return false;
                };
                self.scheme == SignatureScheme::HybridMlDsa87
                    && hybrid::verify_hybrid87(
                        &self.merkle_root,
                        bundle,
                        message,
                        sig64,
                        ml_dsa_sig,
                        None,
                    )
            }
            Signature::PqWots {
                scheme,
                leaf_index,
                pub_seed,
                chains,
                auth_path,
            } => {
                if *scheme != self.scheme || *scheme != SignatureScheme::WotsPlusMerkle {
                    return false;
                }
                verify_wots_merkle(
                    &self.merkle_root,
                    *leaf_index,
                    pub_seed,
                    chains,
                    auth_path,
                    message,
                )
            }
            Signature::Multisig { policy, shares } => {
                multisig::verify_multisig(self, message, policy, shares)
            }
            Signature::SlhDsa(sig) => match self.scheme {
                SignatureScheme::SlhDsa => {
                    verify_hash_signature(self.merkle_root.as_bytes(), message, sig)
                }
                SignatureScheme::SlhDsa256s => {
                    verify_hash_signature_256s(&self.merkle_root, message, sig)
                }
                SignatureScheme::AccountSchnorr25519
                | SignatureScheme::Ed25519
                | SignatureScheme::WotsPlusMerkle
                | SignatureScheme::HybridSchnorr25519MlDsa65
                | SignatureScheme::HybridMultisig
                | SignatureScheme::HybridMlDsa87 => false,
            },
        }
    }

    /// Verifies a [`SignatureScheme::HybridSchnorr25519MlDsa65`] signature using a key bundle
    /// held in chain state (published earlier, D4). `bundle` must hash to this key's
    /// commitment. If the signature also embeds a bundle, it must be the same one.
    ///
    /// Non-hybrid keys and signatures fall back to [`PublicKey::verify`].
    #[must_use]
    pub fn verify_with_key_bundle(
        &self,
        message: &[u8],
        signature: &Signature,
        bundle: &HybridKeyBundle,
    ) -> bool {
        match signature {
            Signature::Hybrid {
                sig64,
                ml_dsa_sig,
                key_bundle,
            } => {
                if key_bundle
                    .as_deref()
                    .is_some_and(|embedded| embedded != bundle)
                {
                    return false;
                }
                self.scheme == SignatureScheme::HybridSchnorr25519MlDsa65
                    && hybrid::verify_hybrid(&self.merkle_root, bundle, message, sig64, ml_dsa_sig)
            }
            Signature::FastSchnorr { .. }
            | Signature::PqWots { .. }
            | Signature::Hybrid87 { .. }
            | Signature::Multisig { .. }
            | Signature::SlhDsa(_) => self.verify(message, signature),
        }
    }

    /// Like [`Self::verify_with_key_bundle`], using a bounded [`PreparedKeyCache`] to reuse
    /// pre-expanded ML-DSA-65 matrices without storing them inside `bundle`.
    #[must_use]
    pub fn verify_with_key_bundle_cached(
        &self,
        message: &[u8],
        signature: &Signature,
        bundle: &HybridKeyBundle,
        cache: &PreparedKeyCache,
    ) -> bool {
        if self.scheme != SignatureScheme::HybridSchnorr25519MlDsa65
            || !crate::ct_eq_slice(bundle.commitment().as_bytes(), self.merkle_root.as_bytes())
        {
            return false;
        }
        hybrid::verify_hybrid_with_cache(bundle, message, signature, cache)
    }

    /// Verifies a [`SignatureScheme::HybridMlDsa87`] signature against a stored `bundle`.
    ///
    /// Non-Hybrid87 keys and signatures fall back to [`PublicKey::verify`], matching
    /// [`PublicKey::verify_with_key_bundle`] parity (`ID-09`).
    #[must_use]
    pub fn verify_with_key_bundle87(
        &self,
        message: &[u8],
        signature: &Signature,
        bundle: &HybridKeyBundle87,
        cache: Option<&PreparedKeyCache>,
    ) -> bool {
        match signature {
            Signature::Hybrid87 {
                sig64,
                ml_dsa_sig,
                key_bundle,
            } => {
                if key_bundle
                    .as_deref()
                    .is_some_and(|embedded| embedded != bundle)
                {
                    return false;
                }
                self.scheme == SignatureScheme::HybridMlDsa87
                    && hybrid::verify_hybrid87(
                        &self.merkle_root,
                        bundle,
                        message,
                        sig64,
                        ml_dsa_sig,
                        cache,
                    )
            }
            Signature::FastSchnorr { .. }
            | Signature::PqWots { .. }
            | Signature::Hybrid { .. }
            | Signature::Multisig { .. }
            | Signature::SlhDsa(_) => self.verify(message, signature),
        }
    }

    /// Suite-agile account spend verification supporting `HybridSchnorr25519MlDsa65` (with
    /// stored [`HybridKeyBundle`]), `HybridMlDsa87` (with stored [`HybridKeyBundle87`]),
    /// `SlhDsa`, `SlhDsa256s`, `HybridMultisig`, `WotsPlusMerkle`, and `FastSchnorr` (`ID-09`).
    ///
    /// Rejects cross-suite stored-bundle mismatches (e.g. a `Hybrid65` bundle supplied for a
    /// `HybridMlDsa87` key or vice versa) instead of silently bypassing bundle verification.
    #[must_use]
    pub fn verify_account_spend_any(
        &self,
        message: &[u8],
        signature: &Signature,
        stored_bundle: Option<crate::key_rotation_cert::StoredKeyBundle<'_>>,
        cache: Option<&PreparedKeyCache>,
    ) -> bool {
        use crate::key_rotation_cert::StoredKeyBundle;
        match (self.scheme, stored_bundle) {
            (SignatureScheme::HybridSchnorr25519MlDsa65, Some(StoredKeyBundle::Hybrid65(b))) => {
                match cache {
                    Some(c) => self.verify_with_key_bundle_cached(message, signature, b, c),
                    None => self.verify_with_key_bundle(message, signature, b),
                }
            }
            (SignatureScheme::HybridMlDsa87, Some(StoredKeyBundle::Hybrid87(b))) => {
                self.verify_with_key_bundle87(message, signature, b, cache)
            }
            (SignatureScheme::HybridSchnorr25519MlDsa65, Some(StoredKeyBundle::Hybrid87(_)))
            | (SignatureScheme::HybridMlDsa87, Some(StoredKeyBundle::Hybrid65(_))) => false,
            (
                SignatureScheme::AccountSchnorr25519
                | SignatureScheme::Ed25519
                | SignatureScheme::WotsPlusMerkle
                | SignatureScheme::HybridSchnorr25519MlDsa65
                | SignatureScheme::HybridMultisig
                | SignatureScheme::SlhDsa
                | SignatureScheme::HybridMlDsa87
                | SignatureScheme::SlhDsa256s,
                None,
            )
            | (
                SignatureScheme::AccountSchnorr25519
                | SignatureScheme::Ed25519
                | SignatureScheme::WotsPlusMerkle
                | SignatureScheme::HybridMultisig
                | SignatureScheme::SlhDsa
                | SignatureScheme::SlhDsa256s,
                Some(StoredKeyBundle::Hybrid65(_) | StoredKeyBundle::Hybrid87(_)),
            ) => self.verify(message, signature),
        }
    }

    /// Verifies a raw 29,792-byte `SLH-DSA-SHAKE-256s` signature against this committed
    /// [`SignatureScheme::SlhDsa256s`] key and its full 64-byte [`SlhDsa256sPublicKey`].
    #[must_use]
    pub fn verify_with_slh_dsa_256s_pk(
        &self,
        message: &[u8],
        raw_sig: &[u8],
        pk: &SlhDsa256sPublicKey,
    ) -> bool {
        self.scheme == SignatureScheme::SlhDsa256s
            && crate::ct_eq_slice(pk.commitment().as_bytes(), self.merkle_root.as_bytes())
            && pk.verify(message, SLH_DSA_256S_ACCOUNT_CONTEXT, raw_sig)
    }
}

/// Multi-tier signature supporting compact **65-byte Curve25519 Schnorr** for sub-1.2KB MTU fast
/// payments/votes (`AccountSchnorr25519`, `Ed25519`) and **2,469-byte hash-based WOTS+/Merkle**
/// ([`WOTS_SIGNATURE_BYTES`]) for `Savings Vault` guardians (`WotsPlusMerkle`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signature {
    FastSchnorr {
        scheme: SignatureScheme,
        sig64: [u8; 64],
    },
    PqWots {
        scheme: SignatureScheme,
        leaf_index: u32,
        pub_seed: [u8; 32],
        chains: Vec<[u8; 32]>,
        auth_path: Vec<Hash32>,
    },
    /// [`SignatureScheme::HybridSchnorr25519MlDsa65`]: Schnorr **and** ML-DSA-65, both
    /// required. `key_bundle` is present when the signature publishes the account's key
    /// material (normally on first spend, [`HYBRID_SIGNATURE_WITH_KEY_BYTES`]); otherwise the
    /// bundle comes from chain state ([`HYBRID_SIGNATURE_BYTES`]).
    Hybrid {
        sig64: [u8; 64],
        ml_dsa_sig: Box<[u8]>,
        key_bundle: Option<Box<HybridKeyBundle>>,
    },
    /// [`SignatureScheme::HybridMlDsa87`]: Schnorr **and** ML-DSA-87 (`Q-01` `0x02`).
    Hybrid87 {
        sig64: [u8; 64],
        ml_dsa_sig: Box<[u8]>,
        key_bundle: Option<Box<HybridKeyBundle87>>,
    },
    /// [`SignatureScheme::HybridMultisig`]: the account's policy and exactly `threshold`
    /// member hybrid signatures, in strictly increasing member-index order.
    Multisig {
        policy: MultisigPolicy,
        shares: Vec<(u8, Signature)>,
    },
    /// [`SignatureScheme::SlhDsa`] or [`SignatureScheme::SlhDsa256s`]: FIPS 205 SLH-DSA signature
    /// (`7,856` B for `SHAKE-128s`, `17,088` B for `SHAKE-128f`, or `29,856` B = `pk64 || sig29792`
    /// for NIST Level-5 `SHAKE-256s`).
    SlhDsa(Vec<u8>),
}

impl Signature {
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::FastSchnorr { scheme, sig64 } => {
                let mut out = Vec::with_capacity(65);
                out.push(*scheme as u8);
                out.extend_from_slice(sig64);
                out
            }
            Self::PqWots {
                scheme,
                leaf_index,
                pub_seed,
                chains,
                auth_path,
            } => {
                let mut out = Vec::with_capacity(WOTS_SIGNATURE_BYTES);
                out.push(*scheme as u8);
                out.extend_from_slice(&leaf_index.to_le_bytes());
                out.extend_from_slice(pub_seed);
                for c in chains {
                    out.extend_from_slice(c);
                }
                for node in auth_path {
                    out.extend_from_slice(node.as_bytes());
                }
                out
            }
            Self::Hybrid {
                sig64,
                ml_dsa_sig,
                key_bundle,
            } => {
                // [scheme 4][schnorr 64][ml-dsa 3,309][flag 0|1][bundle 1,984 if flag = 1]
                let mut out = Vec::with_capacity(if key_bundle.is_some() {
                    HYBRID_SIGNATURE_WITH_KEY_BYTES
                } else {
                    HYBRID_SIGNATURE_BYTES
                });
                out.push(SignatureScheme::HybridSchnorr25519MlDsa65 as u8);
                out.extend_from_slice(sig64);
                out.extend_from_slice(ml_dsa_sig);
                match key_bundle {
                    Some(bundle) => {
                        out.push(1);
                        out.extend_from_slice(&bundle.to_bytes());
                    }
                    None => out.push(0),
                }
                out
            }
            Self::Hybrid87 {
                sig64,
                ml_dsa_sig,
                key_bundle,
            } => {
                let mut out = Vec::with_capacity(if key_bundle.is_some() {
                    HYBRID87_SIGNATURE_WITH_KEY_BYTES
                } else {
                    HYBRID87_SIGNATURE_BYTES
                });
                out.push(SignatureScheme::HybridMlDsa87 as u8);
                out.extend_from_slice(sig64);
                out.extend_from_slice(ml_dsa_sig);
                match key_bundle {
                    Some(bundle) => {
                        out.push(1);
                        out.extend_from_slice(&bundle.to_bytes());
                    }
                    None => out.push(0),
                }
                out
            }
            Self::Multisig { policy, shares } => {
                let mut out = Vec::new();
                multisig::encode(policy, shares, &mut out);
                out
            }
            Self::SlhDsa(sig) => {
                let tag = if sig.len() == SLH_DSA_256S_SIG_WITH_PK_BYTES {
                    SignatureScheme::SlhDsa256s as u8
                } else {
                    SignatureScheme::SlhDsa as u8
                };
                let mut out = Vec::with_capacity(1 + sig.len());
                out.push(tag);
                out.extend_from_slice(sig);
                out
            }
        }
    }

    /// The embedded hybrid key bundle, if this signature publishes one.
    pub fn hybrid_key_bundle(&self) -> Option<&HybridKeyBundle> {
        match self {
            Self::Hybrid {
                key_bundle: Some(bundle),
                ..
            } => Some(bundle),
            Self::Hybrid {
                key_bundle: None, ..
            }
            | Self::FastSchnorr { .. }
            | Self::PqWots { .. }
            | Self::Hybrid87 { .. }
            | Self::Multisig { .. }
            | Self::SlhDsa(_) => None,
        }
    }

    /// The embedded ML-DSA-87 hybrid key bundle, if this signature publishes one.
    pub fn hybrid_key_bundle87(&self) -> Option<&HybridKeyBundle87> {
        match self {
            Self::Hybrid87 {
                key_bundle: Some(bundle),
                ..
            } => Some(bundle),
            Self::Hybrid87 {
                key_bundle: None, ..
            }
            | Self::FastSchnorr { .. }
            | Self::PqWots { .. }
            | Self::Hybrid { .. }
            | Self::Multisig { .. }
            | Self::SlhDsa(_) => None,
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let &first = bytes.first()?;
        let scheme = SignatureScheme::from_u8(first)?;
        if scheme == SignatureScheme::HybridMultisig {
            return multisig::decode(&bytes[1..]);
        }
        if scheme == SignatureScheme::HybridSchnorr25519MlDsa65 {
            const ML_DSA_START: usize = 65;
            const FLAG_AT: usize = ML_DSA_START + hybrid::HYBRID_ML_DSA_SIG_BYTES;
            let key_bundle = match (bytes.len(), bytes.get(FLAG_AT)) {
                (HYBRID_SIGNATURE_BYTES, Some(0)) => None,
                (HYBRID_SIGNATURE_WITH_KEY_BYTES, Some(1)) => Some(Box::new(
                    HybridKeyBundle::from_bytes(&bytes[FLAG_AT + 1..])?,
                )),
                _ => return None,
            };
            let mut sig64 = [0u8; 64];
            sig64.copy_from_slice(&bytes[1..ML_DSA_START]);
            return Some(Self::Hybrid {
                sig64,
                ml_dsa_sig: bytes[ML_DSA_START..FLAG_AT].into(),
                key_bundle,
            });
        }
        if scheme == SignatureScheme::SlhDsa {
            let body = &bytes[1..];
            return matches!(
                body.len(),
                SLH_DSA_SHAKE_128S_SIG_BYTES | SLH_DSA_SHAKE_128F_SIG_BYTES
            )
            .then(|| Self::SlhDsa(body.to_vec()));
        }
        if scheme == SignatureScheme::SlhDsa256s {
            let body = &bytes[1..];
            return (body.len() == SLH_DSA_256S_SIG_WITH_PK_BYTES)
                .then(|| Self::SlhDsa(body.to_vec()));
        }
        if scheme == SignatureScheme::HybridMlDsa87 {
            const ML_DSA_START: usize = 65;
            const FLAG_AT: usize = ML_DSA_START + HYBRID87_ML_DSA_SIG_BYTES;
            let key_bundle = match (bytes.len(), bytes.get(FLAG_AT)) {
                (HYBRID87_SIGNATURE_BYTES, Some(0)) => None,
                (HYBRID87_SIGNATURE_WITH_KEY_BYTES, Some(1)) => Some(Box::new(
                    HybridKeyBundle87::from_bytes(&bytes[FLAG_AT + 1..])?,
                )),
                _ => return None,
            };
            let mut sig64 = [0u8; 64];
            sig64.copy_from_slice(&bytes[1..ML_DSA_START]);
            return Some(Self::Hybrid87 {
                sig64,
                ml_dsa_sig: bytes[ML_DSA_START..FLAG_AT].into(),
                key_bundle,
            });
        }
        if scheme != SignatureScheme::WotsPlusMerkle {
            if bytes.len() != 65 {
                return None;
            }
            let mut sig64 = [0u8; 64];
            sig64.copy_from_slice(&bytes[1..65]);
            return Some(Self::FastSchnorr { scheme, sig64 });
        }
        if bytes.len() != WOTS_SIGNATURE_BYTES {
            return None;
        }
        let leaf_index = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let mut pub_seed = [0u8; 32];
        pub_seed.copy_from_slice(&bytes[5..37]);
        let mut offset = 37;
        let mut chains = Vec::with_capacity(WOTS_CHAINS);
        for _ in 0..WOTS_CHAINS {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes[offset..offset + 32]);
            chains.push(arr);
            offset += 32;
        }
        let mut auth_path = Vec::with_capacity(MERKLE_HEIGHT);
        for _ in 0..MERKLE_HEIGHT {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes[offset..offset + 32]);
            auth_path.push(Hash32(arr));
            offset += 32;
        }
        Some(Self::PqWots {
            scheme,
            leaf_index,
            pub_seed,
            chains,
            auth_path,
        })
    }
}

pub(crate) enum KeypairInner {
    FastSchnorr {
        secret: Scalar,
    },
    PqWots {
        master_seed: [u8; 32],
        pub_seed: [u8; 32],
        tree_nodes: Vec<Vec<Hash32>>,
        next_leaf: u32,
    },
    Hybrid(Box<hybrid::HybridSecret>),
    Hybrid87(Box<hybrid::HybridSecret87>),
    SlhDsa(Box<SlhDsaSecretKey>),
    SlhDsa256s(Box<SlhDsa256sSecretKey>),
}

impl Drop for KeypairInner {
    fn drop(&mut self) {
        match self {
            Self::FastSchnorr { secret } => {
                zeroize_bytes(&mut secret.0);
            }
            Self::PqWots {
                master_seed,
                next_leaf,
                ..
            } => {
                zeroize_bytes(master_seed);
                *next_leaf = 0;
            }
            Self::Hybrid(_) | Self::Hybrid87(_) | Self::SlhDsa(_) | Self::SlhDsa256s(_) => {
                // Inner secret keys zeroize themselves on drop.
            }
        }
    }
}

/// Sovereign signing keypair supporting deterministic key generation and signing.
///
/// Intentionally does **not** implement `Clone` because [`SignatureScheme::WotsPlusMerkle`] keys
/// are stateful (cloning would duplicate their leaf counter). Use [`Keypair::try_clone`] to clone
/// stateless keypairs (`None` for `WotsPlusMerkle`).
///
/// # Examples
///
/// ```
/// use xcr_crypto::{Keypair, SignatureScheme};
///
/// let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x42u8; 32]);
/// let msg = b"mainnet genesis";
/// let sig = kp.sign_self_contained(msg).expect("hybrid key supports self-contained signatures");
/// assert!(kp.public_key().verify(msg, &sig));
/// assert!(!kp.public_key().verify(b"tampered", &sig));
/// ```
pub struct Keypair {
    scheme: SignatureScheme,
    inner: KeypairInner,
    public: PublicKey,
}

impl Keypair {
    /// # Panics
    ///
    /// For [`SignatureScheme::HybridMultisig`], which has no single secret key: build that
    /// account from a [`MultisigPolicy`] of hybrid member keys instead.
    pub fn from_seed(scheme: SignatureScheme, master_seed: [u8; 32]) -> Self {
        match scheme {
            SignatureScheme::HybridMultisig => {
                #[allow(clippy::panic)]
                // FAIL-CLOSED: multisig accounts have no single secret key; callers must use MultisigPolicy.
                {
                    panic!("a multisig account has no single key; use MultisigPolicy")
                }
            }
            SignatureScheme::SlhDsa => {
                let root = MasterSeed::from_seed_32(&master_seed);
                let seed48 = root.derive_48(0, KeyPurpose::SlhDsaEscape, 0);
                Self::from_slh_dsa_seed(SlhDsaParams::SHAKE_128S, *seed48)
            }
            SignatureScheme::SlhDsa256s => {
                let root = MasterSeed::from_seed_32(&master_seed);
                let seed96 = root.derive_96(0, KeyPurpose::SlhDsaEscape, 0);
                Self::from_slh_dsa_256s_seed(*seed96)
            }
            SignatureScheme::HybridSchnorr25519MlDsa65 => {
                let secret = hybrid::HybridSecret::from_seed(&master_seed);
                let merkle_root = secret.commitment();
                Self {
                    scheme,
                    inner: KeypairInner::Hybrid(Box::new(secret)),
                    public: PublicKey {
                        scheme,
                        merkle_root,
                    },
                }
            }
            SignatureScheme::HybridMlDsa87 => {
                let secret = hybrid::HybridSecret87::from_seed(&master_seed);
                let merkle_root = secret.commitment();
                Self {
                    scheme,
                    inner: KeypairInner::Hybrid87(Box::new(secret)),
                    public: PublicKey {
                        scheme,
                        merkle_root,
                    },
                }
            }
            SignatureScheme::AccountSchnorr25519 | SignatureScheme::Ed25519 => {
                let secret =
                    Scalar::hash_from_parts("XCR.FAST_SIG.SK.V2", &[&[scheme as u8], &master_seed]);
                let pk_bytes = EdwardsPoint::mul_basepoint_ct(&secret).to_bytes();
                Self {
                    scheme,
                    inner: KeypairInner::FastSchnorr { secret },
                    public: PublicKey {
                        scheme,
                        merkle_root: Hash32(pk_bytes),
                    },
                }
            }
            SignatureScheme::WotsPlusMerkle => {
                let (pub_seed, tree_nodes, merkle_root) = build_wots_merkle_tree(&master_seed);
                Self {
                    scheme,
                    inner: KeypairInner::PqWots {
                        master_seed,
                        pub_seed,
                        tree_nodes,
                        next_leaf: 0,
                    },
                    public: PublicKey {
                        scheme,
                        merkle_root,
                    },
                }
            }
        }
    }

    /// Builds a stateless FIPS 205 [`SignatureScheme::SlhDsa`] keypair from a 48-byte seed
    /// (`SK.seed || SK.prf || PK.seed`).
    #[must_use]
    pub fn from_slh_dsa_seed(params: SlhDsaParams, seed: [u8; SLH_DSA_SEED_BYTES]) -> Self {
        let sk = SlhDsaSecretKey::keygen_from_seed(params, seed);
        let public = PublicKey::from_slh_dsa(sk.public_key());
        Self {
            scheme: SignatureScheme::SlhDsa,
            inner: KeypairInner::SlhDsa(Box::new(sk)),
            public,
        }
    }

    /// Generates a fresh FIPS 205 [`SignatureScheme::SlhDsa`] keypair using the OS CSPRNG.
    #[must_use]
    pub fn generate_slh_dsa(params: SlhDsaParams) -> Self {
        let mut seed = [0u8; SLH_DSA_SEED_BYTES];
        os_random_fill(&mut seed);
        let kp = Self::from_slh_dsa_seed(params, seed);
        zeroize_bytes(&mut seed);
        kp
    }

    /// Builds a stateless FIPS 205 NIST Level-5 [`SignatureScheme::SlhDsa256s`] keypair from a
    /// 96-byte seed (`SK.seed || SK.prf || PK.seed`).
    #[must_use]
    pub fn from_slh_dsa_256s_seed(seed: [u8; SLH_DSA_256S_SEED_BYTES]) -> Self {
        let sk = SlhDsa256sSecretKey::keygen_from_seed(seed);
        let public = PublicKey::from_slh_dsa_256s(&sk.public_key());
        Self {
            scheme: SignatureScheme::SlhDsa256s,
            inner: KeypairInner::SlhDsa256s(Box::new(sk)),
            public,
        }
    }

    /// Generates a fresh FIPS 205 NIST Level-5 [`SignatureScheme::SlhDsa256s`] keypair using the OS
    /// CSPRNG.
    #[must_use]
    pub fn generate_slh_dsa_256s() -> Self {
        let mut seed = [0u8; SLH_DSA_256S_SEED_BYTES];
        os_random_fill(&mut seed);
        let kp = Self::from_slh_dsa_256s_seed(seed);
        zeroize_bytes(&mut seed);
        kp
    }

    /// Returns the full 64-byte [`SlhDsa256sPublicKey`] for [`SignatureScheme::SlhDsa256s`] keys
    /// (`None` for other schemes).
    #[must_use]
    pub fn slh_dsa_256s_public_key(&self) -> Option<SlhDsa256sPublicKey> {
        match &self.inner {
            KeypairInner::SlhDsa256s(secret) => Some(secret.public_key()),
            KeypairInner::FastSchnorr { .. }
            | KeypairInner::PqWots { .. }
            | KeypairInner::Hybrid(_)
            | KeypairInner::Hybrid87(_)
            | KeypairInner::SlhDsa(_) => None,
        }
    }

    /// Clones this keypair if it is stateless, returning `None` for stateful
    /// [`SignatureScheme::WotsPlusMerkle`] keys so their leaf counter cannot be duplicated.
    pub fn try_clone(&self) -> Option<Self> {
        let inner = match &self.inner {
            KeypairInner::FastSchnorr { secret } => KeypairInner::FastSchnorr { secret: *secret },
            KeypairInner::Hybrid(secret) => KeypairInner::Hybrid(Box::new(secret.clone_secret())),
            KeypairInner::Hybrid87(secret) => {
                KeypairInner::Hybrid87(Box::new(secret.clone_secret()))
            }
            KeypairInner::SlhDsa(secret) => KeypairInner::SlhDsa(Box::new(
                SlhDsaSecretKey::from_bytes(secret.params(), *secret.to_bytes()),
            )),
            KeypairInner::SlhDsa256s(secret) => KeypairInner::SlhDsa256s(Box::new(
                SlhDsa256sSecretKey::from_bytes(*secret.to_bytes()),
            )),
            KeypairInner::PqWots { .. } => return None,
        };
        Some(Self {
            scheme: self.scheme,
            inner,
            public: self.public,
        })
    }
    #[inline]
    pub const fn public_key(&self) -> PublicKey {
        self.public
    }

    pub fn address(&self) -> Address {
        self.public.to_address()
    }

    /// `true` for one-time-signature keys ([`SignatureScheme::WotsPlusMerkle`]) that must be
    /// signed with [`Keypair::sign_one_time`].
    #[inline]
    pub const fn is_stateful(&self) -> bool {
        matches!(self.inner, KeypairInner::PqWots { .. })
    }

    /// Signs `message` with a stateless Schnorr key.
    ///
    /// # Panics
    ///
    /// Panics for stateful [`SignatureScheme::WotsPlusMerkle`] keys. Those must use
    /// [`Keypair::sign_one_time`] so every one-time key is durably recorded before use;
    /// silently reusing one would let anyone forge signatures.
    pub fn sign(&mut self, message: &[u8]) -> Signature {
        match &self.inner {
            KeypairInner::FastSchnorr { secret } => {
                let mut aux = os_random_32();
                let sig64 =
                    schnorr_sign_hedged(secret, self.public.merkle_root.as_bytes(), message, &aux);
                zeroize_bytes(&mut aux);
                Signature::FastSchnorr {
                    scheme: self.scheme,
                    sig64,
                }
            }
            KeypairInner::PqWots { .. } => {
                #[allow(clippy::panic)]
                // FAIL-CLOSED: stateful WOTS+ keys must never sign via stateless sign(); callers must use sign_one_time.
                {
                    panic!(
                        "WotsPlusMerkle keys are stateful one-time-signature keys: use \
                         Keypair::sign_one_time with a durable OneTimeLeafStore"
                    )
                }
            }
            KeypairInner::Hybrid(secret) => {
                let (sig64, ml_dsa_sig) = secret.sign(message);
                Signature::Hybrid {
                    sig64,
                    ml_dsa_sig,
                    key_bundle: None,
                }
            }
            KeypairInner::Hybrid87(secret) => {
                let (sig64, ml_dsa_sig) = secret.sign(message);
                Signature::Hybrid87 {
                    sig64,
                    ml_dsa_sig,
                    key_bundle: None,
                }
            }
            KeypairInner::SlhDsa(secret) => {
                let mut opt_rand = os_random_16();
                #[allow(clippy::expect_used)]
                // INVARIANT: SLH_DSA_ACCOUNT_CONTEXT is a constant < 255 bytes.
                let sig = secret
                    .sign(message, SLH_DSA_ACCOUNT_CONTEXT, Some(opt_rand))
                    .expect("SLH-DSA account context fits within 255 bytes");
                zeroize_bytes(&mut opt_rand);
                Signature::SlhDsa(sig)
            }
            KeypairInner::SlhDsa256s(secret) => {
                let mut opt_rand = os_random_32();
                #[allow(clippy::expect_used)]
                // INVARIANT: SLH_DSA_256S_ACCOUNT_CONTEXT is a constant < 255 bytes.
                let raw_sig = secret
                    .sign(message, SLH_DSA_256S_ACCOUNT_CONTEXT, Some(opt_rand))
                    .expect("SLH-DSA-256s account context fits within 255 bytes");
                zeroize_bytes(&mut opt_rand);
                let mut payload = Vec::with_capacity(SLH_DSA_256S_SIG_WITH_PK_BYTES);
                payload.extend_from_slice(&secret.public_key().to_bytes());
                payload.extend_from_slice(&raw_sig);
                Signature::SlhDsa(payload)
            }
        }
    }

    /// Signs `message` with a hybrid ML-DSA-65 key using an explicit FIPS 204 context string,
    /// taking `&self` without cloning secret key material.
    pub(crate) fn sign_hybrid_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Option<([u8; 64], Box<[u8]>)> {
        match &self.inner {
            KeypairInner::Hybrid(secret) => Some(secret.sign_with_context(message, context)),
            KeypairInner::FastSchnorr { .. }
            | KeypairInner::PqWots { .. }
            | KeypairInner::Hybrid87(_)
            | KeypairInner::SlhDsa(_)
            | KeypairInner::SlhDsa256s(_) => None,
        }
    }

    /// Signs `message` with a hybrid ML-DSA-87 key using an explicit FIPS 204 context string.
    pub(crate) fn sign_hybrid87_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Option<([u8; 64], Box<[u8]>)> {
        match &self.inner {
            KeypairInner::Hybrid87(secret) => Some(secret.sign_with_context(message, context)),
            KeypairInner::FastSchnorr { .. }
            | KeypairInner::PqWots { .. }
            | KeypairInner::Hybrid(_)
            | KeypairInner::SlhDsa(_)
            | KeypairInner::SlhDsa256s(_) => None,
        }
    }

    /// Signs `message` with an SLH-DSA (`128s`/`128f` or `256s`) key under an explicit FIPS 205
    /// pure-mode context string (`context.len() <= 255`), returning the canonical wire payload
    /// (`[scheme_tag || raw_sig]` for 128s/128f, `[scheme_tag || pk64 || raw_sig]` for 256s).
    pub(crate) fn sign_slh_dsa_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Option<Vec<u8>> {
        match &self.inner {
            KeypairInner::SlhDsa(secret) => {
                let mut opt_rand = os_random_16();
                let sig = secret.sign(message, context, Some(opt_rand)).ok()?;
                zeroize_bytes(&mut opt_rand);
                let mut out = Vec::with_capacity(1 + sig.len());
                out.push(SignatureScheme::SlhDsa as u8);
                out.extend_from_slice(&sig);
                Some(out)
            }
            KeypairInner::SlhDsa256s(secret) => {
                let mut opt_rand = os_random_32();
                let raw_sig = secret.sign(message, context, Some(opt_rand)).ok()?;
                zeroize_bytes(&mut opt_rand);
                let mut out = Vec::with_capacity(SLH_DSA_256S_WIRE_SIG_BYTES);
                out.push(SignatureScheme::SlhDsa256s as u8);
                out.extend_from_slice(&secret.public_key().to_bytes());
                out.extend_from_slice(&raw_sig);
                Some(out)
            }
            KeypairInner::FastSchnorr { .. }
            | KeypairInner::PqWots { .. }
            | KeypairInner::Hybrid(_)
            | KeypairInner::Hybrid87(_) => None,
        }
    }

    /// Signs `message` with a self-contained post-quantum signature for any single-signer PQ
    /// scheme (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`, `SlhDsa256s`), embedding
    /// public key material when needed so verifiers need only [`PublicKey`]. Returns `None` for
    /// classical or stateful schemes.
    pub fn sign_self_contained(&mut self, message: &[u8]) -> Option<Signature> {
        match &self.inner {
            KeypairInner::Hybrid(_) | KeypairInner::Hybrid87(_) => {
                self.sign_publishing_key_bundle(message)
            }
            KeypairInner::SlhDsa(_) | KeypairInner::SlhDsa256s(_) => Some(self.sign(message)),
            KeypairInner::FastSchnorr { .. } | KeypairInner::PqWots { .. } => None,
        }
    }

    /// Signs `message` with a hybrid ML-DSA-65 key and embeds its bundle without cloning `self`.
    pub(crate) fn sign_hybrid_publishing(&self, message: &[u8]) -> Option<Signature> {
        let KeypairInner::Hybrid(secret) = &self.inner else {
            return None;
        };
        let (sig64, ml_dsa_sig) = secret.sign(message);
        Some(Signature::Hybrid {
            sig64,
            ml_dsa_sig,
            key_bundle: Some(Box::new(secret.bundle().clone())),
        })
    }

    /// Returns the Schnorr25519 secret scalar of a hybrid ML-DSA-65 key (for stealth V3 one-time
    /// key derivation).
    pub(crate) fn hybrid_schnorr_secret(&self) -> Option<&Scalar> {
        match &self.inner {
            KeypairInner::Hybrid(secret) => Some(secret.schnorr_secret()),
            KeypairInner::FastSchnorr { .. }
            | KeypairInner::PqWots { .. }
            | KeypairInner::Hybrid87(_)
            | KeypairInner::SlhDsa(_)
            | KeypairInner::SlhDsa256s(_) => None,
        }
    }

    /// The full public key material of a [`SignatureScheme::HybridSchnorr25519MlDsa65`] key
    /// (`None` for other schemes).
    pub fn hybrid_key_bundle(&self) -> Option<&HybridKeyBundle> {
        match &self.inner {
            KeypairInner::Hybrid(secret) => Some(secret.bundle()),
            KeypairInner::FastSchnorr { .. }
            | KeypairInner::PqWots { .. }
            | KeypairInner::Hybrid87(_)
            | KeypairInner::SlhDsa(_)
            | KeypairInner::SlhDsa256s(_) => None,
        }
    }

    /// The full public key material of a [`SignatureScheme::HybridMlDsa87`] key (`None` otherwise).
    pub fn hybrid_key_bundle87(&self) -> Option<&HybridKeyBundle87> {
        match &self.inner {
            KeypairInner::Hybrid87(secret) => Some(secret.bundle()),
            KeypairInner::FastSchnorr { .. }
            | KeypairInner::PqWots { .. }
            | KeypairInner::Hybrid(_)
            | KeypairInner::SlhDsa(_)
            | KeypairInner::SlhDsa256s(_) => None,
        }
    }

    /// Signs `message` with a hybrid key **and** embeds its key bundle, so verifiers that have
    /// never seen this account can check it with [`PublicKey::verify`] alone (first spend, D4).
    /// Returns `None` for non-hybrid keys.
    pub fn sign_publishing_key_bundle(&mut self, message: &[u8]) -> Option<Signature> {
        match &self.inner {
            KeypairInner::Hybrid(secret) => {
                let (sig64, ml_dsa_sig) = secret.sign(message);
                Some(Signature::Hybrid {
                    sig64,
                    ml_dsa_sig,
                    key_bundle: Some(Box::new(secret.bundle().clone())),
                })
            }
            KeypairInner::Hybrid87(secret) => {
                let (sig64, ml_dsa_sig) = secret.sign(message);
                Some(Signature::Hybrid87 {
                    sig64,
                    ml_dsa_sig,
                    key_bundle: Some(Box::new(secret.bundle().clone())),
                })
            }
            KeypairInner::FastSchnorr { .. }
            | KeypairInner::PqWots { .. }
            | KeypairInner::SlhDsa(_)
            | KeypairInner::SlhDsa256s(_) => None,
        }
    }

    /// Deterministic hybrid signature for freeze golden verify vectors. Uses fixed hedge
    /// inputs; production signing stays OS-hedged via [`Keypair::sign`]. Returns `None` for
    /// non-hybrid keys.
    pub fn sign_hybrid_with_aux(
        &self,
        message: &[u8],
        schnorr_aux: &[u8; 32],
        ml_dsa_os_rnd: &[u8; 32],
        publish_bundle: bool,
    ) -> Option<Signature> {
        let KeypairInner::Hybrid(secret) = &self.inner else {
            return None;
        };
        let (sig64, ml_dsa_sig) = secret.sign_with_aux(message, schnorr_aux, ml_dsa_os_rnd);
        Some(Signature::Hybrid {
            sig64,
            ml_dsa_sig,
            key_bundle: publish_bundle.then(|| Box::new(secret.bundle().clone())),
        })
    }

    /// Signs `message` with the next unused WOTS+ one-time key.
    ///
    /// The leaf is reserved through `store` **before** any signature material is computed, so a
    /// crash at any point can only waste a leaf, never reuse one. Refuses to sign (returning an
    /// error and no signature) if the store fails, the key is used up, or the store hands out a
    /// leaf this keypair has already used.
    pub fn sign_one_time<S: OneTimeLeafStore + ?Sized>(
        &mut self,
        message: &[u8],
        store: &mut S,
    ) -> Result<Signature, OneTimeSignError> {
        let root = self.public.merkle_root;
        let KeypairInner::PqWots {
            master_seed,
            pub_seed,
            tree_nodes,
            next_leaf,
        } = &mut self.inner
        else {
            return Err(OneTimeSignError::NotStateful);
        };

        let leaf_index = store
            .reserve_next_leaf(&root)
            .map_err(OneTimeSignError::StoreFailed)?;
        if leaf_index < *next_leaf {
            return Err(OneTimeSignError::StaleStore {
                reserved: leaf_index,
                already_used_below: *next_leaf,
            });
        }
        if leaf_index >= WOTS_MAX_SIGNATURES {
            *next_leaf = WOTS_MAX_SIGNATURES;
            return Err(OneTimeSignError::Exhausted);
        }
        *next_leaf = leaf_index + 1;

        let (chains, auth_path) = sign_wots_merkle(
            &root,
            pub_seed,
            master_seed,
            tree_nodes,
            leaf_index,
            message,
        );
        Ok(Signature::PqWots {
            scheme: self.scheme,
            leaf_index,
            pub_seed: *pub_seed,
            chains,
            auth_path,
        })
    }

    /// Signs `message` with a WOTS+ one-time leaf by **consuming** a sealed, non-`Copy`
    /// [`crate::wallet_derivation::ReservedWotsLeaf`] capability token by value.
    ///
    /// Rejects non-WOTS keys, mismatched key roots (`reserved.key_root() != Hash32::ZERO &&
    /// reserved.key_root() != self.public.merkle_root`), stale/already-used leaves, and exhausted
    /// indices so each durable reservation can produce at most one WOTS+ signature.
    pub fn sign_with_reserved_leaf(
        &mut self,
        message: &[u8],
        reserved: crate::wallet_derivation::ReservedWotsLeaf,
    ) -> Result<Signature, OneTimeSignError> {
        let root = self.public.merkle_root;
        let KeypairInner::PqWots {
            master_seed,
            pub_seed,
            tree_nodes,
            next_leaf,
        } = &mut self.inner
        else {
            return Err(OneTimeSignError::NotStateful);
        };
        let bound_root = reserved.key_root();
        if bound_root != Hash32::ZERO && bound_root != root {
            return Err(OneTimeSignError::StoreFailed(alloc::string::String::from(
                "reserved WOTS+ leaf key root does not match keypair",
            )));
        }
        let leaf_index = reserved.into_index();
        if leaf_index < *next_leaf {
            return Err(OneTimeSignError::StaleStore {
                reserved: leaf_index,
                already_used_below: *next_leaf,
            });
        }
        if leaf_index >= WOTS_MAX_SIGNATURES {
            *next_leaf = WOTS_MAX_SIGNATURES;
            return Err(OneTimeSignError::Exhausted);
        }
        *next_leaf = leaf_index + 1;

        let (chains, auth_path) = sign_wots_merkle(
            &root,
            pub_seed,
            master_seed,
            tree_nodes,
            leaf_index,
            message,
        );
        Ok(Signature::PqWots {
            scheme: self.scheme,
            leaf_index,
            pub_seed: *pub_seed,
            chains,
            auth_path,
        })
    }
}

/// Optional stored key material for suite-agile verification across all single-signer PQ schemes
/// (`HybridMlDsa65`, `HybridMlDsa87`, `SlhDsa128`, `SlhDsa256s`).
#[derive(Clone, Copy, Debug)]
pub enum AgileStoredKey<'a> {
    Hybrid65(&'a HybridKeyBundle),
    Hybrid87(&'a HybridKeyBundle87),
    SlhDsa128(&'a SlhDsaPublicKey),
    SlhDsa256s(&'a SlhDsa256sPublicKey),
}

/// Reason [`sign_agile_envelope`] or [`verify_agile_signature_bytes`] rejected a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgileSigError {
    /// Signature bytes exceeded the applicable ceiling (e.g. [`MAX_AGILE_SIG_BYTES`]).
    TooLarge,
    /// Wire encoding was malformed or did not match the public key's scheme.
    InvalidEncoding,
    /// Scheme is not a stateless post-quantum single-signer suite (`0x01`/`0x02`/`0x03`/`0x07`).
    UnsupportedScheme,
    /// Hybrid key bundle (or 64-byte SLH-DSA-256s public key for raw signatures) was neither
    /// embedded nor supplied via [`AgileStoredKey`].
    KeyMaterialRequired,
    /// Cryptographic signature verification failed.
    VerificationFailed,
}

impl core::fmt::Display for AgileSigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "agile signature exceeds maximum allowed byte length",
            Self::InvalidEncoding => "malformed agile signature encoding",
            Self::UnsupportedScheme => "signature scheme is not an agile post-quantum suite",
            Self::KeyMaterialRequired => "public key material required for agile verification",
            Self::VerificationFailed => "agile post-quantum signature verification failed",
        })
    }
}

impl core::error::Error for AgileSigError {}

/// Returns `true` for stateless single-signer PQ schemes accepted by consensus, validator, relay,
/// archival, and release verifiers: `HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`, and
/// `SlhDsa256s` (`0x07`).
#[inline]
pub const fn is_agile_pq_scheme(scheme: SignatureScheme) -> bool {
    matches!(
        scheme,
        SignatureScheme::HybridSchnorr25519MlDsa65
            | SignatureScheme::HybridMlDsa87
            | SignatureScheme::SlhDsa
            | SignatureScheme::SlhDsa256s
    )
}

/// Maximum canonical wire signature byte length for `scheme`.
#[inline]
pub const fn max_signature_bytes_for_scheme(scheme: SignatureScheme) -> usize {
    match scheme {
        SignatureScheme::AccountSchnorr25519 | SignatureScheme::Ed25519 => 65,
        SignatureScheme::WotsPlusMerkle => WOTS_SIGNATURE_BYTES,
        SignatureScheme::HybridSchnorr25519MlDsa65 => HYBRID_SIGNATURE_WITH_KEY_BYTES,
        SignatureScheme::HybridMlDsa87 => HYBRID87_SIGNATURE_WITH_KEY_BYTES,
        SignatureScheme::SlhDsa => 1 + SLH_DSA_SHAKE_128F_SIG_BYTES,
        SignatureScheme::SlhDsa256s => SLH_DSA_256S_WIRE_SIG_BYTES,
        SignatureScheme::HybridMultisig => multisig::MAX_MULTISIG_AGILE_SIGNATURE_BYTES,
    }
}

/// Signs `message` into canonical self-contained wire bytes (`<=` [`MAX_AGILE_SIG_BYTES`]) for
/// any single-signer PQ keypair (`HybridMlDsa65`, `HybridMlDsa87`, `SlhDsa`, or `SlhDsa256s` `0x07`).
pub fn sign_agile_envelope(kp: &mut Keypair, message: &[u8]) -> Result<Vec<u8>, AgileSigError> {
    if !is_agile_pq_scheme(kp.public_key().scheme) {
        return Err(AgileSigError::UnsupportedScheme);
    }
    let sig = kp
        .sign_self_contained(message)
        .ok_or(AgileSigError::UnsupportedScheme)?;
    let bytes = sig.to_bytes();
    if bytes.len() > MAX_AGILE_SIG_BYTES {
        return Err(AgileSigError::TooLarge);
    }
    Ok(bytes)
}

/// Canonical suite-agile verifier for consensus, validator, EdgeRelay, Archival, and Release
/// signatures (`[E-04]`).
///
/// Accepts `HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa` (`128s`/`128f`), and
/// `SlhDsa256s` (`0x07`, `29,857 B` self-contained or raw `29,792 B` with `AgileStoredKey::SlhDsa256s`),
/// bounded by [`MAX_AGILE_SIG_BYTES`] (`36,864 B`). Rejects classical-only and stateful keys.
pub fn verify_agile_signature_bytes(
    public_key: &PublicKey,
    message: &[u8],
    sig_bytes: &[u8],
    stored_key: Option<AgileStoredKey<'_>>,
    cache: Option<&PreparedKeyCache>,
) -> Result<(), AgileSigError> {
    if !is_agile_pq_scheme(public_key.scheme) {
        return Err(AgileSigError::UnsupportedScheme);
    }
    if sig_bytes.len() > MAX_AGILE_SIG_BYTES {
        return Err(AgileSigError::TooLarge);
    }
    // Raw 29,792-byte SLH-DSA-256s signature when full 64-byte key is stored out-of-band.
    if public_key.scheme == SignatureScheme::SlhDsa256s
        && sig_bytes.len() == SLH_DSA_SHAKE_256S_SIG_BYTES
    {
        let Some(AgileStoredKey::SlhDsa256s(pk)) = stored_key else {
            return Err(AgileSigError::KeyMaterialRequired);
        };
        return if public_key.verify_with_slh_dsa_256s_pk(message, sig_bytes, pk) {
            Ok(())
        } else {
            Err(AgileSigError::VerificationFailed)
        };
    }

    let sig = Signature::from_bytes(sig_bytes).ok_or(AgileSigError::InvalidEncoding)?;
    match (public_key.scheme, &sig) {
        (SignatureScheme::HybridSchnorr25519MlDsa65, Signature::Hybrid { key_bundle, .. }) => {
            match stored_key {
                Some(AgileStoredKey::Hybrid65(bundle)) => {
                    let ok = match cache {
                        Some(c) => {
                            public_key.verify_with_key_bundle_cached(message, &sig, bundle, c)
                        }
                        None => public_key.verify_with_key_bundle(message, &sig, bundle),
                    };
                    if ok {
                        Ok(())
                    } else {
                        Err(AgileSigError::VerificationFailed)
                    }
                }
                Some(
                    AgileStoredKey::Hybrid87(_)
                    | AgileStoredKey::SlhDsa128(_)
                    | AgileStoredKey::SlhDsa256s(_),
                ) => Err(AgileSigError::VerificationFailed),
                None => {
                    if key_bundle.is_none() {
                        return Err(AgileSigError::KeyMaterialRequired);
                    }
                    if public_key.verify(message, &sig) {
                        Ok(())
                    } else {
                        Err(AgileSigError::VerificationFailed)
                    }
                }
            }
        }
        (SignatureScheme::HybridMlDsa87, Signature::Hybrid87 { key_bundle, .. }) => {
            match stored_key {
                Some(AgileStoredKey::Hybrid87(bundle)) => {
                    if public_key.verify_with_key_bundle87(message, &sig, bundle, cache) {
                        Ok(())
                    } else {
                        Err(AgileSigError::VerificationFailed)
                    }
                }
                Some(
                    AgileStoredKey::Hybrid65(_)
                    | AgileStoredKey::SlhDsa128(_)
                    | AgileStoredKey::SlhDsa256s(_),
                ) => Err(AgileSigError::VerificationFailed),
                None => {
                    if key_bundle.is_none() {
                        return Err(AgileSigError::KeyMaterialRequired);
                    }
                    if public_key.verify(message, &sig) {
                        Ok(())
                    } else {
                        Err(AgileSigError::VerificationFailed)
                    }
                }
            }
        }
        (SignatureScheme::SlhDsa, Signature::SlhDsa(_)) => {
            if let Some(sk) = stored_key {
                let AgileStoredKey::SlhDsa128(pk) = sk else {
                    return Err(AgileSigError::VerificationFailed);
                };
                if !crate::ct_eq_slice(&pk.to_bytes(), public_key.merkle_root.as_bytes()) {
                    return Err(AgileSigError::VerificationFailed);
                }
            }
            if public_key.verify(message, &sig) {
                Ok(())
            } else {
                Err(AgileSigError::VerificationFailed)
            }
        }
        (SignatureScheme::SlhDsa256s, Signature::SlhDsa(_)) => {
            if let Some(sk) = stored_key {
                let AgileStoredKey::SlhDsa256s(pk) = sk else {
                    return Err(AgileSigError::VerificationFailed);
                };
                if !crate::ct_eq_slice(
                    pk.commitment().as_bytes(),
                    public_key.merkle_root.as_bytes(),
                ) {
                    return Err(AgileSigError::VerificationFailed);
                }
            }
            if public_key.verify(message, &sig) {
                Ok(())
            } else {
                Err(AgileSigError::VerificationFailed)
            }
        }
        (
            SignatureScheme::AccountSchnorr25519
            | SignatureScheme::Ed25519
            | SignatureScheme::WotsPlusMerkle
            | SignatureScheme::HybridMultisig,
            _,
        )
        | (
            SignatureScheme::HybridSchnorr25519MlDsa65,
            Signature::FastSchnorr { .. }
            | Signature::PqWots { .. }
            | Signature::Hybrid87 { .. }
            | Signature::Multisig { .. }
            | Signature::SlhDsa(_),
        )
        | (
            SignatureScheme::HybridMlDsa87,
            Signature::FastSchnorr { .. }
            | Signature::PqWots { .. }
            | Signature::Hybrid { .. }
            | Signature::Multisig { .. }
            | Signature::SlhDsa(_),
        )
        | (
            SignatureScheme::SlhDsa | SignatureScheme::SlhDsa256s,
            Signature::FastSchnorr { .. }
            | Signature::PqWots { .. }
            | Signature::Hybrid { .. }
            | Signature::Hybrid87 { .. }
            | Signature::Multisig { .. },
        ) => Err(AgileSigError::InvalidEncoding),
    }
}

/// Stateless boolean convenience wrapper over [`verify_agile_signature_bytes`] for self-contained
/// BFT, EdgeRelay, Archival, and Release signatures (up to [`MAX_AGILE_SIG_BYTES`]).
#[inline]
#[must_use]
pub fn verify_agile_signature(public_key: &PublicKey, message: &[u8], sig_bytes: &[u8]) -> bool {
    verify_agile_signature_bytes(public_key, message, sig_bytes, None, None).is_ok()
}

/// Account-level suite-agile verifier accepting all stateless PQ single-signer schemes AND
/// `HybridMultisig` (including `SLH-DSA-256s` and `HybridMlDsa87` multisig members).
pub fn verify_agile_account_signature_bytes(
    public_key: &PublicKey,
    message: &[u8],
    sig_bytes: &[u8],
    stored_key: Option<AgileStoredKey<'_>>,
    cache: Option<&PreparedKeyCache>,
) -> Result<(), AgileSigError> {
    if public_key.scheme == SignatureScheme::HybridMultisig {
        if sig_bytes.len() > multisig::MAX_MULTISIG_AGILE_SIGNATURE_BYTES {
            return Err(AgileSigError::TooLarge);
        }
        let sig = Signature::from_bytes(sig_bytes).ok_or(AgileSigError::InvalidEncoding)?;
        return if public_key.verify(message, &sig) {
            Ok(())
        } else {
            Err(AgileSigError::VerificationFailed)
        };
    }
    verify_agile_signature_bytes(public_key, message, sig_bytes, stored_key, cache)
}
