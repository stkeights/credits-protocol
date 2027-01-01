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

//! **Hybrid Schnorr25519 + ML-DSA-65 account signatures** (`docs/QUANTUM_READINESS.md` D2, D4, §6.1).
//!
//! - **Both halves required (D2):** a [`crate::Signature::Hybrid`] is valid only if the
//!   edwards25519 Schnorr signature **and** the FIPS 204 ML-DSA-65 signature both verify. A
//!   classical attacker must break ML-DSA, a quantum attacker must also break ML-DSA, and a bug
//!   in our self-written ML-DSA still leaves today's classical security in place.
//! - **Hash-of-key-bundle addresses (D4):** the on-chain [`crate::PublicKey`] stores only
//!   [`HybridKeyBundle::commitment`], a 32-byte hash of `schnorr_pk ‖ ml_dsa_pk`. The 1,984-byte
//!   bundle is published once (embedded in a signature, normally on first spend) and kept in
//!   chain state, so later transactions carry only the two signatures.
//! - **Cross-binding & PQ strong unforgeability:** Schnorr signs `commitment ‖ message` → `sig64`,
//!   and ML-DSA then signs `commitment ‖ sig64 ‖ message` using the FIPS 204 context string
//!   [`HYBRID_ML_DSA_CONTEXT`]. Neither half can be lifted onto another bundle, and even a quantum
//!   attacker who recovers `schnorr_sk` cannot malleate `sig64` without forging ML-DSA.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use xcr_primitives::Hash32;

use crate::edwards25519::{EdwardsPoint, Scalar};
use crate::ml_dsa::{ML_DSA_65, ML_DSA_87, MlDsaSecretKey, PreparedMlDsaPublicKey};
use crate::prepared_cache::PreparedKeyCache;
use crate::schnorr25519::schnorr_verify_validated_pk;
use crate::{SignatureScheme, domain_hash, os_random_32};

/// Schnorr (edwards25519) public key length inside a [`HybridKeyBundle`].
pub const HYBRID_SCHNORR_PK_BYTES: usize = 32;
/// ML-DSA-65 public key length inside a [`HybridKeyBundle`].
pub const HYBRID_ML_DSA_PK_BYTES: usize = 1_952;
/// Encoded [`HybridKeyBundle`] length (`1,984` bytes).
pub const HYBRID_KEY_BUNDLE_BYTES: usize = HYBRID_SCHNORR_PK_BYTES + HYBRID_ML_DSA_PK_BYTES;
/// ML-DSA-65 signature length.
pub const HYBRID_ML_DSA_SIG_BYTES: usize = 3_309;
/// Encoded hybrid signature without an embedded key bundle:
/// scheme (1) + Schnorr (64) + ML-DSA-65 (3,309) + bundle flag (1) = `3,375` bytes.
pub const HYBRID_SIGNATURE_BYTES: usize = 1 + 64 + HYBRID_ML_DSA_SIG_BYTES + 1;
/// Encoded hybrid signature that also publishes the key bundle (`5,359` bytes).
pub const HYBRID_SIGNATURE_WITH_KEY_BYTES: usize = HYBRID_SIGNATURE_BYTES + HYBRID_KEY_BUNDLE_BYTES;

/// ML-DSA-87 public key length inside a [`HybridKeyBundle87`] (`Q-01` suite `0x02`).
pub const HYBRID87_ML_DSA_PK_BYTES: usize = 2_592;
/// Encoded [`HybridKeyBundle87`] length (`2,624` bytes).
pub const HYBRID87_KEY_BUNDLE_BYTES: usize = HYBRID_SCHNORR_PK_BYTES + HYBRID87_ML_DSA_PK_BYTES;
/// ML-DSA-87 signature length.
pub const HYBRID87_ML_DSA_SIG_BYTES: usize = 4_627;
/// Encoded ML-DSA-87 hybrid signature without an embedded key bundle (`4,693` bytes).
pub const HYBRID87_SIGNATURE_BYTES: usize = 1 + 64 + HYBRID87_ML_DSA_SIG_BYTES + 1;
/// Encoded ML-DSA-87 hybrid signature that also publishes the key bundle (`7,317` bytes).
pub const HYBRID87_SIGNATURE_WITH_KEY_BYTES: usize =
    HYBRID87_SIGNATURE_BYTES + HYBRID87_KEY_BUNDLE_BYTES;

/// FIPS 204 context string separating Credits account signatures from any other ML-DSA use.
pub const HYBRID_ML_DSA_CONTEXT: &[u8] = b"XCR.HYBRID.ACCOUNT.V1";

const KEY_BUNDLE_TAG: &str = "XCR.HYBRID.KEY_BUNDLE.V1";
const ML_DSA_XI_TAG: &str = "XCR.HYBRID.ML_DSA_XI.V1";
const SCHNORR_SK_TAG: &str = "XCR.FAST_SIG.SK.V2";

/// The full public key material of a hybrid account: Schnorr key ‖ ML-DSA-65 key (1,984 B)
/// plus its cached 32-byte commitment computed once on construction.
///
/// Pre-expanded ~37 KB [`PreparedMlDsaPublicKey`] matrices are deliberately **not** stored inside
/// `HybridKeyBundle` so holding or cloning millions of bundles cannot exhaust RAM; pass a shared
/// [`PreparedKeyCache`] to [`verify_hybrid_with_cache`] for fast repeated verification.
#[derive(Clone)]
pub struct HybridKeyBundle {
    schnorr_pk: [u8; HYBRID_SCHNORR_PK_BYTES],
    ml_dsa_pk: Box<[u8]>,
    commitment: Hash32,
}

impl PartialEq for HybridKeyBundle {
    fn eq(&self, other: &Self) -> bool {
        self.commitment == other.commitment
            && self.schnorr_pk == other.schnorr_pk
            && self.ml_dsa_pk == other.ml_dsa_pk
    }
}

impl Eq for HybridKeyBundle {}

impl HybridKeyBundle {
    /// Builds a bundle, rejecting a wrong-length ML-DSA key or a Schnorr key that isn't a valid
    /// prime-order curve point.
    pub fn from_parts(schnorr_pk: [u8; HYBRID_SCHNORR_PK_BYTES], ml_dsa_pk: &[u8]) -> Option<Self> {
        if ml_dsa_pk.len() != HYBRID_ML_DSA_PK_BYTES
            || !EdwardsPoint::from_bytes(&schnorr_pk).is_some_and(|p| p.is_prime_order())
        {
            return None;
        }
        let commitment = domain_hash(
            KEY_BUNDLE_TAG,
            &[
                &[SignatureScheme::HybridSchnorr25519MlDsa65 as u8],
                &schnorr_pk,
                ml_dsa_pk,
            ],
        );
        Some(Self {
            schnorr_pk,
            ml_dsa_pk: ml_dsa_pk.into(),
            commitment,
        })
    }

    #[inline]
    pub const fn schnorr_public_key(&self) -> &[u8; HYBRID_SCHNORR_PK_BYTES] {
        &self.schnorr_pk
    }

    #[inline]
    pub fn ml_dsa_public_key(&self) -> &[u8] {
        &self.ml_dsa_pk
    }

    /// Expands this bundle's ML-DSA-65 public key without retaining the ~37 KB result inside the
    /// bundle. Prefer [`PreparedKeyCache::get_or_prepare`] for bounded reuse.
    #[inline]
    pub fn prepare_ml_dsa_key(&self) -> PreparedMlDsaPublicKey {
        #[allow(clippy::expect_used)]
        // INVARIANT: HybridKeyBundle validates ML-DSA-65 public key length on construction.
        ML_DSA_65
            .prepare_public_key(&self.ml_dsa_pk)
            .expect("HybridKeyBundle enforces ML-DSA-65 public key length")
    }

    /// The 32-byte value stored on-chain as the account's [`crate::PublicKey::merkle_root`] and
    /// hashed into its address (D4). Computed once on construction.
    #[inline]
    pub const fn commitment(&self) -> Hash32 {
        self.commitment
    }

    /// `schnorr_pk (32) ‖ ml_dsa_pk (1,952)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_KEY_BUNDLE_BYTES);
        out.extend_from_slice(&self.schnorr_pk);
        out.extend_from_slice(&self.ml_dsa_pk);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != HYBRID_KEY_BUNDLE_BYTES {
            return None;
        }
        let mut schnorr_pk = [0u8; HYBRID_SCHNORR_PK_BYTES];
        schnorr_pk.copy_from_slice(&bytes[..HYBRID_SCHNORR_PK_BYTES]);
        Self::from_parts(schnorr_pk, &bytes[HYBRID_SCHNORR_PK_BYTES..])
    }
}

impl fmt::Debug for HybridKeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKeyBundle")
            .field("commitment", &self.commitment().to_hex())
            .finish_non_exhaustive()
    }
}

/// Secret half of a hybrid account key. Both halves are zeroized on drop.
///
/// Intentionally omits public `Clone` (`clone_secret` is crate-private for `Keypair::try_clone`).
pub(crate) struct HybridSecret {
    schnorr_secret: Scalar,
    ml_dsa_sk: MlDsaSecretKey,
    bundle: HybridKeyBundle,
    commitment: Hash32,
}

impl HybridSecret {
    pub(crate) fn clone_secret(&self) -> Self {
        Self {
            schnorr_secret: self.schnorr_secret,
            ml_dsa_sk: self.ml_dsa_sk.clone_secret(),
            bundle: self.bundle.clone(),
            commitment: self.commitment,
        }
    }
}

impl Drop for HybridSecret {
    fn drop(&mut self) {
        crate::zeroize_bytes(&mut self.schnorr_secret.0);
    }
}

impl HybridSecret {
    /// Deterministically derives both halves from a 32-byte master seed, so a wallet restored
    /// from its 24-word backup regains the same hybrid account.
    pub(crate) fn from_seed(master_seed: &[u8; 32]) -> Self {
        let schnorr_secret = Scalar::hash_from_parts(
            SCHNORR_SK_TAG,
            &[
                &[SignatureScheme::HybridSchnorr25519MlDsa65 as u8],
                master_seed,
            ],
        );
        let schnorr_pk = EdwardsPoint::mul_basepoint_ct(&schnorr_secret).to_bytes();
        let mut xi = domain_hash(ML_DSA_XI_TAG, &[master_seed]).0;
        let (ml_dsa_pk, ml_dsa_sk) = ML_DSA_65.keygen_internal(&xi);
        crate::zeroize_slice(&mut xi[..]);
        #[allow(clippy::expect_used)]
        // INVARIANT: keygen_internal produces exact ML-DSA-65 key length and prime-order Schnorr pk.
        let bundle = HybridKeyBundle::from_parts(schnorr_pk, &ml_dsa_pk)
            .expect("freshly generated hybrid key bundle is well-formed");
        let commitment = bundle.commitment();
        Self {
            schnorr_secret,
            ml_dsa_sk,
            bundle,
            commitment,
        }
    }

    #[inline]
    pub(crate) const fn schnorr_secret(&self) -> &Scalar {
        &self.schnorr_secret
    }

    #[inline]
    pub(crate) const fn bundle(&self) -> &HybridKeyBundle {
        &self.bundle
    }

    #[inline]
    pub(crate) const fn commitment(&self) -> Hash32 {
        self.commitment
    }

    /// Produces `(schnorr_sig64, ml_dsa_sig)` with Schnorr over `commitment ‖ message` and
    /// ML-DSA-65 over `commitment ‖ sig64 ‖ message` using [`HYBRID_ML_DSA_CONTEXT`]. Both halves
    /// are hedged with fresh OS randomness.
    pub(crate) fn sign(&self, message: &[u8]) -> ([u8; 64], Box<[u8]>) {
        self.sign_with_context(message, HYBRID_ML_DSA_CONTEXT)
    }

    /// Same as [`Self::sign`], but with an explicit FIPS 204 ML-DSA context string (e.g.
    /// `XCR.HS.V3.AUTH` for transport handshakes).
    pub(crate) fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> ([u8; 64], Box<[u8]>) {
        let mut aux_schnorr = os_random_32();
        let mut raw_os = os_random_32();
        let out = self.sign_with_aux_and_context(message, &aux_schnorr, &raw_os, context);
        crate::zeroize_bytes(&mut aux_schnorr);
        crate::zeroize_bytes(&mut raw_os);
        out
    }

    /// Deterministic hybrid signing for freeze golden vectors: fixed Schnorr hedge aux and
    /// fixed 32-byte ML-DSA `rnd` input (then mixed under `XCR.HYBRID.MLDSA_RND.V1` as usual).
    /// Production wallets must use [`Self::sign`] (OS-hedged).
    pub(crate) fn sign_with_aux(
        &self,
        message: &[u8],
        schnorr_aux: &[u8; 32],
        ml_dsa_os_rnd: &[u8; 32],
    ) -> ([u8; 64], Box<[u8]>) {
        self.sign_with_aux_and_context(message, schnorr_aux, ml_dsa_os_rnd, HYBRID_ML_DSA_CONTEXT)
    }

    fn sign_with_aux_and_context(
        &self,
        message: &[u8],
        schnorr_aux: &[u8; 32],
        ml_dsa_os_rnd: &[u8; 32],
        context: &[u8],
    ) -> ([u8; 64], Box<[u8]>) {
        let schnorr_bound = bound_message(&self.commitment, message);
        let sig64 = crate::schnorr25519::schnorr_sign_hedged(
            &self.schnorr_secret,
            &self.bundle.schnorr_pk,
            &schnorr_bound,
            schnorr_aux,
        );
        // Commit ML-DSA-65 to `sig64` so recovering `schnorr_sk` cannot malleate `sig64`.
        let ml_bound = ml_dsa_bound_message(&self.commitment, &sig64, message);
        let mut hedged_ml_rnd = domain_hash(
            "XCR.HYBRID.MLDSA_RND.V1",
            &[&self.ml_dsa_sk.as_bytes()[..64], &ml_bound, ml_dsa_os_rnd],
        )
        .0;
        #[allow(clippy::expect_used)]
        // INVARIANT: self.ml_dsa_sk is exact ML-DSA-65 length and internal callers pass constant <=255B contexts.
        let ml_dsa_sig = ML_DSA_65
            .sign(
                self.ml_dsa_sk.as_bytes(),
                &ml_bound,
                context,
                &hedged_ml_rnd,
            )
            .expect("ML-DSA-65 secret key and context have valid lengths");
        crate::zeroize_bytes(&mut hedged_ml_rnd);
        (sig64, ml_dsa_sig.into_boxed_slice())
    }
}

/// Classical-break spend-auth policy for hybrid accounts: verification is **AND** (Schnorr and
/// ML-DSA-65 must both verify). A classical-only signature never authorizes a hybrid spend.
pub const HYBRID_SPEND_AUTH_POLICY: &str = "AND";

/// Verifies both halves of a hybrid signature against `bundle`, after checking that `bundle`
/// is the one committed to by `expected_commitment`. Returns `true` only if **both** verify.
///
/// Short-circuits if the Schnorr half fails (all verification inputs are public) to prevent
/// unnecessary ML-DSA-65 CPU work on invalid signatures.
pub(crate) fn verify_hybrid(
    expected_commitment: &Hash32,
    bundle: &HybridKeyBundle,
    message: &[u8],
    sig64: &[u8; 64],
    ml_dsa_sig: &[u8],
) -> bool {
    verify_hybrid_with_context(
        expected_commitment,
        bundle,
        message,
        sig64,
        ml_dsa_sig,
        HYBRID_ML_DSA_CONTEXT,
        None,
    )
}

/// Verifies both halves of a hybrid signature with an explicit ML-DSA context string and optional
/// bounded [`PreparedKeyCache`].
pub(crate) fn verify_hybrid_with_context(
    expected_commitment: &Hash32,
    bundle: &HybridKeyBundle,
    message: &[u8],
    sig64: &[u8; 64],
    ml_dsa_sig: &[u8],
    context: &[u8],
    cache: Option<&PreparedKeyCache>,
) -> bool {
    if !crate::ct_eq_slice(
        bundle.commitment().as_bytes(),
        expected_commitment.as_bytes(),
    ) || ml_dsa_sig.len() != HYBRID_ML_DSA_SIG_BYTES
    {
        return false;
    }
    let schnorr_bound = bound_message(expected_commitment, message);
    // `HybridKeyBundle::from_parts` already verified `schnorr_pk.is_prime_order()`.
    // Verification inputs are public, so short-circuiting avoids DoS via bogus signatures.
    if !schnorr_verify_validated_pk(&bundle.schnorr_pk, &schnorr_bound, sig64) {
        return false;
    }
    let ml_bound = ml_dsa_bound_message(expected_commitment, sig64, message);
    match cache {
        Some(c) => {
            let prepared = c.get_or_prepare(bundle);
            ML_DSA_65.verify_prepared(&prepared, &ml_bound, context, ml_dsa_sig)
        }
        None => ML_DSA_65.verify(&bundle.ml_dsa_pk, &ml_bound, context, ml_dsa_sig),
    }
}

/// Verifies a [`crate::Signature::Hybrid`] against `bundle` using a shared bounded
/// [`PreparedKeyCache`] so repeated checks avoid recomputing the ~37 KB ML-DSA-65 NTT matrix
/// without retaining it inside `bundle`.
#[must_use]
pub fn verify_hybrid_with_cache(
    bundle: &HybridKeyBundle,
    message: &[u8],
    sig: &crate::Signature,
    cache: &PreparedKeyCache,
) -> bool {
    let crate::Signature::Hybrid {
        sig64,
        ml_dsa_sig,
        key_bundle,
    } = sig
    else {
        return false;
    };
    if key_bundle
        .as_deref()
        .is_some_and(|embedded| embedded != bundle)
    {
        return false;
    }
    let commitment = bundle.commitment();
    verify_hybrid_with_context(
        &commitment,
        bundle,
        message,
        sig64,
        ml_dsa_sig,
        HYBRID_ML_DSA_CONTEXT,
        Some(cache),
    )
}

fn bound_message(commitment: &Hash32, message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + message.len());
    out.extend_from_slice(commitment.as_bytes());
    out.extend_from_slice(message);
    out
}

fn ml_dsa_bound_message(commitment: &Hash32, sig64: &[u8; 64], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + 64 + message.len());
    out.extend_from_slice(commitment.as_bytes());
    out.extend_from_slice(sig64);
    out.extend_from_slice(message);
    out
}

/// Full public key material of an ML-DSA-87 hybrid account (`Q-01` suite `0x02`):
/// Schnorr key (32 B) ‖ ML-DSA-87 key (2,592 B) plus its cached 32-byte commitment.
#[derive(Clone)]
pub struct HybridKeyBundle87 {
    schnorr_pk: [u8; HYBRID_SCHNORR_PK_BYTES],
    ml_dsa_pk: Box<[u8]>,
    commitment: Hash32,
}

impl PartialEq for HybridKeyBundle87 {
    fn eq(&self, other: &Self) -> bool {
        self.commitment == other.commitment
            && self.schnorr_pk == other.schnorr_pk
            && self.ml_dsa_pk == other.ml_dsa_pk
    }
}

impl Eq for HybridKeyBundle87 {}

impl fmt::Debug for HybridKeyBundle87 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKeyBundle87")
            .field("commitment", &self.commitment.to_hex())
            .finish_non_exhaustive()
    }
}

impl HybridKeyBundle87 {
    pub fn from_parts(schnorr_pk: [u8; HYBRID_SCHNORR_PK_BYTES], ml_dsa_pk: &[u8]) -> Option<Self> {
        if ml_dsa_pk.len() != HYBRID87_ML_DSA_PK_BYTES
            || !EdwardsPoint::from_bytes(&schnorr_pk).is_some_and(|p| p.is_prime_order())
        {
            return None;
        }
        let commitment = domain_hash(
            KEY_BUNDLE_TAG,
            &[
                &[SignatureScheme::HybridMlDsa87 as u8],
                &schnorr_pk,
                ml_dsa_pk,
            ],
        );
        Some(Self {
            schnorr_pk,
            ml_dsa_pk: ml_dsa_pk.into(),
            commitment,
        })
    }

    #[inline]
    pub const fn schnorr_public_key(&self) -> &[u8; HYBRID_SCHNORR_PK_BYTES] {
        &self.schnorr_pk
    }

    #[inline]
    pub fn ml_dsa_public_key(&self) -> &[u8] {
        &self.ml_dsa_pk
    }

    #[inline]
    pub const fn commitment(&self) -> Hash32 {
        self.commitment
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID87_KEY_BUNDLE_BYTES);
        out.extend_from_slice(&self.schnorr_pk);
        out.extend_from_slice(&self.ml_dsa_pk);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != HYBRID87_KEY_BUNDLE_BYTES {
            return None;
        }
        let mut schnorr_pk = [0u8; HYBRID_SCHNORR_PK_BYTES];
        schnorr_pk.copy_from_slice(&bytes[..HYBRID_SCHNORR_PK_BYTES]);
        Self::from_parts(schnorr_pk, &bytes[HYBRID_SCHNORR_PK_BYTES..])
    }
}

/// Secret half of a `HybridMlDsa87` account key (`Q-01` `0x02`). Zeroized on drop.
///
/// Intentionally omits public `Clone` (`clone_secret` is crate-private for `Keypair::try_clone`).
pub(crate) struct HybridSecret87 {
    schnorr_secret: Scalar,
    ml_dsa_sk: MlDsaSecretKey,
    bundle: HybridKeyBundle87,
    commitment: Hash32,
}

impl HybridSecret87 {
    pub(crate) fn clone_secret(&self) -> Self {
        Self {
            schnorr_secret: self.schnorr_secret,
            ml_dsa_sk: self.ml_dsa_sk.clone_secret(),
            bundle: self.bundle.clone(),
            commitment: self.commitment,
        }
    }
}

impl Drop for HybridSecret87 {
    fn drop(&mut self) {
        crate::zeroize_bytes(&mut self.schnorr_secret.0);
    }
}

impl HybridSecret87 {
    pub(crate) fn from_seed(master_seed: &[u8; 32]) -> Self {
        let schnorr_secret = Scalar::hash_from_parts(
            SCHNORR_SK_TAG,
            &[&[SignatureScheme::HybridMlDsa87 as u8], master_seed],
        );
        let schnorr_pk = EdwardsPoint::mul_basepoint_ct(&schnorr_secret).to_bytes();
        let mut xi = domain_hash(
            ML_DSA_XI_TAG,
            &[&[SignatureScheme::HybridMlDsa87 as u8], master_seed],
        )
        .0;
        let (ml_dsa_pk, ml_dsa_sk) = ML_DSA_87.keygen_internal(&xi);
        crate::zeroize_slice(&mut xi[..]);
        #[allow(clippy::expect_used)]
        // INVARIANT: keygen_internal produces exact ML-DSA-87 key length and prime-order Schnorr pk.
        let bundle = HybridKeyBundle87::from_parts(schnorr_pk, &ml_dsa_pk)
            .expect("freshly generated hybrid-87 key bundle is well-formed");
        let commitment = bundle.commitment();
        Self {
            schnorr_secret,
            ml_dsa_sk,
            bundle,
            commitment,
        }
    }

    #[inline]
    pub(crate) const fn bundle(&self) -> &HybridKeyBundle87 {
        &self.bundle
    }

    #[inline]
    pub(crate) const fn commitment(&self) -> Hash32 {
        self.commitment
    }

    pub(crate) fn sign(&self, message: &[u8]) -> ([u8; 64], Box<[u8]>) {
        self.sign_with_context(message, HYBRID_ML_DSA_CONTEXT)
    }

    pub(crate) fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> ([u8; 64], Box<[u8]>) {
        let mut aux_schnorr = os_random_32();
        let mut raw_os = os_random_32();
        let schnorr_bound = bound_message(&self.commitment, message);
        let sig64 = crate::schnorr25519::schnorr_sign_hedged(
            &self.schnorr_secret,
            &self.bundle.schnorr_pk,
            &schnorr_bound,
            &aux_schnorr,
        );
        let ml_bound = ml_dsa_bound_message(&self.commitment, &sig64, message);
        let mut hedged_ml_rnd = domain_hash(
            "XCR.HYBRID.MLDSA_RND.V1",
            &[&self.ml_dsa_sk.as_bytes()[..64], &ml_bound, &raw_os],
        )
        .0;
        #[allow(clippy::expect_used)]
        // INVARIANT: self.ml_dsa_sk is exact ML-DSA-87 length and internal callers pass constant <=255B contexts.
        let ml_dsa_sig = ML_DSA_87
            .sign(
                self.ml_dsa_sk.as_bytes(),
                &ml_bound,
                context,
                &hedged_ml_rnd,
            )
            .expect("ML-DSA-87 secret key and context have valid lengths");
        crate::zeroize_bytes(&mut aux_schnorr);
        crate::zeroize_bytes(&mut raw_os);
        crate::zeroize_bytes(&mut hedged_ml_rnd);
        (sig64, ml_dsa_sig.into_boxed_slice())
    }
}

/// Verifies both halves of a `HybridMlDsa87` signature against `bundle`.
pub(crate) fn verify_hybrid87(
    expected_commitment: &Hash32,
    bundle: &HybridKeyBundle87,
    message: &[u8],
    sig64: &[u8; 64],
    ml_dsa_sig: &[u8],
    cache: Option<&PreparedKeyCache>,
) -> bool {
    verify_hybrid87_with_context(
        expected_commitment,
        bundle,
        message,
        sig64,
        ml_dsa_sig,
        HYBRID_ML_DSA_CONTEXT,
        cache,
    )
}

/// Verifies both halves of a `HybridMlDsa87` signature against `bundle` under an explicit FIPS 204
/// context string.
pub(crate) fn verify_hybrid87_with_context(
    expected_commitment: &Hash32,
    bundle: &HybridKeyBundle87,
    message: &[u8],
    sig64: &[u8; 64],
    ml_dsa_sig: &[u8],
    context: &[u8],
    cache: Option<&PreparedKeyCache>,
) -> bool {
    if !crate::ct_eq_slice(
        bundle.commitment().as_bytes(),
        expected_commitment.as_bytes(),
    ) || ml_dsa_sig.len() != HYBRID87_ML_DSA_SIG_BYTES
    {
        return false;
    }
    let schnorr_bound = bound_message(expected_commitment, message);
    if !schnorr_verify_validated_pk(&bundle.schnorr_pk, &schnorr_bound, sig64) {
        return false;
    }
    let ml_bound = ml_dsa_bound_message(expected_commitment, sig64, message);
    match cache {
        Some(c) => {
            let prepared = c.get_or_prepare87(bundle);
            ML_DSA_87.verify_prepared(&prepared, &ml_bound, context, ml_dsa_sig)
        }
        None => ML_DSA_87.verify(&bundle.ml_dsa_pk, &ml_bound, context, ml_dsa_sig),
    }
}

/// Why [`verify_account_spend`] rejected a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpendSignatureError {
    /// The signature doesn't verify for this account.
    Invalid,
    /// A hybrid account has no key bundle in chain state yet, and this signature doesn't
    /// publish one. The wallet should re-sign with
    /// [`crate::Keypair::sign_publishing_key_bundle`].
    KeyBundleRequired,
}

impl fmt::Display for SpendSignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid account signature",
            Self::KeyBundleRequired => {
                "hybrid account key bundle not yet on chain: re-sign publishing the key bundle"
            }
        })
    }
}

impl core::error::Error for SpendSignatureError {}

/// The single rule every ledger uses to check an account's spend signature (D4).
///
/// - **Non-hybrid accounts:** plain [`crate::PublicKey::verify`].
/// - **Hybrid account with a bundle in chain state (`stored_bundle`):** both halves are checked
///   against it. A signature that also embeds a bundle must embed the same one.
/// - **Hybrid account with no stored bundle:** only a signature that publishes a bundle
///   matching the account's commitment is accepted.
///
/// On success returns the bundle the caller must now persist (`Some` only on the first
/// accepted spend of a hybrid account), so later spends can omit it.
pub fn verify_account_spend<'s>(
    public_key: &crate::PublicKey,
    message: &[u8],
    signature: &'s crate::Signature,
    stored_bundle: Option<&HybridKeyBundle>,
) -> Result<Option<&'s HybridKeyBundle>, SpendSignatureError> {
    if public_key.scheme != SignatureScheme::HybridSchnorr25519MlDsa65 {
        return if public_key.verify(message, signature) {
            Ok(None)
        } else {
            Err(SpendSignatureError::Invalid)
        };
    }
    match stored_bundle {
        Some(bundle) => {
            if public_key.verify_with_key_bundle(message, signature, bundle) {
                Ok(None)
            } else {
                Err(SpendSignatureError::Invalid)
            }
        }
        None => match signature {
            crate::Signature::Hybrid {
                key_bundle: None, ..
            } => Err(SpendSignatureError::KeyBundleRequired),
            crate::Signature::Hybrid {
                key_bundle: Some(embedded),
                ..
            } => {
                if public_key.verify(message, signature) {
                    Ok(Some(embedded))
                } else {
                    Err(SpendSignatureError::Invalid)
                }
            }
            crate::Signature::FastSchnorr { .. }
            | crate::Signature::PqWots { .. }
            | crate::Signature::Hybrid87 { .. }
            | crate::Signature::Multisig { .. }
            | crate::Signature::SlhDsa(_) => Err(SpendSignatureError::Invalid),
        },
    }
}
