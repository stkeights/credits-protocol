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

//! Unlinkable post-quantum stealth addresses (V3) with PQ view tags, PQ Carrot (`P-03`) Janus
//! tags, optional outgoing viewing key (OVK) receipts, and unlinkable one-time claims.

use crate::constant_time::ct_eq_slice;
use crate::domain_hash::{chain_domain_hash_shake256_256, domain_hash_shake256_256};
use crate::edwards25519::{EdwardsPoint, Scalar};
use crate::hybrid_handshake::{KemSuiteId, VersionedKemEnvelope};
use crate::ml_kem::{ML_KEM_768, ML_KEM_1024, PreparedMlKemDecapsKey};
use crate::schnorr25519::{schnorr_sign_hedged, schnorr_verify};
use crate::sha256::{chain_domain_hash, domain_hash};
use crate::signing_keys::{
    Keypair, MAX_AGILE_SIG_BYTES, PublicKey, SLH_DSA_256S_WIRE_SIG_BYTES, Signature,
    SignatureScheme,
};
use crate::wots::{
    wots_one_time_keygen, wots_one_time_sign, wots_one_time_verify, wots_shake256_one_time_keygen,
    wots_shake256_one_time_sign, wots_shake256_one_time_verify,
};
use crate::wots_merkle::WOTS_CHAINS;
use crate::x25519::{is_canonical_high_order_x25519_point, x25519, x25519_basepoint};
use crate::zeroize::zeroize_bytes;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use xcr_csprng::Zeroizing;
use xcr_primitives::{Address, ChainDomain, Hash32};

/// Public stealth address shareable on invoices, profiles and QR codes (`address/private:…`).
///
/// The sender derives each output's shared secret from **both** an X25519 exchange with `scan_pub`
/// and an ML-KEM-768 encapsulation to `scan_kem_ek`, binding every receiver public key to prevent
/// key-substitution (`MAL-BIND-PK`). `spend_schnorr_pk` is the prime-order Edwards25519 half of
/// the recipient's hybrid spend key (used for additive one-time key derivation
/// `ot_schnorr_pk = spend_schnorr_pk + t * B`), and `spend_pub` is the full
/// `HybridKeyBundle::commitment`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthMetaAddress {
    pub scan_pub: [u8; 32],
    /// ML-KEM-768 encapsulation key (1,184 bytes).
    pub scan_kem_ek: Vec<u8>,
    /// Prime-order Edwards25519 public key half of the recipient's hybrid spend key (32 bytes).
    pub spend_schnorr_pk: [u8; 32],
    /// Commitment to the hybrid spend key bundle (`HybridKeyBundle::commitment`, 32 bytes).
    pub spend_pub: [u8; 32],
}

/// ML-KEM-768 encapsulation key length inside a [`StealthMetaAddress`].
pub const STEALTH_KEM_EK_BYTES: usize = ML_KEM_768.encapsulation_key_bytes;
/// ML-KEM-768 ciphertext length inside a [`StealthOutput`].
pub const STEALTH_KEM_CT_BYTES: usize = ML_KEM_768.ciphertext_bytes;
/// Encoded meta-address length: `scan_pub ‖ scan_kem_ek ‖ spend_schnorr_pk ‖ spend_pub` (1,280 B).
pub const STEALTH_META_ADDRESS_BYTES: usize = 32 + STEALTH_KEM_EK_BYTES + 32 + 32;
/// Longest printed private address: `address/private:` + hex(meta) + 8-hex checksum.
pub const STEALTH_URI_MAX_LEN: usize =
    crate::address_text::WORD_PRIVATE.len() + 1 + 2 * STEALTH_META_ADDRESS_BYTES + 8;

/// Exact encoded byte length of a [`StealthClaim::Unlinkable`] (`2,305` bytes).
pub const STEALTH_UNLINKABLE_CLAIM_BYTES: usize = 1 + 32 + 64 + 32 + 32 + WOTS_CHAINS * 32;

/// Maximum canonical byte length of a suite-agile [`StealthClaim`] (`36,864` bytes), accommodating
/// [`StealthClaim::PostLatticeSpendBound`] (`SLH-DSA-256s` + spend-secret-mixed SHAKE256 WOTS+ =
/// `32,260 B`) as well as `HybridMlDsa87` and `HybridMlDsa65` claims (`[E-04]`).
pub const MAX_STEALTH_CLAIM_BYTES: usize = MAX_AGILE_SIG_BYTES;

/// Exact encoded byte length of a [`StealthClaim::PostLatticeSpendBound`] (`32,260` bytes):
/// `tag(1) || announcement_digest(32) || spend_root_blind(32) || pq_spend_root(32) ||
///  ot_schnorr_pk(32) || ot_schnorr_sig(64) || pq_wots_pub_seed(32) || pq_wots_root(32) ||
///  pq_wots_chains(2,144) || sig_len(2) || slh_dsa_256s_sig(29,857)`.
pub const STEALTH_POST_LATTICE_CLAIM_BYTES: usize =
    1 + 32 + 32 + 32 + 32 + 64 + 32 + 32 + WOTS_CHAINS * 32 + 2 + SLH_DSA_256S_WIRE_SIG_BYTES;

impl StealthMetaAddress {
    /// Printed prefix (`address/private:`). Prefer [`Self::to_uri`] / [`Self::from_uri`].
    pub const URI_PREFIX: &'static str = "address/private:";

    /// `scan_pub ‖ scan_kem_ek ‖ spend_schnorr_pk ‖ spend_pub`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STEALTH_META_ADDRESS_BYTES);
        out.extend_from_slice(&self.scan_pub);
        out.extend_from_slice(&self.scan_kem_ek);
        out.extend_from_slice(&self.spend_schnorr_pk);
        out.extend_from_slice(&self.spend_pub);
        out
    }

    /// Parses `scan_pub ‖ scan_kem_ek ‖ spend_schnorr_pk ‖ spend_pub`, rejecting low-order X25519
    /// `scan_pub`, invalid ML-KEM keys, and non-prime-order `spend_schnorr_pk`.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != STEALTH_META_ADDRESS_BYTES {
            return None;
        }
        let ek_end = 32 + STEALTH_KEM_EK_BYTES;
        let schnorr_end = ek_end + 32;
        let scan_pub: [u8; 32] = bytes[..32].try_into().ok()?;
        let scan_kem_ek = bytes[32..ek_end].to_vec();
        let spend_schnorr_pk: [u8; 32] = bytes[ek_end..schnorr_end].try_into().ok()?;
        let spend_pub: [u8; 32] = bytes[schnorr_end..].try_into().ok()?;
        if !is_canonical_high_order_x25519_point(&scan_pub)
            || !ML_KEM_768.check_encapsulation_key(&scan_kem_ek)
            || !EdwardsPoint::from_bytes(&spend_schnorr_pk).is_some_and(|p| p.is_prime_order())
        {
            return None;
        }
        Some(Self {
            scan_pub,
            scan_kem_ek,
            spend_schnorr_pk,
            spend_pub,
        })
    }

    /// Formats this meta-address as a shareable `address/private:…` text string.
    pub fn to_uri(&self) -> String {
        crate::address_text::format_private_address(&self.to_bytes())
    }

    /// Parses a shareable `address/private:…` text string (checksum required).
    pub fn from_uri(uri: &str) -> Option<Self> {
        let bytes =
            crate::address_text::parse_address_text(crate::address_text::WORD_PRIVATE, uri)?;
        Self::from_bytes(&bytes)
    }

    /// Prefix of a short code: the 32-byte id of a published meta-address, small enough for an
    /// instantly scannable QR code.
    pub const SHORT_CODE_PREFIX: &'static str = "xcrsid1_";

    /// Content address of this meta-address. Nodes store published addresses under it, and a
    /// payer checks that whatever a node returns hashes to it, so a node can't substitute its own.
    pub fn id(&self) -> Hash32 {
        stealth_address_id(&self.to_bytes())
    }

    /// `xcrsid1_<64-hex id>`: a short stand-in for this address once it has been published.
    pub fn short_code(&self) -> String {
        format!("{}{}", Self::SHORT_CODE_PREFIX, self.id().to_hex())
    }
}

/// The id of an encoded meta-address (`StealthMetaAddress::to_bytes`): its short-code content address.
pub fn stealth_address_id(meta_bytes: &[u8]) -> Hash32 {
    domain_hash("XCR.STEALTH.ADDRESS_ID.V1", &[meta_bytes])
}

/// Parses an `xcrsid1_<64-hex>` short code into the id it names.
pub fn parse_stealth_short_code(code: &str) -> Option<Hash32> {
    let hex = code
        .trim()
        .strip_prefix(StealthMetaAddress::SHORT_CODE_PREFIX)?;
    (hex.len() == 64).then(|| xcr_primitives::decode_hex_array::<32>(hex).map(Hash32))?
}

/// Maximum OVK receipt ciphertext length accepted by [`StealthOutput::from_bytes`].
pub const MAX_STEALTH_OUT_CIPHERTEXT_BYTES: usize = 1_024;

/// Version tag prefix for canonical V3 [`StealthOutput`] encoding.
const STEALTH_OUTPUT_VERSION: u8 = 3;

/// Fixed-size prefix + suffix byte length of an encoded V3 [`StealthOutput`] (excluding
/// `out_ciphertext`): `version (1) || ephemeral_pub (32) || kem_ciphertext (1,088) ||
/// view_tag (1) || janus_tag (16) || out_ct_len (2) || one_time_address (32) = 1,172`.
pub const STEALTH_OUTPUT_MIN_BYTES: usize = 1 + 32 + STEALTH_KEM_CT_BYTES + 1 + 16 + 2 + 32;

/// On-chain stealth output header (V3): ephemeral X25519 key, ML-KEM-768 ciphertext, 1-byte
/// post-quantum view tag, 16-byte PQ Carrot (`P-03`) Janus tag, optional OVK receipt ciphertext,
/// and the unlinkable one-time address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthOutput {
    pub ephemeral_pub: [u8; 32],
    /// ML-KEM-768 ciphertext (1,088 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// 1-byte post-quantum view tag derived from the **combined** X25519 + ML-KEM-768 shared
    /// secret ([`compute_view_tag_v2`]).
    ///
    /// Scan-speed trade-off: scanners must decapsulate ML-KEM-768 before checking this tag
    /// (avoiding a quantum oracle where breaking X25519 alone reveals 1-byte matches), while still
    /// early-rejecting ~255/256 non-matching outputs before Edwards point derivation and WOTS+
    /// key generation.
    pub view_tag: u8,
    /// 16-byte PQ Carrot (`P-03`) Janus-attack authentication tag over
    /// `(ephemeral_pub, kem_ciphertext, ot_schnorr_pk, pq_wots_root)`.
    pub janus_tag: [u8; 16],
    /// Optional sender outgoing-viewing-key (OVK) encrypted receipt ciphertext (`P-03` PQ Carrot).
    pub out_ciphertext: Vec<u8>,
    pub one_time_address: Address,
}

impl StealthOutput {
    /// Fallible, non-panicking canonical V3 encoding (`ID-07`):
    /// `version (1) || ephemeral_pub (32) || kem_ciphertext (1,088) || view_tag (1) ||
    ///  janus_tag (16) || out_ct_len (2 LE) || out_ciphertext || one_time_address (32)`.
    ///
    /// Returns `None` if `kem_ciphertext` is not `STEALTH_KEM_CT_BYTES` bytes or `out_ciphertext`
    /// exceeds `MAX_STEALTH_OUT_CIPHERTEXT_BYTES`.
    pub fn try_to_bytes(&self) -> Option<Vec<u8>> {
        if self.kem_ciphertext.len() != STEALTH_KEM_CT_BYTES
            || self.out_ciphertext.len() > MAX_STEALTH_OUT_CIPHERTEXT_BYTES
        {
            return None;
        }
        let mut out = Vec::with_capacity(STEALTH_OUTPUT_MIN_BYTES + self.out_ciphertext.len());
        out.push(STEALTH_OUTPUT_VERSION);
        out.extend_from_slice(&self.ephemeral_pub);
        out.extend_from_slice(&self.kem_ciphertext);
        out.push(self.view_tag);
        out.extend_from_slice(&self.janus_tag);
        out.extend_from_slice(&(self.out_ciphertext.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.out_ciphertext);
        out.extend_from_slice(self.one_time_address.as_bytes());
        Some(out)
    }

    /// Canonical V3 encoding (returns empty `Vec` instead of panicking on malformed field lengths;
    /// prefer [`Self::try_to_bytes`] on untrusted/mutable structs).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.try_to_bytes().unwrap_or_default()
    }

    /// Parses a canonical V3 [`StealthOutput`] produced by [`Self::to_bytes`], rejecting wrong
    /// versions, truncated/trailing bytes, oversized `out_ciphertext`, and non-canonical or
    /// low-order `ephemeral_pub` (`ID-07` / `M-01`).
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < STEALTH_OUTPUT_MIN_BYTES || bytes[0] != STEALTH_OUTPUT_VERSION {
            return None;
        }
        let ephemeral_pub: [u8; 32] = bytes[1..33].try_into().ok()?;
        if !is_canonical_high_order_x25519_point(&ephemeral_pub) {
            return None;
        }
        let ct_end = 33 + STEALTH_KEM_CT_BYTES;
        let kem_ciphertext = bytes[33..ct_end].to_vec();
        let view_tag = bytes[ct_end];
        let janus_end = ct_end + 1 + 16;
        let janus_tag: [u8; 16] = bytes[ct_end + 1..janus_end].try_into().ok()?;
        let out_len = u16::from_le_bytes(bytes[janus_end..janus_end + 2].try_into().ok()?) as usize;
        if out_len > MAX_STEALTH_OUT_CIPHERTEXT_BYTES {
            return None;
        }
        let out_start = janus_end + 2;
        let out_end = out_start.checked_add(out_len)?;
        if bytes.len() != out_end.checked_add(32)? {
            return None;
        }
        let out_ciphertext = bytes[out_start..out_end].to_vec();
        let one_time_address = Address(bytes[out_end..out_end + 32].try_into().ok()?);
        Some(Self {
            ephemeral_pub,
            kem_ciphertext,
            view_tag,
            janus_tag,
            out_ciphertext,
            one_time_address,
        })
    }

    /// Wraps this V3 output's `ML-KEM-768` ciphertext inside a canonical [`VersionedKemEnvelope`]
    /// (`kem_suite_id = 0x01 || u16 len || ct`).
    pub fn to_versioned_kem_envelope(&self) -> Option<VersionedKemEnvelope> {
        VersionedKemEnvelope::new_ciphertext(
            KemSuiteId::X25519MlKem768,
            self.kem_ciphertext.clone(),
        )
    }

    /// Computes a canonical SHAKE256 announcement digest over `(ephemeral_pub, kem_ciphertext)`.
    pub fn announcement_digest(&self) -> Hash32 {
        domain_hash_shake256_256(
            "XCR.STEALTH.V4.ANNOUNCEMENT",
            &[&self.ephemeral_pub, &self.kem_ciphertext],
        )
    }
}

/// Authorisation mode for a [`StealthClaim`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StealthClaimMode {
    /// Unlinkable one-time Schnorr + one-time WOTS+ claim (never publishes `spend_pub`).
    /// Note: relies on ML-KEM-768 secrecy for `pq_wots_seed`; prefer
    /// [`Self::PostLatticeSpendBound`] for Year-80 Module-LWE break survival.
    Unlinkable = 1,
    /// Explicit hybrid (`HybridMlDsa65` or `HybridMlDsa87`) spend-key claim.
    PqHybridWithSpendKey = 2,
    /// Year-80 post-lattice spend-secret-bound claim (`[E-04]`): mixes the receiver's private
    /// long-term spend secret into SHAKE256 WOTS+ AND proves ownership of the blinded long-term
    /// `SLH-DSA-256s` (`0x07`) spend root committed inside the V4 one-time address. Breaking
    /// BOTH X25519 and ML-KEM (recovering the KEM shared secret) CANNOT spend the output.
    PostLatticeSpendBound = 3,
}

/// On-chain claim witness sweeping a stealth output to a claimant account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StealthClaim {
    /// **V3 unlinkable claim:** publishes only the one-time `ot_schnorr_pk` and one-time
    /// `pq_wots_root` (zero static `spend_pub` ever published).
    ///
    /// Security properties:
    /// - **Passive observer (classical or quantum):** 100% unlinkable across claims.
    /// - **Year-10 Curve25519 CRQC attacker:** cannot forge `pq_wots_chains` while ML-KEM-768 holds.
    /// - **Year-80 Module-LWE break warning:** if BOTH X25519 and ML-KEM-768 break, `ss` becomes
    ///   recoverable from the announcement; use [`StealthOutputV4`] + [`Self::PostLatticeSpendBound`]
    ///   for Year-80 post-lattice fund safety.
    Unlinkable {
        ot_schnorr_pk: [u8; 32],
        ot_schnorr_sig: [u8; 64],
        pq_wots_pub_seed: [u8; 32],
        pq_wots_root: [u8; 32],
        pq_wots_chains: Box<[[u8; 32]; WOTS_CHAINS]>,
    },
    /// Explicit hybrid (`HybridMlDsa65` or `HybridMlDsa87`) spend-key proof **plus** mandatory
    /// one-time PQ WOTS+ authorization bound to `one_time_address` (`C-11` / `ID-01`).
    ///
    /// Requiring both the hybrid spend signature AND a valid WOTS+ signature under `pq_wots_root`
    /// prevents a Curve25519 CRQC attacker (who solves `dlog(ot_schnorr_pk)`) from substituting
    /// their own `HybridKeyBundle` and stealing V3 outputs.
    ///
    /// **Privacy warning:** publishing `spend_pub` links every claim made under this mode to the
    /// same recipient. For Year-80 post-lattice safety against a CRQC sender/viewer, use
    /// [`StealthOutputV4`] + [`Self::PostLatticeSpendBound`].
    PqHybridWithSpendKey {
        spend_pub: [u8; 32],
        tweak_scalar: [u8; 32],
        pq_wots_pub_seed: [u8; 32],
        pq_wots_root: [u8; 32],
        pq_wots_chains: Box<[[u8; 32]; WOTS_CHAINS]>,
        hybrid_signature: Vec<u8>,
    },
    /// **Year-80 / Year-150 hardened post-lattice spend claim (`[E-04]`, `[E-06]`):**
    /// proves knowledge of the recipient's long-term private `SLH-DSA-256s` spend key AND
    /// spend-secret-mixed SHAKE256 WOTS+ key (`H(domain || kem_ss || receiver_spend_secret ||
    /// announcement_digest)`), with all `pq_wots_*` parameters (`pq_wots_pub_seed`,
    /// `pq_wots_root`) cryptographically bound into the `SLH-DSA-256s` spend authorization.
    /// Knowing the KEM shared secret (even combined with breaking Curve25519 ECDLP) CANNOT spend
    /// the output.
    ///
    /// **Privacy note (A1-M5):** Before claim, two outputs sent to the same [`StealthMetaAddressV4`]
    /// carry distinct, unlinkable on-chain `one_time_address` and blinded `spend_auth_commit`
    /// values. On claim, verifying a non-homomorphic `SLH-DSA-256s` signature without a STARK
    /// reveals that output's `pq_spend_root`; for full claim-time post-lattice unlinkability
    /// across unrelated payments, derive a per-invoice meta-address with
    /// [`StealthKeypairV4::diversified_meta_address`] (each diversifier produces an independent,
    /// unlinkable `SLH-DSA-256s` `pq_spend_root`) or receive via the shielded STARK pool.
    PostLatticeSpendBound {
        announcement_digest: [u8; 32],
        spend_root_blind: [u8; 32],
        pq_spend_root: [u8; 32],
        ot_schnorr_pk: [u8; 32],
        ot_schnorr_sig: [u8; 64],
        pq_wots_pub_seed: [u8; 32],
        pq_wots_root: [u8; 32],
        pq_wots_chains: Box<[[u8; 32]; WOTS_CHAINS]>,
        slh_dsa_256s_sig: Vec<u8>,
    },
}

impl StealthClaim {
    #[inline]
    pub const fn mode(&self) -> StealthClaimMode {
        match self {
            Self::Unlinkable { .. } => StealthClaimMode::Unlinkable,
            Self::PqHybridWithSpendKey { .. } => StealthClaimMode::PqHybridWithSpendKey,
            Self::PostLatticeSpendBound { .. } => StealthClaimMode::PostLatticeSpendBound,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Unlinkable {
                ot_schnorr_pk,
                ot_schnorr_sig,
                pq_wots_pub_seed,
                pq_wots_root,
                pq_wots_chains,
            } => {
                let mut out = Vec::with_capacity(STEALTH_UNLINKABLE_CLAIM_BYTES);
                out.push(StealthClaimMode::Unlinkable as u8);
                out.extend_from_slice(ot_schnorr_pk);
                out.extend_from_slice(ot_schnorr_sig);
                out.extend_from_slice(pq_wots_pub_seed);
                out.extend_from_slice(pq_wots_root);
                for c in pq_wots_chains.iter() {
                    out.extend_from_slice(c);
                }
                out
            }
            Self::PqHybridWithSpendKey {
                spend_pub,
                tweak_scalar,
                pq_wots_pub_seed,
                pq_wots_root,
                pq_wots_chains,
                hybrid_signature,
            } => {
                let mut out = Vec::with_capacity(
                    1 + 32 + 32 + 32 + 32 + WOTS_CHAINS * 32 + hybrid_signature.len(),
                );
                out.push(StealthClaimMode::PqHybridWithSpendKey as u8);
                out.extend_from_slice(spend_pub);
                out.extend_from_slice(tweak_scalar);
                out.extend_from_slice(pq_wots_pub_seed);
                out.extend_from_slice(pq_wots_root);
                for c in pq_wots_chains.iter() {
                    out.extend_from_slice(c);
                }
                out.extend_from_slice(hybrid_signature);
                out
            }
            Self::PostLatticeSpendBound {
                announcement_digest,
                spend_root_blind,
                pq_spend_root,
                ot_schnorr_pk,
                ot_schnorr_sig,
                pq_wots_pub_seed,
                pq_wots_root,
                pq_wots_chains,
                slh_dsa_256s_sig,
            } => {
                let mut out = Vec::with_capacity(
                    1 + 32
                        + 32
                        + 32
                        + 32
                        + 64
                        + 32
                        + 32
                        + WOTS_CHAINS * 32
                        + 2
                        + slh_dsa_256s_sig.len(),
                );
                out.push(StealthClaimMode::PostLatticeSpendBound as u8);
                out.extend_from_slice(announcement_digest);
                out.extend_from_slice(spend_root_blind);
                out.extend_from_slice(pq_spend_root);
                out.extend_from_slice(ot_schnorr_pk);
                out.extend_from_slice(ot_schnorr_sig);
                out.extend_from_slice(pq_wots_pub_seed);
                out.extend_from_slice(pq_wots_root);
                for c in pq_wots_chains.iter() {
                    out.extend_from_slice(c);
                }
                out.extend_from_slice(&(slh_dsa_256s_sig.len() as u16).to_le_bytes());
                out.extend_from_slice(slh_dsa_256s_sig);
                out
            }
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let &tag = bytes.first()?;
        if tag == StealthClaimMode::Unlinkable as u8 {
            if bytes.len() != STEALTH_UNLINKABLE_CLAIM_BYTES {
                return None;
            }
            let ot_schnorr_pk: [u8; 32] = bytes[1..33].try_into().ok()?;
            let ot_schnorr_sig: [u8; 64] = bytes[33..97].try_into().ok()?;
            let pq_wots_pub_seed: [u8; 32] = bytes[97..129].try_into().ok()?;
            let pq_wots_root: [u8; 32] = bytes[129..161].try_into().ok()?;
            let mut chains = Box::new([[0u8; 32]; WOTS_CHAINS]);
            let mut pos = 161;
            for slot in chains.iter_mut() {
                slot.copy_from_slice(&bytes[pos..pos + 32]);
                pos += 32;
            }
            return Some(Self::Unlinkable {
                ot_schnorr_pk,
                ot_schnorr_sig,
                pq_wots_pub_seed,
                pq_wots_root,
                pq_wots_chains: chains,
            });
        }
        if tag == StealthClaimMode::PqHybridWithSpendKey as u8 {
            let fixed = 1 + 32 + 32 + 32 + 32 + WOTS_CHAINS * 32;
            if bytes.len() <= fixed || bytes.len() > MAX_STEALTH_CLAIM_BYTES {
                return None;
            }
            let spend_pub: [u8; 32] = bytes[1..33].try_into().ok()?;
            let tweak_scalar: [u8; 32] = bytes[33..65].try_into().ok()?;
            let pq_wots_pub_seed: [u8; 32] = bytes[65..97].try_into().ok()?;
            let pq_wots_root: [u8; 32] = bytes[97..129].try_into().ok()?;
            let mut chains = Box::new([[0u8; 32]; WOTS_CHAINS]);
            let mut pos = 129;
            for slot in chains.iter_mut() {
                slot.copy_from_slice(&bytes[pos..pos + 32]);
                pos += 32;
            }
            return Some(Self::PqHybridWithSpendKey {
                spend_pub,
                tweak_scalar,
                pq_wots_pub_seed,
                pq_wots_root,
                pq_wots_chains: chains,
                hybrid_signature: bytes[pos..].to_vec(),
            });
        }
        if tag == StealthClaimMode::PostLatticeSpendBound as u8 {
            let fixed_prefix = 1 + 32 + 32 + 32 + 32 + 64 + 32 + 32 + WOTS_CHAINS * 32;
            if bytes.len() < fixed_prefix + 2 || bytes.len() > MAX_STEALTH_CLAIM_BYTES {
                return None;
            }
            let announcement_digest: [u8; 32] = bytes[1..33].try_into().ok()?;
            let spend_root_blind: [u8; 32] = bytes[33..65].try_into().ok()?;
            let pq_spend_root: [u8; 32] = bytes[65..97].try_into().ok()?;
            let ot_schnorr_pk: [u8; 32] = bytes[97..129].try_into().ok()?;
            let ot_schnorr_sig: [u8; 64] = bytes[129..193].try_into().ok()?;
            let pq_wots_pub_seed: [u8; 32] = bytes[193..225].try_into().ok()?;
            let pq_wots_root: [u8; 32] = bytes[225..257].try_into().ok()?;
            let mut chains = Box::new([[0u8; 32]; WOTS_CHAINS]);
            let mut pos = 257;
            for slot in chains.iter_mut() {
                slot.copy_from_slice(&bytes[pos..pos + 32]);
                pos += 32;
            }
            let sig_len = usize::from(u16::from_le_bytes([bytes[pos], bytes[pos + 1]]));
            pos += 2;
            if sig_len != SLH_DSA_256S_WIRE_SIG_BYTES || bytes.len() != pos.checked_add(sig_len)? {
                return None;
            }
            return Some(Self::PostLatticeSpendBound {
                announcement_digest,
                spend_root_blind,
                pq_spend_root,
                ot_schnorr_pk,
                ot_schnorr_sig,
                pq_wots_pub_seed,
                pq_wots_root,
                pq_wots_chains: chains,
                slh_dsa_256s_sig: bytes[pos..pos + sig_len].to_vec(),
            });
        }
        None
    }
}

/// Recipient's private stealth keys: X25519 + ML-KEM-768 scanning keys and a hybrid spend key.
pub struct StealthKeypair {
    scan_secret: [u8; 32],
    prepared_kem_dk: PreparedMlKemDecapsKey,
    spend_seed: [u8; 32],
    spend_kp: Keypair,
    meta: StealthMetaAddress,
}

impl Clone for StealthKeypair {
    fn clone(&self) -> Self {
        Self {
            scan_secret: self.scan_secret,
            prepared_kem_dk: self.prepared_kem_dk.clone(),
            spend_seed: self.spend_seed,
            #[allow(clippy::expect_used)] // INVARIANT: StealthKeypair always constructs spend_kp as HybridSchnorr25519MlDsa65.
            spend_kp: self
                .spend_kp
                .try_clone()
                .expect("stealth spend keys are hybrid/stateless"),
            meta: self.meta.clone(),
        }
    }
}

impl Drop for StealthKeypair {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.scan_secret);
        zeroize_bytes(&mut self.spend_seed);
    }
}

/// Combines both shared secrets with the full transcript and all receiver public keys
/// (fixing `MAL-BIND-PK`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn derive_stealth_shared_secret(
    x25519_shared: &[u8; 32],
    kem_shared: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    kem_ciphertext: &[u8],
    scan_pub: &[u8; 32],
    scan_kem_ek: &[u8],
    spend_schnorr_pk: &[u8; 32],
    spend_pub: &[u8; 32],
) -> Hash32 {
    domain_hash(
        "XCR.STEALTH.SHARED.V3",
        &[
            x25519_shared,
            kem_shared,
            ephemeral_pub,
            kem_ciphertext,
            scan_pub,
            scan_kem_ek,
            spend_schnorr_pk,
            spend_pub,
        ],
    )
}

#[inline]
fn stealth_tweak_scalar(ss: &[u8; 32]) -> Scalar {
    Scalar::hash_from_parts("XCR.STEALTH.TWEAK.V3", &[ss])
}

#[inline]
fn stealth_pq_wots_params(ss: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let seed = domain_hash("XCR.STEALTH.PQ_WOTS_SEED.V3", &[ss]).0;
    let pub_seed = domain_hash("XCR.STEALTH.PQ_WOTS_PUB.V3", &[ss]).0;
    let root = wots_one_time_keygen(&seed, &pub_seed);
    (seed, pub_seed, root)
}

#[inline]
fn stealth_memo_key_v3(ss: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.STEALTH.MEMO_KEY.V3", &[ss]).0
}

/// Derives a decoupled, domain-separated V3 memo encryption key directly from the post-quantum
/// KEM shared secret and output announcement (`XCR.STEALTH.MEMO_KEY_KEM.V3`), ensuring on-chain
/// claims can never expose encrypted payment memos (`C-12` / `ID-12`).
#[inline]
#[must_use]
pub fn derive_stealth_memo_key_v3_from_kem(
    kem_shared: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    kem_ciphertext: &[u8],
) -> [u8; 32] {
    domain_hash(
        "XCR.STEALTH.MEMO_KEY_KEM.V3",
        &[kem_shared, ephemeral_pub, kem_ciphertext],
    )
    .0
}

#[inline]
fn stealth_janus_tag(
    ss: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    kem_ciphertext: &[u8],
    ot_schnorr_pk: &[u8; 32],
    pq_wots_root: &[u8; 32],
) -> [u8; 16] {
    let full = domain_hash(
        "XCR.STEALTH.JANUS.V3",
        &[
            ss,
            ephemeral_pub,
            kem_ciphertext,
            ot_schnorr_pk,
            pq_wots_root,
        ],
    )
    .0;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full[..16]);
    tag
}

pub(crate) fn one_time_address(ot_schnorr_pk: &[u8; 32], pq_wots_root: &[u8; 32]) -> Address {
    Address(domain_hash("XCR.STEALTH.OT_ADDR.V3", &[ot_schnorr_pk, pq_wots_root]).0)
}

pub(crate) fn claim_message(
    chain: &ChainDomain,
    one_time_address: &Address,
    claimant_account: &Address,
) -> Hash32 {
    chain_domain_hash(
        "XCR.STEALTH.CLAIM_MSG.V3",
        chain,
        &[one_time_address.as_bytes(), claimant_account.as_bytes()],
    )
}

#[inline]
fn pq_claim_message(claim_msg: &Hash32, ot_schnorr_sig: &[u8; 64]) -> Hash32 {
    domain_hash(
        "XCR.STEALTH.PQ_CLAIM_MSG.V3",
        &[claim_msg.as_bytes(), ot_schnorr_sig],
    )
}

#[inline]
fn pq_hybrid_claim_message(
    claim_msg: &Hash32,
    spend_pub: &[u8; 32],
    tweak_scalar: &[u8; 32],
    hybrid_signature: &[u8],
) -> Hash32 {
    domain_hash(
        "XCR.STEALTH.PQ_HYBRID_CLAIM_MSG.V3",
        &[
            claim_msg.as_bytes(),
            spend_pub,
            tweak_scalar,
            hybrid_signature,
        ],
    )
}

/// The scanning secrets a stealth seed derives: the X25519 scan secret and the ML-KEM-768 key
/// generation seeds `(d, z)`.
fn scan_key_material(seed: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    (
        domain_hash("XCR.STEALTH.SCAN_SK.V1", &[seed]).0,
        domain_hash("XCR.STEALTH.SCAN_KEM_D.V1", &[seed]).0,
        domain_hash("XCR.STEALTH.SCAN_KEM_Z.V1", &[seed]).0,
    )
}

/// The `(spend_schnorr_pk, spend_pub)` derived from a stealth seed.
fn spend_pubs_for_seed(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut spend_seed = domain_hash("XCR.STEALTH.SPEND_SEED.V2", &[seed]).0;
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, spend_seed);
    #[allow(clippy::expect_used)] // INVARIANT: kp was constructed as HybridSchnorr25519MlDsa65.
    let schnorr_pk = *kp
        .hybrid_key_bundle()
        .expect("stealth spend keys are hybrid")
        .schnorr_public_key();
    let spend_pub = kp.public_key().merkle_root.0;
    zeroize_bytes(&mut spend_seed);
    (schnorr_pk, spend_pub)
}

/// Scans one announced V3 output with the scanning keys: recomputes both X25519 and ML-KEM-768
/// shared secrets, filters on the PQ view tag, checks the PQ Carrot Janus tag and one-time
/// address, and returns `(shared_secret, memo_key)` on a match.
fn open_output(
    scan_secret: &[u8; 32],
    prepared_kem_dk: &PreparedMlKemDecapsKey,
    meta: &StealthMetaAddress,
    output: &StealthOutput,
) -> Option<([u8; 32], [u8; 32])> {
    if !is_canonical_high_order_x25519_point(&output.ephemeral_pub) {
        return None;
    }
    let mut shared = x25519(scan_secret, &output.ephemeral_pub);
    if ct_eq_slice(&shared, &[0u8; 32]) {
        return None;
    }
    let Ok(mut kem_shared) =
        ML_KEM_768.decapsulate_prepared(prepared_kem_dk, &output.kem_ciphertext)
    else {
        zeroize_bytes(&mut shared);
        return None;
    };
    let mut ss = derive_stealth_shared_secret(
        &shared,
        &kem_shared,
        &output.ephemeral_pub,
        &output.kem_ciphertext,
        &meta.scan_pub,
        &meta.scan_kem_ek,
        &meta.spend_schnorr_pk,
        &meta.spend_pub,
    )
    .0;
    zeroize_bytes(&mut shared);
    zeroize_bytes(&mut kem_shared);
    if !matches_view_tag_v2(output.view_tag, &ss) {
        zeroize_bytes(&mut ss);
        return None;
    }
    let Some(spend_pt) =
        EdwardsPoint::from_bytes(&meta.spend_schnorr_pk).filter(EdwardsPoint::is_prime_order)
    else {
        zeroize_bytes(&mut ss);
        return None;
    };
    let mut tweak = stealth_tweak_scalar(&ss);
    let ot_pt = spend_pt + EdwardsPoint::mul_basepoint_ct(&tweak);
    zeroize_bytes(&mut tweak.0);
    if ot_pt == EdwardsPoint::identity() {
        zeroize_bytes(&mut ss);
        return None;
    }
    let ot_schnorr_pk = ot_pt.to_bytes();
    let (mut pq_seed, _, pq_wots_root) = stealth_pq_wots_params(&ss);
    zeroize_bytes(&mut pq_seed);
    let expected_janus = stealth_janus_tag(
        &ss,
        &output.ephemeral_pub,
        &output.kem_ciphertext,
        &ot_schnorr_pk,
        &pq_wots_root,
    );
    if !ct_eq_slice(&expected_janus, &output.janus_tag)
        || one_time_address(&ot_schnorr_pk, &pq_wots_root) != output.one_time_address
    {
        zeroize_bytes(&mut ss);
        return None;
    }
    let memo_key = stealth_memo_key_v3(&ss);
    Some((ss, memo_key))
}

/// Encoded [`StealthViewKey`] length:
/// `scan_secret ‖ kem_d ‖ kem_z ‖ spend_schnorr_pk ‖ spend_pub` (160 bytes).
pub const STEALTH_VIEW_KEY_BYTES: usize = 160;

/// **Watch-only V3 stealth keys**: the scanning half of a [`StealthKeypair`], without the spend key.
///
/// A device holding it finds payments sent to the V3 stealth address and decrypts their memos,
/// while the classical Edwards25519 `spend_schnorr_sk` remains on the offline spend device.
///
/// **Post-quantum watch-only security warning (`ID-12`):** for V3 outputs, the scanning secret
/// derives `ss` which also generates the one-time PQ WOTS+ seed (`stealth_pq_wots_params(&ss)`),
/// so compromising a V3 watch-only scanner leaves only classical Curve25519 spend protection on
/// [`StealthClaim::Unlinkable`]. For full post-quantum watch-only isolation (where compromising
/// the scanner exposes zero PQ spend material), use [`StealthViewKeyV4`] (V4 post-lattice
/// spend-bound stealth) or the shielded STARK pool's viewing keys.
#[derive(Clone)]
pub struct StealthViewKey {
    scan_secret: [u8; 32],
    kem_d: [u8; 32],
    kem_z: [u8; 32],
    prepared_kem_dk: PreparedMlKemDecapsKey,
    meta: StealthMetaAddress,
}

impl Drop for StealthViewKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.scan_secret);
        zeroize_bytes(&mut self.kem_d);
        zeroize_bytes(&mut self.kem_z);
    }
}

impl StealthViewKey {
    /// The view key of the [`StealthKeypair`] with the same `seed`.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (scan_secret, kem_d, kem_z) = scan_key_material(seed);
        let (spend_schnorr_pk, spend_pub) = spend_pubs_for_seed(seed);
        Self::from_parts(scan_secret, kem_d, kem_z, spend_schnorr_pk, spend_pub)
    }

    fn from_parts(
        scan_secret: [u8; 32],
        kem_d: [u8; 32],
        kem_z: [u8; 32],
        spend_schnorr_pk: [u8; 32],
        spend_pub: [u8; 32],
    ) -> Self {
        let (scan_kem_ek, scan_kem_dk) = ML_KEM_768.keygen_internal(&kem_d, &kem_z);
        #[allow(clippy::expect_used)]
        // INVARIANT: keygen_internal always returns a well-formed ML-KEM-768 decapsulation key.
        let prepared_kem_dk = ML_KEM_768
            .prepare_decapsulation_key(&scan_kem_dk)
            .expect("valid ML-KEM-768 decapsulation key");
        drop(scan_kem_dk);
        Self {
            meta: StealthMetaAddress {
                scan_pub: x25519_basepoint(&scan_secret),
                scan_kem_ek,
                spend_schnorr_pk,
                spend_pub,
            },
            scan_secret,
            kem_d,
            kem_z,
            prepared_kem_dk,
        }
    }

    /// `scan_secret ‖ kem_d ‖ kem_z ‖ spend_schnorr_pk ‖ spend_pub`. Secret: whoever holds it sees
    /// your payments.
    pub fn to_bytes(&self) -> [u8; STEALTH_VIEW_KEY_BYTES] {
        let mut out = [0u8; STEALTH_VIEW_KEY_BYTES];
        out[..32].copy_from_slice(&self.scan_secret);
        out[32..64].copy_from_slice(&self.kem_d);
        out[64..96].copy_from_slice(&self.kem_z);
        out[96..128].copy_from_slice(&self.meta.spend_schnorr_pk);
        out[128..].copy_from_slice(&self.meta.spend_pub);
        out
    }

    /// Exports `scan_secret ‖ kem_d ‖ kem_z ‖ spend_schnorr_pk ‖ spend_pub` inside a
    /// [`Zeroizing`] guard that wipes the buffer on drop.
    pub fn to_zeroizing_bytes(&self) -> Zeroizing<[u8; STEALTH_VIEW_KEY_BYTES]> {
        Zeroizing::new(self.to_bytes())
    }

    /// Parses [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != STEALTH_VIEW_KEY_BYTES {
            return None;
        }
        let part = |i: usize| -> [u8; 32] {
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes[i * 32..(i + 1) * 32]);
            out
        };
        let spend_schnorr_pk = part(3);
        if !EdwardsPoint::from_bytes(&spend_schnorr_pk).is_some_and(|p| p.is_prime_order()) {
            return None;
        }
        Some(Self::from_parts(
            part(0),
            part(1),
            part(2),
            spend_schnorr_pk,
            part(4),
        ))
    }

    /// The stealth address these keys scan for.
    pub fn meta_address(&self) -> StealthMetaAddress {
        self.meta.clone()
    }

    /// Commitment to the spend key that claims what these keys find.
    pub fn spend_pub(&self) -> [u8; 32] {
        self.meta.spend_pub
    }

    /// [`StealthKeypair::scan_and_open_with_memo_key`] with the view key alone.
    pub fn scan_and_open_with_memo_key(
        &self,
        output: &StealthOutput,
    ) -> Option<([u8; 32], [u8; 32])> {
        open_output(&self.scan_secret, &self.prepared_kem_dk, &self.meta, output)
    }

    /// Parallel batch version of [`Self::scan_and_open_with_memo_key`] returning the `shared_secret`
    /// witness for each matching output.
    pub fn scan_and_open_many(&self, outputs: &[StealthOutput]) -> Vec<Option<[u8; 32]>> {
        #[cfg(not(feature = "std"))]
        {
            outputs
                .iter()
                .map(|o| self.scan_and_open_with_memo_key(o).map(|(ss, _)| ss))
                .collect()
        }
        #[cfg(feature = "std")]
        {
            let threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, 16);
            if outputs.len() < 16 || threads == 1 {
                return outputs
                    .iter()
                    .map(|o| self.scan_and_open_with_memo_key(o).map(|(ss, _)| ss))
                    .collect();
            }
            let chunk = outputs.len().div_ceil(threads);
            std::thread::scope(|s| {
                let handles: Vec<_> = outputs
                    .chunks(chunk)
                    .map(|c| {
                        s.spawn(move || {
                            c.iter()
                                .map(|o| self.scan_and_open_with_memo_key(o).map(|(ss, _)| ss))
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                    .collect()
            })
        }
    }
}

impl StealthKeypair {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (scan_secret, mut kem_d, mut kem_z) = scan_key_material(seed);
        let scan_pub = x25519_basepoint(&scan_secret);
        let (scan_kem_ek, scan_kem_dk) = ML_KEM_768.keygen_internal(&kem_d, &kem_z);
        crate::zeroize_bytes(&mut kem_d);
        crate::zeroize_bytes(&mut kem_z);
        #[allow(clippy::expect_used)]
        // INVARIANT: keygen_internal always returns a well-formed ML-KEM-768 decapsulation key.
        let prepared_kem_dk = ML_KEM_768
            .prepare_decapsulation_key(&scan_kem_dk)
            .expect("valid ML-KEM-768 decapsulation key");
        drop(scan_kem_dk);
        let spend_seed = domain_hash("XCR.STEALTH.SPEND_SEED.V2", &[seed]).0;
        let spend_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, spend_seed);
        #[allow(clippy::expect_used)]
        // INVARIANT: spend_kp was constructed as HybridSchnorr25519MlDsa65.
        let spend_schnorr_pk = *spend_kp
            .hybrid_key_bundle()
            .expect("stealth spend keys are hybrid")
            .schnorr_public_key();
        let spend_pub = spend_kp.public_key().merkle_root.0;
        Self {
            scan_secret,
            prepared_kem_dk,
            spend_seed,
            spend_kp,
            meta: StealthMetaAddress {
                scan_pub,
                scan_kem_ek,
                spend_schnorr_pk,
                spend_pub,
            },
        }
    }

    #[inline]
    pub fn meta_address(&self) -> StealthMetaAddress {
        self.meta.clone()
    }

    /// [`Self::scan_and_open`] for many outputs at once, spread across the machine's cores.
    /// Uses [`PreparedMlKemDecapsKey`] so `H(ek)`, `byte_decode`, and `Shake128` matrix `Â`
    /// sampling are precomputed once instead of repeated per output.
    pub fn scan_and_open_many(&self, outputs: &[StealthOutput]) -> Vec<Option<[u8; 32]>> {
        #[cfg(not(feature = "std"))]
        {
            outputs.iter().map(|o| self.scan_and_open(o)).collect()
        }
        #[cfg(feature = "std")]
        {
            let threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, 16);
            if outputs.len() < 16 || threads == 1 {
                return outputs.iter().map(|o| self.scan_and_open(o)).collect();
            }
            let chunk = outputs.len().div_ceil(threads);
            std::thread::scope(|s| {
                let handles: Vec<_> = outputs
                    .chunks(chunk)
                    .map(|c| {
                        s.spawn(move || c.iter().map(|o| self.scan_and_open(o)).collect::<Vec<_>>())
                    })
                    .collect();
                handles
                    .into_iter()
                    .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                    .collect()
            })
        }
    }

    /// Scans an announced output and returns `(shared_secret, memo_key)` on a match, where
    /// `memo_key` is cryptographically separated from the claim witness so on-chain claims never
    /// expose encrypted memos.
    pub fn scan_and_open_with_memo_key(
        &self,
        output: &StealthOutput,
    ) -> Option<([u8; 32], [u8; 32])> {
        open_output(&self.scan_secret, &self.prepared_kem_dk, &self.meta, output)
    }

    /// Scans an announced output: recomputes the shared secret from both the X25519 exchange
    /// and ML-KEM decapsulation, filters on the view tag, checks the one-time address, and
    /// returns the `stealth_tweak` witness on a match.
    pub fn scan_and_open(&self, output: &StealthOutput) -> Option<[u8; 32]> {
        self.scan_and_open_with_memo_key(output)
            .map(|(stealth_tweak, _)| stealth_tweak)
    }

    /// Parallel batch version of [`Self::scan_and_open_with_memo_key`].
    pub fn scan_and_open_many_with_memo_key(
        &self,
        outputs: &[StealthOutput],
    ) -> Vec<Option<([u8; 32], [u8; 32])>> {
        #[cfg(not(feature = "std"))]
        {
            outputs
                .iter()
                .map(|o| self.scan_and_open_with_memo_key(o))
                .collect()
        }
        #[cfg(feature = "std")]
        {
            let threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, 16);
            if outputs.len() < 16 || threads == 1 {
                return outputs
                    .iter()
                    .map(|o| self.scan_and_open_with_memo_key(o))
                    .collect();
            }
            let chunk = outputs.len().div_ceil(threads);
            std::thread::scope(|s| {
                let handles: Vec<_> = outputs
                    .chunks(chunk)
                    .map(|c| {
                        s.spawn(move || {
                            c.iter()
                                .map(|o| self.scan_and_open_with_memo_key(o))
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                    .collect()
            })
        }
    }

    /// Scans an output and returns its one-time spending seed on a match.
    pub fn scan_output(&self, output: &StealthOutput) -> Option<[u8; 32]> {
        let mut stealth_tweak = self.scan_and_open(output)?;
        let ot_seed = domain_hash(
            "XCR.STEALTH.OT_SPEND_SEED.V2",
            &[&self.spend_seed, &stealth_tweak],
        )
        .0;
        zeroize_bytes(&mut stealth_tweak);
        Some(ot_seed)
    }

    /// Signs an **unlinkable** V3 claim ([`StealthClaim::Unlinkable`]) sweeping `one_time_address`
    /// into `claimant_account` without ever revealing `spend_pub`.
    pub fn sign_claim(
        &self,
        chain: &ChainDomain,
        one_time_address: &Address,
        claimant_account: &Address,
        shared_secret: &[u8; 32],
    ) -> StealthClaim {
        let mut tweak = stealth_tweak_scalar(shared_secret);
        #[allow(clippy::expect_used)]
        // INVARIANT: StealthKeypair::spend_kp is always HybridSchnorr25519MlDsa65.
        let mut spend_sk = *self
            .spend_kp
            .hybrid_schnorr_secret()
            .expect("stealth spend keys are hybrid");
        let mut ot_sk = spend_sk + tweak;
        zeroize_bytes(&mut spend_sk.0);
        zeroize_bytes(&mut tweak.0);
        let ot_schnorr_pk = EdwardsPoint::mul_basepoint_ct(&ot_sk).to_bytes();
        let msg = claim_message(chain, one_time_address, claimant_account);
        let mut aux = crate::os_random_32();
        let ot_schnorr_sig = schnorr_sign_hedged(&ot_sk, &ot_schnorr_pk, msg.as_bytes(), &aux);
        zeroize_bytes(&mut aux);
        zeroize_bytes(&mut ot_sk.0);

        let (mut pq_seed, pq_wots_pub_seed, pq_wots_root) = stealth_pq_wots_params(shared_secret);
        let pq_msg = pq_claim_message(&msg, &ot_schnorr_sig);
        let pq_wots_chains = wots_one_time_sign(
            &pq_seed,
            &pq_wots_pub_seed,
            &pq_wots_root,
            pq_msg.as_bytes(),
        );
        zeroize_bytes(&mut pq_seed);

        StealthClaim::Unlinkable {
            ot_schnorr_pk,
            ot_schnorr_sig,
            pq_wots_pub_seed,
            pq_wots_root,
            pq_wots_chains,
        }
    }

    /// Signs a claim using the static hybrid spend key **and** one-time PQ WOTS+ proof
    /// ([`StealthClaim::PqHybridWithSpendKey`], `C-11` / `ID-01`).
    ///
    /// **Privacy warning:** this reveals `spend_pub` on-chain and links claims. Prefer
    /// [`Self::sign_claim`], [`StealthKeypairV4::sign_claim_v4`], or the shielded STARK pool.
    pub fn sign_claim_with_spend_key(
        &self,
        chain: &ChainDomain,
        one_time_address: &Address,
        claimant_account: &Address,
        shared_secret: &[u8; 32],
    ) -> StealthClaim {
        let mut tweak = stealth_tweak_scalar(shared_secret);
        let tweak_scalar = tweak.0;
        zeroize_bytes(&mut tweak.0);
        let (mut pq_seed, pq_wots_pub_seed, pq_wots_root) = stealth_pq_wots_params(shared_secret);
        let msg = claim_message(chain, one_time_address, claimant_account);
        #[allow(clippy::expect_used)]
        // INVARIANT: StealthKeypair::spend_kp is always HybridSchnorr25519MlDsa65.
        let hybrid_signature = self
            .spend_kp
            .sign_hybrid_publishing(msg.as_bytes())
            .expect("stealth spend keys are hybrid")
            .to_bytes();
        let pq_msg =
            pq_hybrid_claim_message(&msg, &self.meta.spend_pub, &tweak_scalar, &hybrid_signature);
        let pq_wots_chains = wots_one_time_sign(
            &pq_seed,
            &pq_wots_pub_seed,
            &pq_wots_root,
            pq_msg.as_bytes(),
        );
        zeroize_bytes(&mut pq_seed);
        StealthClaim::PqHybridWithSpendKey {
            spend_pub: self.meta.spend_pub,
            tweak_scalar,
            pq_wots_pub_seed,
            pq_wots_root,
            pq_wots_chains,
            hybrid_signature,
        }
    }
}

/// Verifies a V3/V4 [`StealthClaim`] sweeping `one_time_address` into `claimant_account`.
#[must_use]
pub fn verify_stealth_claim(
    chain: &ChainDomain,
    ot_address: &Address,
    claimant_account: &Address,
    claim: &StealthClaim,
) -> bool {
    let msg = claim_message(chain, ot_address, claimant_account);
    match claim {
        StealthClaim::Unlinkable {
            ot_schnorr_pk,
            ot_schnorr_sig,
            pq_wots_pub_seed,
            pq_wots_root,
            pq_wots_chains,
        } => {
            if one_time_address_for(ot_schnorr_pk, pq_wots_root) != *ot_address {
                return false;
            }
            if !schnorr_verify(ot_schnorr_pk, msg.as_bytes(), ot_schnorr_sig) {
                return false;
            }
            let pq_msg = pq_claim_message(&msg, ot_schnorr_sig);
            wots_one_time_verify(
                pq_wots_root,
                pq_wots_pub_seed,
                pq_msg.as_bytes(),
                pq_wots_chains,
            )
        }
        StealthClaim::PqHybridWithSpendKey {
            spend_pub,
            tweak_scalar,
            pq_wots_pub_seed,
            pq_wots_root,
            pq_wots_chains,
            hybrid_signature,
        } => {
            if hybrid_signature.len() > MAX_AGILE_SIG_BYTES {
                return false;
            }
            let Some(tweak) = Scalar::from_canonical_bytes(tweak_scalar) else {
                return false;
            };
            let Some(sig) = Signature::from_bytes(hybrid_signature) else {
                return false;
            };
            let (scheme, schnorr_pk_bytes, commitment) = match &sig {
                Signature::Hybrid {
                    key_bundle: Some(bundle),
                    ..
                } => (
                    SignatureScheme::HybridSchnorr25519MlDsa65,
                    *bundle.schnorr_public_key(),
                    bundle.commitment(),
                ),
                Signature::Hybrid87 {
                    key_bundle: Some(bundle),
                    ..
                } => (
                    SignatureScheme::HybridMlDsa87,
                    *bundle.schnorr_public_key(),
                    bundle.commitment(),
                ),
                _ => return false,
            };
            if !ct_eq_slice(commitment.as_bytes(), spend_pub) {
                return false;
            }
            let Some(spend_pt) = EdwardsPoint::from_bytes(&schnorr_pk_bytes) else {
                return false;
            };
            if !spend_pt.is_prime_order() {
                return false;
            }
            let ot_pt = spend_pt + EdwardsPoint::mul_basepoint_ct(&tweak);
            if ot_pt == EdwardsPoint::identity()
                || one_time_address_for(&ot_pt.to_bytes(), pq_wots_root) != *ot_address
            {
                return false;
            }
            let spend_key = PublicKey {
                scheme,
                merkle_root: Hash32(*spend_pub),
            };
            if !spend_key.verify(msg.as_bytes(), &sig) {
                return false;
            }
            // C-11 / ID-01: Mandatory post-quantum WOTS+ binding over (msg, spend_pub,
            // tweak_scalar, hybrid_signature) so solving dlog(ot_schnorr_pk) cannot substitute an
            // attacker's own HybridKeyBundle.
            let pq_msg = pq_hybrid_claim_message(&msg, spend_pub, tweak_scalar, hybrid_signature);
            wots_one_time_verify(
                pq_wots_root,
                pq_wots_pub_seed,
                pq_msg.as_bytes(),
                pq_wots_chains,
            )
        }
        StealthClaim::PostLatticeSpendBound {
            announcement_digest,
            spend_root_blind,
            pq_spend_root,
            ot_schnorr_pk,
            ot_schnorr_sig,
            pq_wots_pub_seed,
            pq_wots_root,
            pq_wots_chains,
            slh_dsa_256s_sig,
        } => {
            if slh_dsa_256s_sig.len() != SLH_DSA_256S_WIRE_SIG_BYTES
                || ct_eq_slice(announcement_digest, &[0u8; 32])
                || ct_eq_slice(spend_root_blind, &[0u8; 32])
                || ct_eq_slice(pq_spend_root, &[0u8; 32])
                || ct_eq_slice(pq_wots_pub_seed, &[0u8; 32])
                || ct_eq_slice(pq_wots_root, &[0u8; 32])
            {
                return false;
            }
            let spend_auth_commit =
                stealth_v4_spend_auth_commit(spend_root_blind, pq_spend_root, announcement_digest);
            if stealth_v4_one_time_address_for(ot_schnorr_pk, &spend_auth_commit) != *ot_address {
                return false;
            }
            let v4_msg = claim_message_v4(chain, ot_address, claimant_account, announcement_digest);
            if !schnorr_verify(ot_schnorr_pk, v4_msg.as_bytes(), ot_schnorr_sig) {
                return false;
            }
            let pq_msg = pq_claim_message_v4(
                &v4_msg,
                ot_schnorr_sig,
                &spend_auth_commit,
                pq_wots_pub_seed,
            );
            if !wots_shake256_one_time_verify(
                pq_wots_root,
                pq_wots_pub_seed,
                pq_msg.as_bytes(),
                pq_wots_chains,
            ) {
                return false;
            }
            let Some(sig) = Signature::from_bytes(slh_dsa_256s_sig) else {
                return false;
            };
            let spend_auth_msg = spend_auth_signature_message_v4(
                &v4_msg,
                announcement_digest,
                &spend_auth_commit,
                pq_wots_pub_seed,
                pq_wots_root,
                ot_schnorr_sig,
            );
            let pq_spend_key = PublicKey {
                scheme: SignatureScheme::SlhDsa256s,
                merkle_root: Hash32(*pq_spend_root),
            };
            pq_spend_key.verify(spend_auth_msg.as_bytes(), &sig)
        }
    }
}

// ============================================================================================== //
// Stealth V4 — Year-80 Post-Lattice Spend-Secret-Bound & Versioned KEM (`[E-04]`, `[E-06]`)      //
// ============================================================================================== //

/// Wire version tag for canonical V4 [`StealthOutputV4`] and [`StealthMetaAddressV4`] encodings.
pub const STEALTH_OUTPUT_V4_VERSION: u8 = 4;

/// Computes the blinded spend-root commitment committed into a V4 stealth one-time address:
/// `SHAKE256("XCR.STEALTH.V4.SPEND_COMMIT", spend_root_blind || pq_spend_root || announcement_digest)`.
#[inline]
#[must_use]
pub fn stealth_v4_spend_auth_commit(
    spend_root_blind: &[u8; 32],
    pq_spend_root: &[u8; 32],
    announcement_digest: &[u8; 32],
) -> Hash32 {
    domain_hash_shake256_256(
        "XCR.STEALTH.V4.SPEND_COMMIT",
        &[spend_root_blind, pq_spend_root, announcement_digest],
    )
}

/// Computes the V4 one-time stealth address from `(ot_schnorr_pk, spend_auth_commit)`.
#[inline]
#[must_use]
pub fn stealth_v4_one_time_address_for(
    ot_schnorr_pk: &[u8; 32],
    spend_auth_commit: &Hash32,
) -> Address {
    Address(
        domain_hash_shake256_256(
            "XCR.STEALTH.V4.OT_ADDR",
            &[ot_schnorr_pk, spend_auth_commit.as_bytes()],
        )
        .0,
    )
}

#[inline]
fn stealth_v4_spend_root_blind(kem_ss: &[u8; 32], announcement_digest: &[u8; 32]) -> [u8; 32] {
    domain_hash_shake256_256("XCR.STEALTH.V4.SPEND_BLIND", &[kem_ss, announcement_digest]).0
}

#[inline]
fn stealth_v4_spend_bound_wots_params(
    kem_ss: &[u8; 32],
    receiver_spend_secret: &[u8; 32],
    announcement_digest: &[u8; 32],
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let seed = domain_hash_shake256_256(
        "XCR.STEALTH.V4.PQ_WOTS_SEED",
        &[kem_ss, receiver_spend_secret, announcement_digest],
    )
    .0;
    let pub_seed =
        domain_hash_shake256_256("XCR.STEALTH.V4.PQ_WOTS_PUB", &[kem_ss, announcement_digest]).0;
    let root = wots_shake256_one_time_keygen(&seed, &pub_seed);
    (seed, pub_seed, root)
}

#[inline]
fn claim_message_v4(
    chain: &ChainDomain,
    ot_address: &Address,
    claimant_account: &Address,
    announcement_digest: &[u8; 32],
) -> Hash32 {
    chain_domain_hash_shake256_256(
        "XCR.STEALTH.V4.CLAIM_MSG",
        chain,
        &[
            ot_address.as_bytes(),
            claimant_account.as_bytes(),
            announcement_digest,
        ],
    )
}

#[inline]
fn pq_claim_message_v4(
    claim_msg: &Hash32,
    ot_schnorr_sig: &[u8; 64],
    spend_auth_commit: &Hash32,
    pq_wots_pub_seed: &[u8; 32],
) -> Hash32 {
    domain_hash_shake256_256(
        "XCR.STEALTH.V4.PQ_CLAIM_MSG",
        &[
            claim_msg.as_bytes(),
            ot_schnorr_sig,
            spend_auth_commit.as_bytes(),
            pq_wots_pub_seed,
        ],
    )
}

#[inline]
fn spend_auth_signature_message_v4(
    claim_msg: &Hash32,
    announcement_digest: &[u8; 32],
    spend_auth_commit: &Hash32,
    pq_wots_pub_seed: &[u8; 32],
    pq_wots_root: &[u8; 32],
    ot_schnorr_sig: &[u8; 64],
) -> Hash32 {
    domain_hash_shake256_256(
        "XCR.STEALTH.V4.SPEND_AUTH_MSG",
        &[
            claim_msg.as_bytes(),
            announcement_digest,
            spend_auth_commit.as_bytes(),
            pq_wots_pub_seed,
            pq_wots_root,
            ot_schnorr_sig,
        ],
    )
}

#[allow(clippy::too_many_arguments)]
fn derive_stealth_v4_shared_secret(
    x25519_shared: &[u8; 32],
    kem_shared: &[u8; 32],
    announcement_digest: &[u8; 32],
    scan_pub: &[u8; 32],
    scan_kem_ek_wire: &[u8],
    spend_schnorr_pk: &[u8; 32],
    spend_pub: &[u8; 32],
    pq_spend_root: &[u8; 32],
) -> [u8; 32] {
    domain_hash_shake256_256(
        "XCR.STEALTH.V4.SHARED",
        &[
            x25519_shared,
            kem_shared,
            announcement_digest,
            scan_pub,
            scan_kem_ek_wire,
            spend_schnorr_pk,
            spend_pub,
            pq_spend_root,
        ],
    )
    .0
}

#[inline]
fn stealth_v4_view_tag(kem_ss: &[u8; 32]) -> u8 {
    domain_hash_shake256_256("XCR.STEALTH.V4.SCAN_TAG", &[kem_ss]).as_bytes()[0]
}

#[inline]
fn stealth_v4_janus_tag(
    kem_ss: &[u8; 32],
    announcement_digest: &[u8; 32],
    ot_schnorr_pk: &[u8; 32],
    spend_auth_commit: &Hash32,
) -> [u8; 16] {
    let full = domain_hash_shake256_256(
        "XCR.STEALTH.V4.JANUS",
        &[
            kem_ss,
            announcement_digest,
            ot_schnorr_pk,
            spend_auth_commit.as_bytes(),
        ],
    )
    .0;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full[..16]);
    tag
}

#[inline]
fn stealth_v4_memo_key(kem_ss: &[u8; 32]) -> [u8; 32] {
    domain_hash_shake256_256("XCR.STEALTH.V4.MEMO_KEY", &[kem_ss]).0
}

#[inline]
fn stealth_v4_tweak_scalar(kem_ss: &[u8; 32]) -> Scalar {
    let mut wide = domain_hash_shake256_256("XCR.STEALTH.V4.TWEAK", &[kem_ss]).0;
    let mut wide64 = [0u8; 64];
    wide64[..32].copy_from_slice(&wide);
    let scalar = Scalar::from_bytes_mod_order_wide(&wide64);
    zeroize_bytes(&mut wide);
    zeroize_bytes(&mut wide64);
    scalar
}

#[inline]
fn stealth_v4_spend_auth_secret(spend_seed: &[u8; 32]) -> [u8; 32] {
    domain_hash_shake256_256("XCR.STEALTH.V4.SPEND_AUTH_SK", &[spend_seed]).0
}

#[inline]
fn stealth_v4_pq_spend_keypair(spend_seed: &[u8; 32]) -> Keypair {
    let mut pq_seed = domain_hash_shake256_256("XCR.STEALTH.V4.PQ_SPEND_SEED", &[spend_seed]).0;
    let kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, pq_seed);
    zeroize_bytes(&mut pq_seed);
    kp
}

/// Domain tag separating per-diversifier V4 stealth address derivation, ensuring every public
/// field (`scan_pub`, `scan_kem_ek`, `spend_schnorr_pk`, `spend_pub`, `pq_spend_root`) is
/// cryptographically unlinkable across distinct `diversifier` values.
pub const STEALTH_V4_DIVERSIFY_DOMAIN: &str = "XCR.STEALTH.V4.DIVERSIFY.V1";

#[inline]
fn stealth_v4_diversified_spend_auth_secret(spend_seed: &[u8; 32], diversifier: u64) -> [u8; 32] {
    domain_hash_shake256_256(
        "XCR.STEALTH.V4.DIVERSIFIED_SPEND_AUTH_SK",
        &[spend_seed, &diversifier.to_le_bytes()],
    )
    .0
}

#[inline]
fn stealth_v4_diversified_pq_spend_keypair(spend_seed: &[u8; 32], diversifier: u64) -> Keypair {
    let mut pq_seed = domain_hash_shake256_256(
        "XCR.STEALTH.V4.DIVERSIFIED_PQ_SPEND",
        &[spend_seed, &diversifier.to_le_bytes()],
    )
    .0;
    let kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, pq_seed);
    zeroize_bytes(&mut pq_seed);
    kp
}

struct DiversifiedScanMaterial {
    scan_secret: [u8; 32],
    kem768_d: [u8; 32],
    kem768_z: [u8; 32],
    kem1024_d: [u8; 32],
    kem1024_z: [u8; 32],
}

impl Drop for DiversifiedScanMaterial {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.scan_secret);
        zeroize_bytes(&mut self.kem768_d);
        zeroize_bytes(&mut self.kem768_z);
        zeroize_bytes(&mut self.kem1024_d);
        zeroize_bytes(&mut self.kem1024_z);
    }
}

fn stealth_v4_diversified_scan_material(
    base_scan_secret: &[u8; 32],
    diversifier: u64,
) -> DiversifiedScanMaterial {
    let div_le = diversifier.to_le_bytes();
    let scan_secret = domain_hash_shake256_256(
        STEALTH_V4_DIVERSIFY_DOMAIN,
        &[b"scan_sk", base_scan_secret, &div_le],
    )
    .0;
    let kem768_d = domain_hash_shake256_256(
        STEALTH_V4_DIVERSIFY_DOMAIN,
        &[b"kem768_d", base_scan_secret, &div_le],
    )
    .0;
    let kem768_z = domain_hash_shake256_256(
        STEALTH_V4_DIVERSIFY_DOMAIN,
        &[b"kem768_z", base_scan_secret, &div_le],
    )
    .0;
    let kem1024_d = domain_hash_shake256_256(
        STEALTH_V4_DIVERSIFY_DOMAIN,
        &[b"kem1024_d", base_scan_secret, &div_le],
    )
    .0;
    let kem1024_z = domain_hash_shake256_256(
        STEALTH_V4_DIVERSIFY_DOMAIN,
        &[b"kem1024_z", base_scan_secret, &div_le],
    )
    .0;
    DiversifiedScanMaterial {
        scan_secret,
        kem768_d,
        kem768_z,
        kem1024_d,
        kem1024_z,
    }
}

fn stealth_v4_diversified_spend_tweak(
    base_scan_secret: &[u8; 32],
    base_spend_schnorr_pk: &[u8; 32],
    diversifier: u64,
) -> (Scalar, [u8; 32]) {
    let div_le = diversifier.to_le_bytes();
    let mut h0 = domain_hash_shake256_256(
        STEALTH_V4_DIVERSIFY_DOMAIN,
        &[b"spend_tweak_lo", base_scan_secret, &div_le],
    )
    .0;
    let mut h1 = domain_hash_shake256_256(
        STEALTH_V4_DIVERSIFY_DOMAIN,
        &[b"spend_tweak_hi", base_scan_secret, &div_le],
    )
    .0;
    let mut wide64 = [0u8; 64];
    wide64[..32].copy_from_slice(&h0);
    wide64[32..].copy_from_slice(&h1);
    zeroize_bytes(&mut h0);
    zeroize_bytes(&mut h1);
    let mut tweak = Scalar::from_bytes_mod_order_wide(&wide64);
    zeroize_bytes(&mut wide64);

    #[allow(clippy::expect_used)]
    // INVARIANT: StealthMetaAddressV4 validates spend_schnorr_pk is a prime-order EdwardsPoint on construction.
    let spend_pt = EdwardsPoint::from_bytes(base_spend_schnorr_pk)
        .expect("stealth V4 spend_schnorr_pk is a valid prime-order point");
    let mut pt_d = spend_pt + EdwardsPoint::mul_basepoint_ct(&tweak);
    if pt_d == EdwardsPoint::identity() {
        let mut one = [0u8; 32];
        one[0] = 1;
        tweak = tweak + Scalar(one);
        pt_d = spend_pt + EdwardsPoint::mul_basepoint_ct(&tweak);
    }
    (tweak, pt_d.to_bytes())
}

#[inline]
fn stealth_v4_diversified_spend_pub(
    base_scan_secret: &[u8; 32],
    base_spend_pub: &[u8; 32],
    diversifier: u64,
) -> [u8; 32] {
    domain_hash_shake256_256(
        STEALTH_V4_DIVERSIFY_DOMAIN,
        &[
            b"spend_pub",
            base_scan_secret,
            base_spend_pub,
            &diversifier.to_le_bytes(),
        ],
    )
    .0
}

fn derive_diversified_v4_meta(
    base_scan_secret: &[u8; 32],
    base_meta: &StealthMetaAddressV4,
    diversifier: u64,
    pq_spend_root: [u8; 32],
) -> StealthMetaAddressV4 {
    let mat = stealth_v4_diversified_scan_material(base_scan_secret, diversifier);
    let scan_pub_d = x25519_basepoint(&mat.scan_secret);

    let scan_kem_ek_d = match base_meta.scan_kem_ek.suite {
        KemSuiteId::X25519MlKem768 => {
            let (ek768_d, dk768_d) = ML_KEM_768.keygen_internal(&mat.kem768_d, &mat.kem768_z);
            drop(dk768_d);
            #[allow(clippy::expect_used)]
            // INVARIANT: ML_KEM_768.keygen_internal produces exact ML-KEM-768 ek length.
            VersionedKemEnvelope::new_encapsulation_key(KemSuiteId::X25519MlKem768, ek768_d)
                .expect("valid diversified ML-KEM-768 encapsulation key")
        }
        KemSuiteId::X25519MlKem1024Shake256 => {
            let (ek1024_d, dk1024_d) = ML_KEM_1024.keygen_internal(&mat.kem1024_d, &mat.kem1024_z);
            drop(dk1024_d);
            #[allow(clippy::expect_used)]
            // INVARIANT: ML_KEM_1024.keygen_internal produces exact ML-KEM-1024 ek length.
            VersionedKemEnvelope::new_encapsulation_key(
                KemSuiteId::X25519MlKem1024Shake256,
                ek1024_d,
            )
            .expect("valid diversified ML-KEM-1024 encapsulation key")
        }
        KemSuiteId::ReservedCodeBasedHqc256McEliece => {
            unreachable!("StealthMetaAddressV4 only permits active KEM suites")
        }
    };
    drop(mat);

    let (mut div_tweak, spend_schnorr_pk_d) = stealth_v4_diversified_spend_tweak(
        base_scan_secret,
        &base_meta.spend_schnorr_pk,
        diversifier,
    );
    zeroize_bytes(&mut div_tweak.0);
    let spend_pub_d =
        stealth_v4_diversified_spend_pub(base_scan_secret, &base_meta.spend_pub, diversifier);

    StealthMetaAddressV4 {
        scan_pub: scan_pub_d,
        scan_kem_ek: scan_kem_ek_d,
        spend_schnorr_pk: spend_schnorr_pk_d,
        spend_pub: spend_pub_d,
        pq_spend_root,
    }
}

fn derive_diversified_v4_view_parts(
    base_scan_secret: &[u8; 32],
    base_meta: &StealthMetaAddressV4,
    diversifier: u64,
    pq_spend_root: [u8; 32],
) -> (
    [u8; 32],
    PreparedMlKemDecapsKey,
    PreparedMlKemDecapsKey,
    StealthMetaAddressV4,
) {
    let mat = stealth_v4_diversified_scan_material(base_scan_secret, diversifier);
    let scan_secret_d = mat.scan_secret;
    let scan_pub_d = x25519_basepoint(&scan_secret_d);

    let (ek768_d, dk768_d) = ML_KEM_768.keygen_internal(&mat.kem768_d, &mat.kem768_z);
    #[allow(clippy::expect_used)]
    // INVARIANT: ML_KEM_768.keygen_internal produces a valid decapsulation key.
    let prepared_kem_768_dk_d = ML_KEM_768
        .prepare_decapsulation_key(&dk768_d)
        .expect("valid diversified ML-KEM-768 decapsulation key");
    drop(dk768_d);

    let (ek1024_d, dk1024_d) = ML_KEM_1024.keygen_internal(&mat.kem1024_d, &mat.kem1024_z);
    #[allow(clippy::expect_used)]
    // INVARIANT: ML_KEM_1024.keygen_internal produces a valid decapsulation key.
    let prepared_kem_1024_dk_d = ML_KEM_1024
        .prepare_decapsulation_key(&dk1024_d)
        .expect("valid diversified ML-KEM-1024 decapsulation key");
    drop(dk1024_d);
    drop(mat);

    let scan_kem_ek_d = match base_meta.scan_kem_ek.suite {
        KemSuiteId::X25519MlKem768 => {
            #[allow(clippy::expect_used)]
            // INVARIANT: ML_KEM_768.keygen_internal produces exact ML-KEM-768 ek length.
            VersionedKemEnvelope::new_encapsulation_key(KemSuiteId::X25519MlKem768, ek768_d)
                .expect("valid diversified ML-KEM-768 encapsulation key")
        }
        KemSuiteId::X25519MlKem1024Shake256 => {
            #[allow(clippy::expect_used)]
            // INVARIANT: ML_KEM_1024.keygen_internal produces exact ML-KEM-1024 ek length.
            VersionedKemEnvelope::new_encapsulation_key(
                KemSuiteId::X25519MlKem1024Shake256,
                ek1024_d,
            )
            .expect("valid diversified ML-KEM-1024 encapsulation key")
        }
        KemSuiteId::ReservedCodeBasedHqc256McEliece => {
            unreachable!("StealthMetaAddressV4 only permits active KEM suites")
        }
    };

    let (mut div_tweak, spend_schnorr_pk_d) = stealth_v4_diversified_spend_tweak(
        base_scan_secret,
        &base_meta.spend_schnorr_pk,
        diversifier,
    );
    zeroize_bytes(&mut div_tweak.0);
    let spend_pub_d =
        stealth_v4_diversified_spend_pub(base_scan_secret, &base_meta.spend_pub, diversifier);

    let meta_d = StealthMetaAddressV4 {
        scan_pub: scan_pub_d,
        scan_kem_ek: scan_kem_ek_d,
        spend_schnorr_pk: spend_schnorr_pk_d,
        spend_pub: spend_pub_d,
        pq_spend_root,
    };
    (
        scan_secret_d,
        prepared_kem_768_dk_d,
        prepared_kem_1024_dk_d,
        meta_d,
    )
}

fn scan_kem_1024_material(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    (
        domain_hash_shake256_256("XCR.STEALTH.V4.SCAN_KEM1024_D", &[seed]).0,
        domain_hash_shake256_256("XCR.STEALTH.V4.SCAN_KEM1024_Z", &[seed]).0,
    )
}

impl StealthKeypair {
    /// Derives the recipient's long-term post-lattice `SLH-DSA-256s` (`0x07`) spend keypair
    /// deterministically from this stealth keypair's private spend seed.
    #[must_use]
    pub fn pq_spend_keypair(&self) -> Keypair {
        stealth_v4_pq_spend_keypair(&self.spend_seed)
    }

    /// Derives a spend-secret-mixed SHAKE256 WOTS+ seed binding `kem_shared_secret`, this
    /// receiver's private `spend_auth_secret` (NEVER revealed by breaking KEM!), and
    /// `announcement_digest` (`[E-04]`).
    #[must_use]
    pub fn derive_spend_bound_wots_seed(
        &self,
        kem_shared_secret: &[u8; 32],
        announcement_digest: &[u8; 32],
    ) -> [u8; 32] {
        let mut spend_auth_secret = stealth_v4_spend_auth_secret(&self.spend_seed);
        let seed = domain_hash_shake256_256(
            "XCR.STEALTH.V4.PQ_WOTS_SEED",
            &[kem_shared_secret, &spend_auth_secret, announcement_digest],
        )
        .0;
        zeroize_bytes(&mut spend_auth_secret);
        seed
    }
}

/// Year-80 / Year-150 hardened stealth meta-address (`V4`) carrying a [`VersionedKemEnvelope`]
/// encapsulation key (supporting ML-KEM-768 `0x01`, reserved code-based KEM `0x02`, and
/// ML-KEM-1024 `0x03`) plus the recipient's long-term `SLH-DSA-256s` spend root (`pq_spend_root`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthMetaAddressV4 {
    pub scan_pub: [u8; 32],
    pub scan_kem_ek: VersionedKemEnvelope,
    pub spend_schnorr_pk: [u8; 32],
    pub spend_pub: [u8; 32],
    /// Commitment to the recipient's long-term NIST Level-5 `SLH-DSA-SHAKE-256s` spend public key.
    pub pq_spend_root: [u8; 32],
}

impl StealthMetaAddressV4 {
    /// Canonical V4 encoding:
    /// `version(4) || scan_pub(32) || versioned_kem_ek || spend_schnorr_pk(32) || spend_pub(32) || pq_spend_root(32)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let kem = self.scan_kem_ek.encode();
        let mut out = Vec::with_capacity(1 + 32 + kem.len() + 96);
        out.push(STEALTH_OUTPUT_V4_VERSION);
        out.extend_from_slice(&self.scan_pub);
        out.extend_from_slice(&kem);
        out.extend_from_slice(&self.spend_schnorr_pk);
        out.extend_from_slice(&self.spend_pub);
        out.extend_from_slice(&self.pq_spend_root);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 1 + 32 + 4 + 96 || bytes[0] != STEALTH_OUTPUT_V4_VERSION {
            return None;
        }
        let scan_pub: [u8; 32] = bytes[1..33].try_into().ok()?;
        if !is_canonical_high_order_x25519_point(&scan_pub) {
            return None;
        }
        let (scan_kem_ek, used) =
            VersionedKemEnvelope::decode_encapsulation_key_prefix(&bytes[33..])?;
        let tail_start = 33usize.checked_add(used)?;
        if bytes.len() != tail_start.checked_add(96)? {
            return None;
        }
        let spend_schnorr_pk: [u8; 32] = bytes[tail_start..tail_start + 32].try_into().ok()?;
        if !EdwardsPoint::from_bytes(&spend_schnorr_pk).is_some_and(|p| p.is_prime_order()) {
            return None;
        }
        let spend_pub: [u8; 32] = bytes[tail_start + 32..tail_start + 64].try_into().ok()?;
        let pq_spend_root: [u8; 32] = bytes[tail_start + 64..tail_start + 96].try_into().ok()?;
        Some(Self {
            scan_pub,
            scan_kem_ek,
            spend_schnorr_pk,
            spend_pub,
            pq_spend_root,
        })
    }

    /// Formats this V4 meta-address as a shareable `address/private:…` checksummed text URI.
    pub fn to_uri(&self) -> String {
        crate::address_text::format_private_address(&self.to_bytes())
    }

    /// Parses a shareable `address/private:…` checksummed V4 meta-address URI.
    pub fn from_uri(uri: &str) -> Option<Self> {
        let bytes =
            crate::address_text::parse_address_text(crate::address_text::WORD_PRIVATE, uri)?;
        Self::from_bytes(&bytes)
    }
}

/// Versioned V4 stealth announcement carrying a [`VersionedKemEnvelope`] ciphertext (`u8 kem_suite_id
/// || u16 len || ciphertext`) and a post-lattice spend-root-bound `one_time_address`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthOutputV4 {
    pub ephemeral_pub: [u8; 32],
    pub kem_ciphertext: VersionedKemEnvelope,
    pub view_tag: u8,
    pub janus_tag: [u8; 16],
    pub out_ciphertext: Vec<u8>,
    pub one_time_address: Address,
}

impl StealthOutputV4 {
    /// Deterministic SHAKE256 digest of `(ephemeral_pub, kem_ciphertext.encode())`.
    pub fn announcement_digest(&self) -> Hash32 {
        let kem_wire = self.kem_ciphertext.encode();
        domain_hash_shake256_256(
            "XCR.STEALTH.V4.ANNOUNCEMENT",
            &[&self.ephemeral_pub, &kem_wire],
        )
    }

    /// Fallible, non-panicking canonical V4 encoding:
    /// `version(4) || ephemeral_pub(32) || versioned_kem_ct || view_tag(1) || janus_tag(16) ||
    ///  out_ct_len(2 LE) || out_ciphertext || one_time_address(32)`.
    pub fn try_to_bytes(&self) -> Option<Vec<u8>> {
        if self.out_ciphertext.len() > MAX_STEALTH_OUT_CIPHERTEXT_BYTES {
            return None;
        }
        let kem = self.kem_ciphertext.encode();
        let mut out =
            Vec::with_capacity(1 + 32 + kem.len() + 1 + 16 + 2 + self.out_ciphertext.len() + 32);
        out.push(STEALTH_OUTPUT_V4_VERSION);
        out.extend_from_slice(&self.ephemeral_pub);
        out.extend_from_slice(&kem);
        out.push(self.view_tag);
        out.extend_from_slice(&self.janus_tag);
        out.extend_from_slice(&(self.out_ciphertext.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.out_ciphertext);
        out.extend_from_slice(self.one_time_address.as_bytes());
        Some(out)
    }

    /// Canonical V4 encoding (non-panicking; prefer [`Self::try_to_bytes`] on untrusted structs).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.try_to_bytes().unwrap_or_default()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 1 + 32 + 4 + 1 + 16 + 2 + 32 || bytes[0] != STEALTH_OUTPUT_V4_VERSION {
            return None;
        }
        let ephemeral_pub: [u8; 32] = bytes[1..33].try_into().ok()?;
        if !is_canonical_high_order_x25519_point(&ephemeral_pub) {
            return None;
        }
        let (kem_ciphertext, used) = VersionedKemEnvelope::decode_ciphertext_prefix(&bytes[33..])?;
        let ct_end = 33usize.checked_add(used)?;
        let view_tag = *bytes.get(ct_end)?;
        let janus_start = ct_end + 1;
        let janus_end = janus_start + 16;
        let janus_tag: [u8; 16] = bytes.get(janus_start..janus_end)?.try_into().ok()?;
        let out_len = usize::from(u16::from_le_bytes(
            bytes.get(janus_end..janus_end + 2)?.try_into().ok()?,
        ));
        if out_len > MAX_STEALTH_OUT_CIPHERTEXT_BYTES {
            return None;
        }
        let out_start = janus_end + 2;
        let out_end = out_start.checked_add(out_len)?;
        if bytes.len() != out_end.checked_add(32)? {
            return None;
        }
        let out_ciphertext = bytes[out_start..out_end].to_vec();
        let one_time_address = Address(bytes[out_end..out_end + 32].try_into().ok()?);
        Some(Self {
            ephemeral_pub,
            kem_ciphertext,
            view_tag,
            janus_tag,
            out_ciphertext,
            one_time_address,
        })
    }
}

/// Validates a versioned stealth announcement `(ephemeral_pub, versioned_kem_ct)` where
/// `versioned_kem_ct` uses the `u8 kem_suite_id || u16 len || ciphertext` wire envelope
/// (supporting `0x01` ML-KEM-768, `0x02` reserved code-based KEM, and `0x03` ML-KEM-1024).
pub fn is_valid_versioned_stealth_announcement(
    ephemeral_pub: &[u8; 32],
    versioned_kem_ct: &[u8],
) -> bool {
    if !is_canonical_high_order_x25519_point(ephemeral_pub) {
        return false;
    }
    let Some((env, used)) = VersionedKemEnvelope::decode_ciphertext_prefix(versioned_kem_ct) else {
        return false;
    };
    let _ = env;
    used == versioned_kem_ct.len()
}

/// Watch-only V4 stealth scanner holding X25519 + ML-KEM-768/1024 decapsulation keys but ZERO
/// spend secrets (`spend_auth_secret` and `SLH-DSA-256s` spend key never exist in this struct).
#[derive(Clone)]
pub struct StealthViewKeyV4 {
    scan_secret: [u8; 32],
    prepared_kem_768_dk: PreparedMlKemDecapsKey,
    prepared_kem_1024_dk: PreparedMlKemDecapsKey,
    meta: StealthMetaAddressV4,
    /// Public per-diversifier `pq_spend_root` commitments registered for watch-only scanning of
    /// diversified V4 addresses (purely public commitments; contains ZERO spend material).
    diversified_pq_spend_roots: BTreeMap<u64, [u8; 32]>,
}

impl Drop for StealthViewKeyV4 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.scan_secret);
    }
}

impl StealthViewKeyV4 {
    #[must_use]
    pub fn from_seed_with_kem_suite(seed: &[u8; 32], kem_suite: KemSuiteId) -> Option<Self> {
        let kp = StealthKeypairV4::from_seed_with_kem_suite(seed, kem_suite)?;
        Some(kp.view_key())
    }

    #[inline]
    pub fn meta_address(&self) -> StealthMetaAddressV4 {
        self.meta.clone()
    }

    /// Registers a public per-diversifier `pq_spend_root` exported from the offline spend keypair
    /// so [`Self::diversified_view_key`] and [`Self::scan_and_open_v4_diversified`] can scan
    /// diversified outputs watch-only without ever holding any spend secret.
    pub fn register_diversified_pq_spend_root(
        &mut self,
        diversifier: u64,
        pq_spend_root: [u8; 32],
    ) {
        self.diversified_pq_spend_roots
            .insert(diversifier, pq_spend_root);
    }

    /// Derives a standalone watch-only [`StealthViewKeyV4`] for `diversifier` using an explicit
    /// public `pq_spend_root` commitment (ZERO spend secrets).
    #[must_use]
    pub fn diversified_view_key_with_pq_root(
        &self,
        diversifier: u64,
        pq_spend_root: [u8; 32],
    ) -> Self {
        let (scan_secret, prepared_kem_768_dk, prepared_kem_1024_dk, meta) =
            derive_diversified_v4_view_parts(
                &self.scan_secret,
                &self.meta,
                diversifier,
                pq_spend_root,
            );
        Self {
            scan_secret,
            prepared_kem_768_dk,
            prepared_kem_1024_dk,
            meta,
            diversified_pq_spend_roots: BTreeMap::new(),
        }
    }

    /// Derives a standalone watch-only [`StealthViewKeyV4`] for `diversifier` when its public
    /// `pq_spend_root` was registered via [`Self::register_diversified_pq_spend_root`] or
    /// [`StealthKeypairV4::view_key_with_diversifiers`].
    #[must_use]
    pub fn diversified_view_key(&self, diversifier: u64) -> Option<Self> {
        let pq_spend_root = self.diversified_pq_spend_roots.get(&diversifier).copied()?;
        Some(self.diversified_view_key_with_pq_root(diversifier, pq_spend_root))
    }

    pub fn scan_and_open_v4(&self, output: &StealthOutputV4) -> Option<([u8; 32], [u8; 32])> {
        open_output_v4(
            &self.scan_secret,
            &self.prepared_kem_768_dk,
            &self.prepared_kem_1024_dk,
            &self.meta,
            output,
        )
    }

    /// Watch-only scans a V4 stealth output sent to `diversified_meta_address(diversifier)` when
    /// `diversifier`'s public `pq_spend_root` has been registered on this view key.
    pub fn scan_and_open_v4_diversified(
        &self,
        diversifier: u64,
        output: &StealthOutputV4,
    ) -> Option<([u8; 32], [u8; 32])> {
        let view_d = self.diversified_view_key(diversifier)?;
        view_d.scan_and_open_v4(output)
    }

    /// Watch-only scans a V4 stealth output sent to `diversified_meta_address(diversifier)` using
    /// an explicit public `pq_spend_root` commitment.
    pub fn scan_and_open_v4_diversified_with_pq_root(
        &self,
        diversifier: u64,
        pq_spend_root: &[u8; 32],
        output: &StealthOutputV4,
    ) -> Option<([u8; 32], [u8; 32])> {
        let view_d = self.diversified_view_key_with_pq_root(diversifier, *pq_spend_root);
        view_d.scan_and_open_v4(output)
    }
}

/// Year-80 / Year-150 hardened V4 stealth keypair holding both scanning keys (X25519 + ML-KEM-768
/// + ML-KEM-1024) and post-lattice long-term spend keys (`spend_auth_secret` + `SLH-DSA-256s`).
pub struct StealthKeypairV4 {
    scan_secret: [u8; 32],
    prepared_kem_768_dk: PreparedMlKemDecapsKey,
    prepared_kem_1024_dk: PreparedMlKemDecapsKey,
    spend_seed: [u8; 32],
    spend_auth_secret: [u8; 32],
    spend_kp: Keypair,
    pq_spend_kp: Keypair,
    meta: StealthMetaAddressV4,
}

impl Clone for StealthKeypairV4 {
    fn clone(&self) -> Self {
        Self {
            scan_secret: self.scan_secret,
            prepared_kem_768_dk: self.prepared_kem_768_dk.clone(),
            prepared_kem_1024_dk: self.prepared_kem_1024_dk.clone(),
            spend_seed: self.spend_seed,
            spend_auth_secret: self.spend_auth_secret,
            #[allow(clippy::expect_used)] // INVARIANT: StealthKeypairV4::spend_kp is always HybridSchnorr25519MlDsa65.
            spend_kp: self
                .spend_kp
                .try_clone()
                .expect("stealth spend key is stateless"),
            #[allow(clippy::expect_used)] // INVARIANT: StealthKeypairV4::pq_spend_kp is always SlhDsa256s.
            pq_spend_kp: self
                .pq_spend_kp
                .try_clone()
                .expect("SLH-DSA-256s key is stateless"),
            meta: self.meta.clone(),
        }
    }
}

impl Drop for StealthKeypairV4 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.scan_secret);
        zeroize_bytes(&mut self.spend_seed);
        zeroize_bytes(&mut self.spend_auth_secret);
    }
}

impl StealthKeypairV4 {
    /// Builds a V4 stealth keypair defaulting to `KemSuiteId::X25519MlKem1024Shake256` (`0x03`).
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        #[allow(clippy::expect_used)] // INVARIANT: X25519MlKem1024Shake256 is an active KEM suite.
        Self::from_seed_with_kem_suite(seed, KemSuiteId::X25519MlKem1024Shake256)
            .expect("ML-KEM-1024 is an active KEM suite")
    }

    /// Builds a V4 stealth keypair advertising an active [`KemSuiteId`] (`0x01` ML-KEM-768 or
    /// `0x03` ML-KEM-1024). Returns `None` for reserved unactivated suites (`0x02`).
    pub fn from_seed_with_kem_suite(seed: &[u8; 32], kem_suite: KemSuiteId) -> Option<Self> {
        if !kem_suite.is_active() {
            return None;
        }
        let (scan_secret, mut kem768_d, mut kem768_z) = scan_key_material(seed);
        let scan_pub = x25519_basepoint(&scan_secret);
        let (ek768, dk768) = ML_KEM_768.keygen_internal(&kem768_d, &kem768_z);
        zeroize_bytes(&mut kem768_d);
        zeroize_bytes(&mut kem768_z);
        #[allow(clippy::expect_used)]
        // INVARIANT: ML_KEM_768.keygen_internal produces a valid decapsulation key.
        let prepared_kem_768_dk = ML_KEM_768
            .prepare_decapsulation_key(&dk768)
            .expect("valid ML-KEM-768 decapsulation key");
        drop(dk768);

        let (mut kem1024_d, mut kem1024_z) = scan_kem_1024_material(seed);
        let (ek1024, dk1024) = ML_KEM_1024.keygen_internal(&kem1024_d, &kem1024_z);
        zeroize_bytes(&mut kem1024_d);
        zeroize_bytes(&mut kem1024_z);
        #[allow(clippy::expect_used)]
        // INVARIANT: ML_KEM_1024.keygen_internal produces a valid decapsulation key.
        let prepared_kem_1024_dk = ML_KEM_1024
            .prepare_decapsulation_key(&dk1024)
            .expect("valid ML-KEM-1024 decapsulation key");
        drop(dk1024);

        let spend_seed = domain_hash("XCR.STEALTH.SPEND_SEED.V2", &[seed]).0;
        let spend_auth_secret = stealth_v4_spend_auth_secret(&spend_seed);
        let spend_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, spend_seed);
        #[allow(clippy::expect_used)]
        // INVARIANT: spend_kp was constructed as HybridSchnorr25519MlDsa65.
        let spend_schnorr_pk = *spend_kp
            .hybrid_key_bundle()
            .expect("stealth spend keys are hybrid")
            .schnorr_public_key();
        let spend_pub = spend_kp.public_key().merkle_root.0;
        let pq_spend_kp = stealth_v4_pq_spend_keypair(&spend_seed);
        let pq_spend_root = pq_spend_kp.public_key().merkle_root.0;

        let scan_kem_ek = match kem_suite {
            KemSuiteId::X25519MlKem768 => {
                VersionedKemEnvelope::new_encapsulation_key(kem_suite, ek768)?
            }
            KemSuiteId::X25519MlKem1024Shake256 => {
                VersionedKemEnvelope::new_encapsulation_key(kem_suite, ek1024)?
            }
            KemSuiteId::ReservedCodeBasedHqc256McEliece => return None,
        };

        Some(Self {
            scan_secret,
            prepared_kem_768_dk,
            prepared_kem_1024_dk,
            spend_seed,
            spend_auth_secret,
            spend_kp,
            pq_spend_kp,
            meta: StealthMetaAddressV4 {
                scan_pub,
                scan_kem_ek,
                spend_schnorr_pk,
                spend_pub,
                pq_spend_root,
            },
        })
    }

    #[inline]
    pub fn meta_address(&self) -> StealthMetaAddressV4 {
        self.meta.clone()
    }

    /// Exports a watch-only [`StealthViewKeyV4`] containing zero spend secrets.
    #[must_use]
    pub fn view_key(&self) -> StealthViewKeyV4 {
        StealthViewKeyV4 {
            scan_secret: self.scan_secret,
            prepared_kem_768_dk: self.prepared_kem_768_dk.clone(),
            prepared_kem_1024_dk: self.prepared_kem_1024_dk.clone(),
            meta: self.meta.clone(),
            diversified_pq_spend_roots: BTreeMap::new(),
        }
    }

    /// Exports a watch-only [`StealthViewKeyV4`] pre-loaded with the public `pq_spend_root`
    /// commitments for `diversifiers` (ZERO spend secrets).
    #[must_use]
    pub fn view_key_with_diversifiers(
        &self,
        diversifiers: impl IntoIterator<Item = u64>,
    ) -> StealthViewKeyV4 {
        let mut view = self.view_key();
        for d in diversifiers {
            let pq_kp = stealth_v4_diversified_pq_spend_keypair(&self.spend_seed, d);
            view.register_diversified_pq_spend_root(d, pq_kp.public_key().merkle_root.0);
        }
        view
    }

    /// Exports a standalone watch-only [`StealthViewKeyV4`] scoped specifically to `diversifier`
    /// (containing ZERO spend secrets; `meta_address() == diversified_meta_address(diversifier)`).
    #[must_use]
    pub fn diversified_view_key(&self, diversifier: u64) -> StealthViewKeyV4 {
        let pq_kp = stealth_v4_diversified_pq_spend_keypair(&self.spend_seed, diversifier);
        let pq_spend_root = pq_kp.public_key().merkle_root.0;
        let (scan_secret, prepared_kem_768_dk, prepared_kem_1024_dk, meta) =
            derive_diversified_v4_view_parts(
                &self.scan_secret,
                &self.meta,
                diversifier,
                pq_spend_root,
            );
        StealthViewKeyV4 {
            scan_secret,
            prepared_kem_768_dk,
            prepared_kem_1024_dk,
            meta,
            diversified_pq_spend_roots: BTreeMap::new(),
        }
    }

    /// Scans a V4 stealth output and returns `(kem_shared_secret, memo_key)` on a match.
    pub fn scan_and_open_v4(&self, output: &StealthOutputV4) -> Option<([u8; 32], [u8; 32])> {
        open_output_v4(
            &self.scan_secret,
            &self.prepared_kem_768_dk,
            &self.prepared_kem_1024_dk,
            &self.meta,
            output,
        )
    }

    /// Signs a Year-80 / Year-150 hardened [`StealthClaim::PostLatticeSpendBound`] sweeping
    /// `output` into `claimant_account`.
    ///
    /// Mixes `kem_shared_secret`, this receiver's private `spend_auth_secret`, and
    /// `output.announcement_digest()` into the one-time SHAKE256 WOTS+ key, AND signs with the
    /// receiver's long-term `SLH-DSA-256s` spend key committed in `output.one_time_address`.
    pub fn sign_claim_v4(
        &mut self,
        chain: &ChainDomain,
        output: &StealthOutputV4,
        claimant_account: &Address,
        kem_shared_secret: &[u8; 32],
    ) -> StealthClaim {
        let announcement_digest = output.announcement_digest().0;
        let spend_root_blind = stealth_v4_spend_root_blind(kem_shared_secret, &announcement_digest);
        let spend_auth_commit = stealth_v4_spend_auth_commit(
            &spend_root_blind,
            &self.meta.pq_spend_root,
            &announcement_digest,
        );

        let mut tweak = stealth_v4_tweak_scalar(kem_shared_secret);
        #[allow(clippy::expect_used)]
        // INVARIANT: StealthKeypairV4::spend_kp is always HybridSchnorr25519MlDsa65.
        let mut spend_sk = *self
            .spend_kp
            .hybrid_schnorr_secret()
            .expect("stealth spend keys are hybrid");
        let mut ot_sk = spend_sk + tweak;
        zeroize_bytes(&mut spend_sk.0);
        zeroize_bytes(&mut tweak.0);
        let ot_schnorr_pk = EdwardsPoint::mul_basepoint_ct(&ot_sk).to_bytes();
        let v4_msg = claim_message_v4(
            chain,
            &output.one_time_address,
            claimant_account,
            &announcement_digest,
        );
        let mut aux = crate::os_random_32();
        let ot_schnorr_sig = schnorr_sign_hedged(&ot_sk, &ot_schnorr_pk, v4_msg.as_bytes(), &aux);
        zeroize_bytes(&mut aux);
        zeroize_bytes(&mut ot_sk.0);

        let (mut pq_wots_seed, pq_wots_pub_seed, pq_wots_root) = stealth_v4_spend_bound_wots_params(
            kem_shared_secret,
            &self.spend_auth_secret,
            &announcement_digest,
        );
        let pq_msg = pq_claim_message_v4(
            &v4_msg,
            &ot_schnorr_sig,
            &spend_auth_commit,
            &pq_wots_pub_seed,
        );
        let pq_wots_chains = wots_shake256_one_time_sign(
            &pq_wots_seed,
            &pq_wots_pub_seed,
            &pq_wots_root,
            pq_msg.as_bytes(),
        );
        zeroize_bytes(&mut pq_wots_seed);

        let spend_auth_msg = spend_auth_signature_message_v4(
            &v4_msg,
            &announcement_digest,
            &spend_auth_commit,
            &pq_wots_pub_seed,
            &pq_wots_root,
            &ot_schnorr_sig,
        );
        let slh_dsa_256s_sig = self.pq_spend_kp.sign(spend_auth_msg.as_bytes()).to_bytes();

        StealthClaim::PostLatticeSpendBound {
            announcement_digest,
            spend_root_blind,
            pq_spend_root: self.meta.pq_spend_root,
            ot_schnorr_pk,
            ot_schnorr_sig,
            pq_wots_pub_seed,
            pq_wots_root,
            pq_wots_chains,
            slh_dsa_256s_sig,
        }
    }

    /// Derives a per-invoice diversified [`StealthMetaAddressV4`] whose EVERY public field
    /// (`scan_pub`, `scan_kem_ek`, `spend_schnorr_pk`, `spend_pub`, and `pq_spend_root`) is
    /// cryptographically derived for `diversifier`, ensuring two colluding payers given
    /// `diversified_meta_address(0)` and `diversified_meta_address(1)` cannot link them to the
    /// same recipient while preserving full Year-80 post-lattice spend-secret binding and
    /// watch-only scanning isolation.
    #[must_use]
    pub fn diversified_meta_address(&self, diversifier: u64) -> StealthMetaAddressV4 {
        let pq_kp = stealth_v4_diversified_pq_spend_keypair(&self.spend_seed, diversifier);
        let pq_spend_root = pq_kp.public_key().merkle_root.0;
        derive_diversified_v4_meta(&self.scan_secret, &self.meta, diversifier, pq_spend_root)
    }

    /// Scans a V4 stealth output sent to [`Self::diversified_meta_address`]`(diversifier)`.
    pub fn scan_and_open_v4_diversified(
        &self,
        diversifier: u64,
        output: &StealthOutputV4,
    ) -> Option<([u8; 32], [u8; 32])> {
        let view_d = self.diversified_view_key(diversifier);
        view_d.scan_and_open_v4(output)
    }

    /// Signs a [`StealthClaim::PostLatticeSpendBound`] for an output sent to
    /// [`Self::diversified_meta_address`]`(diversifier)`, publishing only the per-diversifier
    /// `pq_spend_root` and `SLH-DSA-256s` public key (unlinkable across distinct diversifiers).
    pub fn sign_claim_v4_diversified(
        &self,
        chain: &ChainDomain,
        output: &StealthOutputV4,
        claimant_account: &Address,
        kem_shared_secret: &[u8; 32],
        diversifier: u64,
    ) -> StealthClaim {
        let mut pq_kp = stealth_v4_diversified_pq_spend_keypair(&self.spend_seed, diversifier);
        let pq_spend_root = pq_kp.public_key().merkle_root.0;
        let mut spend_auth_secret =
            stealth_v4_diversified_spend_auth_secret(&self.spend_seed, diversifier);

        let announcement_digest = output.announcement_digest().0;
        let spend_root_blind = stealth_v4_spend_root_blind(kem_shared_secret, &announcement_digest);
        let spend_auth_commit =
            stealth_v4_spend_auth_commit(&spend_root_blind, &pq_spend_root, &announcement_digest);

        let (mut div_tweak, _) = stealth_v4_diversified_spend_tweak(
            &self.scan_secret,
            &self.meta.spend_schnorr_pk,
            diversifier,
        );
        let mut tweak = stealth_v4_tweak_scalar(kem_shared_secret);
        #[allow(clippy::expect_used)]
        // INVARIANT: StealthKeypairV4::spend_kp is always HybridSchnorr25519MlDsa65.
        let mut spend_sk = *self
            .spend_kp
            .hybrid_schnorr_secret()
            .expect("stealth spend keys are hybrid");
        let mut ot_sk = spend_sk + div_tweak + tweak;
        zeroize_bytes(&mut spend_sk.0);
        zeroize_bytes(&mut div_tweak.0);
        zeroize_bytes(&mut tweak.0);
        let ot_schnorr_pk = EdwardsPoint::mul_basepoint_ct(&ot_sk).to_bytes();
        let v4_msg = claim_message_v4(
            chain,
            &output.one_time_address,
            claimant_account,
            &announcement_digest,
        );
        let mut aux = crate::os_random_32();
        let ot_schnorr_sig = schnorr_sign_hedged(&ot_sk, &ot_schnorr_pk, v4_msg.as_bytes(), &aux);
        zeroize_bytes(&mut aux);
        zeroize_bytes(&mut ot_sk.0);

        let (mut pq_wots_seed, pq_wots_pub_seed, pq_wots_root) = stealth_v4_spend_bound_wots_params(
            kem_shared_secret,
            &spend_auth_secret,
            &announcement_digest,
        );
        zeroize_bytes(&mut spend_auth_secret);
        let pq_msg = pq_claim_message_v4(
            &v4_msg,
            &ot_schnorr_sig,
            &spend_auth_commit,
            &pq_wots_pub_seed,
        );
        let pq_wots_chains = wots_shake256_one_time_sign(
            &pq_wots_seed,
            &pq_wots_pub_seed,
            &pq_wots_root,
            pq_msg.as_bytes(),
        );
        zeroize_bytes(&mut pq_wots_seed);

        let spend_auth_msg = spend_auth_signature_message_v4(
            &v4_msg,
            &announcement_digest,
            &spend_auth_commit,
            &pq_wots_pub_seed,
            &pq_wots_root,
            &ot_schnorr_sig,
        );
        let slh_dsa_256s_sig = pq_kp.sign(spend_auth_msg.as_bytes()).to_bytes();

        StealthClaim::PostLatticeSpendBound {
            announcement_digest,
            spend_root_blind,
            pq_spend_root,
            ot_schnorr_pk,
            ot_schnorr_sig,
            pq_wots_pub_seed,
            pq_wots_root,
            pq_wots_chains,
            slh_dsa_256s_sig,
        }
    }
}

fn open_output_v4(
    scan_secret: &[u8; 32],
    prepared_kem_768_dk: &PreparedMlKemDecapsKey,
    prepared_kem_1024_dk: &PreparedMlKemDecapsKey,
    meta: &StealthMetaAddressV4,
    output: &StealthOutputV4,
) -> Option<([u8; 32], [u8; 32])> {
    if output.kem_ciphertext.suite != meta.scan_kem_ek.suite
        || !is_canonical_high_order_x25519_point(&output.ephemeral_pub)
    {
        return None;
    }
    let mut shared = x25519(scan_secret, &output.ephemeral_pub);
    if ct_eq_slice(&shared, &[0u8; 32]) {
        return None;
    }
    let kem_res = match output.kem_ciphertext.suite {
        KemSuiteId::X25519MlKem768 => {
            ML_KEM_768.decapsulate_prepared(prepared_kem_768_dk, &output.kem_ciphertext.payload)
        }
        KemSuiteId::X25519MlKem1024Shake256 => {
            ML_KEM_1024.decapsulate_prepared(prepared_kem_1024_dk, &output.kem_ciphertext.payload)
        }
        KemSuiteId::ReservedCodeBasedHqc256McEliece => {
            zeroize_bytes(&mut shared);
            return None;
        }
    };
    let Ok(mut kem_shared) = kem_res else {
        zeroize_bytes(&mut shared);
        return None;
    };
    let announcement_digest = output.announcement_digest().0;
    let ek_wire = meta.scan_kem_ek.encode();
    let mut kem_ss = derive_stealth_v4_shared_secret(
        &shared,
        &kem_shared,
        &announcement_digest,
        &meta.scan_pub,
        &ek_wire,
        &meta.spend_schnorr_pk,
        &meta.spend_pub,
        &meta.pq_spend_root,
    );
    zeroize_bytes(&mut shared);
    zeroize_bytes(&mut kem_shared);

    if stealth_v4_view_tag(&kem_ss) != output.view_tag {
        zeroize_bytes(&mut kem_ss);
        return None;
    }
    let Some(spend_pt) =
        EdwardsPoint::from_bytes(&meta.spend_schnorr_pk).filter(EdwardsPoint::is_prime_order)
    else {
        zeroize_bytes(&mut kem_ss);
        return None;
    };
    let mut tweak = stealth_v4_tweak_scalar(&kem_ss);
    let ot_pt = spend_pt + EdwardsPoint::mul_basepoint_ct(&tweak);
    zeroize_bytes(&mut tweak.0);
    if ot_pt == EdwardsPoint::identity() {
        zeroize_bytes(&mut kem_ss);
        return None;
    }
    let ot_schnorr_pk = ot_pt.to_bytes();
    let spend_root_blind = stealth_v4_spend_root_blind(&kem_ss, &announcement_digest);
    let spend_auth_commit =
        stealth_v4_spend_auth_commit(&spend_root_blind, &meta.pq_spend_root, &announcement_digest);
    let expected_janus = stealth_v4_janus_tag(
        &kem_ss,
        &announcement_digest,
        &ot_schnorr_pk,
        &spend_auth_commit,
    );
    if !ct_eq_slice(&expected_janus, &output.janus_tag)
        || stealth_v4_one_time_address_for(&ot_schnorr_pk, &spend_auth_commit)
            != output.one_time_address
    {
        zeroize_bytes(&mut kem_ss);
        return None;
    }
    let memo_key = stealth_v4_memo_key(&kem_ss);
    Some((kem_ss, memo_key))
}

/// Sender side (V4): derives a post-lattice spend-root-bound stealth output with a versioned KEM
/// ciphertext (`0x01` ML-KEM-768 or `0x03` ML-KEM-1024), returning `(output, kem_ss, memo_key)`.
///
/// Knowing `kem_ss` (even combined with breaking X25519 + Curve25519 ECDLP) CANNOT spend the
/// resulting output without the recipient's long-term private `SLH-DSA-256s` spend key and
/// `spend_auth_secret`.
pub fn derive_stealth_output_v4(
    recipient: &StealthMetaAddressV4,
    ephemeral_seed: &[u8; 32],
    ovk_receipt: Option<(&[u8; 32], &[u8])>,
) -> Option<(StealthOutputV4, [u8; 32], [u8; 32])> {
    let kem_suite = recipient.scan_kem_ek.suite;
    let kem_params = kem_suite.ml_kem_params()?;
    if !is_canonical_high_order_x25519_point(&recipient.scan_pub) {
        return None;
    }
    let spend_pt = EdwardsPoint::from_bytes(&recipient.spend_schnorr_pk)?;
    if !spend_pt.is_prime_order() {
        return None;
    }
    let mut ephemeral_secret = domain_hash_shake256_256(
        "XCR.STEALTH.V4.EPH_SK",
        &[ephemeral_seed, &[kem_suite as u8]],
    )
    .0;
    let ephemeral_pub = x25519_basepoint(&ephemeral_secret);
    let mut shared = x25519(&ephemeral_secret, &recipient.scan_pub);
    zeroize_bytes(&mut ephemeral_secret);
    if ct_eq_slice(&shared, &[0u8; 32]) {
        return None;
    }
    let mut kem_m = domain_hash_shake256_256(
        "XCR.STEALTH.V4.KEM_M",
        &[ephemeral_seed, &[kem_suite as u8]],
    )
    .0;
    let encapsulated = kem_params.encapsulate_internal(&recipient.scan_kem_ek.payload, &kem_m);
    zeroize_bytes(&mut kem_m);
    let Ok((mut kem_shared, ct_bytes)) = encapsulated else {
        zeroize_bytes(&mut shared);
        return None;
    };
    let kem_ciphertext = VersionedKemEnvelope::new_ciphertext(kem_suite, ct_bytes)?;
    let kem_ct_wire = kem_ciphertext.encode();
    let announcement_digest = domain_hash_shake256_256(
        "XCR.STEALTH.V4.ANNOUNCEMENT",
        &[&ephemeral_pub, &kem_ct_wire],
    )
    .0;
    let ek_wire = recipient.scan_kem_ek.encode();
    let mut kem_ss = derive_stealth_v4_shared_secret(
        &shared,
        &kem_shared,
        &announcement_digest,
        &recipient.scan_pub,
        &ek_wire,
        &recipient.spend_schnorr_pk,
        &recipient.spend_pub,
        &recipient.pq_spend_root,
    );
    zeroize_bytes(&mut shared);
    zeroize_bytes(&mut kem_shared);

    let mut tweak = stealth_v4_tweak_scalar(&kem_ss);
    let ot_pt = spend_pt + EdwardsPoint::mul_basepoint_ct(&tweak);
    zeroize_bytes(&mut tweak.0);
    if ot_pt == EdwardsPoint::identity() {
        zeroize_bytes(&mut kem_ss);
        return None;
    }
    let ot_schnorr_pk = ot_pt.to_bytes();
    let spend_root_blind = stealth_v4_spend_root_blind(&kem_ss, &announcement_digest);
    let spend_auth_commit = stealth_v4_spend_auth_commit(
        &spend_root_blind,
        &recipient.pq_spend_root,
        &announcement_digest,
    );
    let ot_address = stealth_v4_one_time_address_for(&ot_schnorr_pk, &spend_auth_commit);
    let view_tag = stealth_v4_view_tag(&kem_ss);
    let janus_tag = stealth_v4_janus_tag(
        &kem_ss,
        &announcement_digest,
        &ot_schnorr_pk,
        &spend_auth_commit,
    );
    let out_ciphertext = match ovk_receipt {
        Some((ovk, receipt)) => seal_outgoing_receipt(ovk, &ot_address, &ephemeral_pub, receipt),
        None => Vec::new(),
    };
    let memo_key = stealth_v4_memo_key(&kem_ss);
    Some((
        StealthOutputV4 {
            ephemeral_pub,
            kem_ciphertext,
            view_tag,
            janus_tag,
            out_ciphertext,
            one_time_address: ot_address,
        },
        kem_ss,
        memo_key,
    ))
}

/// The V3 one-time address for `(ot_schnorr_pk, pq_wots_root)`.
pub fn one_time_address_for(ot_schnorr_pk: &[u8; 32], pq_wots_root: &[u8; 32]) -> Address {
    one_time_address(ot_schnorr_pk, pq_wots_root)
}

/// Validates that `ephemeral_pub` is a canonical (`< 2^255 - 19`), non-low-order Curve25519
/// u-coordinate and `kem_ciphertext` has exact `ML-KEM-768` ciphertext length (`NODE-03`).
pub fn is_valid_stealth_announcement(ephemeral_pub: &[u8; 32], kem_ciphertext: &[u8]) -> bool {
    kem_ciphertext.len() == STEALTH_KEM_CT_BYTES
        && is_canonical_high_order_x25519_point(ephemeral_pub)
}

/// Derives the Stealth V3 one-time address from `spend_schnorr_pk` and `shared_secret`
/// (matching [`StealthKeypair::scan_and_open`] and [`derive_stealth_output`]).
///
/// Returns `None` if `spend_schnorr_pk` is not a prime-order Edwards25519 point or if the
/// tweaked one-time point degenerates to the identity.
pub fn stealth_v3_one_time_address(
    spend_schnorr_pk: &[u8; 32],
    shared_secret: &[u8; 32],
) -> Option<Address> {
    let spend_pt = EdwardsPoint::from_bytes(spend_schnorr_pk)?;
    if !spend_pt.is_prime_order() {
        return None;
    }
    let mut tweak = stealth_tweak_scalar(shared_secret);
    let ot_pt = spend_pt + EdwardsPoint::mul_basepoint_ct(&tweak);
    zeroize_bytes(&mut tweak.0);
    if ot_pt == EdwardsPoint::identity() {
        return None;
    }
    let ot_schnorr_pk = ot_pt.to_bytes();
    let (mut pq_seed, _, pq_wots_root) = stealth_pq_wots_params(shared_secret);
    zeroize_bytes(&mut pq_seed);
    Some(one_time_address(&ot_schnorr_pk, &pq_wots_root))
}

/// Computes the legacy 1-byte recipient scan tag from `shared_secret_prefix` (for example an
/// X25519 ECDH shared secret). Prefer [`compute_view_tag_v2`] for post-quantum stealth V3.
#[inline]
pub fn compute_view_tag(shared_secret_prefix: &[u8]) -> u8 {
    domain_hash("XCR.STEALTH.SCAN_TAG.V1", &[shared_secret_prefix]).as_bytes()[0]
}

/// Returns `true` when `tag` matches [`compute_view_tag`] for `shared_secret_prefix`.
#[inline]
pub fn matches_view_tag(tag: u8, shared_secret_prefix: &[u8]) -> bool {
    compute_view_tag(shared_secret_prefix) == tag
}

/// Computes the 1-byte **post-quantum** view tag from the combined X25519 + ML-KEM-768 shared
/// secret `ss`. Prevents a quantum attacker who breaks X25519 from using the view tag as an
/// output-matching oracle.
#[inline]
pub fn compute_view_tag_v2(shared_secret: &[u8; 32]) -> u8 {
    domain_hash("XCR.STEALTH.SCAN_TAG.V2", &[shared_secret]).as_bytes()[0]
}

/// Returns `true` when `tag` matches [`compute_view_tag_v2`] for `shared_secret`.
#[inline]
pub fn matches_view_tag_v2(tag: u8, shared_secret: &[u8; 32]) -> bool {
    compute_view_tag_v2(shared_secret) == tag
}

/// Seals a sender outgoing-viewing-key (OVK) receipt (`P-03` PQ Carrot) under `ovk`, bound to
/// `(one_time_address, ephemeral_pub)`.
pub fn seal_outgoing_receipt(
    ovk: &[u8; 32],
    ot_address: &Address,
    ephemeral_pub: &[u8; 32],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut key = domain_hash("XCR.STEALTH.OVK.V3", &[ovk, ot_address.as_bytes()]).0;
    let nonce_full = domain_hash("XCR.STEALTH.OVK_NONCE.V3", &[ovk, ephemeral_pub]).0;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_full[..12]);
    let mut out = Vec::with_capacity(plaintext.len() + 16);
    out.extend_from_slice(plaintext);
    let tag = crate::chacha20poly1305::seal_in_place(&key, &nonce, ot_address.as_bytes(), &mut out);
    zeroize_bytes(&mut key);
    out.extend_from_slice(&tag);
    out
}

/// Opens a sender outgoing-viewing-key (OVK) receipt (`P-03` PQ Carrot).
pub fn open_outgoing_receipt(
    ovk: &[u8; 32],
    ot_address: &Address,
    ephemeral_pub: &[u8; 32],
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    if ciphertext.len() < 16 {
        return None;
    }
    let (ct, tag_bytes) = ciphertext.split_at(ciphertext.len() - 16);
    let tag: [u8; 16] = tag_bytes.try_into().ok()?;
    let mut key = domain_hash("XCR.STEALTH.OVK.V3", &[ovk, ot_address.as_bytes()]).0;
    let nonce_full = domain_hash("XCR.STEALTH.OVK_NONCE.V3", &[ovk, ephemeral_pub]).0;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_full[..12]);
    let mut pt = ct.to_vec();
    let ok =
        crate::chacha20poly1305::open_in_place(&key, &nonce, ot_address.as_bytes(), &mut pt, &tag);
    zeroize_bytes(&mut key);
    if !ok {
        crate::zeroize_vec(&mut pt);
        return None;
    }
    Some(pt)
}

/// Sender side: derives an unlinkable V3 stealth destination from `recipient`'s public keys and
/// returns `(output, shared_secret, memo_key)`, optionally sealing an OVK outgoing receipt.
pub fn derive_stealth_output_with_ovk(
    recipient: &StealthMetaAddress,
    ephemeral_seed: &[u8; 32],
    ovk_receipt: Option<(&[u8; 32], &[u8])>,
) -> Option<(StealthOutput, [u8; 32], [u8; 32])> {
    if !is_canonical_high_order_x25519_point(&recipient.scan_pub) {
        return None;
    }
    let spend_pt = EdwardsPoint::from_bytes(&recipient.spend_schnorr_pk)?;
    if !spend_pt.is_prime_order() {
        return None;
    }
    let mut ephemeral_secret = domain_hash("XCR.STEALTH.EPH_SK.V1", &[ephemeral_seed]).0;
    let ephemeral_pub = x25519_basepoint(&ephemeral_secret);
    let mut shared = x25519(&ephemeral_secret, &recipient.scan_pub);
    zeroize_bytes(&mut ephemeral_secret);
    if ct_eq_slice(&shared, &[0u8; 32]) {
        return None;
    }
    let mut kem_m = domain_hash("XCR.STEALTH.KEM_M.V1", &[ephemeral_seed]).0;
    let encapsulated = ML_KEM_768.encapsulate_internal(&recipient.scan_kem_ek, &kem_m);
    zeroize_bytes(&mut kem_m);
    let Ok((mut kem_shared, kem_ciphertext)) = encapsulated else {
        zeroize_bytes(&mut shared);
        return None;
    };
    let mut ss = derive_stealth_shared_secret(
        &shared,
        &kem_shared,
        &ephemeral_pub,
        &kem_ciphertext,
        &recipient.scan_pub,
        &recipient.scan_kem_ek,
        &recipient.spend_schnorr_pk,
        &recipient.spend_pub,
    )
    .0;
    zeroize_bytes(&mut shared);
    zeroize_bytes(&mut kem_shared);

    let mut tweak = stealth_tweak_scalar(&ss);
    let ot_pt = spend_pt + EdwardsPoint::mul_basepoint_ct(&tweak);
    zeroize_bytes(&mut tweak.0);
    if ot_pt == EdwardsPoint::identity() {
        zeroize_bytes(&mut ss);
        return None;
    }
    let ot_schnorr_pk = ot_pt.to_bytes();
    let (mut pq_seed, _, pq_wots_root) = stealth_pq_wots_params(&ss);
    zeroize_bytes(&mut pq_seed);

    let ot_address = one_time_address(&ot_schnorr_pk, &pq_wots_root);
    let view_tag = compute_view_tag_v2(&ss);
    let janus_tag = stealth_janus_tag(
        &ss,
        &ephemeral_pub,
        &kem_ciphertext,
        &ot_schnorr_pk,
        &pq_wots_root,
    );
    let out_ciphertext = match ovk_receipt {
        Some((ovk, receipt)) => seal_outgoing_receipt(ovk, &ot_address, &ephemeral_pub, receipt),
        None => Vec::new(),
    };
    let memo_key = stealth_memo_key_v3(&ss);
    Some((
        StealthOutput {
            ephemeral_pub,
            kem_ciphertext,
            view_tag,
            janus_tag,
            out_ciphertext,
            one_time_address: ot_address,
        },
        ss,
        memo_key,
    ))
}

/// Sender side: derives an unlinkable V3 stealth destination from `recipient`'s public keys and
/// returns `(output, shared_secret, memo_key)`.
pub fn derive_stealth_output_with_memo_key(
    recipient: &StealthMetaAddress,
    ephemeral_seed: &[u8; 32],
) -> Option<(StealthOutput, [u8; 32], [u8; 32])> {
    derive_stealth_output_with_ovk(recipient, ephemeral_seed, None)
}

/// Sender side: derives an unlinkable stealth destination from `recipient`'s public keys and
/// returns it with the `stealth_tweak` witness. `None` if the recipient's ML-KEM or X25519 key is invalid.
pub fn derive_stealth_output(
    recipient: &StealthMetaAddress,
    ephemeral_seed: &[u8; 32],
) -> Option<(StealthOutput, [u8; 32])> {
    derive_stealth_output_with_memo_key(recipient, ephemeral_seed)
        .map(|(out, stealth_tweak, _)| (out, stealth_tweak))
}

/// Maximum UTF-8 byte length of an end-to-end encrypted stealth payment memo (`64` bytes).
pub const MAX_STEALTH_MEMO_BYTES: usize = 64;

/// ChaCha20-Poly1305 nonce stored at the front of a memo sealed by [`seal_stealth_memo`].
pub const STEALTH_MEMO_NONCE_LEN: usize = 12;

/// 4-byte magic prefix tagging V2 XChaCha20-Poly1305 (24-byte nonce) stealth memos (`XSM2`).
pub const STEALTH_MEMO_V2_MAGIC: [u8; 4] = *b"XSM2";

/// XChaCha20-Poly1305 nonce length stored inside a memo sealed by [`seal_stealth_memo_v2`].
pub const STEALTH_MEMO_V2_NONCE_LEN: usize = 24;

const STEALTH_MEMO_TAG_LEN: usize = 16;

/// Largest V1 (12-byte nonce) sealed memo on the wire: nonce, ciphertext, and tag.
pub const MAX_SEALED_STEALTH_MEMO_BYTES: usize =
    STEALTH_MEMO_NONCE_LEN + MAX_STEALTH_MEMO_BYTES + STEALTH_MEMO_TAG_LEN;

/// Largest V2 (24-byte XChaCha20-Poly1305 nonce) sealed memo on the wire:
/// `XSM2 (4B) || nonce (24B) || ciphertext (<= 64B) || tag (16B) = 108 B`.
pub const MAX_SEALED_STEALTH_MEMO_V2_BYTES: usize = STEALTH_MEMO_V2_MAGIC.len()
    + STEALTH_MEMO_V2_NONCE_LEN
    + MAX_STEALTH_MEMO_BYTES
    + STEALTH_MEMO_TAG_LEN;

/// Seals a short invoice/receipt memo (`<= 64` UTF-8 bytes after trimming, cut at a character
/// boundary) using nonce-misuse-resistant **XChaCha20-Poly1305** with a fresh 24-byte OS CSPRNG
/// nonce (`XSM2 || nonce(24) || ct || tag(16)`).
///
/// Opens transparently via both [`open_stealth_memo_v2`] and [`open_stealth_memo`].
pub fn seal_stealth_memo_v2(memo_key: &[u8; 32], memo: &str) -> Vec<u8> {
    let plain = trimmed_stealth_memo(memo);
    if plain.is_empty() {
        return Vec::new();
    }
    let mut nonce = [0u8; STEALTH_MEMO_V2_NONCE_LEN];
    while ct_eq_slice(&nonce, &[0u8; STEALTH_MEMO_V2_NONCE_LEN]) {
        crate::os_random_fill(&mut nonce);
    }
    let mut body = plain.to_vec();
    let mut key = stealth_memo_v2_aead_key(memo_key);
    let tag = crate::chacha20poly1305::xchacha20_seal_in_place(
        &key,
        &nonce,
        STEALTH_MEMO_V2_AAD,
        &mut body,
    );
    crate::zeroize_bytes(&mut key);
    let mut sealed = Vec::with_capacity(
        STEALTH_MEMO_V2_MAGIC.len() + STEALTH_MEMO_V2_NONCE_LEN + body.len() + STEALTH_MEMO_TAG_LEN,
    );
    sealed.extend_from_slice(&STEALTH_MEMO_V2_MAGIC);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&body);
    sealed.extend_from_slice(&tag);
    crate::zeroize_vec(&mut body);
    sealed
}

/// Opens a V2 XChaCha20-Poly1305 stealth memo sealed by [`seal_stealth_memo_v2`].
///
/// Rejects wrong magic, all-zero 24-byte nonces, tampered tags, invalid lengths, and non-UTF-8
/// plaintexts.
pub fn open_stealth_memo_v2(memo_key: &[u8; 32], sealed: &[u8]) -> Option<String> {
    let hdr_len = STEALTH_MEMO_V2_MAGIC.len() + STEALTH_MEMO_V2_NONCE_LEN;
    let min_len = hdr_len + 1 + STEALTH_MEMO_TAG_LEN;
    if !(min_len..=MAX_SEALED_STEALTH_MEMO_V2_BYTES).contains(&sealed.len())
        || sealed[..4] != STEALTH_MEMO_V2_MAGIC
    {
        return None;
    }
    let nonce: [u8; STEALTH_MEMO_V2_NONCE_LEN] = sealed[4..hdr_len].try_into().ok()?;
    if ct_eq_slice(&nonce, &[0u8; STEALTH_MEMO_V2_NONCE_LEN]) {
        return None;
    }
    let tag_start = sealed.len() - STEALTH_MEMO_TAG_LEN;
    let tag: [u8; 16] = sealed[tag_start..].try_into().ok()?;
    let mut pt = sealed[hdr_len..tag_start].to_vec();
    let mut key = stealth_memo_v2_aead_key(memo_key);
    let ok = crate::chacha20poly1305::xchacha20_open_in_place(
        &key,
        &nonce,
        STEALTH_MEMO_V2_AAD,
        &mut pt,
        &tag,
    );
    crate::zeroize_bytes(&mut key);
    if !ok {
        crate::zeroize_vec(&mut pt);
        return None;
    }
    match String::from_utf8(pt) {
        Ok(text) => Some(text),
        Err(e) => {
            let mut bytes = e.into_bytes();
            crate::zeroize_vec(&mut bytes);
            None
        }
    }
}

/// Seals a short invoice/receipt memo (`<= 64` UTF-8 bytes after trimming, cut at a character
/// boundary) for one stealth output: ChaCha20-Poly1305 under a key derived from that output's
/// `memo_key` (from [`derive_stealth_output_with_memo_key`]), never from `stealth_tweak`, which the
/// recipient publishes when claiming. A fresh 12-byte nonce from the operating system is written
/// in front of the ciphertext and 16-byte tag. The result is empty when `memo` is blank. The same
/// `memo_key` may seal more than one memo; the nonce is what keeps those seals from reusing a
/// keystream. [`open_stealth_memo`] reads that stored nonce (and also opens V2
/// [`seal_stealth_memo_v2`] XChaCha20-Poly1305 memos).
pub fn seal_stealth_memo(memo_key: &[u8; 32], memo: &str) -> Vec<u8> {
    let plain = trimmed_stealth_memo(memo);
    if plain.is_empty() {
        return Vec::new();
    }
    let mut nonce = [0u8; STEALTH_MEMO_NONCE_LEN];
    while nonce == [0u8; STEALTH_MEMO_NONCE_LEN] {
        crate::os_random_fill(&mut nonce);
    }
    let mut sealed =
        Vec::with_capacity(STEALTH_MEMO_NONCE_LEN + plain.len() + STEALTH_MEMO_TAG_LEN);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&seal_stealth_memo_body(memo_key, plain, &nonce));
    sealed
}

/// Opens a memo sealed by V2 [`seal_stealth_memo_v2`] (XChaCha20-Poly1305, 24-byte nonce) or V1
/// [`seal_stealth_memo`] (ChaCha20-Poly1305, 12-byte nonce) with the output's `memo_key`.
///
/// Requires an explicit non-zero nonce prefix followed by AEAD ciphertext and 16-byte tag
/// (`ID-12`: legacy un-nonced / all-zero-nonce memos are rejected on V3/V4 outputs).
/// Returns `None` if malformed, tampered, zero-nonced, or not valid UTF-8.
pub fn open_stealth_memo(memo_key: &[u8; 32], sealed: &[u8]) -> Option<String> {
    if sealed.starts_with(&STEALTH_MEMO_V2_MAGIC)
        && let Some(text) = open_stealth_memo_v2(memo_key, sealed)
    {
        return Some(text);
    }
    let new_min = STEALTH_MEMO_NONCE_LEN + 1 + STEALTH_MEMO_TAG_LEN;
    let new_max = STEALTH_MEMO_NONCE_LEN + MAX_STEALTH_MEMO_BYTES + STEALTH_MEMO_TAG_LEN;
    if !(new_min..=new_max).contains(&sealed.len()) {
        return None;
    }
    let (nonce_bytes, body) = sealed.split_at(STEALTH_MEMO_NONCE_LEN);
    let mut nonce = [0u8; STEALTH_MEMO_NONCE_LEN];
    nonce.copy_from_slice(nonce_bytes);
    if ct_eq_slice(&nonce, &[0u8; STEALTH_MEMO_NONCE_LEN]) {
        return None;
    }
    match open_stealth_memo_aead(memo_key, &nonce, body) {
        MemoOpen::Plain(text) => Some(text),
        MemoOpen::Authenticated | MemoOpen::Rejected => None,
    }
}

fn trimmed_stealth_memo(memo: &str) -> &[u8] {
    let trimmed = memo.trim();
    let mut end = trimmed.len().min(MAX_STEALTH_MEMO_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    &trimmed.as_bytes()[..end]
}

fn seal_stealth_memo_body(memo_key: &[u8; 32], plain: &[u8], nonce: &[u8; 12]) -> Vec<u8> {
    let mut body = plain.to_vec();
    let mut key = stealth_memo_aead_key(memo_key);
    let tag = crate::chacha20poly1305::seal_in_place(&key, nonce, STEALTH_MEMO_AAD, &mut body);
    crate::zeroize_bytes(&mut key);
    body.extend_from_slice(&tag);
    body
}

enum MemoOpen {
    Plain(String),
    /// The tag matched and the plaintext is not UTF-8.
    Authenticated,
    Rejected,
}

fn open_stealth_memo_aead(memo_key: &[u8; 32], nonce: &[u8; 12], sealed: &[u8]) -> MemoOpen {
    if sealed.len() < 1 + STEALTH_MEMO_TAG_LEN
        || sealed.len() > MAX_STEALTH_MEMO_BYTES + STEALTH_MEMO_TAG_LEN
    {
        return MemoOpen::Rejected;
    }
    let (ct, tag_bytes) = sealed.split_at(sealed.len() - STEALTH_MEMO_TAG_LEN);
    let Ok(tag) = <[u8; 16]>::try_from(tag_bytes) else {
        return MemoOpen::Rejected;
    };
    let mut pt = ct.to_vec();
    let mut key = stealth_memo_aead_key(memo_key);
    let ok = crate::chacha20poly1305::open_in_place(&key, nonce, STEALTH_MEMO_AAD, &mut pt, &tag);
    crate::zeroize_bytes(&mut key);
    if !ok {
        crate::zeroize_vec(&mut pt);
        return MemoOpen::Rejected;
    }
    match String::from_utf8(pt) {
        Ok(text) => MemoOpen::Plain(text),
        Err(e) => {
            let mut bytes = e.into_bytes();
            crate::zeroize_vec(&mut bytes);
            MemoOpen::Authenticated
        }
    }
}

/// A memo sealed the old way: ciphertext and tag only, under an all-zero nonce. Tests use this
/// to check that [`open_stealth_memo`] still reads memos already written before nonces were stored.
#[cfg(test)]
fn seal_stealth_memo_legacy_zero_nonce(memo_key: &[u8; 32], memo: &str) -> Vec<u8> {
    seal_stealth_memo_body(
        memo_key,
        trimmed_stealth_memo(memo),
        &[0u8; STEALTH_MEMO_NONCE_LEN],
    )
}

const STEALTH_MEMO_AAD: &[u8] = b"XCR.STEALTH.MEMO.V3";
const STEALTH_MEMO_V2_AAD: &[u8] = b"XCR.STEALTH.MEMO.V4";

fn stealth_memo_aead_key(memo_key: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.STEALTH.MEMO_AEAD.V3", &[memo_key]).0
}

fn stealth_memo_v2_aead_key(memo_key: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.STEALTH.MEMO_AEAD.V4", &[memo_key]).0
}

/// LEGACY, read-only: opens a memo written by the retired SHA-256 keystream cipher
/// (`XCR.STEALTH.MEMO_ENC.V1`), under whichever key the old sender used (`memo_key`, or `stealth_tweak`
/// for the oldest senders). Only for showing memos on receipts made before the switch to
/// [`seal_stealth_memo`]; nothing writes this format any more.
pub fn open_legacy_stealth_memo_v1(key: &[u8; 32], sealed: &[u8]) -> Option<String> {
    if sealed.len() < 17 || sealed.len() > MAX_STEALTH_MEMO_BYTES + 16 {
        return None;
    }
    let ct_len = sealed.len() - 16;
    let ct = &sealed[..ct_len];
    let tag = &sealed[ct_len..];
    let expected_mac = domain_hash("XCR.STEALTH.MEMO_MAC.V1", &[key, ct]).0;
    if !ct_eq_slice(tag, &expected_mac[..16]) {
        return None;
    }
    let mut ks0 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[key, &[0u8]]).0;
    let mut ks1 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[key, &[1u8]]).0;
    let mut pt = Vec::with_capacity(ct_len);
    for (i, &b) in ct.iter().enumerate() {
        let k = if i < 32 { ks0[i] } else { ks1[i - 32] };
        pt.push(b ^ k);
    }
    zeroize_bytes(&mut ks0);
    zeroize_bytes(&mut ks1);
    match String::from_utf8(pt) {
        Ok(text) => Some(text),
        Err(e) => {
            let mut bytes = e.into_bytes();
            crate::zeroize_vec(&mut bytes);
            None
        }
    }
}

/// Internal transitional test/probe decoder: [`open_stealth_memo`], then
/// [`open_legacy_stealth_memo_v1`] under the same key. Production callers call those two
/// explicitly with the output's `memo_key` only.
#[cfg(any(test, feature = "release-suite"))]
pub(crate) fn decrypt_stealth_memo(key: &[u8; 32], sealed: &[u8]) -> Option<String> {
    open_stealth_memo(key, sealed).or_else(|| open_legacy_stealth_memo_v1(key, sealed))
}

#[cfg(test)]
pub(crate) fn seal_legacy_stealth_memo_v1(key: &[u8; 32], memo: &str) -> Vec<u8> {
    let pt = memo.as_bytes();
    let ks0 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[key, &[0u8]]).0;
    let ks1 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[key, &[1u8]]).0;
    let mut ct: Vec<u8> = pt
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ if i < 32 { ks0[i] } else { ks1[i - 32] })
        .collect();
    let mac = domain_hash("XCR.STEALTH.MEMO_MAC.V1", &[key, &ct]).0;
    ct.extend_from_slice(&mac[..16]);
    ct
}

#[cfg(test)]
mod memo_tests {
    use super::*;

    fn output(seed: u8) -> (StealthKeypair, StealthOutput, [u8; 32], [u8; 32]) {
        let kp = StealthKeypair::from_seed(&[seed; 32]);
        let (out, stealth_tweak, memo_key) =
            derive_stealth_output_with_memo_key(&kp.meta_address(), &[seed ^ 0x5a; 32]).unwrap();
        (kp, out, stealth_tweak, memo_key)
    }

    #[test]
    fn a_memo_opens_only_under_its_outputs_memo_key() {
        let (kp, out, stealth_tweak, memo_key) = output(3);
        let sealed = seal_stealth_memo(&memo_key, "  rent for March  ");
        assert_eq!(
            sealed.len(),
            STEALTH_MEMO_NONCE_LEN + "rent for March".len() + 16
        );
        assert_ne!(
            &sealed[..STEALTH_MEMO_NONCE_LEN],
            &[0u8; STEALTH_MEMO_NONCE_LEN]
        );
        let (scan_stealth_tweak, scan_memo_key) = kp.scan_and_open_with_memo_key(&out).unwrap();
        assert_eq!(
            (scan_stealth_tweak, scan_memo_key),
            (stealth_tweak, memo_key)
        );
        assert_eq!(
            open_stealth_memo(&scan_memo_key, &sealed).as_deref(),
            Some("rent for March")
        );
        // V2 XChaCha20-Poly1305 (24-byte nonce) stealth memo round-trips through `open_stealth_memo`:
        let sealed_v2 = seal_stealth_memo_v2(&memo_key, "  rent for April  ");
        assert_eq!(&sealed_v2[..4], &STEALTH_MEMO_V2_MAGIC);
        assert_eq!(
            sealed_v2.len(),
            4 + STEALTH_MEMO_V2_NONCE_LEN + "rent for April".len() + 16
        );
        assert_eq!(
            open_stealth_memo(&scan_memo_key, &sealed_v2).as_deref(),
            Some("rent for April")
        );
        assert_eq!(
            open_stealth_memo_v2(&scan_memo_key, &sealed_v2).as_deref(),
            Some("rent for April")
        );
        assert_eq!(open_stealth_memo_v2(&stealth_tweak, &sealed_v2), None);
        let mut tampered_v2 = sealed_v2.clone();
        tampered_v2[30] ^= 0x80;
        assert_eq!(open_stealth_memo(&scan_memo_key, &tampered_v2), None);
        // The claim witness that goes on chain opens nothing.
        assert_eq!(open_stealth_memo(&stealth_tweak, &sealed), None);
        assert_eq!(open_legacy_stealth_memo_v1(&stealth_tweak, &sealed), None);
        // Another output's key opens nothing; a flipped bit is caught.
        let (_, _, _, other) = output(4);
        assert_eq!(open_stealth_memo(&other, &sealed), None);
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert_eq!(open_stealth_memo(&memo_key, &bad), None);
    }

    #[test]
    fn memo_lengths_and_cut_at_a_character_boundary() {
        let key = [9u8; 32];
        assert!(seal_stealth_memo(&key, "   ").is_empty());
        assert_eq!(seal_stealth_memo(&key, "thanks").len(), 12 + 6 + 16);
        let long = "é".repeat(40); // 80 bytes: cut to 64 = 32 characters
        let sealed = seal_stealth_memo(&key, &long);
        assert_eq!(sealed.len(), STEALTH_MEMO_NONCE_LEN + 64 + 16);
        assert_eq!(open_stealth_memo(&key, &sealed), Some("é".repeat(32)));
        assert_eq!(open_stealth_memo(&key, &sealed[..16]), None);
    }

    #[test]
    fn new_memos_carry_a_fresh_nonce_and_legacy_zero_nonce_memos_are_rejected() {
        let key = [9u8; 32];
        let first = seal_stealth_memo(&key, "thanks");
        let second = seal_stealth_memo(&key, "thanks");
        assert_ne!(
            first, second,
            "two seals of one memo must not reuse a nonce"
        );
        assert_ne!(
            &first[..STEALTH_MEMO_NONCE_LEN],
            &[0u8; STEALTH_MEMO_NONCE_LEN]
        );
        assert_eq!(open_stealth_memo(&key, &first).as_deref(), Some("thanks"));
        assert_eq!(open_stealth_memo(&key, &second).as_deref(), Some("thanks"));
        // Ciphertext without its nonce is rejected.
        assert_eq!(
            open_stealth_memo(&key, &first[STEALTH_MEMO_NONCE_LEN..]),
            None
        );
        let mut bad_nonce = first.clone();
        bad_nonce[0] ^= 0xff;
        assert_eq!(open_stealth_memo(&key, &bad_nonce), None);

        // ID-12: Legacy zero-nonce memos (both unprefixed and explicit 0-nonce prefixed) are rejected.
        let old = super::seal_stealth_memo_legacy_zero_nonce(&key, "thanks");
        assert_eq!(old.len(), "thanks".len() + 16);
        assert_eq!(open_stealth_memo(&key, &old), None);
        let mut zero_prefixed = vec![0u8; STEALTH_MEMO_NONCE_LEN];
        zero_prefixed.extend_from_slice(&old);
        assert_eq!(open_stealth_memo(&key, &zero_prefixed), None);

        // Decoupled KEM memo key helper is domain-separated from `stealth_memo_key_v3`.
        let (kp, out, ss, memo_key) = output(0x19);
        let _ = kp;
        let decoupled =
            derive_stealth_memo_key_v3_from_kem(&ss, &out.ephemeral_pub, &out.kem_ciphertext);
        assert_ne!(decoupled, memo_key);
        assert_ne!(decoupled, ss);
    }

    #[test]
    fn old_memos_open_only_through_the_named_legacy_path() {
        let key = [7u8; 32];
        let old = seal_legacy_stealth_memo_v1(&key, "old note");
        assert_eq!(open_stealth_memo(&key, &old), None);
        assert_eq!(
            open_legacy_stealth_memo_v1(&key, &old).as_deref(),
            Some("old note")
        );
        let new = seal_stealth_memo(&key, "old note");
        assert_ne!(new, old, "a new memo is not the old keystream");
        assert_eq!(open_legacy_stealth_memo_v1(&key, &new), None);
        assert_eq!(
            decrypt_stealth_memo(&key, &old).as_deref(),
            Some("old note")
        );
        assert_eq!(
            decrypt_stealth_memo(&key, &new).as_deref(),
            Some("old note")
        );
    }

    #[test]
    fn recipient_scan_tag_matches_deterministically_with_one_in_256_false_positive_rate() {
        let secret = domain_hash("XCR.TEST.SCAN_TAG.SECRET", &[b"recipient-shared-secret"]).0;
        let tag = compute_view_tag(&secret);
        assert_eq!(tag, compute_view_tag(&secret));
        assert!(matches_view_tag(tag, &secret));
        assert!(!matches_view_tag(tag.wrapping_add(1), &secret));

        let sample_count = 4_096u32;
        let mut false_positives = 0usize;
        for idx in 0..sample_count {
            let distinct = domain_hash("XCR.TEST.SCAN_TAG.DISTINCT", &[&idx.to_le_bytes()]).0;
            if matches_view_tag(tag, &distinct) {
                false_positives += 1;
            }
        }
        // Expected collisions over 4,096 distinct inputs is `4,096 / 256 = 16` (~0.39%).
        assert!(
            (4..=36).contains(&false_positives),
            "expected ~16/4096 (~1/256) scan-tag collisions, observed {false_positives}"
        );
    }

    #[test]
    fn sr21_view_tag_is_set_from_combined_pq_shared_secret() {
        let (kp, out, ss, _) = output(0x11);
        assert_eq!(out.view_tag, compute_view_tag_v2(&ss));
        assert!(kp.scan_and_open(&out).is_some());
        // Tampering with the PQ Carrot Janus tag rejects the output.
        let mut bad_janus = out.clone();
        bad_janus.janus_tag[0] ^= 1;
        assert!(kp.scan_and_open(&bad_janus).is_none());
    }

    #[test]
    fn sr21_mismatched_view_tag_rejects_before_opening() {
        let (kp, mut out, _, _) = output(0x33);
        out.view_tag ^= 1;
        assert!(kp.scan_and_open(&out).is_none());
        assert!(
            StealthViewKey::from_seed(&[0x33; 32])
                .scan_and_open_with_memo_key(&out)
                .is_none()
        );
    }

    #[test]
    fn stealth_output_canonical_bytes_and_view_key_batch_scan() {
        let kp = StealthKeypair::from_seed(&[0x44; 32]);
        let vk = StealthViewKey::from_seed(&[0x44; 32]);
        assert_eq!(*vk.to_zeroizing_bytes(), vk.to_bytes());
        let ovk = [0x88; 32];
        let (out, ss, _) =
            derive_stealth_output_with_ovk(&kp.meta_address(), &[0x55; 32], Some((&ovk, b"inv-1")))
                .unwrap();
        let bytes = out.to_bytes();
        assert_eq!(StealthOutput::from_bytes(&bytes), Some(out.clone()));
        assert!(StealthOutput::from_bytes(&bytes[..bytes.len() - 1]).is_none());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(StealthOutput::from_bytes(&trailing).is_none());
        let mut bad_ver = bytes;
        bad_ver[0] = 2;
        assert!(StealthOutput::from_bytes(&bad_ver).is_none());

        let (_, other_out, _, _) = output(0x77);
        let res = vk.scan_and_open_many(&[other_out, out]);
        assert_eq!(res, vec![None, Some(ss)]);
    }

    #[test]
    fn stealth_announcement_validation_rejects_low_order_non_canonical_and_bad_kem_len() {
        let (_, out, _, _) = output(0x21);
        assert!(is_valid_stealth_announcement(
            &out.ephemeral_pub,
            &out.kem_ciphertext
        ));

        // Wrong ML-KEM-768 ciphertext lengths must fail.
        assert!(!is_valid_stealth_announcement(&out.ephemeral_pub, &[]));
        assert!(!is_valid_stealth_announcement(
            &out.ephemeral_pub,
            &out.kem_ciphertext[..STEALTH_KEM_CT_BYTES - 1]
        ));
        let mut too_long = out.kem_ciphertext.clone();
        too_long.push(0);
        assert!(!is_valid_stealth_announcement(
            &out.ephemeral_pub,
            &too_long
        ));

        // All low-order torsion points and non-canonical encodings must fail.
        for low in &crate::x25519::X25519_LOW_ORDER_POINTS {
            assert!(!is_valid_stealth_announcement(low, &out.kem_ciphertext));
        }
        let mut high_bit = out.ephemeral_pub;
        high_bit[31] |= 0x80;
        assert!(!is_valid_stealth_announcement(
            &high_bit,
            &out.kem_ciphertext
        ));
        let mut non_canonical_p = [0xffu8; 32];
        non_canonical_p[0] = 0xed;
        non_canonical_p[31] = 0x7f;
        assert!(!is_valid_stealth_announcement(
            &non_canonical_p,
            &out.kem_ciphertext
        ));
    }

    #[test]
    fn stealth_v3_one_time_address_matches_derived_outputs_and_rejects_invalid_points() {
        for seed in [0x12u8, 0x5a, 0x9e] {
            let (kp, out, ss, _) = output(seed);
            let meta = kp.meta_address();
            let derived = stealth_v3_one_time_address(&meta.spend_schnorr_pk, &ss);
            assert_eq!(derived, Some(out.one_time_address));

            // Different shared secret produces a distinct one-time address.
            let mut wrong_ss = ss;
            wrong_ss[0] ^= 1;
            let other = stealth_v3_one_time_address(&meta.spend_schnorr_pk, &wrong_ss);
            assert!(other.is_some());
            assert_ne!(other, Some(out.one_time_address));
        }

        // Identity point (order 1) is not prime-order and must return None.
        let id_bytes = EdwardsPoint::identity().to_bytes();
        assert_eq!(stealth_v3_one_time_address(&id_bytes, &[0x42; 32]), None);

        // Degenerate cancellation `spend_pt + tweak * B == identity` must return None.
        let ss = [0xab; 32];
        let tweak = stealth_tweak_scalar(&ss);
        let neg_tweak_pt = -(EdwardsPoint::mul_basepoint_ct(&tweak));
        assert!(neg_tweak_pt.is_prime_order());
        assert_eq!(
            stealth_v3_one_time_address(&neg_tweak_pt.to_bytes(), &ss),
            None
        );
    }

    #[test]
    fn stealth_v4_kem_and_ecdlp_attacker_cannot_spend_without_long_term_spend_secret() {
        let mut bob = StealthKeypairV4::from_seed(&[0x51; 32]);
        let bob_view = bob.view_key();
        let meta = bob.meta_address();
        assert_eq!(meta.scan_kem_ek.suite, KemSuiteId::X25519MlKem1024Shake256);
        assert_eq!(
            StealthMetaAddressV4::from_bytes(&meta.to_bytes()),
            Some(meta.clone())
        );

        let (out, kem_ss, memo_key) = derive_stealth_output_v4(&meta, &[0x99; 32], None).unwrap();
        let out_wire = out.to_bytes();
        assert_eq!(StealthOutputV4::from_bytes(&out_wire), Some(out.clone()));
        assert!(is_valid_versioned_stealth_announcement(
            &out.ephemeral_pub,
            &out.kem_ciphertext.encode()
        ));
        assert_eq!(bob.scan_and_open_v4(&out), Some((kem_ss, memo_key)));
        assert_eq!(bob_view.scan_and_open_v4(&out), Some((kem_ss, memo_key)));

        // Valid recipient spend succeeds and round-trips through wire bytes:
        let chain = crate::TEST_CHAIN;
        let claimant = Address([0xab; 32]);
        let valid_claim = bob.sign_claim_v4(&chain, &out, &claimant, &kem_ss);
        let claim_bytes = valid_claim.to_bytes();
        assert_eq!(claim_bytes.len(), STEALTH_POST_LATTICE_CLAIM_BYTES);
        assert!(claim_bytes.len() <= MAX_STEALTH_CLAIM_BYTES);
        let decoded = StealthClaim::from_bytes(&claim_bytes).unwrap();
        assert_eq!(decoded, valid_claim);
        assert!(verify_stealth_claim(
            &chain,
            &out.one_time_address,
            &claimant,
            &decoded
        ));
        assert!(!verify_stealth_claim(
            &chain,
            &out.one_time_address,
            &Address([0xac; 32]),
            &decoded
        ));

        // SIMULATE YEAR-80 TOTAL BREAK (X25519 + ML-KEM-1024 + Curve25519 ECDLP ALL BROKEN!):
        // Attacker recovers `kem_ss`, `announcement_digest`, `spend_root_blind`, AND even solves
        // `ot_sk` via Shor's algorithm on Curve25519 — yet does NOT hold Bob's long-term private
        // `spend_auth_secret` or `SLH-DSA-256s` spend key!
        let announcement_digest = out.announcement_digest().0;
        let spend_root_blind = stealth_v4_spend_root_blind(&kem_ss, &announcement_digest);
        let spend_auth_commit = stealth_v4_spend_auth_commit(
            &spend_root_blind,
            &meta.pq_spend_root,
            &announcement_digest,
        );
        let solved_ot_sk =
            *bob.spend_kp.hybrid_schnorr_secret().unwrap() + stealth_v4_tweak_scalar(&kem_ss);
        let ot_schnorr_pk = EdwardsPoint::mul_basepoint_ct(&solved_ot_sk).to_bytes();
        let attacker_claimant = Address([0xee; 32]);
        let v4_msg = claim_message_v4(
            &chain,
            &out.one_time_address,
            &attacker_claimant,
            &announcement_digest,
        );
        let forged_schnorr_sig = schnorr_sign_hedged(
            &solved_ot_sk,
            &ot_schnorr_pk,
            v4_msg.as_bytes(),
            &[0x01; 32],
        );

        // Attempt 1: Attacker derives WOTS+ from `kem_ss` alone (old V3 flaw) and signs with
        // attacker's own SLH-DSA-256s key while claiming Bob's `pq_spend_root`:
        let (fake_wots_seed, fake_wots_pub, fake_wots_root) =
            stealth_v4_spend_bound_wots_params(&kem_ss, &[0u8; 32], &announcement_digest);
        let pq_msg = pq_claim_message_v4(
            &v4_msg,
            &forged_schnorr_sig,
            &spend_auth_commit,
            &fake_wots_pub,
        );
        let fake_wots_chains = wots_shake256_one_time_sign(
            &fake_wots_seed,
            &fake_wots_pub,
            &fake_wots_root,
            pq_msg.as_bytes(),
        );
        let mut mallory_slh = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xfe; 32]);
        let spend_auth_msg = spend_auth_signature_message_v4(
            &v4_msg,
            &announcement_digest,
            &spend_auth_commit,
            &fake_wots_pub,
            &fake_wots_root,
            &forged_schnorr_sig,
        );
        let mallory_sig = mallory_slh.sign(spend_auth_msg.as_bytes()).to_bytes();

        let forged_claiming_bob_root = StealthClaim::PostLatticeSpendBound {
            announcement_digest,
            spend_root_blind,
            pq_spend_root: meta.pq_spend_root,
            ot_schnorr_pk,
            ot_schnorr_sig: forged_schnorr_sig,
            pq_wots_pub_seed: fake_wots_pub,
            pq_wots_root: fake_wots_root,
            pq_wots_chains: fake_wots_chains.clone(),
            slh_dsa_256s_sig: mallory_sig.clone(),
        };
        assert!(
            !verify_stealth_claim(
                &chain,
                &out.one_time_address,
                &attacker_claimant,
                &forged_claiming_bob_root,
            ),
            "KEM + ECDLP break attacker MUST NOT spend with wrong SLH-DSA-256s key"
        );

        // Attempt 2: Attacker substitutes Mallory's own `pq_spend_root` (must fail address check):
        let forged_swapped_root = StealthClaim::PostLatticeSpendBound {
            announcement_digest,
            spend_root_blind,
            pq_spend_root: mallory_slh.public_key().merkle_root.0,
            ot_schnorr_pk,
            ot_schnorr_sig: forged_schnorr_sig,
            pq_wots_pub_seed: fake_wots_pub,
            pq_wots_root: fake_wots_root,
            pq_wots_chains: fake_wots_chains,
            slh_dsa_256s_sig: mallory_sig,
        };
        assert!(
            !verify_stealth_claim(
                &chain,
                &out.one_time_address,
                &attacker_claimant,
                &forged_swapped_root,
            ),
            "substituting pq_spend_root MUST fail one_time_address commitment"
        );

        // Attempt 3: Attacker tries to bypass V4 via V3 `StealthClaim::Unlinkable`:
        let (v3_seed, v3_pub, v3_root) = stealth_pq_wots_params(&kem_ss);
        let v3_msg = claim_message(&chain, &out.one_time_address, &attacker_claimant);
        let v3_schnorr = schnorr_sign_hedged(
            &solved_ot_sk,
            &ot_schnorr_pk,
            v3_msg.as_bytes(),
            &[0x02; 32],
        );
        let v3_pq_msg = pq_claim_message(&v3_msg, &v3_schnorr);
        let v3_chains = wots_one_time_sign(&v3_seed, &v3_pub, &v3_root, v3_pq_msg.as_bytes());
        let bypass_v3 = StealthClaim::Unlinkable {
            ot_schnorr_pk,
            ot_schnorr_sig: v3_schnorr,
            pq_wots_pub_seed: v3_pub,
            pq_wots_root: v3_root,
            pq_wots_chains: v3_chains,
        };
        assert!(
            !verify_stealth_claim(
                &chain,
                &out.one_time_address,
                &attacker_claimant,
                &bypass_v3
            ),
            "V3 Unlinkable MUST NOT spend a V4 post-lattice spend-bound output"
        );

        // Also verify `derive_spend_bound_wots_seed` differs from KEM-only derivation:
        let bob_v3 = StealthKeypair::from_seed(&[0x51; 32]);
        let mixed_seed = bob_v3.derive_spend_bound_wots_seed(&kem_ss, &announcement_digest);
        let other_v3 = StealthKeypair::from_seed(&[0x52; 32]);
        assert_ne!(
            mixed_seed,
            other_v3.derive_spend_bound_wots_seed(&kem_ss, &announcement_digest)
        );
        assert_ne!(mixed_seed, v3_seed);

        // Versioned KEM suite 0x02 (reserved code-based KEM) wire-decodes cleanly without a hard fork:
        let reserved_env = VersionedKemEnvelope::new_ciphertext(
            KemSuiteId::ReservedCodeBasedHqc256McEliece,
            vec![0x77; 14_469],
        )
        .unwrap();
        assert!(is_valid_versioned_stealth_announcement(
            &out.ephemeral_pub,
            &reserved_env.encode()
        ));
        let reserved_out = StealthOutputV4 {
            ephemeral_pub: out.ephemeral_pub,
            kem_ciphertext: reserved_env,
            view_tag: 0x11,
            janus_tag: [0x22; 16],
            out_ciphertext: Vec::new(),
            one_time_address: out.one_time_address,
        };
        assert_eq!(
            StealthOutputV4::from_bytes(&reserved_out.to_bytes()),
            Some(reserved_out)
        );
    }

    #[test]
    fn id01_crqc_ecdlp_attacker_cannot_forge_pq_hybrid_with_spend_key_claim() {
        let bob = StealthKeypair::from_seed(&[0x61; 32]);
        let (out, ss, _) = derive_stealth_output_with_memo_key(&bob.meta_address(), &[0x62; 32])
            .expect("valid v3 output");
        let chain = crate::TEST_CHAIN;
        let bob_account = Address([0x11; 32]);
        let attacker_account = Address([0xee; 32]);

        // Legitimate recipient claim succeeds.
        let valid = bob.sign_claim_with_spend_key(&chain, &out.one_time_address, &bob_account, &ss);
        assert!(verify_stealth_claim(
            &chain,
            &out.one_time_address,
            &bob_account,
            &valid
        ));

        // Simulate CRQC solving x = dlog(ot_schnorr_pk) from Bob's mempool claim without knowing `ss`.
        let (_, pq_wots_pub_seed, pq_wots_root) = stealth_pq_wots_params(&ss);
        let solved_ot_sk =
            *bob.spend_kp.hybrid_schnorr_secret().unwrap() + stealth_tweak_scalar(&ss);

        // Attacker generates their own HybridKeyBundle with secret m and sets tweak = x - m.
        let attacker_kp =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x99; 32]);
        let attacker_m = *attacker_kp.hybrid_schnorr_secret().unwrap();
        let forged_tweak = solved_ot_sk - attacker_m;
        let msg = claim_message(&chain, &out.one_time_address, &attacker_account);
        let attacker_sig = attacker_kp
            .sign_hybrid_publishing(msg.as_bytes())
            .unwrap()
            .to_bytes();

        // Attempt 1: Attacker copies Bob's valid pq_wots_chains from the mempool claim.
        let copied_chains = match &valid {
            StealthClaim::PqHybridWithSpendKey { pq_wots_chains, .. } => pq_wots_chains.clone(),
            _ => unreachable!(),
        };
        let forged_copied = StealthClaim::PqHybridWithSpendKey {
            spend_pub: attacker_kp.public_key().merkle_root.0,
            tweak_scalar: forged_tweak.0,
            pq_wots_pub_seed,
            pq_wots_root,
            pq_wots_chains: copied_chains,
            hybrid_signature: attacker_sig.clone(),
        };
        assert!(
            !verify_stealth_claim(
                &chain,
                &out.one_time_address,
                &attacker_account,
                &forged_copied
            ),
            "C-11/ID-01: CRQC attacker replaying WOTS chains with substituted HybridKeyBundle MUST fail"
        );

        // Attempt 2: Attacker signs with a fake WOTS seed (does not match committed pq_wots_root).
        let fake_pq_msg = pq_hybrid_claim_message(
            &msg,
            &attacker_kp.public_key().merkle_root.0,
            &forged_tweak.0,
            &attacker_sig,
        );
        let fake_chains = wots_one_time_sign(
            &[0xaa; 32],
            &pq_wots_pub_seed,
            &pq_wots_root,
            fake_pq_msg.as_bytes(),
        );
        let forged_fake_wots = StealthClaim::PqHybridWithSpendKey {
            spend_pub: attacker_kp.public_key().merkle_root.0,
            tweak_scalar: forged_tweak.0,
            pq_wots_pub_seed,
            pq_wots_root,
            pq_wots_chains: fake_chains,
            hybrid_signature: attacker_sig,
        };
        assert!(
            !verify_stealth_claim(
                &chain,
                &out.one_time_address,
                &attacker_account,
                &forged_fake_wots
            ),
            "C-11/ID-01: CRQC attacker with forged WOTS chains MUST fail"
        );
    }

    #[test]
    fn id07_non_canonical_x25519_and_malformed_output_try_to_bytes_fail_safely() {
        let kp = StealthKeypair::from_seed(&[0x71; 32]);
        let mut meta_bytes = kp.meta_address().to_bytes();
        // Set bit 255 on scan_pub (non-canonical X25519 u-coordinate).
        meta_bytes[31] |= 0x80;
        assert!(
            StealthMetaAddress::from_bytes(&meta_bytes).is_none(),
            "M-01/ID-07: non-canonical scan_pub must be rejected"
        );

        let (mut out, _, _) =
            derive_stealth_output_with_memo_key(&kp.meta_address(), &[0x72; 32]).unwrap();
        let mut out_bytes = out.try_to_bytes().unwrap();
        out_bytes[32] |= 0x80; // bit 255 of ephemeral_pub
        assert!(
            StealthOutput::from_bytes(&out_bytes).is_none(),
            "M-01/ID-07: non-canonical ephemeral_pub must be rejected"
        );

        // Non-panicking try_to_bytes rejects malformed field lengths cleanly.
        out.kem_ciphertext.truncate(10);
        assert!(out.try_to_bytes().is_none());
        assert!(out.to_bytes().is_empty());
    }

    #[test]
    fn a1_m5_stealth_v4_outputs_have_distinct_spend_commitments_bound_wots_and_diversified_unlinkability()
     {
        let mut bob = StealthKeypairV4::from_seed(&[0x85; 32]);
        let meta = bob.meta_address();
        assert_eq!(
            StealthMetaAddressV4::from_uri(&meta.to_uri()),
            Some(meta.clone())
        );

        // 1. Two Stealth V4 outputs to the SAME meta-address must have distinct, unlinkable
        //    on-chain spend commitments (`spend_auth_commit`, `one_time_address`, `ot_schnorr_pk`,
        //    `spend_root_blind`, `pq_wots_root`, `pq_wots_pub_seed`).
        let (out1, ss1, _) = derive_stealth_output_v4(&meta, &[0x11; 32], None).unwrap();
        let (out2, ss2, _) = derive_stealth_output_v4(&meta, &[0x22; 32], None).unwrap();
        assert_ne!(out1.one_time_address, out2.one_time_address);
        assert_ne!(out1.ephemeral_pub, out2.ephemeral_pub);
        assert_ne!(out1.announcement_digest(), out2.announcement_digest());

        let blind1 = stealth_v4_spend_root_blind(&ss1, &out1.announcement_digest().0);
        let blind2 = stealth_v4_spend_root_blind(&ss2, &out2.announcement_digest().0);
        let commit1 = stealth_v4_spend_auth_commit(
            &blind1,
            &meta.pq_spend_root,
            &out1.announcement_digest().0,
        );
        let commit2 = stealth_v4_spend_auth_commit(
            &blind2,
            &meta.pq_spend_root,
            &out2.announcement_digest().0,
        );
        assert_ne!(blind1, blind2);
        assert_ne!(commit1, commit2);

        let chain = crate::TEST_CHAIN;
        let claimant = Address([0x44; 32]);
        let claim1 = bob.sign_claim_v4(&chain, &out1, &claimant, &ss1);
        let claim2 = bob.sign_claim_v4(&chain, &out2, &claimant, &ss2);
        assert!(verify_stealth_claim(
            &chain,
            &out1.one_time_address,
            &claimant,
            &claim1
        ));
        assert!(verify_stealth_claim(
            &chain,
            &out2.one_time_address,
            &claimant,
            &claim2
        ));

        // Tampering with `pq_wots_pub_seed` on a valid PostLatticeSpendBound claim must fail closed.
        let mut tampered_wots = claim1.clone();
        if let StealthClaim::PostLatticeSpendBound {
            pq_wots_pub_seed, ..
        } = &mut tampered_wots
        {
            pq_wots_pub_seed[0] ^= 0x01;
        }
        assert!(!verify_stealth_claim(
            &chain,
            &out1.one_time_address,
            &claimant,
            &tampered_wots
        ));

        // 2. Per-invoice diversified V4 meta-addresses share ZERO identical public fields across
        //    distinct diversifiers (or against the base meta-address) AND produce distinct,
        //    unlinkable on-chain `pq_spend_root` / `SLH-DSA-256s` public keys, while watch-only
        //    diversified scanning and diversified claiming round-trip cleanly across active KEMs.
        let meta_d0 = bob.diversified_meta_address(0);
        let meta_d1 = bob.diversified_meta_address(1);
        for (a, b, label) in [
            (&meta_d0, &meta_d1, "d0 vs d1"),
            (&meta_d0, &meta, "d0 vs base"),
            (&meta_d1, &meta, "d1 vs base"),
        ] {
            assert_ne!(a.scan_pub, b.scan_pub, "{label}: scan_pub must differ");
            assert_ne!(
                a.scan_kem_ek, b.scan_kem_ek,
                "{label}: scan_kem_ek must differ"
            );
            assert_ne!(
                a.spend_schnorr_pk, b.spend_schnorr_pk,
                "{label}: spend_schnorr_pk must differ"
            );
            assert_ne!(a.spend_pub, b.spend_pub, "{label}: spend_pub must differ");
            assert_ne!(
                a.pq_spend_root, b.pq_spend_root,
                "{label}: pq_spend_root must differ"
            );
        }
        assert_eq!(
            StealthMetaAddressV4::from_bytes(&meta_d0.to_bytes()),
            Some(meta_d0.clone())
        );
        assert_eq!(
            StealthMetaAddressV4::from_uri(&meta_d1.to_uri()),
            Some(meta_d1.clone())
        );

        let (dout0, dss0, dmemo0) = derive_stealth_output_v4(&meta_d0, &[0x31; 32], None).unwrap();
        let (dout1, dss1, dmemo1) = derive_stealth_output_v4(&meta_d1, &[0x32; 32], None).unwrap();
        assert_eq!(
            bob.scan_and_open_v4_diversified(0, &dout0),
            Some((dss0, dmemo0))
        );
        assert_eq!(
            bob.scan_and_open_v4_diversified(1, &dout1),
            Some((dss1, dmemo1))
        );
        assert!(bob.scan_and_open_v4(&dout0).is_none());
        assert!(bob.scan_and_open_v4_diversified(0, &dout1).is_none());
        assert!(bob.scan_and_open_v4_diversified(1, &dout0).is_none());

        // Watch-only diversified scanning (`StealthViewKeyV4` — zero spend secrets):
        let view_multi = bob.view_key_with_diversifiers([0, 1]);
        assert_eq!(
            view_multi.diversified_view_key(0).unwrap().meta_address(),
            meta_d0
        );
        assert_eq!(
            view_multi.diversified_view_key(1).unwrap().meta_address(),
            meta_d1
        );
        assert!(view_multi.diversified_view_key(99).is_none());
        assert_eq!(
            view_multi.scan_and_open_v4_diversified(0, &dout0),
            Some((dss0, dmemo0))
        );
        assert_eq!(
            view_multi.scan_and_open_v4_diversified(1, &dout1),
            Some((dss1, dmemo1))
        );
        assert!(view_multi.scan_and_open_v4_diversified(0, &dout1).is_none());
        assert_eq!(
            bob.diversified_view_key(0).scan_and_open_v4(&dout0),
            Some((dss0, dmemo0))
        );
        assert_eq!(
            bob.view_key().scan_and_open_v4_diversified_with_pq_root(
                1,
                &meta_d1.pq_spend_root,
                &dout1
            ),
            Some((dss1, dmemo1))
        );

        let dclaim0 = bob.sign_claim_v4_diversified(&chain, &dout0, &claimant, &dss0, 0);
        let dclaim1 = bob.sign_claim_v4_diversified(&chain, &dout1, &claimant, &dss1, 1);
        let wrong_div_claim = bob.sign_claim_v4_diversified(&chain, &dout0, &claimant, &dss0, 1);
        assert!(verify_stealth_claim(
            &chain,
            &dout0.one_time_address,
            &claimant,
            &dclaim0
        ));
        assert!(verify_stealth_claim(
            &chain,
            &dout1.one_time_address,
            &claimant,
            &dclaim1
        ));
        assert!(!verify_stealth_claim(
            &chain,
            &dout0.one_time_address,
            &claimant,
            &wrong_div_claim
        ));

        // ML-KEM-768 V4 keypair also diversifies all 5 fields cleanly and round-trips end-to-end.
        let bob768 =
            StealthKeypairV4::from_seed_with_kem_suite(&[0x86; 32], KemSuiteId::X25519MlKem768)
                .unwrap();
        let m768_0 = bob768.diversified_meta_address(0);
        let m768_1 = bob768.diversified_meta_address(1);
        assert_eq!(m768_0.scan_kem_ek.suite, KemSuiteId::X25519MlKem768);
        assert_ne!(m768_0.scan_pub, m768_1.scan_pub);
        assert_ne!(m768_0.scan_kem_ek, m768_1.scan_kem_ek);
        assert_ne!(m768_0.spend_schnorr_pk, m768_1.spend_schnorr_pk);
        assert_ne!(m768_0.spend_pub, m768_1.spend_pub);
        assert_ne!(m768_0.pq_spend_root, m768_1.pq_spend_root);
        let (o768, ss768, memo768) = derive_stealth_output_v4(&m768_0, &[0x33; 32], None).unwrap();
        assert_eq!(
            bob768.diversified_view_key(0).scan_and_open_v4(&o768),
            Some((ss768, memo768))
        );
        let c768 = bob768.sign_claim_v4_diversified(&chain, &o768, &claimant, &ss768, 0);
        assert!(verify_stealth_claim(
            &chain,
            &o768.one_time_address,
            &claimant,
            &c768
        ));

        match (&dclaim0, &dclaim1) {
            (
                StealthClaim::PostLatticeSpendBound {
                    pq_spend_root: r0,
                    slh_dsa_256s_sig: s0,
                    ..
                },
                StealthClaim::PostLatticeSpendBound {
                    pq_spend_root: r1,
                    slh_dsa_256s_sig: s1,
                    ..
                },
            ) => {
                assert_ne!(
                    r0, r1,
                    "diversified claims must not leak a static pq_spend_root"
                );
                assert_ne!(
                    &s0[..crate::slh_dsa::SLH_DSA_256S_PK_BYTES],
                    &s1[..crate::slh_dsa::SLH_DSA_256S_PK_BYTES],
                    "diversified claims must use distinct SLH-DSA-256s public keys"
                );
            }
            _ => panic!("expected PostLatticeSpendBound claims"),
        }
    }
}
