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

//! Spend authorization keys, legacy sweep keys, and shielded addresses.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use xcr_crypto::{ML_KEM_768, MlKemDecapsulationKey, domain_hash};

use xcr_stark::field::Fp;
use xcr_stark::rpo::{self, Digest};

use super::notes::{digest_bytes, digest_from_bytes};
use super::viewing_keys::{FullViewingKey, IncomingViewingKey};
use super::{ct_eq_slice, fp4_from, zeroize_bytes, zeroize_fp4};

/// Domain tags (second capacity element) separating each use of RPO.
pub const AK_DOMAIN: u64 = 1;
pub const NKC_DOMAIN: u64 = 2;
pub const OWNER_DOMAIN: u64 = 3;
pub const LK_DOMAIN: u64 = 5;
/// RPO domain tag separating diversified owner derivation
/// `owner_d = RPO_merge_in_domain(base_owner, diversifier_to_fps(d), DIVERSIFY_OWNER_RPO_DOMAIN)`.
pub const DIVERSIFY_OWNER_RPO_DOMAIN: u64 = 8;

pub fn spend_auth_key(ask: &[Fp; 4]) -> Digest {
    rpo::hash_elements_in_domain(ask, Fp::new(AK_DOMAIN))
}

pub fn legacy_auth_key(lsk: &[Fp; 4]) -> Digest {
    rpo::hash_elements_in_domain(lsk, Fp::new(LK_DOMAIN))
}

/// Computes the 32-byte SHA-256 commitment stored in an account's on-chain `LegacySplitPolicy`
/// binding its shielded pool `owner` digest and `lk = H_LK(lsk)` without revealing either on-chain
/// while the owner is alive.
pub fn compute_legacy_pool_commitment(owner: &Digest, lk: &Digest) -> xcr_primitives::Hash32 {
    domain_hash(
        "XCR.LEGACY.POOL_OWNER.V1",
        &[&digest_bytes(owner), &digest_bytes(lk)],
    )
}

pub fn nullifier_key_commitment(nk: &[Fp; 4]) -> Digest {
    rpo::hash_elements_in_domain(nk, Fp::new(NKC_DOMAIN))
}

pub fn owner_of(ak: &Digest, nk_commitment: &Digest) -> Digest {
    rpo::merge_in_domain(ak, nk_commitment, Fp::new(OWNER_DOMAIN))
}

/// A wallet's pool keys.
pub struct SpendingKey {
    pub ask: [Fp; 4],
    pub nk: [Fp; 4],
    pub lsk: [Fp; 4],
    kem_ek: Vec<u8>,
    kem_dk: MlKemDecapsulationKey,
}

/// Restricted Estate / Legacy Executor key (`xcrlegacy1_`): can scan the wallet's notes and build
/// **Branch-B (`LegacySweepAir`)** proofs *only*, which consensus rejects while the owner is alive
/// and forces 100% into the owner's finalized `LegacySplitPolicy` percentage router after death.
/// Contains **no `ask`**, so it can never forge an ordinary Branch-A spend.
pub struct LegacySweepKey {
    pub fvk: FullViewingKey,
    pub ak: Digest,
    pub lsk: [Fp; 4],
    pub kem_ek: Vec<u8>,
}

/// Domain tag used to derive per-diversifier ML-KEM-768 and X25519 view-tag keypairs so
/// diversified addresses never expose identical raw `kem_ek` or `scan_pub` bytes (`STARK-H02`).
pub const DIVERSIFY_OWNER_DOMAIN: &str = "XCR.POOL.DIVERSIFY.V1";

/// Length of a shielded address diversifier in bytes.
pub const DIVERSIFIER_BYTES: usize = 16;

/// Bijectively encodes a 16-byte address diversifier as 4 canonical `u32` Goldilocks limbs.
#[inline]
pub fn diversifier_to_fps(diversifier: &[u8; DIVERSIFIER_BYTES]) -> [Fp; 4] {
    let mut out = [Fp::ZERO; 4];
    for (slot, chunk) in out.iter_mut().zip(diversifier.as_chunks::<4>().0) {
        *slot = Fp::new(u64::from(u32::from_le_bytes(*chunk)));
    }
    out
}

/// Derives an unlinkable canonical 4-limb Goldilocks diversified owner digest in-circuit via
/// RPO-256: `owner_d = RPO_merge_in_domain(owner, diversifier_to_fps(d), DIVERSIFY_OWNER_RPO_DOMAIN)`.
///
/// An all-zero diversifier returns `owner` unchanged (canonical base address).
pub fn diversify_owner(owner: &Digest, diversifier: &[u8; DIVERSIFIER_BYTES]) -> Digest {
    if diversifier == &[0u8; DIVERSIFIER_BYTES] {
        return *owner;
    }
    let d_fps = diversifier_to_fps(diversifier);
    rpo::merge_in_domain(owner, &d_fps, Fp::new(DIVERSIFY_OWNER_RPO_DOMAIN))
}

/// Deterministically derives an unlinkable per-diversifier ML-KEM-768 keypair `(kem_ek_d, kem_dk_d)`
/// from `(base_kem_dk, diversifier)` under [`DIVERSIFY_OWNER_DOMAIN`].
pub(crate) fn derive_diversified_kem_keypair(
    base_kem_dk: &MlKemDecapsulationKey,
    diversifier: &[u8; DIVERSIFIER_BYTES],
) -> (Vec<u8>, MlKemDecapsulationKey) {
    let mut d = domain_hash(
        DIVERSIFY_OWNER_DOMAIN,
        &[b"kem_d", base_kem_dk.as_bytes(), diversifier],
    )
    .0;
    let mut z = domain_hash(
        DIVERSIFY_OWNER_DOMAIN,
        &[b"kem_z", base_kem_dk.as_bytes(), diversifier],
    )
    .0;
    let pair = ML_KEM_768.keygen_internal(&d, &z);
    zeroize_bytes(&mut d);
    zeroize_bytes(&mut z);
    pair
}

/// Where to send pool notes: the owner digest, an ML-KEM-768 encapsulation key, an optional
/// X25519 view-tag scan public key (`Some` for V2/V3 tagged addresses, `None` for legacy V1),
/// and a 16-byte `diversifier` (`[0; 16]` for the canonical base address).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldedAddress {
    pub owner: Digest,
    pub kem_ek: Vec<u8>,
    pub scan_pub: Option<[u8; 32]>,
    pub diversifier: [u8; DIVERSIFIER_BYTES],
}

/// Deterministically derives the X25519 view-tag scanning keypair `(scan_sk, scan_pub)` from an
/// ML-KEM-768 decapsulation key under `"XCR.POOL.NOTE.CHEAPKEX.V1"`.
pub(crate) fn derive_scan_keypair(kem_dk: &MlKemDecapsulationKey) -> ([u8; 32], [u8; 32]) {
    let mut raw = domain_hash(
        "XCR.POOL.NOTE.CHEAPKEX.V1",
        &[b"scan_sk", kem_dk.as_bytes()],
    );
    let scan_sk = raw.0;
    zeroize_bytes(&mut raw.0);
    let scan_pub = xcr_crypto::x25519_basepoint(&scan_sk);
    (scan_sk, scan_pub)
}

impl Drop for SpendingKey {
    fn drop(&mut self) {
        zeroize_fp4(&mut self.ask);
        zeroize_fp4(&mut self.nk);
        zeroize_fp4(&mut self.lsk);
        zeroize_bytes(&mut self.kem_ek);
    }
}

impl Drop for LegacySweepKey {
    fn drop(&mut self) {
        zeroize_fp4(&mut self.ak);
        zeroize_fp4(&mut self.lsk);
        zeroize_fp4(&mut self.fvk.nk);
        zeroize_bytes(&mut self.kem_ek);
    }
}

impl SpendingKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let ask = fp4_from("XCR.POOL.ASK.V1", seed);
        let nk = fp4_from("XCR.POOL.NK.V1", seed);
        let lsk = fp4_from("XCR.POOL.LEGACY_SK.V1", seed);
        let mut d = domain_hash("XCR.POOL.KEM.D.V1", &[seed]).0;
        let mut z = domain_hash("XCR.POOL.KEM.Z.V1", &[seed]).0;
        let (kem_ek, kem_dk) = ML_KEM_768.keygen_internal(&d, &z);
        zeroize_bytes(&mut d);
        zeroize_bytes(&mut z);
        Self {
            ask,
            nk,
            lsk,
            kem_ek,
            kem_dk,
        }
    }

    pub fn owner(&self) -> Digest {
        owner_of(
            &spend_auth_key(&self.ask),
            &nullifier_key_commitment(&self.nk),
        )
    }

    pub fn legacy_lk(&self) -> Digest {
        legacy_auth_key(&self.lsk)
    }

    pub fn legacy_pool_commitment(&self) -> xcr_primitives::Hash32 {
        compute_legacy_pool_commitment(&self.owner(), &self.legacy_lk())
    }

    /// Exports the restricted [`LegacySweepKey`] (contains no `ask` spend secret).
    pub fn legacy_sweep_key(&self) -> LegacySweepKey {
        LegacySweepKey {
            fvk: self.full_viewing_key(),
            ak: spend_auth_key(&self.ask),
            lsk: self.lsk,
            kem_ek: self.kem_ek.clone(),
        }
    }

    pub fn address(&self) -> ShieldedAddress {
        ShieldedAddress {
            owner: self.owner(),
            kem_ek: self.kem_ek.clone(),
            scan_pub: None,
            diversifier: [0u8; DIVERSIFIER_BYTES],
        }
    }

    /// Deterministic X25519 public key used by senders to compute 1-byte view tags.
    pub fn scan_pub(&self) -> [u8; 32] {
        let (mut scan_sk, scan_pub) = derive_scan_keypair(&self.kem_dk);
        zeroize_bytes(&mut scan_sk);
        scan_pub
    }

    /// V2 shielded receiving address including the X25519 view-tag scan public key.
    pub fn tagged_address(&self) -> ShieldedAddress {
        ShieldedAddress {
            owner: self.owner(),
            kem_ek: self.kem_ek.clone(),
            scan_pub: Some(self.scan_pub()),
            diversifier: [0u8; DIVERSIFIER_BYTES],
        }
    }

    /// Diversified receiving address derived from `self` and `diversifier`, allowing a single
    /// wallet seed to generate unlimited unlinkable receiving addresses with independent
    /// `(owner_d, kem_ek_d, scan_pub_d)` tuples (`STARK-C01` + `STARK-H02`).
    ///
    /// An all-zero diversifier returns [`Self::tagged_address`].
    pub fn diversified_address(&self, diversifier: [u8; DIVERSIFIER_BYTES]) -> ShieldedAddress {
        if diversifier == [0u8; DIVERSIFIER_BYTES] {
            return self.tagged_address();
        }
        let (kem_ek_d, kem_dk_d) = derive_diversified_kem_keypair(&self.kem_dk, &diversifier);
        let (mut scan_sk_d, scan_pub_d) = derive_scan_keypair(&kem_dk_d);
        zeroize_bytes(&mut scan_sk_d);
        ShieldedAddress {
            owner: diversify_owner(&self.owner(), &diversifier),
            kem_ek: kem_ek_d,
            scan_pub: Some(scan_pub_d),
            diversifier,
        }
    }

    pub fn incoming_viewing_key(&self) -> IncomingViewingKey {
        #[allow(clippy::expect_used)]
        // INVARIANT: SpendingKey enforces valid ML-KEM-768 decapsulation key on construction.
        IncomingViewingKey::from_parts(
            self.owner(),
            MlKemDecapsulationKey::from_bytes(self.kem_dk.as_bytes()),
        )
        .expect("SpendingKey always holds a valid ML-KEM-768 decapsulation key")
    }

    pub fn full_viewing_key(&self) -> FullViewingKey {
        FullViewingKey {
            incoming: self.incoming_viewing_key(),
            nk: self.nk,
        }
    }
}

pub const LEGACY_SWEEP_KEY_PREFIX: &str = "xcrlegacy1_";

impl LegacySweepKey {
    pub fn lk(&self) -> Digest {
        legacy_auth_key(&self.lsk)
    }

    pub fn pool_commitment(&self) -> xcr_primitives::Hash32 {
        compute_legacy_pool_commitment(&self.fvk.incoming.owner, &self.lk())
    }

    pub fn dummy_address(&self) -> ShieldedAddress {
        ShieldedAddress {
            owner: self.fvk.incoming.owner,
            kem_ek: self.kem_ek.clone(),
            scan_pub: None,
            diversifier: [0u8; DIVERSIFIER_BYTES],
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let fvk_bytes = self.fvk.to_bytes();
        let mut out = Vec::with_capacity(fvk_bytes.len() + 64 + self.kem_ek.len());
        out.extend_from_slice(&fvk_bytes);
        out.extend_from_slice(&digest_bytes(&self.ak));
        out.extend_from_slice(&digest_bytes(&self.lsk));
        out.extend_from_slice(&self.kem_ek);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let fvk_len = 32 + ML_KEM_768.decapsulation_key_bytes + 32;
        let ek_len = ML_KEM_768.encapsulation_key_bytes;
        if bytes.len() != fvk_len + 64 + ek_len {
            return None;
        }
        let fvk = FullViewingKey::from_bytes(&bytes[..fvk_len])?;
        let ak = digest_from_bytes(&bytes[fvk_len..fvk_len + 32])?;
        let lsk = digest_from_bytes(&bytes[fvk_len + 32..fvk_len + 64])?;
        let kem_ek = bytes[fvk_len + 64..].to_vec();
        if !ML_KEM_768.check_encapsulation_key(&kem_ek) {
            return None;
        }
        let derived_owner = owner_of(&ak, &nullifier_key_commitment(&fvk.nk));
        if !ct_eq_slice(
            &digest_bytes(&derived_owner),
            &digest_bytes(&fvk.incoming.owner),
        ) {
            return None;
        }
        Some(Self {
            fvk,
            ak,
            lsk,
            kem_ek,
        })
    }

    pub fn to_uri(&self) -> String {
        format!(
            "{LEGACY_SWEEP_KEY_PREFIX}{}",
            xcr_primitives::hex_encode(&self.to_bytes())
        )
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex = uri.trim().strip_prefix(LEGACY_SWEEP_KEY_PREFIX)?;
        let raw = xcr_primitives::decode_hex_vec(hex)?;
        Self::from_bytes(&raw)
    }
}
