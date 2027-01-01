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

//! **Mutually authenticated hybrid transport handshake (version 3)** and the **replay-protected
//! AEAD session cipher** it keys (`docs/QUANTUM_READINESS.md` §6.4).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Existing v3 handshake flights and transcript derivation (new
//!   `supported_suites` bits are additive via negotiation).
//! - `[SAFE-LOCAL]`: Internal `ResumptionTicket` plaintext format (opaque to remote peers).
//!
//! Two peers set up a session in four flights (with encrypted identity flights, suite negotiation,
//! optional stateless Flight 1 cookies, and 1-RTT [`ResumptionTicket`]s):
//!
//! | # | Direction | Packet | Carries |
//! |---|-----------|--------|---------|
//! | 1 | initiator -> responder | [`HandshakeInit`], 1,251 B | version (`3`), network id, supported-suite bitmask, a fresh X25519 key and a fresh ML-KEM-768 encapsulation key |
//! | 2 | responder -> initiator | [`HandshakeResp`], 1,122 B | version (`3`), chosen cipher suite, a fresh X25519 key and the ML-KEM-768 ciphertext |
//! | 3 | initiator -> responder | [`HandshakeAuth`], 5,438 B | AEAD-encrypted static X25519 key, hybrid key bundle, hybrid signature (`XCR.HS.V3.AUTH`) over the transcript, key confirmation, plus 16-byte tag |
//! | 4 | responder -> initiator | [`HandshakeAuth`], 5,438 B | the same from the responder, AEAD-encrypted over the transcript including flight 3 |
//!
//! - **Secrecy & identity hiding:** the session keys mix the ephemeral X25519 result, the
//!   ML-KEM-768 (FIPS 203) secret and three X25519 results involving the static keys, over the
//!   whole transcript. Flights 3 and 4 are encrypted under ChaCha20-Poly1305 keyed from the
//!   ephemeral exchange secret so passive observers never see static keys or validator bundles.
//!   Keys stay secret unless both X25519 and ML-KEM are broken, and a static key stolen later never
//!   decrypts past sessions.
//! - **Identity:** a peer is its hybrid validator key (Schnorr over edwards25519 **and**
//!   ML-DSA-65, FIPS 204) signing under the dedicated context [`HANDSHAKE_ML_DSA_CONTEXT`]. Each
//!   side sends its encrypted [`HybridKeyBundle`] and signs, with both halves, a transcript
//!   covering the version, network, advertised and chosen suites, both sides' fresh keys, the KEM
//!   key and ciphertext, and its own keys; the responder's also covers flight 3. The peer's address
//!   is computed from the bundle that verified, never taken from a separate field.
//! - **Downgrade resistance:** `supported_suites` (from flight 1) and `chosen_suite` (from flight
//!   2) are bound into the exchange transcript, every AEAD AAD, and both hybrid signatures. Only
//!   version-3 packets are parsed, and only [`SUITE_X25519_MLKEM768_HYBRID65`] is currently active
//!   ([`SUITE_X25519_MLKEM1024_HYBRID87`] is reserved for future activation).
//! - **Cheap for the responder until the initiator has proven itself:** flight 1 costs the
//!   responder one ML-KEM encapsulation and two X25519 operations, and its answer is smaller
//!   than what it received. It checks a signature, and signs, only after flight 3 shows a key
//!   confirmation that needs the secret from flights 1 and 2, which a sender with a forged
//!   source address never sees.
//!
//! The session cipher gives every packet an 8-byte nonce and a ChaCha20-Poly1305 tag, rejects
//! replays with a 1,024-packet sliding window, and ratchets its keys every `2^20` packets.

use alloc::boxed::Box;
use alloc::vec::Vec;
use xcr_primitives::{Address, Hash32};

use crate::domain_hash::{domain_hash_shake256_256, domain_hash_shake256_384};
use crate::hybrid::{
    HYBRID_KEY_BUNDLE_BYTES, HYBRID_ML_DSA_SIG_BYTES, verify_hybrid_with_context,
    verify_hybrid87_with_context,
};
use crate::session_cipher::SessionCipher;
use crate::slh_dsa::{
    SLH_DSA_256S_PK_BYTES, SLH_DSA_SHAKE_128F_SIG_BYTES, SLH_DSA_SHAKE_128S_SIG_BYTES,
    SlhDsa256sPublicKey, SlhDsaParams,
};
use crate::{
    HybridKeyBundle, HybridKeyBundle87, Keypair, MAX_AGILE_SIG_BYTES, ML_KEM_768, ML_KEM_1024,
    PublicKey, SLH_DSA_256S_SIG_WITH_PK_BYTES, Signature, SignatureScheme, ct_eq_slice,
    domain_hash, is_agile_pq_scheme, is_canonical_high_order_x25519_point, os_random_32,
    os_random_fill, x25519, x25519_basepoint, zeroize_bytes, zeroize_vec,
};

/// Persistent cryptographic node identity: the hybrid (Schnorr + ML-DSA-65) validator signing
/// key that is the node's identity on the network, and an X25519 static transport key that
/// the validator key vouches for in every handshake.
pub struct PeerIdentity {
    master_seed: [u8; 32],
    static_secret: [u8; 32],
    static_pub: [u8; 32],
    validator_kp: Keypair,
}

impl Clone for PeerIdentity {
    fn clone(&self) -> Self {
        Self {
            master_seed: self.master_seed,
            static_secret: self.static_secret,
            static_pub: self.static_pub,
            #[allow(clippy::expect_used)] // INVARIANT: PeerIdentity always constructs validator_kp as HybridSchnorr25519MlDsa65.
            validator_kp: self
                .validator_kp
                .try_clone()
                .expect("validator keys are hybrid/stateless"),
        }
    }
}

impl Drop for PeerIdentity {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.master_seed);
        zeroize_bytes(&mut self.static_secret);
    }
}

impl PeerIdentity {
    pub fn from_seed(master_seed: [u8; 32]) -> Self {
        let static_secret = domain_hash("XCR.P2P.NOISE_STATIC_SK.V1", &[&master_seed]).0;
        let static_pub = x25519_basepoint(&static_secret);
        let mut val_seed = domain_hash("XCR.P2P.VALIDATOR_SK.V1", &[&master_seed]).0;
        // Validators sign votes with hybrid Schnorr + ML-DSA-65 keys (`docs/QUANTUM_READINESS.md` §6.3).
        let validator_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, val_seed);
        zeroize_bytes(&mut val_seed);
        Self {
            master_seed,
            static_secret,
            static_pub,
            validator_kp,
        }
    }

    #[inline]
    pub(crate) const fn master_seed(&self) -> &[u8; 32] {
        &self.master_seed
    }

    #[inline]
    pub const fn static_pub(&self) -> [u8; 32] {
        self.static_pub
    }

    #[inline]
    pub const fn validator_public_key(&self) -> PublicKey {
        self.validator_kp.public_key()
    }

    /// The validator key's full public key material, which peers need to check its votes.
    pub fn validator_key_bundle(&self) -> &crate::HybridKeyBundle {
        #[allow(clippy::expect_used)]
        // INVARIANT: PeerIdentity always constructs validator_kp as HybridSchnorr25519MlDsa65.
        self.validator_kp
            .hybrid_key_bundle()
            .expect("validator keys are hybrid")
    }

    #[inline]
    pub fn address(&self) -> Address {
        self.validator_kp.address()
    }

    #[inline]
    pub fn validator_keypair_mut(&mut self) -> &mut Keypair {
        &mut self.validator_kp
    }

    #[inline]
    pub fn validator_keypair_clone(&self) -> Keypair {
        #[allow(clippy::expect_used)]
        // INVARIANT: PeerIdentity always constructs validator_kp as HybridSchnorr25519MlDsa65.
        self.validator_kp
            .try_clone()
            .expect("validator keys are hybrid/stateless")
    }

    /// Signs a handshake transcript with both halves of the hybrid validator key under
    /// [`HANDSHAKE_ML_DSA_CONTEXT`], without cloning `validator_kp`.
    fn sign_transcript(&self, transcript: &Hash32) -> ([u8; 64], Box<[u8]>) {
        #[allow(clippy::expect_used)]
        // INVARIANT: PeerIdentity always constructs validator_kp as HybridSchnorr25519MlDsa65.
        self.validator_kp
            .sign_hybrid_with_context(transcript.as_bytes(), HANDSHAKE_ML_DSA_CONTEXT)
            .expect("validator keys are hybrid")
    }
}

/// Version of the transport handshake (v3: encrypted identity flights, suite negotiation,
/// stateless Flight 1 cookies, resumption tickets, and dedicated ML-DSA context).
pub const HANDSHAKE_VERSION: u8 = 3;

/// Dedicated FIPS 204 ML-DSA context string separating handshake authentication from account/vote
/// signatures (`XCR.HYBRID.ACCOUNT.V1`).
pub const HANDSHAKE_ML_DSA_CONTEXT: &[u8] = b"XCR.HS.V3.AUTH";

/// Transport cipher suite: X25519 + ML-KEM-768 + HybridMlDsa65.
pub const SUITE_X25519_MLKEM768_HYBRID65: u8 = 0x01;
/// Transport cipher suite: X25519 + ML-KEM-1024 + HybridMlDsa87 (reserved for future activation).
pub const SUITE_X25519_MLKEM1024_HYBRID87: u8 = 0x02;
/// Bitmask bit for [`SUITE_X25519_MLKEM768_HYBRID65`].
pub const SUITE_MASK_768_65: u16 = 1 << 0;
/// Bitmask bit for [`SUITE_X25519_MLKEM1024_HYBRID87`].
pub const SUITE_MASK_1024_87: u16 = 1 << 1;
/// Default supported-suite bitmask advertised in [`HandshakeInit`].
pub const DEFAULT_SUPPORTED_SUITES: u16 = SUITE_MASK_768_65;

/// Post-quantum KEM used by the transport handshake (`docs/QUANTUM_READINESS.md` item 8, §6.4).
const HANDSHAKE_KEM: crate::MlKemParams = crate::ML_KEM_768;
/// ML-KEM-768 encapsulation key carried in [`HandshakeInit`].
pub const HANDSHAKE_KEM_EK_BYTES: usize = HANDSHAKE_KEM.encapsulation_key_bytes;
/// ML-KEM-768 ciphertext carried in [`HandshakeResp`].
pub const HANDSHAKE_KEM_CT_BYTES: usize = HANDSHAKE_KEM.ciphertext_bytes;

/// The network a handshake is for: the chain id and which run of that network.
pub fn handshake_network_id(chain_id: &str, run: u32) -> Hash32 {
    domain_hash(
        "XCR.HS.V2.NETWORK",
        &[chain_id.as_bytes(), &run.to_le_bytes()],
    )
}

/// Computes a stateless 16-byte Flight 1 DoS-mitigation cookie binding `(peer_addr, init_hash)`
/// under the responder's rotating `secret`.
pub fn compute_stateless_cookie(
    secret: &[u8; 32],
    peer_addr: &[u8],
    init_hash: &Hash32,
) -> [u8; 16] {
    let full = domain_hash(
        "XCR.HS.V3.COOKIE",
        &[secret, peer_addr, init_hash.as_bytes()],
    )
    .0;
    let mut cookie = [0u8; 16];
    cookie.copy_from_slice(&full[..16]);
    cookie
}

/// Constant-time check for a cookie produced by [`compute_stateless_cookie`].
#[must_use]
pub fn verify_stateless_cookie(
    secret: &[u8; 32],
    peer_addr: &[u8],
    init_hash: &Hash32,
    cookie: &[u8; 16],
) -> bool {
    let expected = compute_stateless_cookie(secret, peer_addr, init_hash);
    ct_eq_slice(&expected, cookie)
}

/// Flight 1 (`initiator -> responder`): version, network, supported suites, and fresh keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeInit {
    pub network_id: Hash32,
    pub supported_suites: u16,
    pub ephemeral_pub: [u8; 32],
    pub kem_encapsulation_key: Vec<u8>,
}

impl HandshakeInit {
    /// Exact length of the flight (`1,251` bytes).
    pub const WIRE_LEN: usize = 1 + 32 + 2 + 32 + HANDSHAKE_KEM_EK_BYTES;

    /// Digest of this Flight 1 message for stateless cookie verification.
    pub fn init_hash(&self) -> Hash32 {
        domain_hash(
            "XCR.HS.V3.INIT_HASH",
            &[
                self.network_id.as_bytes(),
                &self.supported_suites.to_le_bytes(),
                &self.ephemeral_pub,
                &self.kem_encapsulation_key,
            ],
        )
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.push(HANDSHAKE_VERSION);
        out.extend_from_slice(self.network_id.as_bytes());
        out.extend_from_slice(&self.supported_suites.to_le_bytes());
        out.extend_from_slice(&self.ephemeral_pub);
        out.extend_from_slice(&self.kem_encapsulation_key);
        out
    }

    /// Parses flight 1: version 3, exact length, canonical high-order X25519 ephemeral key, and a
    /// valid ML-KEM-768 encapsulation key (FIPS 203 §7.2).
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_LEN || bytes[0] != HANDSHAKE_VERSION {
            return None;
        }
        let ephemeral_pub: [u8; 32] = bytes[35..67].try_into().ok()?;
        if !is_canonical_high_order_x25519_point(&ephemeral_pub) {
            return None;
        }
        let init = Self {
            network_id: Hash32(bytes[1..33].try_into().ok()?),
            supported_suites: u16::from_le_bytes(bytes[33..35].try_into().ok()?),
            ephemeral_pub,
            kem_encapsulation_key: bytes[67..].to_vec(),
        };
        HANDSHAKE_KEM
            .check_encapsulation_key(&init.kem_encapsulation_key)
            .then_some(init)
    }
}

/// Flight 2 (`responder -> initiator`): chosen suite, fresh X25519 key, and ML-KEM-768 ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeResp {
    pub chosen_suite: u8,
    pub ephemeral_pub: [u8; 32],
    pub kem_ciphertext: Vec<u8>,
}

impl HandshakeResp {
    /// Exact length of the flight (`1,122` bytes).
    pub const WIRE_LEN: usize = 1 + 1 + 32 + HANDSHAKE_KEM_CT_BYTES;

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.push(HANDSHAKE_VERSION);
        out.push(self.chosen_suite);
        out.extend_from_slice(&self.ephemeral_pub);
        out.extend_from_slice(&self.kem_ciphertext);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_LEN || bytes[0] != HANDSHAKE_VERSION {
            return None;
        }
        let ephemeral_pub: [u8; 32] = bytes[2..34].try_into().ok()?;
        if !is_canonical_high_order_x25519_point(&ephemeral_pub) {
            return None;
        }
        Some(Self {
            chosen_suite: bytes[1],
            ephemeral_pub,
            kem_ciphertext: bytes[34..].to_vec(),
        })
    }
}

#[derive(Clone)]
struct AuthPlaintext {
    static_pub: [u8; 32],
    key_bundle: Vec<u8>,
    schnorr_signature: [u8; 64],
    ml_dsa_signature: Vec<u8>,
    confirm: [u8; 32],
}

impl AuthPlaintext {
    const LEN: usize = 32 + HYBRID_KEY_BUNDLE_BYTES + 64 + HYBRID_ML_DSA_SIG_BYTES + 32;

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.extend_from_slice(&self.static_pub);
        out.extend_from_slice(&self.key_bundle);
        out.extend_from_slice(&self.schnorr_signature);
        out.extend_from_slice(&self.ml_dsa_signature);
        out.extend_from_slice(&self.confirm);
        out
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::LEN {
            return None;
        }
        let bundle_end = 32 + HYBRID_KEY_BUNDLE_BYTES;
        let sig_end = bundle_end + 64;
        let ml_dsa_end = sig_end + HYBRID_ML_DSA_SIG_BYTES;
        Some(Self {
            static_pub: bytes[..32].try_into().ok()?,
            key_bundle: bytes[32..bundle_end].to_vec(),
            schnorr_signature: bytes[bundle_end..sig_end].try_into().ok()?,
            ml_dsa_signature: bytes[sig_end..ml_dsa_end].to_vec(),
            confirm: bytes[ml_dsa_end..].try_into().ok()?,
        })
    }
}

/// Encrypted Flights 3 and 4: ChaCha20-Poly1305 ciphertext and 16-byte tag hiding the sender's
/// static key, [`HybridKeyBundle`], and hybrid signature behind the ephemeral exchange secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeAuth {
    /// Encrypted `[static_pub(32) ‖ key_bundle(1,984) ‖ schnorr(64) ‖ ml_dsa(3,309) ‖ confirm(32)]`.
    pub ciphertext: Vec<u8>,
    /// 16-byte Poly1305 authentication tag over `ciphertext` and the handshake transcript AAD.
    pub tag: [u8; 16],
}

impl HandshakeAuth {
    /// Exact plaintext length before AEAD encryption (`5,421` bytes).
    pub const PLAINTEXT_LEN: usize = AuthPlaintext::LEN;
    /// Exact wire length (`1 + 5,421 + 16 = 5,438` bytes).
    pub const WIRE_LEN: usize = 1 + Self::PLAINTEXT_LEN + 16;

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.push(HANDSHAKE_VERSION);
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.tag);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_LEN || bytes[0] != HANDSHAKE_VERSION {
            return None;
        }
        let ct_end = 1 + Self::PLAINTEXT_LEN;
        Some(Self {
            ciphertext: bytes[1..ct_end].to_vec(),
            tag: bytes[ct_end..].try_into().ok()?,
        })
    }
}

/// Plaintext state sealed inside a [`ResumptionTicket`] for fast 1-RTT reconnects (`185` B wire).
#[derive(Clone, PartialEq, Eq)]
pub struct ResumptionState {
    pub psk: [u8; 32],
    pub peer_address: Address,
    pub peer_commitment: Hash32,
    pub expires_epoch: u64,
    pub suite: u8,
}

impl ResumptionState {
    /// Returns the [`KemSuiteId`] bound to `self.suite`, if recognized.
    #[inline]
    #[must_use]
    pub fn kem_suite(&self) -> Option<KemSuiteId> {
        v4_suite_kem(self.suite)
    }
}

impl core::fmt::Debug for ResumptionState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResumptionState")
            .field("psk", &"[REDACTED]")
            .field("peer_address", &self.peer_address)
            .field("peer_commitment", &self.peer_commitment)
            .field("expires_epoch", &self.expires_epoch)
            .field("suite", &self.suite)
            .finish()
    }
}

impl Drop for ResumptionState {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.psk);
    }
}

/// Encrypted length of a [`ResumptionTicket`] on the wire (`185` bytes):
/// `version (1) || key_id (1) || suite_id (1) || kem_suite_id (1) || network_id (32) ||
///  ticket_id (16) || nonce (12) || ciphertext (105) || tag (16)`.
pub const RESUMPTION_TICKET_BYTES: usize =
    1 + 1 + 1 + 1 + 32 + 16 + 12 + (32 + 32 + 32 + 8 + 1) + 16;

/// Opaque session resumption ticket sealed under the responder's rotating 32-byte ticket key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResumptionTicket {
    /// Rotating ticket-key identifier so the responder selects the matching key without trial
    /// decryption. Authenticated in the AEAD AAD and ticket key derivation.
    pub key_id: u8,
    /// Negotiated V3/V4 cipher suite identifier authenticated in the AEAD AAD.
    pub suite_id: u8,
    /// Negotiated [`KemSuiteId`] byte authenticated in the AEAD AAD alongside `suite_id`.
    pub kem_suite_id: u8,
    /// Network identifier binding this ticket to a single chain/run.
    pub network_id: Hash32,
    /// Unique 128-bit identifier used for single-use replay detection ([`TicketReplayCache`]).
    pub ticket_id: [u8; 16],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
}

fn is_supported_resumption_suite(suite_id: u8) -> bool {
    ALL_V4_ACTIVE_SUITES.contains(&suite_id)
}

impl ResumptionTicket {
    const PLAINTEXT_LEN: usize = 32 + 32 + 32 + 8 + 1;
    const AAD_PREFIX: &[u8] = b"XCR.HS.V3.TICKET.AAD";

    fn build_aad(
        key_id: u8,
        suite_id: u8,
        kem_suite_id: u8,
        network_id: &Hash32,
        ticket_id: &[u8; 16],
    ) -> [u8; 20 + 1 + 1 + 1 + 32 + 16] {
        let mut aad = [0u8; 20 + 1 + 1 + 1 + 32 + 16];
        aad[0..20].copy_from_slice(Self::AAD_PREFIX);
        aad[20] = key_id;
        aad[21] = suite_id;
        aad[22] = kem_suite_id;
        aad[23..55].copy_from_slice(network_id.as_bytes());
        aad[55..71].copy_from_slice(ticket_id);
        aad
    }

    /// Seals `state` under `ticket_key` (tagged by `key_id`, `state.suite`, its paired
    /// [`KemSuiteId`], and `network_id`) with a fresh 12-byte OS nonce and fresh 16-byte
    /// `ticket_id`.
    pub fn seal(
        ticket_key: &[u8; 32],
        key_id: u8,
        network_id: Hash32,
        state: &ResumptionState,
    ) -> Self {
        let mut nonce = [0u8; 12];
        while nonce == [0u8; 12] {
            os_random_fill(&mut nonce);
        }
        let mut ticket_id = [0u8; 16];
        while ticket_id == [0u8; 16] {
            os_random_fill(&mut ticket_id);
        }
        let suite_id = state.suite;
        let kem_suite_id = v4_suite_kem(suite_id).map_or(0, |kem| kem as u8);
        let mut buf = Vec::with_capacity(Self::PLAINTEXT_LEN);
        buf.extend_from_slice(&state.psk);
        buf.extend_from_slice(state.peer_address.as_bytes());
        buf.extend_from_slice(state.peer_commitment.as_bytes());
        buf.extend_from_slice(&state.expires_epoch.to_le_bytes());
        buf.push(state.suite);
        let aad = Self::build_aad(key_id, suite_id, kem_suite_id, &network_id, &ticket_id);
        // Derive a per-ticket AEAD subkey mixing the 128-bit random `ticket_id` into the
        // `key_id`-scoped ticket key (128 + 96 = 224-bit effective nonce space, zero wire break).
        let mut base_key = domain_hash("XCR.HS.V3.TICKET.KEY", &[ticket_key, &[key_id]]).0;
        let mut key = domain_hash("XCR.CRYPTO.TICKET.SUBKEY.V1", &[&base_key, &ticket_id]).0;
        zeroize_bytes(&mut base_key);
        let tag = crate::chacha20poly1305::seal_in_place(&key, &nonce, &aad, &mut buf);
        zeroize_bytes(&mut key);
        Self {
            key_id,
            suite_id,
            kem_suite_id,
            network_id,
            ticket_id,
            nonce,
            ciphertext: buf,
            tag,
        }
    }

    /// Opens and authenticates this ticket, returning `None` if tampered, bound to another
    /// `network_id`, expired, or carrying an unsupported or inconsistent `(suite_id, kem_suite_id)`.
    ///
    /// Accepts all active V4 suites (`SUITE_V4_MLKEM768_HYBRID65`, `SUITE_V4_MLKEM1024_HYBRID87`,
    /// `SUITE_V4_MLKEM1024_SLHDSA256S`, and `SUITE_V4_MLKEM768_SLHDSA256S`), strictly verifying
    /// `(suite_id, kem_suite_id)` inside the Poly1305 AAD and against the sealed plaintext.
    pub fn open(
        &self,
        ticket_key: &[u8; 32],
        expected_network_id: &Hash32,
        current_epoch: u64,
    ) -> Option<ResumptionState> {
        if !ct_eq_slice(self.network_id.as_bytes(), expected_network_id.as_bytes())
            || self.ciphertext.len() != Self::PLAINTEXT_LEN
            || !is_supported_resumption_suite(self.suite_id)
        {
            return None;
        }
        let expected_kem = v4_suite_kem(self.suite_id)?;
        if expected_kem.ml_kem_params().is_none() || self.kem_suite_id != expected_kem as u8 {
            return None;
        }
        let aad = Self::build_aad(
            self.key_id,
            self.suite_id,
            self.kem_suite_id,
            &self.network_id,
            &self.ticket_id,
        );
        let mut buf = self.ciphertext.clone();
        let mut base_key = domain_hash("XCR.HS.V3.TICKET.KEY", &[ticket_key, &[self.key_id]]).0;
        let mut key = domain_hash("XCR.CRYPTO.TICKET.SUBKEY.V1", &[&base_key, &self.ticket_id]).0;
        zeroize_bytes(&mut base_key);
        let ok =
            crate::chacha20poly1305::open_in_place(&key, &self.nonce, &aad, &mut buf, &self.tag);
        zeroize_bytes(&mut key);
        if !ok {
            zeroize_vec(&mut buf);
            return None;
        }
        let expires_epoch = u64::from_le_bytes(buf[96..104].try_into().ok()?);
        let suite = buf[104];
        if current_epoch > expires_epoch
            || suite != self.suite_id
            || !is_supported_resumption_suite(suite)
        {
            zeroize_vec(&mut buf);
            return None;
        }
        let state = ResumptionState {
            psk: buf[0..32].try_into().ok()?,
            peer_address: Address(buf[32..64].try_into().ok()?),
            peer_commitment: Hash32(buf[64..96].try_into().ok()?),
            expires_epoch,
            suite,
        };
        zeroize_vec(&mut buf);
        Some(state)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RESUMPTION_TICKET_BYTES);
        out.push(HANDSHAKE_VERSION);
        out.push(self.key_id);
        out.push(self.suite_id);
        out.push(self.kem_suite_id);
        out.extend_from_slice(self.network_id.as_bytes());
        out.extend_from_slice(&self.ticket_id);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.tag);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != RESUMPTION_TICKET_BYTES || bytes[0] != HANDSHAKE_VERSION {
            return None;
        }
        let ct_start = 64;
        let ct_end = ct_start + Self::PLAINTEXT_LEN;
        Some(Self {
            key_id: bytes[1],
            suite_id: bytes[2],
            kem_suite_id: bytes[3],
            network_id: Hash32(bytes[4..36].try_into().ok()?),
            ticket_id: bytes[36..52].try_into().ok()?,
            nonce: bytes[52..64].try_into().ok()?,
            ciphertext: bytes[ct_start..ct_end].to_vec(),
            tag: bytes[ct_end..].try_into().ok()?,
        })
    }
}

/// Default maximum number of single-use [`ResumptionTicket`] IDs tracked by [`TicketReplayCache`].
pub const DEFAULT_TICKET_REPLAY_CACHE_CAPACITY: usize = 8_192;

/// Bounded FIFO replay cache rejecting duplicate [`ResumptionTicket::ticket_id`] presentations.
/// Uses `BTreeSet` + `VecDeque` (no `HashSet`) for deterministic eviction.
#[derive(Clone, Debug)]
pub struct TicketReplayCache {
    capacity: usize,
    seen: alloc::collections::BTreeSet<[u8; 16]>,
    order: alloc::collections::VecDeque<[u8; 16]>,
}

impl Default for TicketReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl TicketReplayCache {
    /// Creates a cache with [`DEFAULT_TICKET_REPLAY_CACHE_CAPACITY`] entries.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_TICKET_REPLAY_CACHE_CAPACITY)
    }

    /// Creates a cache retaining at most `capacity` ticket IDs. A capacity of `0` fails closed
    /// (rejecting all tickets) rather than silently disabling replay protection.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            seen: alloc::collections::BTreeSet::new(),
            order: alloc::collections::VecDeque::with_capacity(capacity.min(1_024)),
        }
    }

    /// Records `ticket_id` and returns `true` iff it was not already present. Evicts the oldest
    /// ID when at capacity.
    #[must_use]
    pub fn check_and_insert(&mut self, ticket_id: [u8; 16]) -> bool {
        if self.capacity == 0 || self.seen.contains(&ticket_id) {
            return false;
        }
        while self.seen.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            } else {
                break;
            }
        }
        self.seen.insert(ticket_id);
        self.order.push_back(ticket_id);
        true
    }

    #[inline]
    pub fn contains(&self, ticket_id: &[u8; 16]) -> bool {
        self.seen.contains(ticket_id)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    #[inline]
    pub fn clear(&mut self) {
        self.seen.clear();
        self.order.clear();
    }
}

/// Derives a fresh [`SessionCipher`] for a 1-RTT resumed connection from a validated
/// [`ResumptionState::psk`], `network_id`, `peer_commitment`, negotiated `suite`, and both peers'
/// fresh 32-byte nonces.
pub fn derive_resumption_session(
    psk: &[u8; 32],
    network_id: &Hash32,
    peer_commitment: &Hash32,
    suite: u8,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    is_initiator: bool,
) -> SessionCipher {
    let mut prk = domain_hash(
        "XCR.HS.V3.RESUME.PRK",
        &[
            psk,
            network_id.as_bytes(),
            peer_commitment.as_bytes(),
            &[suite],
            client_nonce,
            server_nonce,
        ],
    )
    .0;
    let i2r = domain_hash("XCR.HS.V3.RESUME.I2R", &[&prk]).0;
    let r2i = domain_hash("XCR.HS.V3.RESUME.R2I", &[&prk]).0;
    let sid = domain_hash("XCR.HS.V3.RESUME.SID", &[&prk]);
    zeroize_bytes(&mut prk);
    if is_initiator {
        SessionCipher::new(sid, i2r, r2i)
    } else {
        SessionCipher::new(sid, r2i, i2r)
    }
}

/// A peer whose identity a finished handshake has proven.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedPeer {
    /// The peer's hybrid validator key. Its address is the peer's identity on the network.
    pub validator_pubkey: PublicKey,
    /// The full key material behind `validator_pubkey`, as proven in the handshake.
    pub key_bundle: HybridKeyBundle,
    /// The peer's static X25519 key, signed by its validator key in this handshake.
    pub static_pub: [u8; 32],
}

impl AuthenticatedPeer {
    /// The peer's identity: the address of its hybrid validator key.
    #[inline]
    pub fn address(&self) -> Address {
        self.validator_pubkey.to_address()
    }
}

/// Why a [`HandshakeAuth`] flight was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeAuthError {
    /// The key confirmation doesn't match: the flight is forged, stale or for another
    /// handshake. The handshake it was offered to is untouched and can still finish.
    NotForThisHandshake,
    /// The key confirmation matches, so the flight came from the peer this key exchange was
    /// run with, but its identity proof is invalid. The handshake must be abandoned.
    BadProof,
}

impl core::fmt::Display for HandshakeAuthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotForThisHandshake => "handshake flight is not for this handshake",
            Self::BadProof => "handshake identity proof is invalid",
        })
    }
}

impl core::error::Error for HandshakeAuthError {}

/// Which side of the handshake an identity proof is from.
#[derive(Clone, Copy)]
enum Role {
    Initiator,
    Responder,
}

/// Hash of flights 1 and 2: version, network, suites, and every fresh key of both sides.
fn exchange_transcript(init: &HandshakeInit, resp: &HandshakeResp) -> Hash32 {
    domain_hash(
        "XCR.HS.V3.TRANSCRIPT.EXCHANGE",
        &[
            &[HANDSHAKE_VERSION],
            init.network_id.as_bytes(),
            &init.supported_suites.to_le_bytes(),
            &[resp.chosen_suite],
            &init.ephemeral_pub,
            &init.kem_encapsulation_key,
            &resp.ephemeral_pub,
            &resp.kem_ciphertext,
        ],
    )
}

/// The secret both sides hold after flights 1 and 2. Nobody else can compute it without
/// breaking both X25519 and ML-KEM-768.
fn exchange_secret(exchange: &Hash32, dh_ee: &[u8; 32], kem_ss: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.HS.V3.SECRET", &[exchange.as_bytes(), dh_ee, kem_ss]).0
}

fn flight_aead_key_nonce(role: Role, secret: &[u8; 32], aad: &Hash32) -> ([u8; 32], [u8; 12]) {
    let (k_tag, n_tag) = match role {
        Role::Initiator => ("XCR.HS.V3.FLIGHT3.KEY", "XCR.HS.V3.FLIGHT3.NONCE"),
        Role::Responder => ("XCR.HS.V3.FLIGHT4.KEY", "XCR.HS.V3.FLIGHT4.NONCE"),
    };
    let key = domain_hash(k_tag, &[secret, aad.as_bytes()]).0;
    let nonce_full = domain_hash(n_tag, &[secret, aad.as_bytes()]).0;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_full[..12]);
    (key, nonce)
}

fn seal_auth(role: Role, secret: &[u8; 32], aad: &Hash32, plain: &AuthPlaintext) -> HandshakeAuth {
    let (mut key, nonce) = flight_aead_key_nonce(role, secret, aad);
    let mut ciphertext = plain.to_bytes();
    let tag = crate::chacha20poly1305::seal_in_place(&key, &nonce, aad.as_bytes(), &mut ciphertext);
    zeroize_bytes(&mut key);
    HandshakeAuth { ciphertext, tag }
}

fn open_auth(
    role: Role,
    secret: &[u8; 32],
    aad: &Hash32,
    auth: &HandshakeAuth,
) -> Option<AuthPlaintext> {
    if auth.ciphertext.len() != HandshakeAuth::PLAINTEXT_LEN {
        return None;
    }
    let (mut key, nonce) = flight_aead_key_nonce(role, secret, aad);
    let mut buf = auth.ciphertext.clone();
    let ok =
        crate::chacha20poly1305::open_in_place(&key, &nonce, aad.as_bytes(), &mut buf, &auth.tag);
    zeroize_bytes(&mut key);
    if !ok {
        zeroize_vec(&mut buf);
        return None;
    }
    let plain = AuthPlaintext::from_bytes(&buf);
    zeroize_vec(&mut buf);
    plain
}

/// What `role` signs: everything before its flight (`previous`), and the static key and key
/// bundle it claims.
fn auth_transcript(
    role: Role,
    previous: &Hash32,
    static_pub: &[u8; 32],
    key_bundle: &[u8],
) -> Hash32 {
    let tag = match role {
        Role::Initiator => "XCR.HS.V3.AUTH.INITIATOR",
        Role::Responder => "XCR.HS.V3.AUTH.RESPONDER",
    };
    domain_hash(tag, &[previous.as_bytes(), static_pub, key_bundle])
}

/// The transcript after an identity flight: what was signed, and the signature itself.
fn signed_transcript(signed: &Hash32, auth: &AuthPlaintext) -> Hash32 {
    domain_hash(
        "XCR.HS.V3.TRANSCRIPT.SIGNED",
        &[
            signed.as_bytes(),
            &auth.schnorr_signature,
            &auth.ml_dsa_signature,
        ],
    )
}

/// The initiator's key confirmation in flight 3.
fn initiator_confirm(secret: &[u8; 32], after_initiator: &Hash32) -> [u8; 32] {
    domain_hash(
        "XCR.HS.V3.CONFIRM.INITIATOR",
        &[secret, after_initiator.as_bytes()],
    )
    .0
}

/// Builds `local`'s identity flight plaintext over `previous`.
fn prove_identity(local: &PeerIdentity, role: Role, previous: &Hash32) -> (AuthPlaintext, Hash32) {
    let key_bundle = local.validator_key_bundle().to_bytes();
    let signed = auth_transcript(role, previous, &local.static_pub, &key_bundle);
    let (schnorr_signature, ml_dsa_signature) = local.sign_transcript(&signed);
    let auth = AuthPlaintext {
        static_pub: local.static_pub,
        key_bundle,
        schnorr_signature,
        ml_dsa_signature: ml_dsa_signature.into_vec(),
        confirm: [0u8; 32],
    };
    let after = signed_transcript(&signed, &auth);
    (auth, after)
}

/// Checks the identity proof in `auth` over `signed` under [`HANDSHAKE_ML_DSA_CONTEXT`].
fn verify_identity(signed: &Hash32, auth: &AuthPlaintext) -> Option<AuthenticatedPeer> {
    if !is_canonical_high_order_x25519_point(&auth.static_pub) {
        return None;
    }
    let key_bundle = HybridKeyBundle::from_bytes(&auth.key_bundle)?;
    let commitment = key_bundle.commitment();
    if !verify_hybrid_with_context(
        &commitment,
        &key_bundle,
        signed.as_bytes(),
        &auth.schnorr_signature,
        &auth.ml_dsa_signature,
        HANDSHAKE_ML_DSA_CONTEXT,
        None,
    ) {
        return None;
    }
    Some(AuthenticatedPeer {
        validator_pubkey: PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: commitment,
        },
        key_bundle,
        static_pub: auth.static_pub,
    })
}

struct SessionKeys {
    i2r: [u8; 32],
    r2i: [u8; 32],
    session_id: Hash32,
    confirm: [u8; 32],
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.i2r);
        zeroize_bytes(&mut self.r2i);
    }
}

/// Derives the session keys from the exchange secret (ephemeral X25519 and ML-KEM-768), the
/// three X25519 results involving the static keys, and the whole transcript including both
/// identity proofs. Returns `None` if a static X25519 result is all-zero (RFC 7748 §6.1).
fn derive_session_keys(
    secret: &[u8; 32],
    transcript: &Hash32,
    static_dh: &mut [[u8; 32]; 3],
) -> Option<SessionKeys> {
    let low_order = static_dh
        .iter()
        .fold(false, |bad, dh| bad | ct_eq_slice(dh, &[0u8; 32]));
    let mut prk = domain_hash(
        "XCR.HS.V3.PRK",
        &[
            secret,
            transcript.as_bytes(),
            &static_dh[0],
            &static_dh[1],
            &static_dh[2],
        ],
    )
    .0;
    for dh in static_dh.iter_mut() {
        zeroize_bytes(dh);
    }
    let keys = SessionKeys {
        i2r: domain_hash("XCR.HS.V3.KEY.I2R", &[&prk]).0,
        r2i: domain_hash("XCR.HS.V3.KEY.R2I", &[&prk]).0,
        session_id: domain_hash("XCR.HS.V3.SESSION_ID", &[&prk]),
        confirm: domain_hash("XCR.HS.V3.CONFIRM.RESPONDER", &[&prk]).0,
    };
    zeroize_bytes(&mut prk);
    (!low_order).then_some(keys)
}

/// What the initiator keeps between answering flight 2 and receiving flight 4.
struct AwaitingResponderAuth {
    secret: [u8; 32],
    /// [`signed_transcript`] of our own flight 3.
    transcript: Hash32,
    responder_ephemeral: [u8; 32],
}

impl Drop for AwaitingResponderAuth {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret);
    }
}

/// The initiator's side of one handshake, from flight 1 until flight 4 arrives.
pub struct InitiatorHandshake {
    eph_secret: [u8; 32],
    /// Taken and dropped (zeroized) immediately after [`Self::answer`] decapsulates flight 2.
    kem_dk: Option<crate::MlKemDecapsulationKey>,
    init_msg: HandshakeInit,
    awaiting_auth: Option<AwaitingResponderAuth>,
}

impl Drop for InitiatorHandshake {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.eph_secret);
    }
}

impl InitiatorHandshake {
    /// Starts a handshake on `network_id` using fresh operating-system randomness.
    pub fn new(local: &PeerIdentity, network_id: &Hash32) -> (Self, HandshakeInit) {
        let mut entropy = os_random_32();
        let out = Self::start_with_entropy(local, network_id, &entropy);
        zeroize_bytes(&mut entropy);
        out
    }

    /// Starts a handshake on `network_id` with caller-supplied `ephemeral_entropy` (deterministic
    /// for tests/vectors; production callers should prefer [`Self::new`]).
    pub fn start_with_entropy(
        local: &PeerIdentity,
        network_id: &Hash32,
        ephemeral_entropy: &[u8; 32],
    ) -> (Self, HandshakeInit) {
        let eph_secret = domain_hash(
            "XCR.HS.V3.INITIATOR_EPH_SK",
            &[local.master_seed(), ephemeral_entropy],
        )
        .0;
        let ephemeral_pub = x25519_basepoint(&eph_secret);
        let mut kem_d = domain_hash("XCR.HS.V3.KEM_D", &[local.master_seed(), ephemeral_entropy]).0;
        let mut kem_z = domain_hash("XCR.HS.V3.KEM_Z", &[local.master_seed(), ephemeral_entropy]).0;
        let (kem_ek, kem_dk) = HANDSHAKE_KEM.keygen_internal(&kem_d, &kem_z);
        zeroize_bytes(&mut kem_d);
        zeroize_bytes(&mut kem_z);
        let init_msg = HandshakeInit {
            network_id: *network_id,
            supported_suites: DEFAULT_SUPPORTED_SUITES,
            ephemeral_pub,
            kem_encapsulation_key: kem_ek,
        };
        (
            Self {
                eph_secret,
                kem_dk: Some(kem_dk),
                init_msg: init_msg.clone(),
                awaiting_auth: None,
            },
            init_msg,
        )
    }

    /// Alias for [`Self::start_with_entropy`].
    pub fn start(
        local: &PeerIdentity,
        network_id: &Hash32,
        ephemeral_entropy: &[u8; 32],
    ) -> (Self, HandshakeInit) {
        Self::start_with_entropy(local, network_id, ephemeral_entropy)
    }

    /// The fresh X25519 key sent in flight 1.
    #[inline]
    pub const fn ephemeral_pub(&self) -> &[u8; 32] {
        &self.init_msg.ephemeral_pub
    }

    /// `true` once flight 2 has been answered with flight 3.
    #[inline]
    pub const fn answered(&self) -> bool {
        self.awaiting_auth.is_some()
    }

    /// Takes the responder's flight 2 and returns encrypted flight 3. Immediately wipes and drops
    /// the ML-KEM decapsulation key once decapsulation succeeds.
    pub fn answer(&mut self, local: &PeerIdentity, resp: &HandshakeResp) -> Option<HandshakeAuth> {
        if self.awaiting_auth.is_some() {
            return None;
        }
        if resp.chosen_suite != SUITE_X25519_MLKEM768_HYBRID65
            || (self.init_msg.supported_suites & SUITE_MASK_768_65) == 0
            || !is_canonical_high_order_x25519_point(&resp.ephemeral_pub)
        {
            return None;
        }
        let mut dh_ee = x25519(&self.eph_secret, &resp.ephemeral_pub);
        if ct_eq_slice(&dh_ee, &[0u8; 32]) {
            return None;
        }
        let kem_dk = self.kem_dk.as_ref()?;
        let mut kem_ss = match HANDSHAKE_KEM.decapsulate(kem_dk, &resp.kem_ciphertext) {
            Ok(ss) => ss,
            Err(_) => {
                zeroize_bytes(&mut dh_ee);
                return None;
            }
        };
        // Wipe `kem_dk` immediately after answering flight 2.
        drop(self.kem_dk.take());

        let exchange = exchange_transcript(&self.init_msg, resp);
        let secret = exchange_secret(&exchange, &dh_ee, &kem_ss);
        zeroize_bytes(&mut kem_ss);
        zeroize_bytes(&mut dh_ee);

        let (mut plain, transcript) = prove_identity(local, Role::Initiator, &exchange);
        plain.confirm = initiator_confirm(&secret, &transcript);
        let auth = seal_auth(Role::Initiator, &secret, &exchange, &plain);
        self.awaiting_auth = Some(AwaitingResponderAuth {
            secret,
            transcript,
            responder_ephemeral: resp.ephemeral_pub,
        });
        Some(auth)
    }

    /// `true` if `auth` decrypts and authenticates as flight 4 of this handshake without consuming
    /// `self` or checking the responder's hybrid signature.
    pub fn confirms(&self, auth: &HandshakeAuth) -> bool {
        let Some(awaiting) = &self.awaiting_auth else {
            return false;
        };
        open_auth(
            Role::Responder,
            &awaiting.secret,
            &awaiting.transcript,
            auth,
        )
        .is_some()
    }

    /// Consumes `self` and finishes the handshake with the responder's encrypted flight 4.
    /// Taking `self` by value guarantees a caller cannot mint duplicate identical `SessionCipher`s.
    pub fn finish(
        self,
        local: &PeerIdentity,
        auth: &HandshakeAuth,
    ) -> Result<(SessionCipher, AuthenticatedPeer), HandshakeAuthError> {
        let Some(awaiting) = &self.awaiting_auth else {
            return Err(HandshakeAuthError::NotForThisHandshake);
        };
        let plain = open_auth(
            Role::Responder,
            &awaiting.secret,
            &awaiting.transcript,
            auth,
        )
        .ok_or(HandshakeAuthError::NotForThisHandshake)?;
        let signed = auth_transcript(
            Role::Responder,
            &awaiting.transcript,
            &plain.static_pub,
            &plain.key_bundle,
        );
        let transcript = signed_transcript(&signed, &plain);
        if !is_canonical_high_order_x25519_point(&plain.static_pub) {
            return Err(HandshakeAuthError::BadProof);
        }
        let mut static_dh = [
            x25519(&self.eph_secret, &plain.static_pub),
            x25519(&local.static_secret, &awaiting.responder_ephemeral),
            x25519(&local.static_secret, &plain.static_pub),
        ];
        let keys = derive_session_keys(&awaiting.secret, &transcript, &mut static_dh)
            .filter(|keys| ct_eq_slice(&keys.confirm, &plain.confirm))
            .ok_or(HandshakeAuthError::NotForThisHandshake)?;
        let peer = verify_identity(&signed, &plain).ok_or(HandshakeAuthError::BadProof)?;
        Ok((
            SessionCipher::new(keys.session_id, keys.i2r, keys.r2i),
            peer,
        ))
    }
}

/// The responder's side of one handshake, from answering flight 1 until flight 3 arrives.
pub struct ResponderHandshake {
    eph_secret: [u8; 32],
    secret: [u8; 32],
    /// [`exchange_transcript`] of flights 1 and 2.
    transcript: Hash32,
    initiator_ephemeral: [u8; 32],
}

impl Drop for ResponderHandshake {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.eph_secret);
        zeroize_bytes(&mut self.secret);
    }
}

impl ResponderHandshake {
    /// Answers flight 1 using fresh operating-system randomness.
    pub fn accept_new(
        local: &PeerIdentity,
        network_id: &Hash32,
        init: &HandshakeInit,
    ) -> Option<(Self, HandshakeResp)> {
        let mut entropy = os_random_32();
        let out = Self::accept_with_entropy(local, network_id, init, &entropy);
        zeroize_bytes(&mut entropy);
        out
    }

    /// Answers flight 1 with flight 2 using caller-supplied `ephemeral_entropy`.
    ///
    /// Checks `dh_ee == [0; 32]` **before** validating the ML-KEM-768 encapsulation key
    /// (FIPS 203 §7.2) and running encapsulation, so manually constructed [`HandshakeInit`] values
    /// can never bypass key validation.
    pub fn accept_with_entropy(
        local: &PeerIdentity,
        network_id: &Hash32,
        init: &HandshakeInit,
        ephemeral_entropy: &[u8; 32],
    ) -> Option<(Self, HandshakeResp)> {
        if init.network_id != *network_id
            || (init.supported_suites & SUITE_MASK_768_65) == 0
            || !is_canonical_high_order_x25519_point(&init.ephemeral_pub)
        {
            return None;
        }
        let mut eph_secret = domain_hash(
            "XCR.HS.V3.RESPONDER_EPH_SK",
            &[local.master_seed(), ephemeral_entropy, &init.ephemeral_pub],
        )
        .0;
        // Reject low-order X25519 ephemeral keys BEFORE running ML-KEM validation/encapsulation.
        let mut dh_ee = x25519(&eph_secret, &init.ephemeral_pub);
        if ct_eq_slice(&dh_ee, &[0u8; 32]) {
            zeroize_bytes(&mut eph_secret);
            return None;
        }
        // Always enforce FIPS 203 §7.2 encapsulation-key validation so manually constructed or
        // mutated `HandshakeInit` instances cannot bypass `HandshakeInit::from_bytes`.
        if !HANDSHAKE_KEM.check_encapsulation_key(&init.kem_encapsulation_key) {
            zeroize_bytes(&mut dh_ee);
            zeroize_bytes(&mut eph_secret);
            return None;
        }
        let mut kem_m = domain_hash(
            "XCR.HS.V3.KEM_M",
            &[local.master_seed(), ephemeral_entropy, &init.ephemeral_pub],
        )
        .0;
        let encapsulated =
            HANDSHAKE_KEM.encapsulate_internal_unchecked(&init.kem_encapsulation_key, &kem_m);
        zeroize_bytes(&mut kem_m);
        let Ok((mut kem_ss, kem_ciphertext)) = encapsulated else {
            zeroize_bytes(&mut dh_ee);
            zeroize_bytes(&mut eph_secret);
            return None;
        };
        let resp = HandshakeResp {
            chosen_suite: SUITE_X25519_MLKEM768_HYBRID65,
            ephemeral_pub: x25519_basepoint(&eph_secret),
            kem_ciphertext,
        };
        let transcript = exchange_transcript(init, &resp);
        let secret = exchange_secret(&transcript, &dh_ee, &kem_ss);
        zeroize_bytes(&mut kem_ss);
        zeroize_bytes(&mut dh_ee);
        Some((
            Self {
                eph_secret,
                secret,
                transcript,
                initiator_ephemeral: init.ephemeral_pub,
            },
            resp,
        ))
    }

    /// Alias for [`Self::accept_with_entropy`].
    pub fn accept(
        local: &PeerIdentity,
        network_id: &Hash32,
        init: &HandshakeInit,
        ephemeral_entropy: &[u8; 32],
    ) -> Option<(Self, HandshakeResp)> {
        Self::accept_with_entropy(local, network_id, init, ephemeral_entropy)
    }

    /// `true` if `auth` decrypts and carries the key confirmation of this handshake without
    /// consuming `self` or checking the initiator's hybrid signature.
    pub fn confirms(&self, auth: &HandshakeAuth) -> bool {
        let Some(plain) = open_auth(Role::Initiator, &self.secret, &self.transcript, auth) else {
            return false;
        };
        let signed = auth_transcript(
            Role::Initiator,
            &self.transcript,
            &plain.static_pub,
            &plain.key_bundle,
        );
        ct_eq_slice(
            &initiator_confirm(&self.secret, &signed_transcript(&signed, &plain)),
            &plain.confirm,
        )
    }

    /// Consumes `self`, decrypts and verifies flight 3, and returns the session cipher, encrypted
    /// flight 4, and the authenticated initiator.
    /// Taking `self` by value guarantees a caller cannot mint duplicate identical `SessionCipher`s.
    pub fn finish(
        self,
        local: &PeerIdentity,
        auth: &HandshakeAuth,
    ) -> Result<(SessionCipher, HandshakeAuth, AuthenticatedPeer), HandshakeAuthError> {
        let plain = open_auth(Role::Initiator, &self.secret, &self.transcript, auth)
            .ok_or(HandshakeAuthError::NotForThisHandshake)?;
        let signed = auth_transcript(
            Role::Initiator,
            &self.transcript,
            &plain.static_pub,
            &plain.key_bundle,
        );
        let after_initiator = signed_transcript(&signed, &plain);
        if !ct_eq_slice(
            &initiator_confirm(&self.secret, &after_initiator),
            &plain.confirm,
        ) {
            return Err(HandshakeAuthError::NotForThisHandshake);
        }
        if !is_canonical_high_order_x25519_point(&plain.static_pub) {
            return Err(HandshakeAuthError::BadProof);
        }
        let mut static_dh = [
            x25519(&local.static_secret, &self.initiator_ephemeral),
            x25519(&self.eph_secret, &plain.static_pub),
            x25519(&local.static_secret, &plain.static_pub),
        ];
        if static_dh.iter().any(|dh| ct_eq_slice(dh, &[0u8; 32])) {
            for dh in &mut static_dh {
                zeroize_bytes(dh);
            }
            return Err(HandshakeAuthError::BadProof);
        }
        let peer = match verify_identity(&signed, &plain) {
            Some(peer) => peer,
            None => {
                for dh in &mut static_dh {
                    zeroize_bytes(dh);
                }
                return Err(HandshakeAuthError::BadProof);
            }
        };

        let (mut reply_plain, transcript) =
            prove_identity(local, Role::Responder, &after_initiator);
        let keys = derive_session_keys(&self.secret, &transcript, &mut static_dh)
            .ok_or(HandshakeAuthError::BadProof)?;
        reply_plain.confirm = keys.confirm;
        let reply = seal_auth(
            Role::Responder,
            &self.secret,
            &after_initiator,
            &reply_plain,
        );
        Ok((
            SessionCipher::new(keys.session_id, keys.r2i, keys.i2r),
            reply,
            peer,
        ))
    }
}

// ============================================================================================== //
// Version 4 Suite-Agile Post-Lattice Handshake & Versioned KEM Framing (`[E-04]`, `[E-06]`)      //
// ============================================================================================== //

/// Wire version of the suite-agile post-lattice transport handshake (`v4`: versioned KEM
/// envelopes, `SLH-DSA-256s` `0x07` identity authentication up to `36,864 B`, and SHAKE256-384
/// transcripts).
pub const HANDSHAKE_VERSION_V4: u8 = 4;

/// Dedicated FIPS 204 / FIPS 205 context string separating v4 handshake authentication from
/// account, v3 handshake, and vote signatures.
pub const HANDSHAKE_V4_AUTH_CONTEXT: &[u8] = b"XCR.HS.V4.AUTH";

/// Maximum authentication signature payload inside a v4 handshake auth flight (`36,864` bytes,
/// comfortably fitting `SLH-DSA-SHAKE-256s` `29,857 B` and `HybridMlDsa87` `7,317 B`).
pub const HANDSHAKE_MAX_AUTH_SIG_BYTES: usize = MAX_AGILE_SIG_BYTES;

/// Versioned KEM suite ID: X25519 + ML-KEM-768 (`0x01`).
pub const KEM_SUITE_X25519_MLKEM768: u8 = 0x01;
/// Versioned KEM suite ID: reserved code-based KEM / HQC-256 / Classic-McEliece envelope (`0x02`).
pub const KEM_SUITE_CODE_BASED_RESERVED: u8 = 0x02;
/// Versioned KEM suite ID: X25519 + ML-KEM-1024 + SHAKE256 hybrid (`0x03`).
pub const KEM_SUITE_X25519_MLKEM1024_SHAKE256: u8 = 0x03;

/// Hard upper bound on a single [`VersionedKemEnvelope`] payload (`16,384` bytes; fits ML-KEM-768,
/// ML-KEM-1024, and HQC-256 ciphertexts/keys while preventing DoS allocation).
pub const MAX_VERSIONED_KEM_PAYLOAD_BYTES: usize = 16_384;

/// Versioned KEM suite identifier used across P2P handshakes (`v4`) and stealth outputs (`v4`),
/// framing ciphertexts and encapsulation keys as `u8 kem_suite_id || u16 len LE || payload`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KemSuiteId {
    /// Active hybrid lattice KEM: X25519 + FIPS 203 ML-KEM-768 (`ek = 1,184 B`, `ct = 1,088 B`).
    X25519MlKem768 = KEM_SUITE_X25519_MLKEM768,
    /// Reserved non-lattice code-based KEM envelope (HQC-256 / Classic-McEliece) for Year-80
    /// Module-LWE migration without a hard fork.
    ReservedCodeBasedHqc256McEliece = KEM_SUITE_CODE_BASED_RESERVED,
    /// Active Category-5 hybrid KEM: X25519 + FIPS 203 ML-KEM-1024 + SHAKE256 (`ek = 1,568 B`,
    /// `ct = 1,568 B`).
    X25519MlKem1024Shake256 = KEM_SUITE_X25519_MLKEM1024_SHAKE256,
}

impl KemSuiteId {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            KEM_SUITE_X25519_MLKEM768 => Some(Self::X25519MlKem768),
            KEM_SUITE_CODE_BASED_RESERVED => Some(Self::ReservedCodeBasedHqc256McEliece),
            KEM_SUITE_X25519_MLKEM1024_SHAKE256 => Some(Self::X25519MlKem1024Shake256),
            _ => None,
        }
    }

    /// Returns `true` for active ML-KEM suites that can currently encapsulate/decapsulate.
    #[inline]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::X25519MlKem768 | Self::X25519MlKem1024Shake256)
    }

    /// Returns `true` for non-lattice reserved KEM suites (`0x02`).
    #[inline]
    pub const fn is_non_lattice_reserved(self) -> bool {
        matches!(self, Self::ReservedCodeBasedHqc256McEliece)
    }

    #[inline]
    pub const fn ml_kem_params(self) -> Option<crate::MlKemParams> {
        match self {
            Self::X25519MlKem768 => Some(ML_KEM_768),
            Self::X25519MlKem1024Shake256 => Some(ML_KEM_1024),
            Self::ReservedCodeBasedHqc256McEliece => None,
        }
    }
}

/// Canonical versioned KEM wire envelope: `u8 kem_suite_id || u16 len (LE) || payload`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionedKemEnvelope {
    pub suite: KemSuiteId,
    pub payload: Vec<u8>,
}

impl VersionedKemEnvelope {
    /// Constructs a generic versioned KEM envelope bounded by [`MAX_VERSIONED_KEM_PAYLOAD_BYTES`].
    pub fn new(suite: KemSuiteId, payload: Vec<u8>) -> Option<Self> {
        if payload.is_empty() || payload.len() > MAX_VERSIONED_KEM_PAYLOAD_BYTES {
            return None;
        }
        Some(Self { suite, payload })
    }

    /// Constructs and validates an encapsulation-key envelope (FIPS 203 §7.2 checked for active
    /// ML-KEM suites; bounded opaque payload for reserved suite `0x02`).
    pub fn new_encapsulation_key(suite: KemSuiteId, ek: Vec<u8>) -> Option<Self> {
        if let Some(params) = suite.ml_kem_params() {
            if !params.check_encapsulation_key(&ek) {
                return None;
            }
            return Some(Self { suite, payload: ek });
        }
        Self::new(suite, ek)
    }

    /// Constructs and validates a ciphertext envelope (exact length checked for active ML-KEM
    /// suites; bounded opaque payload for reserved suite `0x02`).
    pub fn new_ciphertext(suite: KemSuiteId, ct: Vec<u8>) -> Option<Self> {
        if let Some(params) = suite.ml_kem_params() {
            if ct.len() != params.ciphertext_bytes {
                return None;
            }
            return Some(Self { suite, payload: ct });
        }
        Self::new(suite, ct)
    }

    #[inline]
    pub fn wire_len(&self) -> usize {
        3 + self.payload.len()
    }

    /// Encodes `u8 kem_suite_id || u16 len (LE) || payload`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire_len());
        out.push(self.suite as u8);
        out.extend_from_slice(&(self.payload.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Parses a prefix `u8 kem_suite_id || u16 len (LE) || payload`, returning `(envelope, used)`.
    pub fn decode_prefix(bytes: &[u8]) -> Option<(Self, usize)> {
        if bytes.len() < 3 {
            return None;
        }
        let suite = KemSuiteId::from_u8(bytes[0])?;
        let len = usize::from(u16::from_le_bytes([bytes[1], bytes[2]]));
        if len == 0 || len > MAX_VERSIONED_KEM_PAYLOAD_BYTES {
            return None;
        }
        let end = 3usize.checked_add(len)?;
        let payload = bytes.get(3..end)?.to_vec();
        Some((Self { suite, payload }, end))
    }

    /// Parses an exact-length `u8 kem_suite_id || u16 len (LE) || payload` buffer.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (env, used) = Self::decode_prefix(bytes)?;
        (used == bytes.len()).then_some(env)
    }

    /// Parses and validates an encapsulation-key envelope (enforcing FIPS 203 §7.2 for active
    /// ML-KEM suites).
    pub fn decode_encapsulation_key_prefix(bytes: &[u8]) -> Option<(Self, usize)> {
        let (env, used) = Self::decode_prefix(bytes)?;
        let checked = Self::new_encapsulation_key(env.suite, env.payload)?;
        Some((checked, used))
    }

    /// Parses and validates a ciphertext envelope (enforcing exact ciphertext length for active
    /// ML-KEM suites).
    pub fn decode_ciphertext_prefix(bytes: &[u8]) -> Option<(Self, usize)> {
        let (env, used) = Self::decode_prefix(bytes)?;
        let checked = Self::new_ciphertext(env.suite, env.payload)?;
        Some((checked, used))
    }
}

/// V4 cipher suite: X25519 + ML-KEM-768 (`0x01`) + HybridMlDsa65 auth + SHAKE256.
pub const SUITE_V4_MLKEM768_HYBRID65: u8 = 0x01;
/// V4 cipher suite: X25519 + ML-KEM-1024 (`0x03`) + HybridMlDsa87 auth + SHAKE256.
pub const SUITE_V4_MLKEM1024_HYBRID87: u8 = 0x02;
/// V4 cipher suite: X25519 + ML-KEM-1024 (`0x03`) + pure hash-based `SLH-DSA-256s` (`0x07`) auth
/// + SHAKE256.
pub const SUITE_V4_MLKEM1024_SLHDSA256S: u8 = 0x03;
/// V4 cipher suite: X25519 + ML-KEM-768 (`0x01`) + pure hash-based `SLH-DSA-256s` (`0x07`) auth
/// + SHAKE256.
pub const SUITE_V4_MLKEM768_SLHDSA256S: u8 = 0x04;
/// Reserved V4 cipher suite: Code-based KEM (`0x02`, HQC-256/Classic-McEliece) + `SLH-DSA-256s`.
pub const SUITE_V4_CODEKEM_SLHDSA256S_RESERVED: u8 = 0x05;

pub const SUITE_MASK_V4_MLKEM768_HYBRID65: u16 = 1 << 0;
pub const SUITE_MASK_V4_MLKEM1024_HYBRID87: u16 = 1 << 1;
pub const SUITE_MASK_V4_MLKEM1024_SLHDSA256S: u16 = 1 << 2;
pub const SUITE_MASK_V4_MLKEM768_SLHDSA256S: u16 = 1 << 3;
pub const SUITE_MASK_V4_CODEKEM_SLHDSA256S: u16 = 1 << 4;

/// Default supported-suite bitmask advertised by V4 agile handshakes.
pub const DEFAULT_V4_SUPPORTED_SUITES: u16 = SUITE_MASK_V4_MLKEM768_HYBRID65
    | SUITE_MASK_V4_MLKEM1024_HYBRID87
    | SUITE_MASK_V4_MLKEM1024_SLHDSA256S
    | SUITE_MASK_V4_MLKEM768_SLHDSA256S;

fn v4_suite_kem(suite: u8) -> Option<KemSuiteId> {
    match suite {
        SUITE_V4_MLKEM768_HYBRID65 | SUITE_V4_MLKEM768_SLHDSA256S => {
            Some(KemSuiteId::X25519MlKem768)
        }
        SUITE_V4_MLKEM1024_HYBRID87 | SUITE_V4_MLKEM1024_SLHDSA256S => {
            Some(KemSuiteId::X25519MlKem1024Shake256)
        }
        SUITE_V4_CODEKEM_SLHDSA256S_RESERVED => Some(KemSuiteId::ReservedCodeBasedHqc256McEliece),
        _ => None,
    }
}

fn v4_suite_mask_bit(suite: u8) -> Option<u16> {
    match suite {
        SUITE_V4_MLKEM768_HYBRID65 => Some(SUITE_MASK_V4_MLKEM768_HYBRID65),
        SUITE_V4_MLKEM1024_HYBRID87 => Some(SUITE_MASK_V4_MLKEM1024_HYBRID87),
        SUITE_V4_MLKEM1024_SLHDSA256S => Some(SUITE_MASK_V4_MLKEM1024_SLHDSA256S),
        SUITE_V4_MLKEM768_SLHDSA256S => Some(SUITE_MASK_V4_MLKEM768_SLHDSA256S),
        SUITE_V4_CODEKEM_SLHDSA256S_RESERVED => Some(SUITE_MASK_V4_CODEKEM_SLHDSA256S),
        _ => None,
    }
}

const ALL_V4_ACTIVE_SUITES: &[u8] = &[
    SUITE_V4_MLKEM768_HYBRID65,
    SUITE_V4_MLKEM1024_HYBRID87,
    SUITE_V4_MLKEM1024_SLHDSA256S,
    SUITE_V4_MLKEM768_SLHDSA256S,
];

fn v4_suite_allows_auth_scheme(suite: u8, scheme: SignatureScheme) -> bool {
    match suite {
        SUITE_V4_MLKEM768_HYBRID65 => is_agile_pq_scheme(scheme),
        // NIST Level-5 KEM suites (`ML-KEM-1024`) strictly require Level-5 auth (`HybridMlDsa87`
        // or `SlhDsa256s`), blocking downgrade to Level-1 (`Ed25519` / `SLH-DSA-128s`) or Level-3
        // (`Hybrid65`).
        SUITE_V4_MLKEM1024_HYBRID87 => matches!(
            scheme,
            SignatureScheme::HybridMlDsa87 | SignatureScheme::SlhDsa256s
        ),
        SUITE_V4_MLKEM1024_SLHDSA256S
        | SUITE_V4_MLKEM768_SLHDSA256S
        | SUITE_V4_CODEKEM_SLHDSA256S_RESERVED => matches!(scheme, SignatureScheme::SlhDsa256s),
        _ => false,
    }
}

/// Filters `requested_suites` to active V4 suites compatible with both `kem_suite` and
/// `local_scheme`, so an initiator never advertises a suite its own identity key cannot satisfy.
fn filter_v4_supported_suites(
    requested_suites: u16,
    kem_suite: KemSuiteId,
    local_scheme: SignatureScheme,
) -> u16 {
    let mut filtered = 0u16;
    for &suite in ALL_V4_ACTIVE_SUITES {
        if let Some(bit) = v4_suite_mask_bit(suite)
            && (requested_suites & bit) != 0
            && v4_suite_kem(suite) == Some(kem_suite)
            && v4_suite_allows_auth_scheme(suite, local_scheme)
        {
            filtered |= bit;
        }
    }
    filtered
}

/// Suite-agile persistent node identity supporting `HybridMlDsa65`, `HybridMlDsa87`, `SlhDsa`, and
/// NIST Level-5 `SLH-DSA-256s` (`0x07`) validator authentication (`[E-04]`).
pub struct AgilePeerIdentity {
    master_seed: [u8; 32],
    static_secret: [u8; 32],
    static_pub: [u8; 32],
    validator_kp: Keypair,
}

impl Clone for AgilePeerIdentity {
    fn clone(&self) -> Self {
        Self {
            master_seed: self.master_seed,
            static_secret: self.static_secret,
            static_pub: self.static_pub,
            #[allow(clippy::expect_used)] // INVARIANT: AgilePeerIdentity enforces stateless PQ schemes on construction.
            validator_kp: self
                .validator_kp
                .try_clone()
                .expect("agile validator keys are stateless PQ"),
        }
    }
}

impl Drop for AgilePeerIdentity {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.master_seed);
        zeroize_bytes(&mut self.static_secret);
    }
}

impl AgilePeerIdentity {
    /// Derives an agile node identity for any stateless PQ [`SignatureScheme`]
    /// (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`, `SlhDsa256s`).
    pub fn from_seed_with_scheme(master_seed: [u8; 32], scheme: SignatureScheme) -> Option<Self> {
        if !is_agile_pq_scheme(scheme) {
            return None;
        }
        let static_secret = domain_hash("XCR.P2P.NOISE_STATIC_SK.V1", &[&master_seed]).0;
        let static_pub = x25519_basepoint(&static_secret);
        let mut val_seed = if scheme == SignatureScheme::HybridSchnorr25519MlDsa65 {
            domain_hash("XCR.P2P.VALIDATOR_SK.V1", &[&master_seed]).0
        } else {
            domain_hash_shake256_256(
                "XCR.P2P.AGILE_VALIDATOR_SK.V4",
                &[&[scheme as u8], &master_seed],
            )
            .0
        };
        let validator_kp = Keypair::from_seed(scheme, val_seed);
        zeroize_bytes(&mut val_seed);
        Some(Self {
            master_seed,
            static_secret,
            static_pub,
            validator_kp,
        })
    }

    /// Convenience constructor for a pure post-lattice `SLH-DSA-256s` (`0x07`) node identity.
    #[must_use]
    pub fn from_slh_dsa_256s_seed(master_seed: [u8; 32]) -> Self {
        #[allow(clippy::expect_used)]
        // INVARIANT: SignatureScheme::SlhDsa256s is always accepted by is_agile_pq_scheme.
        Self::from_seed_with_scheme(master_seed, SignatureScheme::SlhDsa256s)
            .expect("SlhDsa256s is an agile PQ scheme")
    }

    /// Wraps an existing v3 [`PeerIdentity`] (`HybridSchnorr25519MlDsa65`) as an agile identity.
    #[must_use]
    pub fn from_peer_identity(peer: &PeerIdentity) -> Self {
        Self {
            master_seed: peer.master_seed,
            static_secret: peer.static_secret,
            static_pub: peer.static_pub,
            validator_kp: peer.validator_keypair_clone(),
        }
    }

    #[inline]
    pub(crate) const fn master_seed(&self) -> &[u8; 32] {
        &self.master_seed
    }

    #[inline]
    pub const fn static_pub(&self) -> [u8; 32] {
        self.static_pub
    }

    #[inline]
    pub const fn validator_public_key(&self) -> PublicKey {
        self.validator_kp.public_key()
    }

    #[inline]
    pub const fn scheme(&self) -> SignatureScheme {
        self.validator_kp.public_key().scheme
    }

    #[inline]
    pub fn address(&self) -> Address {
        self.validator_kp.address()
    }

    /// Signs a 48-byte SHAKE256-384 v4 transcript under [`HANDSHAKE_V4_AUTH_CONTEXT`], returning
    /// self-contained canonical wire signature bytes (`<=` [`HANDSHAKE_MAX_AUTH_SIG_BYTES`]).
    fn sign_v4_transcript(&self, transcript: &[u8; 48]) -> Vec<u8> {
        match self.scheme() {
            SignatureScheme::HybridSchnorr25519MlDsa65 => {
                #[allow(clippy::expect_used)]
                // INVARIANT: scheme() matched HybridSchnorr25519MlDsa65.
                let (sig64, ml_dsa_sig) = self
                    .validator_kp
                    .sign_hybrid_with_context(transcript, HANDSHAKE_V4_AUTH_CONTEXT)
                    .expect("hybrid65 keypair");
                #[allow(clippy::expect_used)]
                // INVARIANT: scheme() matched HybridSchnorr25519MlDsa65.
                let bundle = self
                    .validator_kp
                    .hybrid_key_bundle()
                    .expect("hybrid65 bundle")
                    .clone();
                Signature::Hybrid {
                    sig64,
                    ml_dsa_sig,
                    key_bundle: Some(Box::new(bundle)),
                }
                .to_bytes()
            }
            SignatureScheme::HybridMlDsa87 => {
                #[allow(clippy::expect_used)] // INVARIANT: scheme() matched HybridMlDsa87.
                let (sig64, ml_dsa_sig) = self
                    .validator_kp
                    .sign_hybrid87_with_context(transcript, HANDSHAKE_V4_AUTH_CONTEXT)
                    .expect("hybrid87 keypair");
                #[allow(clippy::expect_used)] // INVARIANT: scheme() matched HybridMlDsa87.
                let bundle = self
                    .validator_kp
                    .hybrid_key_bundle87()
                    .expect("hybrid87 bundle")
                    .clone();
                Signature::Hybrid87 {
                    sig64,
                    ml_dsa_sig,
                    key_bundle: Some(Box::new(bundle)),
                }
                .to_bytes()
            }
            SignatureScheme::SlhDsa | SignatureScheme::SlhDsa256s => {
                #[allow(clippy::expect_used)]
                // INVARIANT: scheme() matched SlhDsa / SlhDsa256s and context <= 255B.
                self.validator_kp
                    .sign_slh_dsa_with_context(transcript, HANDSHAKE_V4_AUTH_CONTEXT)
                    .expect("slh-dsa keypair")
            }
            SignatureScheme::AccountSchnorr25519
            | SignatureScheme::Ed25519
            | SignatureScheme::WotsPlusMerkle
            | SignatureScheme::HybridMultisig => {
                unreachable!("AgilePeerIdentity enforces is_agile_pq_scheme")
            }
        }
    }
}

/// Authenticated peer proven by a finished v4 suite-agile handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedAgilePeer {
    pub validator_pubkey: PublicKey,
    pub static_pub: [u8; 32],
    pub negotiated_suite: u8,
    pub kem_suite: KemSuiteId,
    pub hybrid65_bundle: Option<HybridKeyBundle>,
    pub hybrid87_bundle: Option<HybridKeyBundle87>,
    pub slh_dsa_256s_pk: Option<SlhDsa256sPublicKey>,
}

impl AuthenticatedAgilePeer {
    #[inline]
    pub fn address(&self) -> Address {
        self.validator_pubkey.to_address()
    }
}

/// V4 Flight 1 (`initiator -> responder`): version (4), network id, supported suites bitmask,
/// ephemeral X25519 key, and [`VersionedKemEnvelope`] encapsulation key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeInitV4 {
    pub network_id: Hash32,
    pub supported_suites: u16,
    pub ephemeral_pub: [u8; 32],
    pub kem_encapsulation_key: VersionedKemEnvelope,
}

impl HandshakeInitV4 {
    pub fn to_bytes(&self) -> Vec<u8> {
        let kem = self.kem_encapsulation_key.encode();
        let mut out = Vec::with_capacity(1 + 32 + 2 + 32 + kem.len());
        out.push(HANDSHAKE_VERSION_V4);
        out.extend_from_slice(self.network_id.as_bytes());
        out.extend_from_slice(&self.supported_suites.to_le_bytes());
        out.extend_from_slice(&self.ephemeral_pub);
        out.extend_from_slice(&kem);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 70 || bytes[0] != HANDSHAKE_VERSION_V4 {
            return None;
        }
        let network_id = Hash32(bytes[1..33].try_into().ok()?);
        let supported_suites = u16::from_le_bytes(bytes[33..35].try_into().ok()?);
        let ephemeral_pub: [u8; 32] = bytes[35..67].try_into().ok()?;
        if !is_canonical_high_order_x25519_point(&ephemeral_pub) {
            return None;
        }
        let (kem_encapsulation_key, used) =
            VersionedKemEnvelope::decode_encapsulation_key_prefix(&bytes[67..])?;
        (67 + used == bytes.len()).then_some(Self {
            network_id,
            supported_suites,
            ephemeral_pub,
            kem_encapsulation_key,
        })
    }
}

/// V4 Flight 2 (`responder -> initiator`): version (4), chosen suite, fresh X25519 key, and
/// versioned KEM ciphertext (`u8 kem_suite_id || u16 len || ciphertext`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeRespV4 {
    pub chosen_suite: u8,
    pub ephemeral_pub: [u8; 32],
    pub kem_ciphertext: VersionedKemEnvelope,
}

impl HandshakeRespV4 {
    pub fn to_bytes(&self) -> Vec<u8> {
        let kem = self.kem_ciphertext.encode();
        let mut out = Vec::with_capacity(1 + 1 + 32 + kem.len());
        out.push(HANDSHAKE_VERSION_V4);
        out.push(self.chosen_suite);
        out.extend_from_slice(&self.ephemeral_pub);
        out.extend_from_slice(&kem);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 37 || bytes[0] != HANDSHAKE_VERSION_V4 {
            return None;
        }
        let chosen_suite = bytes[1];
        let ephemeral_pub: [u8; 32] = bytes[2..34].try_into().ok()?;
        if !is_canonical_high_order_x25519_point(&ephemeral_pub) {
            return None;
        }
        let (kem_ciphertext, used) = VersionedKemEnvelope::decode_ciphertext_prefix(&bytes[34..])?;
        (34 + used == bytes.len()).then_some(Self {
            chosen_suite,
            ephemeral_pub,
            kem_ciphertext,
        })
    }
}

#[derive(Clone)]
struct AuthPlaintextV4 {
    static_pub: [u8; 32],
    validator_pubkey: PublicKey,
    auth_signature: Vec<u8>,
    confirm: [u8; 32],
}

impl AuthPlaintextV4 {
    const MIN_LEN: usize = 32 + 1 + 32 + 2 + 1 + 32;
    const MAX_LEN: usize = 32 + 1 + 32 + 2 + HANDSHAKE_MAX_AUTH_SIG_BYTES + 32;

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + 1 + 32 + 2 + self.auth_signature.len() + 32);
        out.extend_from_slice(&self.static_pub);
        out.push(self.validator_pubkey.scheme as u8);
        out.extend_from_slice(self.validator_pubkey.merkle_root.as_bytes());
        out.extend_from_slice(&(self.auth_signature.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.auth_signature);
        out.extend_from_slice(&self.confirm);
        out
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::MIN_LEN || bytes.len() > Self::MAX_LEN {
            return None;
        }
        let static_pub: [u8; 32] = bytes[0..32].try_into().ok()?;
        let scheme = SignatureScheme::from_u8(bytes[32])?;
        if !is_agile_pq_scheme(scheme) {
            return None;
        }
        let merkle_root = Hash32(bytes[33..65].try_into().ok()?);
        let sig_len = usize::from(u16::from_le_bytes([bytes[65], bytes[66]]));
        if sig_len == 0 || sig_len > HANDSHAKE_MAX_AUTH_SIG_BYTES {
            return None;
        }
        let sig_end = 67usize.checked_add(sig_len)?;
        if bytes.len() != sig_end.checked_add(32)? {
            return None;
        }
        Some(Self {
            static_pub,
            validator_pubkey: PublicKey {
                scheme,
                merkle_root,
            },
            auth_signature: bytes[67..sig_end].to_vec(),
            confirm: bytes[sig_end..sig_end + 32].try_into().ok()?,
        })
    }
}

/// Encrypted V4 Flights 3 and 4 carrying variable-length suite-agile PQ authentication (up to
/// `SLH-DSA-256s` `29,857 B`, bounded by [`Self::MAX_WIRE_LEN`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeAuthV4 {
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
}

impl HandshakeAuthV4 {
    pub const MIN_WIRE_LEN: usize = 1 + 2 + AuthPlaintextV4::MIN_LEN + 16;
    /// Maximum wire byte length (`36,982` bytes >= `36,864`).
    pub const MAX_WIRE_LEN: usize = 1 + 2 + AuthPlaintextV4::MAX_LEN + 16;

    /// Fallible canonical encoding rejecting `ciphertext.len() > u16::MAX` instead of silently
    /// truncating the 16-bit length prefix.
    #[must_use]
    pub fn try_to_bytes(&self) -> Option<Vec<u8>> {
        let ct_len = u16::try_from(self.ciphertext.len()).ok()?;
        let mut out = Vec::with_capacity(1 + 2 + self.ciphertext.len() + 16);
        out.push(HANDSHAKE_VERSION_V4);
        out.extend_from_slice(&ct_len.to_le_bytes());
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.tag);
        Some(out)
    }

    /// Serializes this flight to canonical wire bytes.
    ///
    /// # Panics
    /// Panics if `self.ciphertext.len() > u16::MAX`. Production encoders should prefer
    /// [`Self::try_to_bytes`].
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        #[allow(clippy::expect_used)]
        // FAIL-CLOSED: infallible-signature public API; fallible callers use try_to_bytes.
        self.try_to_bytes()
            .expect("HandshakeAuthV4 ciphertext length exceeds u16::MAX")
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::MIN_WIRE_LEN
            || bytes.len() > Self::MAX_WIRE_LEN
            || bytes[0] != HANDSHAKE_VERSION_V4
        {
            return None;
        }
        let ct_len = usize::from(u16::from_le_bytes([bytes[1], bytes[2]]));
        if !(AuthPlaintextV4::MIN_LEN..=AuthPlaintextV4::MAX_LEN).contains(&ct_len) {
            return None;
        }
        let ct_end = 3usize.checked_add(ct_len)?;
        if bytes.len() != ct_end.checked_add(16)? {
            return None;
        }
        Some(Self {
            ciphertext: bytes[3..ct_end].to_vec(),
            tag: bytes[ct_end..ct_end + 16].try_into().ok()?,
        })
    }
}

fn exchange_transcript_v4(init: &HandshakeInitV4, resp: &HandshakeRespV4) -> [u8; 48] {
    let ek_enc = init.kem_encapsulation_key.encode();
    let ct_enc = resp.kem_ciphertext.encode();
    domain_hash_shake256_384(
        "XCR.HS.V4.TRANSCRIPT.EXCHANGE",
        &[
            &[HANDSHAKE_VERSION_V4],
            init.network_id.as_bytes(),
            &init.supported_suites.to_le_bytes(),
            &[resp.chosen_suite],
            &init.ephemeral_pub,
            &ek_enc,
            &resp.ephemeral_pub,
            &ct_enc,
        ],
    )
}

fn exchange_secret_v4(exchange: &[u8; 48], dh_ee: &[u8; 32], kem_ss: &[u8; 32]) -> [u8; 32] {
    domain_hash_shake256_256("XCR.HS.V4.SECRET", &[exchange, dh_ee, kem_ss]).0
}

fn flight_aead_key_nonce_v4(role: Role, secret: &[u8; 32], aad: &[u8; 48]) -> ([u8; 32], [u8; 12]) {
    let (k_tag, n_tag) = match role {
        Role::Initiator => ("XCR.HS.V4.FLIGHT3.KEY", "XCR.HS.V4.FLIGHT3.NONCE"),
        Role::Responder => ("XCR.HS.V4.FLIGHT4.KEY", "XCR.HS.V4.FLIGHT4.NONCE"),
    };
    let key = domain_hash_shake256_256(k_tag, &[secret, aad]).0;
    let nonce_full = domain_hash_shake256_256(n_tag, &[secret, aad]).0;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_full[..12]);
    (key, nonce)
}

fn seal_auth_v4(
    role: Role,
    secret: &[u8; 32],
    aad: &[u8; 48],
    plain: &AuthPlaintextV4,
) -> HandshakeAuthV4 {
    let (mut key, nonce) = flight_aead_key_nonce_v4(role, secret, aad);
    let mut ciphertext = plain.to_bytes();
    let tag = crate::chacha20poly1305::seal_in_place(&key, &nonce, aad, &mut ciphertext);
    zeroize_bytes(&mut key);
    HandshakeAuthV4 { ciphertext, tag }
}

fn open_auth_v4(
    role: Role,
    secret: &[u8; 32],
    aad: &[u8; 48],
    auth: &HandshakeAuthV4,
) -> Option<AuthPlaintextV4> {
    if auth.ciphertext.len() < AuthPlaintextV4::MIN_LEN
        || auth.ciphertext.len() > AuthPlaintextV4::MAX_LEN
    {
        return None;
    }
    let (mut key, nonce) = flight_aead_key_nonce_v4(role, secret, aad);
    let mut buf = auth.ciphertext.clone();
    let ok = crate::chacha20poly1305::open_in_place(&key, &nonce, aad, &mut buf, &auth.tag);
    zeroize_bytes(&mut key);
    if !ok {
        zeroize_vec(&mut buf);
        return None;
    }
    let plain = AuthPlaintextV4::from_bytes(&buf);
    zeroize_vec(&mut buf);
    plain
}

fn auth_transcript_v4(
    role: Role,
    previous: &[u8; 48],
    static_pub: &[u8; 32],
    pubkey: &PublicKey,
) -> [u8; 48] {
    let tag = match role {
        Role::Initiator => "XCR.HS.V4.AUTH.INITIATOR",
        Role::Responder => "XCR.HS.V4.AUTH.RESPONDER",
    };
    domain_hash_shake256_384(
        tag,
        &[
            previous,
            static_pub,
            &[pubkey.scheme as u8],
            pubkey.merkle_root.as_bytes(),
        ],
    )
}

fn signed_transcript_v4(signed: &[u8; 48], auth: &AuthPlaintextV4) -> [u8; 48] {
    domain_hash_shake256_384(
        "XCR.HS.V4.TRANSCRIPT.SIGNED",
        &[signed, &auth.auth_signature],
    )
}

fn initiator_confirm_v4(secret: &[u8; 32], after_initiator: &[u8; 48]) -> [u8; 32] {
    domain_hash_shake256_256("XCR.HS.V4.CONFIRM.INITIATOR", &[secret, after_initiator]).0
}

fn prove_identity_v4(
    local: &AgilePeerIdentity,
    role: Role,
    previous: &[u8; 48],
) -> (AuthPlaintextV4, [u8; 48]) {
    let validator_pubkey = local.validator_public_key();
    let signed = auth_transcript_v4(role, previous, &local.static_pub, &validator_pubkey);
    let auth_signature = local.sign_v4_transcript(&signed);
    let auth = AuthPlaintextV4 {
        static_pub: local.static_pub,
        validator_pubkey,
        auth_signature,
        confirm: [0u8; 32],
    };
    let after = signed_transcript_v4(&signed, &auth);
    (auth, after)
}

fn verify_identity_v4(
    negotiated_suite: u8,
    kem_suite: KemSuiteId,
    signed: &[u8; 48],
    auth: &AuthPlaintextV4,
) -> Option<AuthenticatedAgilePeer> {
    if !is_canonical_high_order_x25519_point(&auth.static_pub)
        || !v4_suite_allows_auth_scheme(negotiated_suite, auth.validator_pubkey.scheme)
    {
        return None;
    }
    let sig = Signature::from_bytes(&auth.auth_signature)?;
    match (auth.validator_pubkey.scheme, sig) {
        (
            SignatureScheme::HybridSchnorr25519MlDsa65,
            Signature::Hybrid {
                sig64,
                ml_dsa_sig,
                key_bundle: Some(bundle),
            },
        ) => {
            if !verify_hybrid_with_context(
                &auth.validator_pubkey.merkle_root,
                &bundle,
                signed,
                &sig64,
                &ml_dsa_sig,
                HANDSHAKE_V4_AUTH_CONTEXT,
                None,
            ) {
                return None;
            }
            Some(AuthenticatedAgilePeer {
                validator_pubkey: auth.validator_pubkey,
                static_pub: auth.static_pub,
                negotiated_suite,
                kem_suite,
                hybrid65_bundle: Some(*bundle),
                hybrid87_bundle: None,
                slh_dsa_256s_pk: None,
            })
        }
        (
            SignatureScheme::HybridMlDsa87,
            Signature::Hybrid87 {
                sig64,
                ml_dsa_sig,
                key_bundle: Some(bundle),
            },
        ) => {
            if !verify_hybrid87_with_context(
                &auth.validator_pubkey.merkle_root,
                &bundle,
                signed,
                &sig64,
                &ml_dsa_sig,
                HANDSHAKE_V4_AUTH_CONTEXT,
                None,
            ) {
                return None;
            }
            Some(AuthenticatedAgilePeer {
                validator_pubkey: auth.validator_pubkey,
                static_pub: auth.static_pub,
                negotiated_suite,
                kem_suite,
                hybrid65_bundle: None,
                hybrid87_bundle: Some(*bundle),
                slh_dsa_256s_pk: None,
            })
        }
        (SignatureScheme::SlhDsa, Signature::SlhDsa(raw)) => {
            let params = match raw.len() {
                SLH_DSA_SHAKE_128S_SIG_BYTES => SlhDsaParams::SHAKE_128S,
                SLH_DSA_SHAKE_128F_SIG_BYTES => SlhDsaParams::SHAKE_128F,
                _ => return None,
            };
            if !crate::slh_dsa::verify(
                params,
                auth.validator_pubkey.merkle_root.as_bytes(),
                signed,
                HANDSHAKE_V4_AUTH_CONTEXT,
                &raw,
            ) {
                return None;
            }
            Some(AuthenticatedAgilePeer {
                validator_pubkey: auth.validator_pubkey,
                static_pub: auth.static_pub,
                negotiated_suite,
                kem_suite,
                hybrid65_bundle: None,
                hybrid87_bundle: None,
                slh_dsa_256s_pk: None,
            })
        }
        (SignatureScheme::SlhDsa256s, Signature::SlhDsa(raw)) => {
            if raw.len() != SLH_DSA_256S_SIG_WITH_PK_BYTES {
                return None;
            }
            let pk = SlhDsa256sPublicKey::from_slice(&raw[..SLH_DSA_256S_PK_BYTES])?;
            if !ct_eq_slice(
                pk.commitment().as_bytes(),
                auth.validator_pubkey.merkle_root.as_bytes(),
            ) || !pk.verify(
                signed,
                HANDSHAKE_V4_AUTH_CONTEXT,
                &raw[SLH_DSA_256S_PK_BYTES..],
            ) {
                return None;
            }
            Some(AuthenticatedAgilePeer {
                validator_pubkey: auth.validator_pubkey,
                static_pub: auth.static_pub,
                negotiated_suite,
                kem_suite,
                hybrid65_bundle: None,
                hybrid87_bundle: None,
                slh_dsa_256s_pk: Some(pk),
            })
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
            | Signature::Hybrid {
                key_bundle: None, ..
            }
            | Signature::Hybrid87 { .. }
            | Signature::Multisig { .. }
            | Signature::SlhDsa(_),
        )
        | (
            SignatureScheme::HybridMlDsa87,
            Signature::FastSchnorr { .. }
            | Signature::PqWots { .. }
            | Signature::Hybrid { .. }
            | Signature::Hybrid87 {
                key_bundle: None, ..
            }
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
        ) => None,
    }
}

fn derive_session_keys_v4(
    secret: &[u8; 32],
    transcript: &[u8; 48],
    static_dh: &mut [[u8; 32]; 3],
) -> Option<SessionKeys> {
    let low_order = static_dh
        .iter()
        .fold(false, |bad, dh| bad | ct_eq_slice(dh, &[0u8; 32]));
    let mut prk = domain_hash_shake256_256(
        "XCR.HS.V4.PRK",
        &[
            secret,
            transcript,
            &static_dh[0],
            &static_dh[1],
            &static_dh[2],
        ],
    )
    .0;
    for dh in static_dh.iter_mut() {
        zeroize_bytes(dh);
    }
    let keys = SessionKeys {
        i2r: domain_hash_shake256_256("XCR.HS.V4.KEY.I2R", &[&prk]).0,
        r2i: domain_hash_shake256_256("XCR.HS.V4.KEY.R2I", &[&prk]).0,
        session_id: domain_hash_shake256_256("XCR.HS.V4.SESSION_ID", &[&prk]),
        confirm: domain_hash_shake256_256("XCR.HS.V4.CONFIRM.RESPONDER", &[&prk]).0,
    };
    zeroize_bytes(&mut prk);
    (!low_order).then_some(keys)
}

struct AwaitingResponderAuthV4 {
    secret: [u8; 32],
    transcript: [u8; 48],
    responder_ephemeral: [u8; 32],
    negotiated_suite: u8,
    kem_suite: KemSuiteId,
}

impl Drop for AwaitingResponderAuthV4 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret);
    }
}

/// Initiator state machine for the v4 suite-agile post-lattice transport handshake.
pub struct InitiatorHandshakeV4 {
    eph_secret: [u8; 32],
    kem_suite: KemSuiteId,
    kem_dk: Option<crate::MlKemDecapsulationKey>,
    init_msg: HandshakeInitV4,
    awaiting_auth: Option<AwaitingResponderAuthV4>,
}

impl Drop for InitiatorHandshakeV4 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.eph_secret);
    }
}

impl InitiatorHandshakeV4 {
    /// Starts a v4 handshake with OS randomness advertising `supported_suites` and using `kem_suite`.
    pub fn new(
        local: &AgilePeerIdentity,
        network_id: &Hash32,
        kem_suite: KemSuiteId,
        supported_suites: u16,
    ) -> Option<(Self, HandshakeInitV4)> {
        let mut entropy = os_random_32();
        let out =
            Self::start_with_entropy(local, network_id, kem_suite, supported_suites, &entropy);
        zeroize_bytes(&mut entropy);
        out
    }

    /// Starts a v4 handshake with deterministic `ephemeral_entropy`.
    pub fn start_with_entropy(
        local: &AgilePeerIdentity,
        network_id: &Hash32,
        kem_suite: KemSuiteId,
        supported_suites: u16,
        ephemeral_entropy: &[u8; 32],
    ) -> Option<(Self, HandshakeInitV4)> {
        let kem_params = kem_suite.ml_kem_params()?;
        let effective_suites =
            filter_v4_supported_suites(supported_suites, kem_suite, local.scheme());
        if effective_suites == 0 {
            return None;
        }
        let eph_secret = domain_hash_shake256_256(
            "XCR.HS.V4.INITIATOR_EPH_SK",
            &[local.master_seed(), ephemeral_entropy, &[kem_suite as u8]],
        )
        .0;
        let ephemeral_pub = x25519_basepoint(&eph_secret);
        let mut kem_d = domain_hash_shake256_256(
            "XCR.HS.V4.KEM_D",
            &[local.master_seed(), ephemeral_entropy, &[kem_suite as u8]],
        )
        .0;
        let mut kem_z = domain_hash_shake256_256(
            "XCR.HS.V4.KEM_Z",
            &[local.master_seed(), ephemeral_entropy, &[kem_suite as u8]],
        )
        .0;
        let (kem_ek, kem_dk) = kem_params.keygen_internal(&kem_d, &kem_z);
        zeroize_bytes(&mut kem_d);
        zeroize_bytes(&mut kem_z);
        let kem_encapsulation_key = VersionedKemEnvelope::new_encapsulation_key(kem_suite, kem_ek)?;
        let init_msg = HandshakeInitV4 {
            network_id: *network_id,
            supported_suites: effective_suites,
            ephemeral_pub,
            kem_encapsulation_key,
        };
        Some((
            Self {
                eph_secret,
                kem_suite,
                kem_dk: Some(kem_dk),
                init_msg: init_msg.clone(),
                awaiting_auth: None,
            },
            init_msg,
        ))
    }

    pub fn answer(
        &mut self,
        local: &AgilePeerIdentity,
        resp: &HandshakeRespV4,
    ) -> Option<HandshakeAuthV4> {
        if self.awaiting_auth.is_some() {
            return None;
        }
        let suite_bit = v4_suite_mask_bit(resp.chosen_suite)?;
        let expected_kem = v4_suite_kem(resp.chosen_suite)?;
        if (self.init_msg.supported_suites & suite_bit) == 0
            || expected_kem != self.kem_suite
            || resp.kem_ciphertext.suite != self.kem_suite
            || !v4_suite_allows_auth_scheme(resp.chosen_suite, local.scheme())
            || !is_canonical_high_order_x25519_point(&resp.ephemeral_pub)
        {
            return None;
        }
        let kem_params = self.kem_suite.ml_kem_params()?;
        let mut dh_ee = x25519(&self.eph_secret, &resp.ephemeral_pub);
        if ct_eq_slice(&dh_ee, &[0u8; 32]) {
            return None;
        }
        let kem_dk = self.kem_dk.as_ref()?;
        let mut kem_ss = match kem_params.decapsulate(kem_dk, &resp.kem_ciphertext.payload) {
            Ok(ss) => ss,
            Err(_) => {
                zeroize_bytes(&mut dh_ee);
                return None;
            }
        };
        drop(self.kem_dk.take());

        let exchange = exchange_transcript_v4(&self.init_msg, resp);
        let secret = exchange_secret_v4(&exchange, &dh_ee, &kem_ss);
        zeroize_bytes(&mut kem_ss);
        zeroize_bytes(&mut dh_ee);

        let (mut plain, transcript) = prove_identity_v4(local, Role::Initiator, &exchange);
        plain.confirm = initiator_confirm_v4(&secret, &transcript);
        let auth = seal_auth_v4(Role::Initiator, &secret, &exchange, &plain);
        self.awaiting_auth = Some(AwaitingResponderAuthV4 {
            secret,
            transcript,
            responder_ephemeral: resp.ephemeral_pub,
            negotiated_suite: resp.chosen_suite,
            kem_suite: self.kem_suite,
        });
        Some(auth)
    }

    pub fn finish(
        self,
        local: &AgilePeerIdentity,
        auth: &HandshakeAuthV4,
    ) -> Result<(SessionCipher, AuthenticatedAgilePeer), HandshakeAuthError> {
        let Some(awaiting) = &self.awaiting_auth else {
            return Err(HandshakeAuthError::NotForThisHandshake);
        };
        let plain = open_auth_v4(
            Role::Responder,
            &awaiting.secret,
            &awaiting.transcript,
            auth,
        )
        .ok_or(HandshakeAuthError::NotForThisHandshake)?;
        let signed = auth_transcript_v4(
            Role::Responder,
            &awaiting.transcript,
            &plain.static_pub,
            &plain.validator_pubkey,
        );
        let transcript = signed_transcript_v4(&signed, &plain);
        if !is_canonical_high_order_x25519_point(&plain.static_pub) {
            return Err(HandshakeAuthError::BadProof);
        }
        let mut static_dh = [
            x25519(&self.eph_secret, &plain.static_pub),
            x25519(&local.static_secret, &awaiting.responder_ephemeral),
            x25519(&local.static_secret, &plain.static_pub),
        ];
        let keys = derive_session_keys_v4(&awaiting.secret, &transcript, &mut static_dh)
            .filter(|keys| ct_eq_slice(&keys.confirm, &plain.confirm))
            .ok_or(HandshakeAuthError::NotForThisHandshake)?;
        let peer = verify_identity_v4(
            awaiting.negotiated_suite,
            awaiting.kem_suite,
            &signed,
            &plain,
        )
        .ok_or(HandshakeAuthError::BadProof)?;
        Ok((
            SessionCipher::new(keys.session_id, keys.i2r, keys.r2i),
            peer,
        ))
    }
}

/// Responder state machine for the v4 suite-agile post-lattice transport handshake.
pub struct ResponderHandshakeV4 {
    eph_secret: [u8; 32],
    secret: [u8; 32],
    transcript: [u8; 48],
    initiator_ephemeral: [u8; 32],
    negotiated_suite: u8,
    kem_suite: KemSuiteId,
}

impl Drop for ResponderHandshakeV4 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.eph_secret);
        zeroize_bytes(&mut self.secret);
    }
}

impl ResponderHandshakeV4 {
    /// Selects the highest-security mutually supported active v4 suite matching `init.kem_encapsulation_key.suite`
    /// and `local.scheme()`.
    fn select_suite(
        local: &AgilePeerIdentity,
        supported_suites: u16,
        kem_suite: KemSuiteId,
    ) -> Option<u8> {
        let preference: &[u8] = match kem_suite {
            KemSuiteId::X25519MlKem1024Shake256 => {
                &[SUITE_V4_MLKEM1024_SLHDSA256S, SUITE_V4_MLKEM1024_HYBRID87]
            }
            KemSuiteId::X25519MlKem768 => {
                &[SUITE_V4_MLKEM768_SLHDSA256S, SUITE_V4_MLKEM768_HYBRID65]
            }
            KemSuiteId::ReservedCodeBasedHqc256McEliece => return None,
        };
        for &suite in preference {
            if let Some(bit) = v4_suite_mask_bit(suite)
                && (supported_suites & bit) != 0
                && v4_suite_allows_auth_scheme(suite, local.scheme())
            {
                return Some(suite);
            }
        }
        None
    }

    pub fn accept_new(
        local: &AgilePeerIdentity,
        network_id: &Hash32,
        init: &HandshakeInitV4,
    ) -> Option<(Self, HandshakeRespV4)> {
        let mut entropy = os_random_32();
        let out = Self::accept_with_entropy(local, network_id, init, &entropy);
        zeroize_bytes(&mut entropy);
        out
    }

    pub fn accept_with_entropy(
        local: &AgilePeerIdentity,
        network_id: &Hash32,
        init: &HandshakeInitV4,
        ephemeral_entropy: &[u8; 32],
    ) -> Option<(Self, HandshakeRespV4)> {
        if init.network_id != *network_id
            || !is_canonical_high_order_x25519_point(&init.ephemeral_pub)
        {
            return None;
        }
        let kem_suite = init.kem_encapsulation_key.suite;
        let kem_params = kem_suite.ml_kem_params()?;
        let chosen_suite = Self::select_suite(local, init.supported_suites, kem_suite)?;

        let mut eph_secret = domain_hash_shake256_256(
            "XCR.HS.V4.RESPONDER_EPH_SK",
            &[
                local.master_seed(),
                ephemeral_entropy,
                &init.ephemeral_pub,
                &[chosen_suite],
            ],
        )
        .0;
        let mut dh_ee = x25519(&eph_secret, &init.ephemeral_pub);
        if ct_eq_slice(&dh_ee, &[0u8; 32]) {
            zeroize_bytes(&mut eph_secret);
            return None;
        }
        if !kem_params.check_encapsulation_key(&init.kem_encapsulation_key.payload) {
            zeroize_bytes(&mut dh_ee);
            zeroize_bytes(&mut eph_secret);
            return None;
        }
        let mut kem_m = domain_hash_shake256_256(
            "XCR.HS.V4.KEM_M",
            &[
                local.master_seed(),
                ephemeral_entropy,
                &init.ephemeral_pub,
                &[chosen_suite],
            ],
        )
        .0;
        let encapsulated =
            kem_params.encapsulate_internal_unchecked(&init.kem_encapsulation_key.payload, &kem_m);
        zeroize_bytes(&mut kem_m);
        let Ok((mut kem_ss, ct_payload)) = encapsulated else {
            zeroize_bytes(&mut dh_ee);
            zeroize_bytes(&mut eph_secret);
            return None;
        };
        let kem_ciphertext = VersionedKemEnvelope::new_ciphertext(kem_suite, ct_payload)?;
        let resp = HandshakeRespV4 {
            chosen_suite,
            ephemeral_pub: x25519_basepoint(&eph_secret),
            kem_ciphertext,
        };
        let transcript = exchange_transcript_v4(init, &resp);
        let secret = exchange_secret_v4(&transcript, &dh_ee, &kem_ss);
        zeroize_bytes(&mut kem_ss);
        zeroize_bytes(&mut dh_ee);
        Some((
            Self {
                eph_secret,
                secret,
                transcript,
                initiator_ephemeral: init.ephemeral_pub,
                negotiated_suite: chosen_suite,
                kem_suite,
            },
            resp,
        ))
    }

    /// `true` if `auth` decrypts and carries the key confirmation of this V4 handshake without
    /// consuming `self` or checking the initiator's suite-agile PQ signature.
    #[must_use]
    pub fn confirms(&self, auth: &HandshakeAuthV4) -> bool {
        let Some(plain) = open_auth_v4(Role::Initiator, &self.secret, &self.transcript, auth)
        else {
            return false;
        };
        let signed = auth_transcript_v4(
            Role::Initiator,
            &self.transcript,
            &plain.static_pub,
            &plain.validator_pubkey,
        );
        let after_initiator = signed_transcript_v4(&signed, &plain);
        ct_eq_slice(
            &initiator_confirm_v4(&self.secret, &after_initiator),
            &plain.confirm,
        )
    }

    pub fn finish(
        self,
        local: &AgilePeerIdentity,
        auth: &HandshakeAuthV4,
    ) -> Result<(SessionCipher, HandshakeAuthV4, AuthenticatedAgilePeer), HandshakeAuthError> {
        let plain = open_auth_v4(Role::Initiator, &self.secret, &self.transcript, auth)
            .ok_or(HandshakeAuthError::NotForThisHandshake)?;
        let signed = auth_transcript_v4(
            Role::Initiator,
            &self.transcript,
            &plain.static_pub,
            &plain.validator_pubkey,
        );
        let after_initiator = signed_transcript_v4(&signed, &plain);
        if !ct_eq_slice(
            &initiator_confirm_v4(&self.secret, &after_initiator),
            &plain.confirm,
        ) {
            return Err(HandshakeAuthError::NotForThisHandshake);
        }
        if !is_canonical_high_order_x25519_point(&plain.static_pub) {
            return Err(HandshakeAuthError::BadProof);
        }
        let mut static_dh = [
            x25519(&local.static_secret, &self.initiator_ephemeral),
            x25519(&self.eph_secret, &plain.static_pub),
            x25519(&local.static_secret, &plain.static_pub),
        ];
        if static_dh.iter().any(|dh| ct_eq_slice(dh, &[0u8; 32])) {
            for dh in &mut static_dh {
                zeroize_bytes(dh);
            }
            return Err(HandshakeAuthError::BadProof);
        }
        let peer = match verify_identity_v4(self.negotiated_suite, self.kem_suite, &signed, &plain)
        {
            Some(peer) => peer,
            None => {
                for dh in &mut static_dh {
                    zeroize_bytes(dh);
                }
                return Err(HandshakeAuthError::BadProof);
            }
        };

        let (mut reply_plain, transcript) =
            prove_identity_v4(local, Role::Responder, &after_initiator);
        let keys = derive_session_keys_v4(&self.secret, &transcript, &mut static_dh)
            .ok_or(HandshakeAuthError::BadProof)?;
        reply_plain.confirm = keys.confirm;
        let reply = seal_auth_v4(
            Role::Responder,
            &self.secret,
            &after_initiator,
            &reply_plain,
        );
        Ok((
            SessionCipher::new(keys.session_id, keys.r2i, keys.i2r),
            reply,
            peer,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net() -> Hash32 {
        handshake_network_id("xcr-handshake-test", 1)
    }

    /// Flights 1 and 2 between `initiator` and `responder`, each parsed from its wire bytes.
    fn exchange(
        initiator: &PeerIdentity,
        responder: &PeerIdentity,
        tag: u8,
    ) -> (InitiatorHandshake, ResponderHandshake, HandshakeResp) {
        let (state, init) = InitiatorHandshake::start(initiator, &net(), &[tag; 32]);
        let init = HandshakeInit::from_bytes(&init.to_bytes()).unwrap();
        let (pending, resp) =
            ResponderHandshake::accept(responder, &net(), &init, &[tag ^ 0xff; 32]).unwrap();
        let resp = HandshakeResp::from_bytes(&resp.to_bytes()).unwrap();
        (state, pending, resp)
    }

    /// Re-seals a flight 3 that `sender` altered (as a MITM who ran flights 1-2 itself could).
    fn reconfirm_flight3(
        sender: &InitiatorHandshake,
        resp: &HandshakeResp,
        mut plain: AuthPlaintext,
    ) -> HandshakeAuth {
        let exchange = exchange_transcript(&sender.init_msg, resp);
        let signed = auth_transcript(
            Role::Initiator,
            &exchange,
            &plain.static_pub,
            &plain.key_bundle,
        );
        let secret = &sender.awaiting_auth.as_ref().unwrap().secret;
        plain.confirm = initiator_confirm(secret, &signed_transcript(&signed, &plain));
        seal_auth(Role::Initiator, secret, &exchange, &plain)
    }

    fn flight3_signed(
        sender: &InitiatorHandshake,
        resp: &HandshakeResp,
        static_pub: &[u8; 32],
        key_bundle: &[u8],
    ) -> Hash32 {
        let exchange = exchange_transcript(&sender.init_msg, resp);
        auth_transcript(Role::Initiator, &exchange, static_pub, key_bundle)
    }

    fn decrypt_flight3(pending: &ResponderHandshake, auth: &HandshakeAuth) -> AuthPlaintext {
        open_auth(Role::Initiator, &pending.secret, &pending.transcript, auth).unwrap()
    }

    fn reconfirm_flight4(
        pending: &ResponderHandshake,
        me: &PeerIdentity,
        flight3: &AuthPlaintext,
        mut reply: AuthPlaintext,
    ) -> HandshakeAuth {
        let signed_i = auth_transcript(
            Role::Initiator,
            &pending.transcript,
            &flight3.static_pub,
            &flight3.key_bundle,
        );
        let after_i = signed_transcript(&signed_i, flight3);
        let signed = auth_transcript(
            Role::Responder,
            &after_i,
            &reply.static_pub,
            &reply.key_bundle,
        );
        let mut static_dh = [
            x25519(&me.static_secret, &pending.initiator_ephemeral),
            x25519(&pending.eph_secret, &flight3.static_pub),
            x25519(&me.static_secret, &flight3.static_pub),
        ];
        let keys = derive_session_keys(
            &pending.secret,
            &signed_transcript(&signed, &reply),
            &mut static_dh,
        )
        .unwrap();
        reply.confirm = keys.confirm;
        seal_auth(Role::Responder, &pending.secret, &after_i, &reply)
    }

    fn flight4_signed(
        pending: &ResponderHandshake,
        flight3: &AuthPlaintext,
        static_pub: &[u8; 32],
        key_bundle: &[u8],
    ) -> Hash32 {
        let signed_i = auth_transcript(
            Role::Initiator,
            &pending.transcript,
            &flight3.static_pub,
            &flight3.key_bundle,
        );
        auth_transcript(
            Role::Responder,
            &signed_transcript(&signed_i, flight3),
            static_pub,
            key_bundle,
        )
    }

    #[test]
    fn four_flights_prove_both_hybrid_identities_and_key_one_session() {
        let alice = PeerIdentity::from_seed([0x11; 32]);
        let bob = PeerIdentity::from_seed([0x22; 32]);
        assert_eq!(HANDSHAKE_VERSION, 3);
        assert_eq!(HandshakeInit::WIRE_LEN, 1_251);
        assert_eq!(HandshakeResp::WIRE_LEN, 1_122);
        assert_eq!(HandshakeAuth::WIRE_LEN, 5_438);

        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[0xa1; 32]);
        assert_eq!(init.to_bytes().len(), HandshakeInit::WIRE_LEN);
        let init = HandshakeInit::from_bytes(&init.to_bytes()).unwrap();
        assert_eq!(init.supported_suites, DEFAULT_SUPPORTED_SUITES);

        let (pending, resp) = ResponderHandshake::accept(&bob, &net(), &init, &[0xb2; 32]).unwrap();
        assert_eq!(resp.chosen_suite, SUITE_X25519_MLKEM768_HYBRID65);
        assert_eq!(resp.to_bytes().len(), HandshakeResp::WIRE_LEN);
        assert!(resp.to_bytes().len() < init.to_bytes().len());

        let resp = HandshakeResp::from_bytes(&resp.to_bytes()).unwrap();
        assert!(!state.answered());
        let flight3 = state.answer(&alice, &resp).unwrap();
        assert!(state.answered());
        assert!(
            state.kem_dk.is_none(),
            "kem_dk must be wiped after answer()"
        );
        let f3_bytes = flight3.to_bytes();
        assert_eq!(f3_bytes.len(), HandshakeAuth::WIRE_LEN);
        // Identity hiding: Alice's key bundle and static key do not appear in plaintext.
        let alice_bundle = alice.validator_key_bundle().to_bytes();
        assert!(!f3_bytes.windows(32).any(|w| w == &alice_bundle[..32]));
        assert!(!f3_bytes.windows(32).any(|w| w == alice.static_pub()));
        let flight3 = HandshakeAuth::from_bytes(&f3_bytes).unwrap();

        assert!(pending.confirms(&flight3));
        let (mut bob_cipher, flight4, seen_by_bob) = pending.finish(&bob, &flight3).unwrap();
        assert_eq!(seen_by_bob.address(), alice.address());
        assert_eq!(seen_by_bob.validator_pubkey, alice.validator_public_key());
        assert_eq!(&seen_by_bob.key_bundle, alice.validator_key_bundle());
        assert_eq!(seen_by_bob.static_pub, alice.static_pub());

        let f4_bytes = flight4.to_bytes();
        let bob_bundle = bob.validator_key_bundle().to_bytes();
        assert!(!f4_bytes.windows(32).any(|w| w == &bob_bundle[..32]));
        let flight4 = HandshakeAuth::from_bytes(&f4_bytes).unwrap();
        assert!(state.confirms(&flight4));
        let (mut alice_cipher, seen_by_alice) = state.finish(&alice, &flight4).unwrap();
        assert_eq!(seen_by_alice.address(), bob.address());
        assert_eq!(&seen_by_alice.key_bundle, bob.validator_key_bundle());
        assert_eq!(seen_by_alice.static_pub, bob.static_pub());
        assert_eq!(alice_cipher.session_id, bob_cipher.session_id);

        let pkt1 = alice_cipher.seal(b"hello-encrypted-mesh");
        let pkt2 = alice_cipher.seal(b"second-out-of-order-datagram");
        assert_eq!(
            bob_cipher.open(&pkt2).unwrap(),
            b"second-out-of-order-datagram"
        );
        assert_eq!(bob_cipher.open(&pkt1).unwrap(), b"hello-encrypted-mesh");
        assert!(bob_cipher.open(&pkt1).is_none());
        let back = bob_cipher.seal(b"and-back");
        assert_eq!(alice_cipher.open(&back).unwrap(), b"and-back");
        let own = alice_cipher.seal(b"mine");
        assert!(alice_cipher.open(&own).is_none());
    }

    #[test]
    fn os_random_handshake_cookies_resumption_and_suite_negotiation() {
        let alice = PeerIdentity::from_seed([0x15; 32]);
        let bob = PeerIdentity::from_seed([0x26; 32]);
        let (mut s1, i1) = InitiatorHandshake::new(&alice, &net());
        let (_, i2) = InitiatorHandshake::new(&alice, &net());
        assert_ne!(i1.ephemeral_pub, i2.ephemeral_pub);

        // Stateless Flight 1 cookie check.
        let secret = [0x77; 32];
        let ih = i1.init_hash();
        let cookie = compute_stateless_cookie(&secret, b"127.0.0.1:9000", &ih);
        assert!(verify_stateless_cookie(
            &secret,
            b"127.0.0.1:9000",
            &ih,
            &cookie
        ));
        assert!(!verify_stateless_cookie(
            &secret,
            b"127.0.0.1:9001",
            &ih,
            &cookie
        ));
        let mut bad_cookie = cookie;
        bad_cookie[0] ^= 1;
        assert!(!verify_stateless_cookie(
            &secret,
            b"127.0.0.1:9000",
            &ih,
            &bad_cookie
        ));

        // Unsupported suite bitmask is rejected.
        let mut bad_suite = i1.clone();
        bad_suite.supported_suites = 0;
        assert!(ResponderHandshake::accept_new(&bob, &net(), &bad_suite).is_none());

        let (p1, r1) = ResponderHandshake::accept_new(&bob, &net(), &i1).unwrap();
        let f3 = s1.answer(&alice, &r1).unwrap();
        let (mut bc, f4, _) = p1.finish(&bob, &f3).unwrap();
        let (mut ac, _) = s1.finish(&alice, &f4).unwrap();
        assert_eq!(bc.open(&ac.seal(b"ok")).unwrap(), b"ok");

        // Resumption ticket round-trip, expiry, tamper/network/suite rejection, Debug redaction,
        // replay cache, and 1-RTT session derivation.
        let tkey = [0x99; 32];
        let alice_commit = alice.validator_key_bundle().commitment();
        let rstate = ResumptionState {
            psk: [0xaa; 32],
            peer_address: alice.address(),
            peer_commitment: alice_commit,
            expires_epoch: 100,
            suite: SUITE_X25519_MLKEM768_HYBRID65,
        };
        assert!(format!("{rstate:?}").contains("[REDACTED]"));
        assert!(!format!("{rstate:?}").contains("170, 170, 170"));
        let ticket = ResumptionTicket::seal(&tkey, 7, net(), &rstate);
        assert_eq!(ticket.key_id, 7);
        assert_eq!(ticket.network_id, net());
        let tbytes = ticket.to_bytes();
        assert_eq!(tbytes.len(), RESUMPTION_TICKET_BYTES);
        let decoded = ResumptionTicket::from_bytes(&tbytes).unwrap();
        assert_eq!(decoded.open(&tkey, &net(), 100), Some(rstate.clone()));
        assert!(decoded.open(&tkey, &net(), 101).is_none());
        let other_net = handshake_network_id("xcr-handshake-test", 99);
        assert!(decoded.open(&tkey, &other_net, 50).is_none());
        let mut bad_t = decoded.clone();
        bad_t.tag[0] ^= 1;
        assert!(bad_t.open(&tkey, &net(), 50).is_none());
        let mut bad_kid = decoded.clone();
        bad_kid.key_id ^= 1;
        assert!(bad_kid.open(&tkey, &net(), 50).is_none());
        let mut bad_tid = decoded.clone();
        bad_tid.ticket_id[0] ^= 0x80;
        assert!(bad_tid.open(&tkey, &net(), 50).is_none());
        // Verify that the per-ticket subkey actually depends on `ticket_id` (not just AAD):
        let base_k = domain_hash("XCR.HS.V3.TICKET.KEY", &[&tkey, &[decoded.key_id]]).0;
        let sub_a = domain_hash(
            "XCR.CRYPTO.TICKET.SUBKEY.V1",
            &[&base_k, &decoded.ticket_id],
        )
        .0;
        let sub_b = domain_hash(
            "XCR.CRYPTO.TICKET.SUBKEY.V1",
            &[&base_k, &bad_tid.ticket_id],
        )
        .0;
        assert_ne!(sub_a, sub_b);
        assert_ne!(sub_a, base_k);
        let bad_suite_state = ResumptionState {
            suite: SUITE_V4_CODEKEM_SLHDSA256S_RESERVED,
            ..rstate
        };
        let bad_suite_ticket = ResumptionTicket::seal(&tkey, 7, net(), &bad_suite_state);
        assert!(bad_suite_ticket.open(&tkey, &net(), 50).is_none());

        // S4-15: All 4 active V4 suites (ML-KEM-768/1024 × Hybrid65/Hybrid87/SLH-DSA-256s)
        // round-trip cleanly, bind `(suite_id, kem_suite_id)` into the AEAD AAD, and reject
        // header suite/KEM tampering or unsupported suite bytes.
        for &(suite, expected_kem) in &[
            (SUITE_V4_MLKEM768_HYBRID65, KemSuiteId::X25519MlKem768),
            (
                SUITE_V4_MLKEM1024_HYBRID87,
                KemSuiteId::X25519MlKem1024Shake256,
            ),
            (
                SUITE_V4_MLKEM1024_SLHDSA256S,
                KemSuiteId::X25519MlKem1024Shake256,
            ),
            (SUITE_V4_MLKEM768_SLHDSA256S, KemSuiteId::X25519MlKem768),
        ] {
            let v4_state = ResumptionState {
                psk: [0xbb ^ suite; 32],
                peer_address: alice.address(),
                peer_commitment: alice_commit,
                expires_epoch: 200,
                suite,
            };
            assert_eq!(v4_state.kem_suite(), Some(expected_kem));
            let v4_ticket = ResumptionTicket::seal(&tkey, 9, net(), &v4_state);
            assert_eq!(v4_ticket.suite_id, suite);
            assert_eq!(v4_ticket.kem_suite_id, expected_kem as u8);
            let wire = v4_ticket.to_bytes();
            assert_eq!(wire.len(), RESUMPTION_TICKET_BYTES);
            let parsed = ResumptionTicket::from_bytes(&wire).unwrap();
            let opened = parsed
                .open(&tkey, &net(), 150)
                .expect("active V4 suite ticket must open cleanly");
            assert_eq!(opened, v4_state);

            // Tampering `suite_id` or `kem_suite_id` in the ticket header must fail AAD auth.
            let mut tampered_suite = parsed.clone();
            tampered_suite.suite_id = if suite == SUITE_V4_MLKEM768_HYBRID65 {
                SUITE_V4_MLKEM768_SLHDSA256S
            } else {
                SUITE_V4_MLKEM768_HYBRID65
            };
            assert!(tampered_suite.open(&tkey, &net(), 150).is_none());

            let mut tampered_kem = parsed.clone();
            tampered_kem.kem_suite_id = if expected_kem == KemSuiteId::X25519MlKem768 {
                KEM_SUITE_X25519_MLKEM1024_SHAKE256
            } else {
                KEM_SUITE_X25519_MLKEM768
            };
            assert!(tampered_kem.open(&tkey, &net(), 150).is_none());

            // 1-RTT resumed session derivation works for every active V4 suite.
            let mut c_init = derive_resumption_session(
                &opened.psk,
                &net(),
                &opened.peer_commitment,
                opened.suite,
                &[0x11; 32],
                &[0x22; 32],
                true,
            );
            let mut c_resp = derive_resumption_session(
                &opened.psk,
                &net(),
                &opened.peer_commitment,
                opened.suite,
                &[0x11; 32],
                &[0x22; 32],
                false,
            );
            let msg = c_init.seal(b"v4-1rtt-resumed");
            assert_eq!(c_resp.open(&msg).unwrap(), b"v4-1rtt-resumed");
        }
        for unsupported in [0x00u8, SUITE_V4_CODEKEM_SLHDSA256S_RESERVED, 0x06, 0xff] {
            let bad = ResumptionState {
                psk: [0xcc; 32],
                peer_address: alice.address(),
                peer_commitment: alice_commit,
                expires_epoch: 200,
                suite: unsupported,
            };
            let t = ResumptionTicket::seal(&tkey, 9, net(), &bad);
            assert!(t.open(&tkey, &net(), 150).is_none());
        }

        let mut replay = TicketReplayCache::with_capacity(2);
        assert!(replay.check_and_insert(decoded.ticket_id));
        assert!(!replay.check_and_insert(decoded.ticket_id));
        assert!(replay.check_and_insert([1u8; 16]));
        assert!(replay.check_and_insert([2u8; 16]));
        assert_eq!(replay.len(), 2);
        assert!(!replay.contains(&decoded.ticket_id));

        let mut ri = derive_resumption_session(
            &[0xaa; 32],
            &net(),
            &alice_commit,
            SUITE_X25519_MLKEM768_HYBRID65,
            &[1; 32],
            &[2; 32],
            true,
        );
        let mut rr = derive_resumption_session(
            &[0xaa; 32],
            &net(),
            &alice_commit,
            SUITE_X25519_MLKEM768_HYBRID65,
            &[1; 32],
            &[2; 32],
            false,
        );
        let mut wrong_suite = derive_resumption_session(
            &[0xaa; 32],
            &net(),
            &alice_commit,
            SUITE_X25519_MLKEM1024_HYBRID87,
            &[1; 32],
            &[2; 32],
            false,
        );
        let ct = ri.seal(b"resumed");
        assert!(wrong_suite.open(&ct).is_none());
        assert_eq!(rr.open(&ct).unwrap(), b"resumed");
    }

    #[test]
    fn a_forged_half_of_the_hybrid_proof_never_impersonates_an_identity() {
        let alice = PeerIdentity::from_seed([0x41; 32]);
        let bob = PeerIdentity::from_seed([0x42; 32]);
        let mallory = PeerIdentity::from_seed([0x4d; 32]);
        let alice_bundle = alice.validator_key_bundle().to_bytes();

        let mk_f3 = |schnorr: [u8; 64], ml_dsa: &[u8]| {
            let (mut state, pending, resp) = exchange(&mallory, &bob, 1);
            let _ = state.answer(&mallory, &resp).unwrap();
            let auth = reconfirm_flight3(
                &state,
                &resp,
                AuthPlaintext {
                    static_pub: mallory.static_pub,
                    key_bundle: alice_bundle.clone(),
                    schnorr_signature: schnorr,
                    ml_dsa_signature: ml_dsa.to_vec(),
                    confirm: [0; 32],
                },
            );
            (pending, auth)
        };
        let (state, _, resp) = exchange(&mallory, &bob, 1);
        let signed = flight3_signed(&state, &resp, &mallory.static_pub, &alice_bundle);
        let (alice_schnorr, alice_ml_dsa) = alice.sign_transcript(&signed);
        let (mallory_schnorr, mallory_ml_dsa) = mallory.sign_transcript(&signed);

        for (schnorr, ml_dsa) in [
            (mallory_schnorr, &mallory_ml_dsa[..]),
            (alice_schnorr, &mallory_ml_dsa[..]),
            (alice_schnorr, &[0u8; HYBRID_ML_DSA_SIG_BYTES][..]),
            (mallory_schnorr, &alice_ml_dsa[..]),
            ([0u8; 64], &alice_ml_dsa[..]),
        ] {
            let (pending, forged) = mk_f3(schnorr, ml_dsa);
            assert!(pending.confirms(&forged));
            assert_eq!(
                pending.finish(&bob, &forged).unwrap_err(),
                HandshakeAuthError::BadProof
            );
        }
        // Only both halves together succeed as Alice.
        let (pending, valid) = mk_f3(alice_schnorr, &alice_ml_dsa);
        let (_, _, seen) = pending.finish(&bob, &valid).unwrap();
        assert_eq!(seen.address(), alice.address());

        // Same for responder (flight 4).
        let bob_bundle = bob.validator_key_bundle().to_bytes();
        let (mut state0, pending0, resp0) = exchange(&alice, &mallory, 3);
        let f3_enc = state0.answer(&alice, &resp0).unwrap();
        let f3_plain = decrypt_flight3(&pending0, &f3_enc);
        let signed4 = flight4_signed(&pending0, &f3_plain, &mallory.static_pub, &bob_bundle);
        let (bob_schnorr, bob_ml_dsa) = bob.sign_transcript(&signed4);
        let (m_schnorr4, m_ml_dsa4) = mallory.sign_transcript(&signed4);
        for (schnorr, ml_dsa) in [
            (m_schnorr4, &m_ml_dsa4[..]),
            (bob_schnorr, &m_ml_dsa4[..]),
            (m_schnorr4, &bob_ml_dsa[..]),
        ] {
            let (mut st, pend, rp) = exchange(&alice, &mallory, 3);
            let f3 = st.answer(&alice, &rp).unwrap();
            let f3p = decrypt_flight3(&pend, &f3);
            let forged4 = reconfirm_flight4(
                &pend,
                &mallory,
                &f3p,
                AuthPlaintext {
                    static_pub: mallory.static_pub,
                    key_bundle: bob_bundle.clone(),
                    schnorr_signature: schnorr,
                    ml_dsa_signature: ml_dsa.to_vec(),
                    confirm: [0; 32],
                },
            );
            assert_eq!(
                st.finish(&alice, &forged4).unwrap_err(),
                HandshakeAuthError::BadProof
            );
        }
        let valid4 = reconfirm_flight4(
            &pending0,
            &mallory,
            &f3_plain,
            AuthPlaintext {
                static_pub: mallory.static_pub,
                key_bundle: bob_bundle,
                schnorr_signature: bob_schnorr,
                ml_dsa_signature: bob_ml_dsa.to_vec(),
                confirm: [0; 32],
            },
        );
        let (_, seen) = state0.finish(&alice, &valid4).unwrap();
        assert_eq!(seen.address(), bob.address());
    }

    #[test]
    fn tampering_with_any_flight_is_rejected() {
        let alice = PeerIdentity::from_seed([0x61; 32]);
        let bob = PeerIdentity::from_seed([0x62; 32]);
        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
        let (pending, resp) = ResponderHandshake::accept(&bob, &net(), &init, &[2; 32]).unwrap();
        let flight3 = state.answer(&alice, &resp).unwrap();

        let bytes = flight3.to_bytes();
        for at in [1, 100, bytes.len() - 17, bytes.len() - 1] {
            let mut changed = bytes.clone();
            changed[at] ^= 0x40;
            let changed = HandshakeAuth::from_bytes(&changed).unwrap();
            assert!(!pending.confirms(&changed), "flight 3 byte {at}");
        }
        assert!(!state.confirms(&flight3));

        // Wrong-handshake flight 3 rejected without consuming pending.
        let (mut other, _, other_resp) = exchange(&alice, &bob, 9);
        let other_f3 = other.answer(&alice, &other_resp).unwrap();
        assert!(!pending.confirms(&other_f3));

        let (mut bob_cipher, flight4, _) = pending.finish(&bob, &flight3).unwrap();
        let f4_bytes = flight4.to_bytes();
        for at in [1, 100, f4_bytes.len() - 1] {
            let mut changed = f4_bytes.clone();
            changed[at] ^= 0x40;
            let changed = HandshakeAuth::from_bytes(&changed).unwrap();
            assert!(!state.confirms(&changed), "flight 4 byte {at}");
        }
        let (mut alice_cipher, seen) = state.finish(&alice, &flight4).unwrap();
        assert_eq!(seen.address(), bob.address());
        assert_eq!(
            bob_cipher.open(&alice_cipher.seal(b"intact")).unwrap(),
            b"intact"
        );
    }

    #[test]
    fn handshakes_are_bound_to_version_3_and_reject_low_order_and_bad_ek() {
        let alice = PeerIdentity::from_seed([0x81; 32]);
        let bob = PeerIdentity::from_seed([0x82; 32]);
        let (mut state, init) = InitiatorHandshake::start(&alice, &net(), &[1; 32]);
        let (pending, resp) = ResponderHandshake::accept(&bob, &net(), &init, &[2; 32]).unwrap();
        let flight3 = state.answer(&alice, &resp).unwrap();

        let flights = [init.to_bytes(), resp.to_bytes(), flight3.to_bytes()];
        for version in [0u8, 1, 2, 4, 0xff] {
            let rev = flights.clone().map(|mut b| {
                b[0] = version;
                b
            });
            assert!(HandshakeInit::from_bytes(&rev[0]).is_none());
            assert!(HandshakeResp::from_bytes(&rev[1]).is_none());
            assert!(HandshakeAuth::from_bytes(&rev[2]).is_none());
        }
        let elsewhere = handshake_network_id("xcr-handshake-test", 2);
        assert!(ResponderHandshake::accept(&bob, &elsewhere, &init, &[2; 32]).is_none());

        let mut bad_ek = init.to_bytes();
        bad_ek[67..69].copy_from_slice(&[0xff, 0xff]);
        assert!(HandshakeInit::from_bytes(&bad_ek).is_none());

        // Manually constructed / mutated `HandshakeInit` with invalid ML-KEM-768 key is also
        // rejected directly by `ResponderHandshake::accept_with_entropy`.
        let mut manual_bad_init = init.clone();
        manual_bad_init.kem_encapsulation_key[0] = 0xff;
        manual_bad_init.kem_encapsulation_key[1] = 0xff;
        assert!(ResponderHandshake::accept(&bob, &net(), &manual_bad_init, &[2; 32]).is_none());

        let mut low_order_one = [0u8; 32];
        low_order_one[0] = 1;
        let mut non_canonical_high_bit = init.ephemeral_pub;
        non_canonical_high_bit[31] |= 0x80;
        let mut non_canonical_p = [0xffu8; 32];
        non_canonical_p[0] = 0xed;
        non_canonical_p[31] = 0x7f;
        for bad_pt in [
            [0u8; 32],
            low_order_one,
            non_canonical_high_bit,
            non_canonical_p,
        ] {
            let (_, mut bad_init) = InitiatorHandshake::start(&alice, &net(), &[0x10; 32]);
            bad_init.ephemeral_pub = bad_pt;
            // Fail closed in `from_bytes` AND on direct runtime acceptance.
            assert!(HandshakeInit::from_bytes(&bad_init.to_bytes()).is_none());
            assert!(ResponderHandshake::accept(&bob, &net(), &bad_init, &[0x20; 32]).is_none());

            let (mut st, pend, rp) = exchange(&alice, &bob, 0x11);
            let mut bad_resp = rp.clone();
            bad_resp.ephemeral_pub = bad_pt;
            assert!(HandshakeResp::from_bytes(&bad_resp.to_bytes()).is_none());
            assert!(st.answer(&alice, &bad_resp).is_none());
            assert!(!st.answered());
            assert!(st.kem_dk.is_some());
            let f3 = st.answer(&alice, &rp).unwrap();
            let (_, f4, _) = pend.finish(&bob, &f3).unwrap();
            assert!(st.finish(&alice, &f4).is_ok());

            let mut weak_alice = alice.clone();
            weak_alice.static_pub = bad_pt;
            let (mut st, pend, rp) = exchange(&weak_alice, &bob, 0x12);
            let f3 = st.answer(&weak_alice, &rp).unwrap();
            assert_eq!(
                pend.finish(&bob, &f3).unwrap_err(),
                HandshakeAuthError::BadProof
            );
        }
        assert!(pending.finish(&bob, &flight3).is_ok());
    }

    #[test]
    fn v4_handshake_round_trips_slh_dsa_256s_and_versioned_kem_envelopes() {
        // 1. Versioned KEM envelope (`u8 kem_suite_id || u16 len || payload`) round-trips active
        //    0x01/0x03 and reserved code-based KEM 0x02 (HQC-256 / Classic-McEliece) wire envelopes.
        let code_ct = VersionedKemEnvelope::new_ciphertext(
            KemSuiteId::ReservedCodeBasedHqc256McEliece,
            vec![0x5c; 14_469],
        )
        .unwrap();
        let code_wire = code_ct.encode();
        assert_eq!(code_wire[0], KEM_SUITE_CODE_BASED_RESERVED);
        assert_eq!(u16::from_le_bytes([code_wire[1], code_wire[2]]), 14_469);
        assert_eq!(VersionedKemEnvelope::decode(&code_wire), Some(code_ct));
        assert!(KemSuiteId::ReservedCodeBasedHqc256McEliece.is_non_lattice_reserved());
        assert!(!KemSuiteId::ReservedCodeBasedHqc256McEliece.is_active());

        // 2. Full 4-flight V4 handshake authenticated with NIST Level-5 SLH-DSA-256s (0x07, 29,857 B)
        //    over ML-KEM-1024 + X25519 + SHAKE256-384 (`0x03`):
        let alice = AgilePeerIdentity::from_slh_dsa_256s_seed([0xa1; 32]);
        let bob = AgilePeerIdentity::from_slh_dsa_256s_seed([0xb2; 32]);
        assert_eq!(alice.scheme(), SignatureScheme::SlhDsa256s);
        const { assert!(HandshakeAuthV4::MAX_WIRE_LEN >= 36_864) };

        let (mut init_hs, init) = InitiatorHandshakeV4::start_with_entropy(
            &alice,
            &net(),
            KemSuiteId::X25519MlKem1024Shake256,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x11; 32],
        )
        .unwrap();
        let init_wire = init.to_bytes();
        let init = HandshakeInitV4::from_bytes(&init_wire).unwrap();
        assert_eq!(
            init.kem_encapsulation_key.suite,
            KemSuiteId::X25519MlKem1024Shake256
        );

        let (resp_hs, resp) =
            ResponderHandshakeV4::accept_with_entropy(&bob, &net(), &init, &[0x22; 32]).unwrap();
        assert_eq!(resp.chosen_suite, SUITE_V4_MLKEM1024_SLHDSA256S);
        assert_eq!(
            resp.kem_ciphertext.suite,
            KemSuiteId::X25519MlKem1024Shake256
        );
        let resp_wire = resp.to_bytes();
        let resp = HandshakeRespV4::from_bytes(&resp_wire).unwrap();

        let f3 = init_hs.answer(&alice, &resp).unwrap();
        let f3_wire = f3.try_to_bytes().expect("valid V4 flight 3 encodes");
        assert_eq!(f3_wire, f3.to_bytes());
        assert!(f3_wire.len() > 29_857 && f3_wire.len() <= HandshakeAuthV4::MAX_WIRE_LEN);
        let f3 = HandshakeAuthV4::from_bytes(&f3_wire).unwrap();

        // Fallible encoder rejects oversized ciphertext (> u16::MAX) cleanly.
        let oversized_auth = HandshakeAuthV4 {
            ciphertext: vec![0u8; usize::from(u16::MAX) + 1],
            tag: [0u8; 16],
        };
        assert_eq!(oversized_auth.try_to_bytes(), None);

        // Non-consuming `confirms` rejects tampered flight 3 (tag or ciphertext bit flip) while
        // leaving `resp_hs` intact so the genuine `f3` still confirms and finishes cleanly.
        let mut bad_f3 = f3.clone();
        bad_f3.tag[0] ^= 1;
        assert!(!resp_hs.confirms(&bad_f3));
        let mut bad_ct_f3 = f3.clone();
        bad_ct_f3.ciphertext[0] ^= 1;
        assert!(!resp_hs.confirms(&bad_ct_f3));
        assert!(resp_hs.confirms(&f3));
        let (mut bob_cipher, f4, seen_by_bob) = resp_hs.finish(&bob, &f3).unwrap();
        assert_eq!(seen_by_bob.address(), alice.address());
        assert_eq!(seen_by_bob.validator_pubkey, alice.validator_public_key());
        assert!(seen_by_bob.slh_dsa_256s_pk.is_some());
        assert_eq!(seen_by_bob.negotiated_suite, SUITE_V4_MLKEM1024_SLHDSA256S);

        let f4 = HandshakeAuthV4::from_bytes(&f4.to_bytes()).unwrap();
        let (mut alice_cipher, seen_by_alice) = init_hs.finish(&alice, &f4).unwrap();
        assert_eq!(seen_by_alice.address(), bob.address());
        assert_eq!(seen_by_alice.validator_pubkey, bob.validator_public_key());
        assert!(seen_by_alice.slh_dsa_256s_pk.is_some());
        assert_eq!(alice_cipher.session_id, bob_cipher.session_id);

        let sealed = alice_cipher.seal(b"year-80-post-lattice-p2p");
        assert_eq!(
            bob_cipher.open(&sealed).as_deref(),
            Some(&b"year-80-post-lattice-p2p"[..])
        );

        // 3. Also verify HybridMlDsa87 + ML-KEM-1024 and downgrade/mismatch rejection:
        let carol =
            AgilePeerIdentity::from_seed_with_scheme([0xc3; 32], SignatureScheme::HybridMlDsa87)
                .unwrap();
        let dave =
            AgilePeerIdentity::from_seed_with_scheme([0xd4; 32], SignatureScheme::HybridMlDsa87)
                .unwrap();
        let (mut c_hs, c_init) = InitiatorHandshakeV4::start_with_entropy(
            &carol,
            &net(),
            KemSuiteId::X25519MlKem1024Shake256,
            SUITE_MASK_V4_MLKEM1024_HYBRID87,
            &[0x33; 32],
        )
        .unwrap();
        let (d_hs, d_resp) =
            ResponderHandshakeV4::accept_with_entropy(&dave, &net(), &c_init, &[0x44; 32]).unwrap();
        assert_eq!(d_resp.chosen_suite, SUITE_V4_MLKEM1024_HYBRID87);
        let c_f3 = c_hs.answer(&carol, &d_resp).unwrap();
        let (mut d_c, d_f4, seen_c) = d_hs.finish(&dave, &c_f3).unwrap();
        assert!(seen_c.hybrid87_bundle.is_some());
        let (mut c_c, seen_d) = c_hs.finish(&carol, &d_f4).unwrap();
        assert!(seen_d.hybrid87_bundle.is_some());
        assert_eq!(
            c_c.open(&d_c.seal(b"cat5-hybrid87")).as_deref(),
            Some(&b"cat5-hybrid87"[..])
        );

        // Reserved code-based KEM 0x02 refuses active encapsulation until activated.
        assert!(
            InitiatorHandshakeV4::start_with_entropy(
                &alice,
                &net(),
                KemSuiteId::ReservedCodeBasedHqc256McEliece,
                SUITE_MASK_V4_CODEKEM_SLHDSA256S,
                &[0x55; 32],
            )
            .is_none()
        );
    }

    #[test]
    fn v4_level5_downgrade_is_rejected_and_hybrid87_slhdsa256s_negotiates_without_deadlock() {
        // 1. Level-5 suites strictly reject Level-1 (`Ed25519`, `SlhDsa` 128s) and Level-3 (`Hybrid65`).
        for level5_suite in [
            SUITE_V4_MLKEM1024_HYBRID87,
            SUITE_V4_MLKEM1024_SLHDSA256S,
            SUITE_V4_CODEKEM_SLHDSA256S_RESERVED,
        ] {
            assert!(!v4_suite_allows_auth_scheme(
                level5_suite,
                SignatureScheme::Ed25519
            ));
            assert!(!v4_suite_allows_auth_scheme(
                level5_suite,
                SignatureScheme::SlhDsa
            ));
            assert!(!v4_suite_allows_auth_scheme(
                level5_suite,
                SignatureScheme::HybridSchnorr25519MlDsa65
            ));
            assert!(v4_suite_allows_auth_scheme(
                level5_suite,
                SignatureScheme::SlhDsa256s
            ));
        }
        assert!(v4_suite_allows_auth_scheme(
            SUITE_V4_MLKEM1024_HYBRID87,
            SignatureScheme::HybridMlDsa87
        ));
        assert!(!v4_suite_allows_auth_scheme(
            SUITE_V4_MLKEM1024_SLHDSA256S,
            SignatureScheme::HybridMlDsa87
        ));
        assert!(!v4_suite_allows_auth_scheme(
            SUITE_V4_MLKEM768_SLHDSA256S,
            SignatureScheme::SlhDsa
        ));

        // Initiator with Level-3 `Hybrid65` or Level-1 `SlhDsa` CANNOT start an ML-KEM-1024 handshake.
        let hybrid65 = AgilePeerIdentity::from_seed_with_scheme(
            [0x11; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
        )
        .unwrap();
        let slh128 =
            AgilePeerIdentity::from_seed_with_scheme([0x12; 32], SignatureScheme::SlhDsa).unwrap();
        for weak in [&hybrid65, &slh128] {
            assert!(
                InitiatorHandshakeV4::start_with_entropy(
                    weak,
                    &net(),
                    KemSuiteId::X25519MlKem1024Shake256,
                    DEFAULT_V4_SUPPORTED_SUITES,
                    &[0x01; 32],
                )
                .is_none(),
                "Level-1/Level-3 identity must not initiate Level-5 ML-KEM-1024 handshake"
            );
        }

        // Responder with Level-3 `Hybrid65` or Level-1 `SlhDsa` refuses Level-5 ML-KEM-1024 Init.
        let slh256 = AgilePeerIdentity::from_slh_dsa_256s_seed([0x21; 32]);
        let hybrid87 =
            AgilePeerIdentity::from_seed_with_scheme([0x22; 32], SignatureScheme::HybridMlDsa87)
                .unwrap();
        let (_, slh_init) = InitiatorHandshakeV4::start_with_entropy(
            &slh256,
            &net(),
            KemSuiteId::X25519MlKem1024Shake256,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x02; 32],
        )
        .unwrap();
        for weak_resp in [&hybrid65, &slh128] {
            assert!(
                ResponderHandshakeV4::accept_with_entropy(
                    weak_resp,
                    &net(),
                    &slh_init,
                    &[0x03; 32]
                )
                .is_none()
            );
        }

        // 2. Bidirectional `HybridMlDsa87` <-> `SlhDsa256s` with `DEFAULT_V4_SUPPORTED_SUITES`:
        // Direction A: HybridMlDsa87 initiates to SlhDsa256s (previously deadlocked because
        // initiator advertised `SUITE_MASK_V4_MLKEM1024_SLHDSA256S`).
        let (mut i_hs, i_init) = InitiatorHandshakeV4::start_with_entropy(
            &hybrid87,
            &net(),
            KemSuiteId::X25519MlKem1024Shake256,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x41; 32],
        )
        .unwrap();
        assert_eq!(i_init.supported_suites, SUITE_MASK_V4_MLKEM1024_HYBRID87);
        let (r_hs, r_resp) =
            ResponderHandshakeV4::accept_with_entropy(&slh256, &net(), &i_init, &[0x42; 32])
                .unwrap();
        assert_eq!(r_resp.chosen_suite, SUITE_V4_MLKEM1024_HYBRID87);
        let f3 = i_hs.answer(&hybrid87, &r_resp).unwrap();
        let (mut r_c, f4, seen_i) = r_hs.finish(&slh256, &f3).unwrap();
        assert_eq!(seen_i.address(), hybrid87.address());
        let (mut i_c, seen_r) = i_hs.finish(&hybrid87, &f4).unwrap();
        assert_eq!(seen_r.address(), slh256.address());
        assert_eq!(
            r_c.open(&i_c.seal(b"h87->slh256")).as_deref(),
            Some(&b"h87->slh256"[..])
        );

        // Direction B: SlhDsa256s initiates to HybridMlDsa87.
        let (mut i2_hs, i2_init) = InitiatorHandshakeV4::start_with_entropy(
            &slh256,
            &net(),
            KemSuiteId::X25519MlKem1024Shake256,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x51; 32],
        )
        .unwrap();
        let (r2_hs, r2_resp) =
            ResponderHandshakeV4::accept_with_entropy(&hybrid87, &net(), &i2_init, &[0x52; 32])
                .unwrap();
        assert_eq!(r2_resp.chosen_suite, SUITE_V4_MLKEM1024_HYBRID87);
        let f3_b = i2_hs.answer(&slh256, &r2_resp).unwrap();
        let (mut r2_c, f4_b, seen_i2) = r2_hs.finish(&hybrid87, &f3_b).unwrap();
        assert_eq!(seen_i2.address(), slh256.address());
        let (mut i2_c, seen_r2) = i2_hs.finish(&slh256, &f4_b).unwrap();
        assert_eq!(seen_r2.address(), hybrid87.address());
        assert_eq!(
            i2_c.open(&r2_c.seal(b"slh256->h87")).as_deref(),
            Some(&b"slh256->h87"[..])
        );

        // 3. Low-order and non-canonical X25519 points fail closed in V4 `from_bytes` AND runtime.
        let (mut good_i, good_init) = InitiatorHandshakeV4::start_with_entropy(
            &hybrid87,
            &net(),
            KemSuiteId::X25519MlKem1024Shake256,
            DEFAULT_V4_SUPPORTED_SUITES,
            &[0x61; 32],
        )
        .unwrap();
        let (_, good_resp) =
            ResponderHandshakeV4::accept_with_entropy(&hybrid87, &net(), &good_init, &[0x62; 32])
                .unwrap();
        let mut low_order_one = [0u8; 32];
        low_order_one[0] = 1;
        let mut non_canonical_high_bit = good_init.ephemeral_pub;
        non_canonical_high_bit[31] |= 0x80;
        let mut non_canonical_p = [0xffu8; 32];
        non_canonical_p[0] = 0xed;
        non_canonical_p[31] = 0x7f;

        for bad_pt in [
            [0u8; 32],
            low_order_one,
            non_canonical_high_bit,
            non_canonical_p,
        ] {
            let mut bad_init = good_init.clone();
            bad_init.ephemeral_pub = bad_pt;
            assert!(HandshakeInitV4::from_bytes(&bad_init.to_bytes()).is_none());
            assert!(
                ResponderHandshakeV4::accept_with_entropy(
                    &hybrid87,
                    &net(),
                    &bad_init,
                    &[0x63; 32]
                )
                .is_none()
            );

            let mut bad_resp = good_resp.clone();
            bad_resp.ephemeral_pub = bad_pt;
            assert!(HandshakeRespV4::from_bytes(&bad_resp.to_bytes()).is_none());
            assert!(good_i.answer(&hybrid87, &bad_resp).is_none());

            // Non-canonical/low-order static_pub inside Flight 3 fails with BadProof.
            let mut weak_sender = hybrid87.clone();
            weak_sender.static_pub = bad_pt;
            let (mut wi, winit) = InitiatorHandshakeV4::start_with_entropy(
                &weak_sender,
                &net(),
                KemSuiteId::X25519MlKem1024Shake256,
                DEFAULT_V4_SUPPORTED_SUITES,
                &[0x64; 32],
            )
            .unwrap();
            let (wr, wresp) =
                ResponderHandshakeV4::accept_with_entropy(&hybrid87, &net(), &winit, &[0x65; 32])
                    .unwrap();
            let wf3 = wi.answer(&weak_sender, &wresp).unwrap();
            assert_eq!(
                wr.finish(&hybrid87, &wf3).unwrap_err(),
                HandshakeAuthError::BadProof
            );
        }
    }
}
