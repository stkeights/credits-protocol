// Frozen. A change here breaks the network.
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

//! Pure safe Rust cryptographic foundation for Credits (`XCR`):
//! - **RFC 6234 SHA-256** (`sha256`) & injective domain-separated tuple hashing (`domain_hash`)
//! - **RFC 9106 Argon2id** memory-hard password hashing over **RFC 7693 BLAKE2b** (`argon2`,
//!   `blake2b`), checked against the RFC test vectors; used for wallet keystores and cash-link PINs
//! - **FIPS 202 SHA-3 / SHAKE** (`keccak`), verified against the full NIST CAVP vector set
//! - **FIPS 204 ML-DSA** lattice signatures (`ml_dsa`) & **FIPS 203 ML-KEM** (`ml_kem`)
//! - **Hybrid Schnorr25519 + ML-DSA-65 account signatures** (`hybrid`) & `HybridMultisig` (`multisig`)
//! - **4-flight authenticated hybrid X25519 + ML-KEM-768 handshake** (`hybrid_handshake`) and
//!   replay-windowed AEAD transport channel (`session_cipher`)
//! - **RFC 7748 X25519** (`x25519`) & unlinkable **Stealth Addresses** (`stealth`)
//! - **Twisted Edwards Curve25519** (`edwards25519`) & **Schnorr25519** (`schnorr25519`)
//! - **WOTS+ (`w = 16`) & height-10 Merkle trees** (`wots`, `wots_merkle`) and **FORS-SHA256-32x8**
//!   pure-hash escape signatures (`fors`, `key_rotation_cert`)

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod address_text;
pub mod argon2;
pub mod backend;
pub mod blake2b;
pub mod chacha20poly1305;
pub mod constant_time;
pub mod custody_codecs;
pub mod domain_hash;
pub mod domain_inventory;
pub mod edwards25519;
pub mod fors;
pub mod hash_sig_reserve;
pub mod hd_derivation;
pub mod hybrid;
pub mod hybrid_handshake;
pub mod keccak;
pub mod key_rotation_cert;
pub mod keystore_codec;
pub mod ml_dsa;
pub mod ml_kem;
pub mod multichain_hd;
pub mod multisig;
pub mod omr;
pub mod operator_keys;
pub mod os_random;
pub mod p256;
pub mod prepared_cache;
pub mod schnorr25519;
pub mod session_cipher;
pub mod sha256;
pub mod signing_keys;
pub mod slh_dsa;
pub mod stealth;
pub mod wallet_derivation;
pub mod wots;
pub mod wots_merkle;
pub mod x25519;
pub mod xmss_hypertree;
pub mod zeroize;

pub use address_text::{
    MAX_ADDRESS_TEXT_REST_LEN, WORD_ADDRESS, WORD_NODE, WORD_PRIVATE, WORD_SHIELDED,
    address_text_checksum, format_address_text, format_node_address, format_payable_address,
    format_private_address, format_shielded_address, is_node_address_text, parse_address_text,
    parse_node_address, parse_payable_address, parse_raw_hex_unchecksummed,
};
pub use argon2::{
    Argon2Error, Argon2Params, Argon2Variant, MAX_ARGON2_LANES, MAX_ARGON2_MEMORY_KIB,
    MAX_ARGON2_PASSES, argon2, argon2id,
};
pub use backend::{
    BackendParityError, CryptoBackend, ScalarBackend, active_crypto_backend,
    register_crypto_backend, register_verified_crypto_backend, verify_backend_bit_exact,
};
pub use blake2b::{Blake2b, Blake2bError, blake2b_512, blake2b_into, try_blake2b_into};
pub use chacha20poly1305::{
    CHACHA20_NONCE_LEN, POLY1305_TAG_LEN, XCHACHA20_NONCE_LEN, hchacha20, try_chacha20_xor,
    try_seal_in_place, try_xchacha20_seal_in_place, xchacha20_open_in_place,
    xchacha20_seal_in_place,
};
pub use constant_time::ct_eq_slice;
pub use custody_codecs::sidecars::{
    COPILOT_UNDO_PREFIX, DEX_BATCH_AUCTION_CLEAR_DOMAIN, DISK_STATE_RANGE_EMPTY_DOMAIN,
    DISK_STATE_RANGE_LEAF_DOMAIN, DISK_STATE_RANGE_NODE_DOMAIN, FEE_COVER_REQUEST_PREFIX,
    GROUP_EXPENSE_PREFIX, GROUP_INVITE_PREFIX, GROUP_SIGNATURE_PREFIX, MULTISIG_POLICY_PREFIX,
    NODE_REWARD_POLICY_DOMAIN, PAYMENT_RECEIPT_PREFIX, PONC_RELEASE_DIGEST_DOMAIN,
    POOL_EMERGENCY_EXIT_TX_DOMAIN, POOL_ERA_REVIVAL_TX_DOMAIN, PRESIGNED_TX_V1_PREFIX,
    PRESIGNED_TX_V2_PREFIX, RECEIPT_EPHEMERAL_DOMAIN, RECEIPT_KEY_DOMAIN, RECEIPT_NONCE_DOMAIN,
    STATE_PQ_POOL_CLEAN_FRONTIER_DOMAIN, STATE_PQ_POOL_FROZEN_ERA_ROOT_DOMAIN,
    STATE_PQ_POOL_LIVE_ROOT_DOMAIN, SYNC_PAGE0_MATCH_DOMAIN, ZKFOLD_WORKER_DOMAIN,
    derive_node_omr_digest_seed, derive_node_rpo_checkpoint_proof_seed,
    derive_node_rpo_checkpoint_xmss_seed,
};
pub use custody_codecs::{
    ESTATE_SEAL_KEY_DOMAIN, ESTATE_SEAL_NONCE_DOMAIN, ESTATE_SEAL_SHARES_DOMAIN,
};
pub use domain_hash::{
    SinglePartDomainHasher, chain_domain_hash, chain_domain_hash_384, chain_domain_hash_512,
    chain_domain_hash_shake256_256, chain_domain_hash_shake256_384, domain_hash, domain_hash_384,
    domain_hash_512, domain_hash_shake256_256, domain_hash_shake256_384, domain_hash_shake256_xof,
};
pub use domain_inventory::{ACTIVE as DOMAIN_INVENTORY_ACTIVE, RESERVED_SUCCESSORS};
pub use edwards25519::{EdwardsPoint, PrecomputedPointTable, Scalar};
pub use fors::{
    DurableForsSink, FORS_SIGNATURE_BYTES, FORS_TREES, FORS_USAGE_FILE_MAGIC,
    FORS_VERSIONED_SIGNATURE_BYTES, ForsError, ForsFewTimeKeypair, ForsFewTimePublicKey,
    ForsFewTimeSignature, ForsGuardError, ForsHashSuite, ForsLeafGuard, MAX_FORS_ESCAPE_SIGNATURES,
    MAX_FORS_SAFE_PQ_SIGNATURES, ReservedForsSignature, format_fors_usage_counter,
    fors_escape_rotation_nullifier, fors_escape_use_nullifier, fors_revealed_leaf_indices,
    fors_signature_leaf_nullifiers, fors_signature_nullifier, parse_fors_usage_counter,
};
pub use hash_sig_reserve::{
    SLH_DSA_256S_ACCOUNT_CONTEXT, SLH_DSA_256S_SIG_WITH_PK_BYTES, SLH_DSA_ACCOUNT_CONTEXT,
    verify_hash_signature, verify_hash_signature_256s,
};
pub use hd_derivation::{
    HARDENED_BIT, HD_DERIVE_DOMAIN, HD_MASTER_DOMAIN, HKDF_SHA3_512_MAX_OUTPUT_BYTES,
    HMAC_SHA3_512_BLOCK_BYTES, HMAC_SHA3_512_OUTPUT_BYTES, HdError, KeyPurpose, MASTER_SEED_BYTES,
    MasterSeed, derive_master_seed_from_entropy, hkdf_expand_sha3_512, hkdf_extract_sha3_512,
    hmac_sha3_512, pbkdf2_hmac_sha3_512,
};
pub use hybrid::{
    HYBRID_KEY_BUNDLE_BYTES, HYBRID_ML_DSA_CONTEXT, HYBRID_ML_DSA_SIG_BYTES,
    HYBRID_SIGNATURE_BYTES, HYBRID_SIGNATURE_WITH_KEY_BYTES, HYBRID_SPEND_AUTH_POLICY,
    HYBRID87_KEY_BUNDLE_BYTES, HYBRID87_ML_DSA_PK_BYTES, HYBRID87_ML_DSA_SIG_BYTES,
    HYBRID87_SIGNATURE_BYTES, HYBRID87_SIGNATURE_WITH_KEY_BYTES, HybridKeyBundle,
    HybridKeyBundle87, SpendSignatureError, verify_account_spend, verify_hybrid_with_cache,
};
pub use hybrid_handshake::{
    AgilePeerIdentity, AuthenticatedAgilePeer, AuthenticatedPeer, DEFAULT_SUPPORTED_SUITES,
    DEFAULT_TICKET_REPLAY_CACHE_CAPACITY, DEFAULT_V4_SUPPORTED_SUITES,
    HANDSHAKE_MAX_AUTH_SIG_BYTES, HANDSHAKE_ML_DSA_CONTEXT, HANDSHAKE_V4_AUTH_CONTEXT,
    HANDSHAKE_VERSION, HANDSHAKE_VERSION_V4, HandshakeAuth, HandshakeAuthError, HandshakeAuthV4,
    HandshakeInit, HandshakeInitV4, HandshakeResp, HandshakeRespV4, InitiatorHandshake,
    InitiatorHandshakeV4, KEM_SUITE_CODE_BASED_RESERVED, KEM_SUITE_X25519_MLKEM768,
    KEM_SUITE_X25519_MLKEM1024_SHAKE256, KemSuiteId, MAX_VERSIONED_KEM_PAYLOAD_BYTES, PeerIdentity,
    RESUMPTION_TICKET_BYTES, ResponderHandshake, ResponderHandshakeV4, ResumptionState,
    ResumptionTicket, SUITE_MASK_768_65, SUITE_MASK_1024_87, SUITE_MASK_V4_CODEKEM_SLHDSA256S,
    SUITE_MASK_V4_MLKEM768_HYBRID65, SUITE_MASK_V4_MLKEM768_SLHDSA256S,
    SUITE_MASK_V4_MLKEM1024_HYBRID87, SUITE_MASK_V4_MLKEM1024_SLHDSA256S,
    SUITE_V4_CODEKEM_SLHDSA256S_RESERVED, SUITE_V4_MLKEM768_HYBRID65, SUITE_V4_MLKEM768_SLHDSA256S,
    SUITE_V4_MLKEM1024_HYBRID87, SUITE_V4_MLKEM1024_SLHDSA256S, SUITE_X25519_MLKEM768_HYBRID65,
    SUITE_X25519_MLKEM1024_HYBRID87, TicketReplayCache, VersionedKemEnvelope,
    compute_stateless_cookie, derive_resumption_session, handshake_network_id,
    verify_stateless_cookie,
};
pub use keccak::{
    SHA3_384_BYTES, SHAKE256_256_BYTES, SHAKE256_384_BYTES, Sha3_224, Sha3_256, Sha3_384, Sha3_512,
    Shake128, Shake256, ShakeReader, keccak_f1600, sha3_224, sha3_256, sha3_384, sha3_512,
    shake128, shake256, shake256_256, shake256_384, shake256_xof,
};
pub use key_rotation_cert::{KeyRotationCert, RotationAuth, StoredKeyBundle};
pub use keystore_codec::{
    ENCRYPTED_WALLET_LEN, ENCRYPTED_WALLET_MAGIC, GUARDIAN_KEY, HARDENED_KDF_HASH_ROUNDS,
    HARDENED_KDF_MIX_STEPS, HARDENED_KDF_WORDS, HARDENED_WALLET_MAGIC, KEY_FILE_FAMILIES,
    KEYSTORE_ARGON2ID_AD, KEYSTORE_HEADER_LEN, KEYSTORE_KDF, KEYSTORE_KDF_MAX_KIB,
    KEYSTORE_KDF_MAX_LANES, KEYSTORE_KDF_MAX_PASSES, KEYSTORE_KDF_MAX_WORK_FACTOR,
    KEYSTORE_SLOT_LEN, KeyFileFamily, KeystoreError, LEGACY_PAIRED_WALLET_LEN, LEGACY_SLOT_LEN,
    MAX_KDF_MEM_KIB, NODE_IDENTITY, ONE_SLOT_WALLET_LEN, ONE_SLOT_WALLET_MAGIC, OpenedWallet,
    PAIRED_ARGON2_WALLET_MAGIC, PAIRED_HARDENED_WALLET_MAGIC, PAIRED_WALLET_LEN,
    PAIRED_WALLET_MAGIC, PLAIN_WALLET, PLAIN_WALLET_LEN, PLAIN_WALLET_MAGIC, SEALED_WALLET,
    SlotRole, WOTS_LEAF_COUNTER, derive_keystore_key, derive_passphrase_kek,
    derive_passphrase_kek_v3, is_argon2_one_slot_wallet_bytes, is_current_paired_wallet_bytes,
    is_encrypted_wallet_bytes, is_hardened_wallet_bytes, is_legacy_paired_wallet_bytes,
    is_one_slot_wallet_bytes, is_paired_wallet_bytes, is_wallet_file_bytes, keystore_header,
    keystore_needs_upgrade, legacy_slot_range, newer_wallet_format, open_any_wallet,
    open_keystore_slot, open_paired_wallet, open_slot, open_wallet_bytes, parse_keystore_header,
    parse_keystore_header_with_limits, seal_keystore_slot_with_salt, seal_legacy_slot_with_entropy,
    seal_legacy_xcrenc01, seal_legacy_xcrenc03, seal_one_slot_wallet_with_salt,
    seal_paired_wallet_with_decoy_entropy, seal_paired_wallet_with_entropy, seal_plain_wallet,
    slot_range, unseal_keystore,
};
pub use ml_dsa::{
    ML_DSA_44, ML_DSA_65, ML_DSA_87, MlDsaError, MlDsaParams, MlDsaSecretKey,
    PreparedMlDsaPublicKey,
};
pub use ml_kem::{
    ML_KEM_512, ML_KEM_768, ML_KEM_1024, ML_KEM_SHARED_SECRET_BYTES, MlKemDecapsulationKey,
    MlKemError, MlKemParams, PreparedMlKemDecapsKey,
};
pub use multisig::{
    MAX_MULTISIG_AGILE_SIGNATURE_BYTES, MAX_MULTISIG_HYBRID65_SIGNATURE_BYTES,
    MAX_MULTISIG_MEMBER_SIG_BYTES, MAX_MULTISIG_MEMBERS, MAX_MULTISIG_SIGNATURE_BYTES,
    MultisigPolicy, is_multisig_member_scheme,
};
pub use os_random::{OS_RNG_CONTRACT, os_random_16, os_random_32, os_random_fill};
pub use p256::{
    P256_COMPRESSED_PK_BYTES, P256_SIGNATURE_BYTES, P256_UNCOMPRESSED_PK_BYTES, P256Point,
    WEBAUTHN_FLAG_UP, WEBAUTHN_FLAG_UV, WEBAUTHN_MIN_AUTH_DATA_BYTES, der_to_raw_rs,
    normalize_low_s, p256_public_key_from_secret, validate_public_key as validate_p256_public_key,
    verify_low_s as verify_p256_low_s, verify_prehash_low_s as verify_p256_prehash_low_s,
    verify_webauthn_p256_strict,
};
pub use prepared_cache::{DEFAULT_PREPARED_KEY_CACHE_CAPACITY, PreparedKeyCache};
pub use schnorr25519::{schnorr_sign, schnorr_sign_hedged, schnorr_verify};
pub use session_cipher::{MAX_SESSION_PACKET_BYTES, SessionCipher};
pub use sha256::{
    HKDF_SHA256_MAX_OUTPUT_BYTES, HMAC_SHA256_BLOCK_BYTES, HMAC_SHA256_OUTPUT_BYTES, SHA256_IV,
    Sha256, Sha512, hkdf_expand_sha256, hkdf_extract_sha256, hmac_sha256, hmac_sha512, sha256,
    sha256_compress_words, sha512, sha512_half,
};
pub use signing_keys::{
    AgileSigError, AgileStoredKey, Keypair, MAX_AGILE_SIG_BYTES, PublicKey,
    SLH_DSA_256S_WIRE_SIG_BYTES, SigSuiteId, Signature, SignatureScheme, is_agile_pq_scheme,
    max_signature_bytes_for_scheme, sign_agile_envelope, verify_agile_account_signature_bytes,
    verify_agile_signature, verify_agile_signature_bytes,
};
pub use slh_dsa::{
    SLH_DSA_256S_N, SLH_DSA_256S_PK_BYTES, SLH_DSA_256S_PK_COMMITMENT_DOMAIN,
    SLH_DSA_256S_SEED_BYTES, SLH_DSA_256S_SK_BYTES, SLH_DSA_MAX_CONTEXT_BYTES, SLH_DSA_N,
    SLH_DSA_PK_BYTES, SLH_DSA_SEED_BYTES, SLH_DSA_SHAKE_128F, SLH_DSA_SHAKE_128F_SIG_BYTES,
    SLH_DSA_SHAKE_128S, SLH_DSA_SHAKE_128S_SIG_BYTES, SLH_DSA_SHAKE_256S,
    SLH_DSA_SHAKE_256S_SIG_BYTES, SLH_DSA_SK_BYTES, SlhDsa256sPublicKey, SlhDsa256sSecretKey,
    SlhDsaError, SlhDsaParamSet, SlhDsaParams, SlhDsaPublicKey, SlhDsaSecretKey,
    verify as verify_slh_dsa, verify_256s as verify_slh_dsa_256s, verify_any as verify_slh_dsa_any,
};
pub use stealth::{
    MAX_SEALED_STEALTH_MEMO_BYTES, MAX_SEALED_STEALTH_MEMO_V2_BYTES, MAX_STEALTH_CLAIM_BYTES,
    MAX_STEALTH_MEMO_BYTES, MAX_STEALTH_OUT_CIPHERTEXT_BYTES, STEALTH_KEM_CT_BYTES,
    STEALTH_KEM_EK_BYTES, STEALTH_MEMO_NONCE_LEN, STEALTH_MEMO_V2_MAGIC, STEALTH_MEMO_V2_NONCE_LEN,
    STEALTH_META_ADDRESS_BYTES, STEALTH_OUTPUT_MIN_BYTES, STEALTH_OUTPUT_V4_VERSION,
    STEALTH_POST_LATTICE_CLAIM_BYTES, STEALTH_UNLINKABLE_CLAIM_BYTES, STEALTH_URI_MAX_LEN,
    STEALTH_V4_DIVERSIFY_DOMAIN, STEALTH_VIEW_KEY_BYTES, StealthClaim, StealthClaimMode,
    StealthKeypair, StealthKeypairV4, StealthMetaAddress, StealthMetaAddressV4, StealthOutput,
    StealthOutputV4, StealthViewKey, StealthViewKeyV4, compute_view_tag, compute_view_tag_v2,
    derive_stealth_memo_key_v3_from_kem, derive_stealth_output, derive_stealth_output_v4,
    derive_stealth_output_with_memo_key, derive_stealth_output_with_ovk,
    is_valid_stealth_announcement, is_valid_versioned_stealth_announcement, matches_view_tag,
    matches_view_tag_v2, one_time_address_for, open_legacy_stealth_memo_v1, open_outgoing_receipt,
    open_stealth_memo, open_stealth_memo_v2, parse_stealth_short_code, seal_outgoing_receipt,
    seal_stealth_memo, seal_stealth_memo_v2, stealth_address_id, stealth_v3_one_time_address,
    stealth_v4_one_time_address_for, stealth_v4_spend_auth_commit, verify_stealth_claim,
};
pub use wallet_derivation::{
    DurableWotsLeafSink, GUARDIAN_STATELESS_HYBRID87_TAG, GUARDIAN_STATELESS_SLH_DSA_256S_TAG,
    GUARDIAN_STATELESS_SLH_DSA_TAG, HYBRID87_ACCOUNT_KEY_TAG, MAX_POOL_VIEWING_KEY_URI_LEN,
    POOL_SCAN_CACHE_MAGIC_V2, ReservedWotsLeaf, SLH_DSA_256S_ACCOUNT_KEY_TAG,
    SLH_DSA_ACCOUNT_KEY_TAG, STATELESS_GUARDIAN_KEY_MAGIC, STEALTH_V4_KEY_TAG, WotsLeafError,
    WotsLeafGuard, account_keypair_for_scheme, hybrid87_account_keypair, hybrid87_account_secret,
    seal_pool_scan_cache_v2, slh_dsa_256s_account_keypair, slh_dsa_256s_account_secret,
    slh_dsa_account_keypair, slh_dsa_account_secret, stateless_guardian_hybrid87_keypair,
    stateless_guardian_hybrid87_seed_zeroizing, stateless_guardian_keypair_for_scheme,
    stateless_guardian_seed_for_scheme, stateless_guardian_slh_dsa_256s_keypair,
    stateless_guardian_slh_dsa_256s_seed_zeroizing, stateless_guardian_slh_dsa_keypair,
    stateless_guardian_slh_dsa_seed_zeroizing, stealth_keypair_v4, stealth_keypair_v4_with_kem,
    stealth_v4_seed, stealth_view_key_v4, try_seal_pool_scan_cache, try_seal_pool_scan_cache_v2,
};
pub use wots::{
    wots_shake256_chain_advance, wots_shake256_message_digits, wots_shake256_one_time_keygen,
    wots_shake256_one_time_sign, wots_shake256_one_time_verify, wots_shake256_pub_seed,
    wots_shake256_secret_seed,
};
pub use wots_merkle::{
    EphemeralLeafStore, OneTimeLeafStore, OneTimeSignError, WOTS_MAX_SIGNATURES,
    WOTS_MERKLE_HEIGHT, WOTS_SIGNATURE_BYTES,
};
pub use x25519::{
    X25519_LOW_ORDER_POINTS, is_canonical_high_order_x25519_point, x25519, x25519_basepoint,
    x25519_checked,
};
pub use xmss_hypertree::{
    EphemeralHypertreeLeafStore, XMSS_BFT_STEPS_PER_ROUND, XMSS_HYPERTREE_DEFAULT_HEIGHT,
    XMSS_HYPERTREE_DEFAULT_MAX_LEAVES, XMSS_HYPERTREE_SIG_VERSION, XmssHypertreeKeypair,
    XmssHypertreeParams, XmssHypertreePublicKey, XmssHypertreeSignature, XmssRootRolloverCert,
    XmssSubtreeLayerSig, hypertree_leaf_index, xmss_shake256_message_digest,
};
pub use zeroize::{ZeroizingPassphrase, ZeroizingSeed, zeroize_bytes, zeroize_slice, zeroize_vec};

#[cfg(any(test, feature = "release-suite"))]
mod release_probe;

#[cfg(any(test, feature = "release-suite"))]
pub use release_probe::release_probe;

#[cfg(test)]
mod tests;

/// The network the crate's unit tests sign for.
#[cfg(test)]
pub(crate) const TEST_CHAIN: xcr_primitives::ChainDomain =
    xcr_primitives::ChainDomain::new("xcr-crypto-test", xcr_primitives::Hash32([0x2c; 32]));
