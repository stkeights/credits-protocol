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

//! Pure, zero-I/O wallet seed and subkey derivation, seed-version marking, WOTS+ leaf-counter
//! text codecs, guardian key derivation/codecs, and shielded-pool key/viewing-key URI codecs.
//!
//! Post-launch change impact: `[CUSTODY-STORAGE-FROZEN]`
//! (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! Changing any derivation tag, seed version mark, WOTS+/guardian record format, or pool viewing
//! key URI codec strands existing wallets, guardian counters, or shielded pool funds.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use xcr_codec::hex::{hex_decode, hex_decode_array, hex_encode};
use xcr_primitives::{Address, Hash32};

use crate::chacha20poly1305::{
    open_in_place, seal_in_place, xchacha20_open_in_place, xchacha20_seal_in_place,
};
use crate::constant_time::ct_eq_slice;
use crate::domain_hash::{domain_hash, domain_hash_shake256_256};
use crate::hybrid_handshake::KemSuiteId;
use crate::keystore_codec::{GUARDIAN_KEY, WOTS_LEAF_COUNTER};
use crate::signing_keys::{Keypair, SignatureScheme};
use crate::stealth::{StealthKeypair, StealthKeypairV4, StealthViewKey, StealthViewKeyV4};
use crate::wots_merkle::WOTS_MAX_SIGNATURES;
use crate::zeroize::{ZeroizingSeed, zeroize_bytes, zeroize_vec};

/// Domain tag for a wallet's per-network seed (`chain_id || master_seed`).
pub const NETWORK_SEED_TAG: &str = "XCR.WALLET.NETWORK_SEED.V1";

/// Domain tag of the hash whose first two bytes must equal [`SEED_MARK`].
pub const SEED_MARK_TAG: &str = "XCR.SEED.VERSION_MARK.V2";
/// The 16-bit version mark every current Credits seed carries.
pub const SEED_MARK: [u8; 2] = [0x5e, 0xed];
/// Domain tag used to draw version-marked candidate seeds from one 32-byte entropy value.
pub const SEED_CANDIDATE_TAG: &str = "XCR.SEED.CANDIDATE.V2";
/// Memo used on private sweep transfers moving a wallet's funds to a replacement seed.
pub const MOVE_TO_NEW_WALLET_MEMO: &str = "Moved to a new wallet";

/// Domain tag for the wallet's public account signing key (matches `xcr_contracts::keys`).
pub const ACCOUNT_KEY_TAG: &str = "XCR.WALLET.POCKET_KEY.V1";
/// Domain tag for deriving a wallet's `SLH-DSA-256s` (`0x07`) account signing key seed.
pub const SLH_DSA_256S_ACCOUNT_KEY_TAG: &str = "XCR.WALLET.SLH_DSA_256S_KEY.V1";
/// Domain tag for deriving a wallet's `HybridMlDsa87` (`0x02`) account signing key seed.
pub const HYBRID87_ACCOUNT_KEY_TAG: &str = "XCR.WALLET.HYBRID87_KEY.V1";
/// Domain tag for deriving a wallet's `SLH-DSA-128s` (`0x03`) account signing key seed.
pub const SLH_DSA_ACCOUNT_KEY_TAG: &str = "XCR.WALLET.SLH_DSA_128S_KEY.V1";
/// Domain tag for the private (stealth V3) receiving key.
pub const STEALTH_KEY_TAG: &str = "XCR.WALLET.STEALTH_KEY.V1";
/// Domain tag for deriving a wallet's Year-80 / Year-150 hardened V4 stealth seed.
pub const STEALTH_V4_KEY_TAG: &str = "XCR.WALLET.STEALTH_V4_KEY.V1";
/// Domain tag for the Safety Vault's hash-based (WOTS+) guardian key.
pub const PQ_GUARDIAN_TAG: &str = "XCR.WALLET.PQ_GUARDIAN.V1";
/// Domain tag for a fresh per-device WOTS+ guardian key bound to owner, generation, and device entropy.
pub const GUARDIAN_FRESH_KEY_TAG: &str = "XCR.GUARDIAN.FRESH_KEY.V1";
/// Domain tag for a stateless hybrid (`HybridSchnorr25519MlDsa65`) vault guardian key.
pub const GUARDIAN_STATELESS_HYBRID_TAG: &str = "XCR.GUARDIAN.STATELESS_HYBRID.V1";
/// Domain tag for a stateless NIST Level-5 `SLH-DSA-256s` (`0x07`) vault guardian key.
pub const GUARDIAN_STATELESS_SLH_DSA_256S_TAG: &str = "XCR.GUARDIAN.STATELESS_SLH_DSA_256S.V1";
/// Domain tag for a stateless `HybridMlDsa87` vault guardian key.
pub const GUARDIAN_STATELESS_HYBRID87_TAG: &str = "XCR.GUARDIAN.STATELESS_HYBRID87.V1";
/// Domain tag for a stateless `SLH-DSA-128s` vault guardian key.
pub const GUARDIAN_STATELESS_SLH_DSA_TAG: &str = "XCR.GUARDIAN.STATELESS_SLH_DSA.V1";

/// Header token of `guardian-key.txt` (`XCR_GUARDIAN_KEY_V1 <generation> <entropy_hex> <root_hex>\n`).
pub const GUARDIAN_KEY_MAGIC: &str = "XCR_GUARDIAN_KEY_V1";
/// Header token of `stateless-guardian-key.txt` (`XCR_STATELESS_GUARDIAN_V1 ...`).
pub const STATELESS_GUARDIAN_KEY_MAGIC: &str = "XCR_STATELESS_GUARDIAN_V1";
/// Header token of `wots-<merkle_root_hex>.leaf` (`XCR_WOTS_NEXT_LEAF_V1 <next_unused_leaf>\n`).
pub const WOTS_LEAF_FILE_MAGIC: &str = "XCR_WOTS_NEXT_LEAF_V1";

/// Domain tag for the wallet's shielded-pool spending key seed.
pub const POOL_KEYS_TAG: &str = "XCR.WALLET.POOL_KEYS.V1";
/// Domain tag for the shielded-pool encrypted scan cache key (V1 ChaCha20-Poly1305).
pub const POOL_SCAN_CACHE_TAG: &str = "XCR.WALLET.POOL_SCAN_CACHE.V1";
/// Domain tag for the shielded-pool encrypted scan cache key (V2 XChaCha20-Poly1305).
pub const POOL_SCAN_CACHE_TAG_V2: &str = "XCR.WALLET.POOL_SCAN_CACHE.V2";
/// Magic bytes (and AEAD AAD) of the encrypted shielded-pool scan cache (`XCRPSC01`, 12B nonce).
pub const POOL_SCAN_CACHE_MAGIC: [u8; 8] = *b"XCRPSC01";
/// Magic bytes (and AEAD AAD) of the V2 XChaCha20-Poly1305 scan cache (`XCRPSC02`, 24B nonce).
pub const POOL_SCAN_CACHE_MAGIC_V2: [u8; 8] = *b"XCRPSC02";
/// URI prefix for an exported shielded-pool incoming viewing key.
pub const POOL_IVK_PREFIX: &str = "xcrivk1_";
/// URI prefix for an exported shielded-pool full viewing key.
pub const POOL_FVK_PREFIX: &str = "xcrfvk1_";

/// Derives the 32-byte per-network seed for `chain_id` (e.g. `"xcr-mainnet-2027"`) from
/// `master_seed`, returning a [`ZeroizingSeed`] wiped on drop.
#[must_use]
pub fn network_seed_zeroizing(master_seed: &[u8; 32], chain_id: &str) -> ZeroizingSeed {
    let mut derived = domain_hash(NETWORK_SEED_TAG, &[chain_id.as_bytes(), master_seed]).0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the 32-byte per-network seed for `chain_id` from `master_seed`.
///
/// Prefer [`network_seed_zeroizing`] when the derived bytes will be held beyond immediate use.
#[must_use]
pub fn network_seed(master_seed: &[u8; 32], chain_id: &str) -> [u8; 32] {
    let seed = network_seed_zeroizing(master_seed, chain_id);
    *seed.as_bytes()
}

/// Returns `true` if `seed` carries Credits' V2 version mark (`[0x5e, 0xed]`).
#[must_use]
pub fn is_current_seed(seed: &[u8; 32]) -> bool {
    domain_hash(SEED_MARK_TAG, &[seed]).0[..2] == SEED_MARK
}

/// Deterministically searches up to `2^20` candidates derived from `entropy` under
/// [`SEED_CANDIDATE_TAG`] until one satisfies [`is_current_seed`].
///
/// Callers with an OS CSPRNG can loop on fresh 32-byte entropy in the vanishingly rare (~`e^-16`)
/// case this returns `None`.
#[must_use]
pub fn derive_marked_seed_from_entropy(entropy: &[u8; 32]) -> Option<ZeroizingSeed> {
    for counter in 0u64..(1 << 20) {
        let mut candidate = domain_hash(SEED_CANDIDATE_TAG, &[entropy, &counter.to_le_bytes()]).0;
        if is_current_seed(&candidate) {
            let seed = ZeroizingSeed::new(candidate);
            zeroize_bytes(&mut candidate);
            return Some(seed);
        }
        zeroize_bytes(&mut candidate);
    }
    None
}

/// Derives the 32-byte account signing secret seed (`XCR.WALLET.POCKET_KEY.V1`).
#[must_use]
pub fn account_secret_zeroizing(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    let mut derived = domain_hash(ACCOUNT_KEY_TAG, &[wallet_seed]).0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the 32-byte post-lattice `SLH-DSA-256s` (`0x07`) account secret seed via SHAKE256
/// (`XCR.WALLET.SLH_DSA_256S_KEY.V1`), wrapped in a [`ZeroizingSeed`] wiped on drop.
#[must_use]
pub fn slh_dsa_256s_account_secret(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    let mut derived = domain_hash_shake256_256(SLH_DSA_256S_ACCOUNT_KEY_TAG, &[wallet_seed]).0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the wallet's NIST Level-5 post-lattice **`SLH-DSA-256s` (`0x07`)** account keypair.
#[must_use]
pub fn slh_dsa_256s_account_keypair(wallet_seed: &[u8; 32]) -> Keypair {
    let seed = slh_dsa_256s_account_secret(wallet_seed);
    Keypair::from_seed(SignatureScheme::SlhDsa256s, *seed.as_bytes())
}

/// Derives the 32-byte `HybridMlDsa87` (`0x02`) account secret seed via SHAKE256
/// (`XCR.WALLET.HYBRID87_KEY.V1`), wrapped in a [`ZeroizingSeed`] wiped on drop.
#[must_use]
pub fn hybrid87_account_secret(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    let mut derived = domain_hash_shake256_256(HYBRID87_ACCOUNT_KEY_TAG, &[wallet_seed]).0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the wallet's NIST Level-5 **`HybridMlDsa87` (`0x02`)** account keypair.
#[must_use]
pub fn hybrid87_account_keypair(wallet_seed: &[u8; 32]) -> Keypair {
    let seed = hybrid87_account_secret(wallet_seed);
    Keypair::from_seed(SignatureScheme::HybridMlDsa87, *seed.as_bytes())
}

/// Derives the 32-byte `SLH-DSA-128s` (`0x03`) account secret seed via SHAKE256
/// (`XCR.WALLET.SLH_DSA_128S_KEY.V1`), wrapped in a [`ZeroizingSeed`] wiped on drop.
#[must_use]
pub fn slh_dsa_account_secret(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    let mut derived = domain_hash_shake256_256(SLH_DSA_ACCOUNT_KEY_TAG, &[wallet_seed]).0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the wallet's **`SLH-DSA-128s` (`0x03`)** account keypair.
#[must_use]
pub fn slh_dsa_account_keypair(wallet_seed: &[u8; 32]) -> Keypair {
    let seed = slh_dsa_account_secret(wallet_seed);
    Keypair::from_seed(SignatureScheme::SlhDsa, *seed.as_bytes())
}

/// Derives the wallet's stateless post-quantum account [`Keypair`] for `scheme`
/// (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`, or `SlhDsa256s` `0x07`).
///
/// Returns `None` for classical, stateful (`WotsPlusMerkle`), or multisig schemes.
#[must_use]
pub fn account_keypair_for_scheme(
    wallet_seed: &[u8; 32],
    scheme: SignatureScheme,
) -> Option<Keypair> {
    match scheme {
        SignatureScheme::HybridSchnorr25519MlDsa65 => {
            let seed = account_secret_zeroizing(wallet_seed);
            Some(Keypair::from_seed(
                SignatureScheme::HybridSchnorr25519MlDsa65,
                *seed.as_bytes(),
            ))
        }
        SignatureScheme::SlhDsa256s => Some(slh_dsa_256s_account_keypair(wallet_seed)),
        SignatureScheme::HybridMlDsa87 => Some(hybrid87_account_keypair(wallet_seed)),
        SignatureScheme::SlhDsa => Some(slh_dsa_account_keypair(wallet_seed)),
        SignatureScheme::AccountSchnorr25519
        | SignatureScheme::Ed25519
        | SignatureScheme::WotsPlusMerkle
        | SignatureScheme::HybridMultisig => None,
    }
}

/// Derives the 32-byte stealth receiving seed (`XCR.WALLET.STEALTH_KEY.V1`).
#[must_use]
pub fn stealth_seed(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    let mut derived = domain_hash(STEALTH_KEY_TAG, &[wallet_seed]).0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the wallet's stealth keypair (`address/private:` receiving key).
#[must_use]
pub fn stealth_keypair(wallet_seed: &[u8; 32]) -> StealthKeypair {
    let seed = stealth_seed(wallet_seed);
    StealthKeypair::from_seed(seed.as_bytes())
}

/// Derives the watch-only stealth view key from `wallet_seed`.
#[must_use]
pub fn stealth_view_key(wallet_seed: &[u8; 32]) -> StealthViewKey {
    let seed = stealth_seed(wallet_seed);
    StealthViewKey::from_seed(seed.as_bytes())
}

/// Derives the 32-byte Year-80 / Year-150 hardened V4 stealth seed (`XCR.WALLET.STEALTH_V4_KEY.V1`)
/// wiped on drop.
#[must_use]
pub fn stealth_v4_seed(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    let mut derived = domain_hash_shake256_256(STEALTH_V4_KEY_TAG, &[wallet_seed]).0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the wallet's Year-80 / Year-150 hardened [`StealthKeypairV4`] defaulting to
/// `ML-KEM-1024 + SHAKE256` with a long-term `SLH-DSA-256s` spend root.
#[must_use]
pub fn stealth_keypair_v4(wallet_seed: &[u8; 32]) -> StealthKeypairV4 {
    let seed = stealth_v4_seed(wallet_seed);
    StealthKeypairV4::from_seed(seed.as_bytes())
}

/// Derives the wallet's [`StealthKeypairV4`] advertising an explicit active [`KemSuiteId`]
/// (`0x01` ML-KEM-768 or `0x03` ML-KEM-1024).
#[must_use]
pub fn stealth_keypair_v4_with_kem(
    wallet_seed: &[u8; 32],
    kem_suite: KemSuiteId,
) -> Option<StealthKeypairV4> {
    let seed = stealth_v4_seed(wallet_seed);
    StealthKeypairV4::from_seed_with_kem_suite(seed.as_bytes(), kem_suite)
}

/// Derives the watch-only [`StealthViewKeyV4`] (zero spend secrets) matching
/// [`stealth_keypair_v4`].
#[must_use]
pub fn stealth_view_key_v4(wallet_seed: &[u8; 32]) -> StealthViewKeyV4 {
    stealth_keypair_v4(wallet_seed).view_key()
}

/// Derives the legacy Safety Vault PQ guardian seed (`XCR.WALLET.PQ_GUARDIAN.V1`).
#[must_use]
pub fn pq_guardian_seed(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    let mut derived = domain_hash(PQ_GUARDIAN_TAG, &[wallet_seed]).0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the secret seed of a fresh per-device WOTS+ guardian key (`XCR.GUARDIAN.FRESH_KEY.V1`).
#[must_use]
pub fn fresh_guardian_seed_zeroizing(
    wallet_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
    device_entropy: &[u8; 32],
) -> ZeroizingSeed {
    let mut derived = domain_hash(
        GUARDIAN_FRESH_KEY_TAG,
        &[
            wallet_seed,
            owner.as_bytes(),
            &generation.to_le_bytes(),
            device_entropy,
        ],
    )
    .0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the raw 32-byte fresh guardian seed (`XCR.GUARDIAN.FRESH_KEY.V1`).
#[must_use]
pub fn fresh_guardian_seed(
    wallet_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
    device_entropy: &[u8; 32],
) -> [u8; 32] {
    *fresh_guardian_seed_zeroizing(wallet_seed, owner, generation, device_entropy).as_bytes()
}

/// Builds the stateful WOTS+/Merkle keypair for a fresh per-device guardian key.
#[must_use]
pub fn fresh_guardian_keypair(
    wallet_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
    device_entropy: &[u8; 32],
) -> Keypair {
    let seed = fresh_guardian_seed_zeroizing(wallet_seed, owner, generation, device_entropy);
    Keypair::from_seed(SignatureScheme::WotsPlusMerkle, *seed.as_bytes())
}

/// Derives the secret seed of a stateless hybrid vault guardian key
/// (`XCR.GUARDIAN.STATELESS_HYBRID.V1`).
#[must_use]
pub fn stateless_guardian_seed_zeroizing(
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> ZeroizingSeed {
    let mut derived = domain_hash(
        GUARDIAN_STATELESS_HYBRID_TAG,
        &[guardian_seed, owner.as_bytes(), &generation.to_le_bytes()],
    )
    .0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the raw 32-byte stateless hybrid guardian seed (`XCR.GUARDIAN.STATELESS_HYBRID.V1`).
#[must_use]
pub fn stateless_guardian_seed(
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> [u8; 32] {
    *stateless_guardian_seed_zeroizing(guardian_seed, owner, generation).as_bytes()
}

/// Builds the stateless hybrid (`HybridSchnorr25519MlDsa65`) vault guardian keypair.
#[must_use]
pub fn stateless_guardian_keypair(
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> Keypair {
    let seed = stateless_guardian_seed_zeroizing(guardian_seed, owner, generation);
    Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, *seed.as_bytes())
}

/// Derives the secret seed of a stateless NIST Level-5 `SLH-DSA-256s` (`0x07`) vault guardian key
/// (`XCR.GUARDIAN.STATELESS_SLH_DSA_256S.V1`).
#[must_use]
pub fn stateless_guardian_slh_dsa_256s_seed_zeroizing(
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> ZeroizingSeed {
    let mut derived = domain_hash_shake256_256(
        GUARDIAN_STATELESS_SLH_DSA_256S_TAG,
        &[guardian_seed, owner.as_bytes(), &generation.to_le_bytes()],
    )
    .0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Builds the stateless NIST Level-5 `SLH-DSA-256s` (`0x07`) vault guardian keypair.
#[must_use]
pub fn stateless_guardian_slh_dsa_256s_keypair(
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> Keypair {
    let seed = stateless_guardian_slh_dsa_256s_seed_zeroizing(guardian_seed, owner, generation);
    Keypair::from_seed(SignatureScheme::SlhDsa256s, *seed.as_bytes())
}

/// Derives the secret seed of a stateless `HybridMlDsa87` (`0x02`) vault guardian key
/// (`XCR.GUARDIAN.STATELESS_HYBRID87.V1`).
#[must_use]
pub fn stateless_guardian_hybrid87_seed_zeroizing(
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> ZeroizingSeed {
    let mut derived = domain_hash_shake256_256(
        GUARDIAN_STATELESS_HYBRID87_TAG,
        &[guardian_seed, owner.as_bytes(), &generation.to_le_bytes()],
    )
    .0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Builds the stateless `HybridMlDsa87` (`0x02`) vault guardian keypair.
#[must_use]
pub fn stateless_guardian_hybrid87_keypair(
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> Keypair {
    let seed = stateless_guardian_hybrid87_seed_zeroizing(guardian_seed, owner, generation);
    Keypair::from_seed(SignatureScheme::HybridMlDsa87, *seed.as_bytes())
}

/// Derives the secret seed of a stateless `SLH-DSA-128s` (`0x03`) vault guardian key
/// (`XCR.GUARDIAN.STATELESS_SLH_DSA.V1`).
#[must_use]
pub fn stateless_guardian_slh_dsa_seed_zeroizing(
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> ZeroizingSeed {
    let mut derived = domain_hash_shake256_256(
        GUARDIAN_STATELESS_SLH_DSA_TAG,
        &[guardian_seed, owner.as_bytes(), &generation.to_le_bytes()],
    )
    .0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Builds the stateless `SLH-DSA-128s` (`0x03`) vault guardian keypair.
#[must_use]
pub fn stateless_guardian_slh_dsa_keypair(
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> Keypair {
    let seed = stateless_guardian_slh_dsa_seed_zeroizing(guardian_seed, owner, generation);
    Keypair::from_seed(SignatureScheme::SlhDsa, *seed.as_bytes())
}

/// Derives the secret seed of a stateless post-quantum vault guardian key for `scheme`
/// (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`, or `SlhDsa256s`).
#[must_use]
pub fn stateless_guardian_seed_for_scheme(
    scheme: SignatureScheme,
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> Option<ZeroizingSeed> {
    match scheme {
        SignatureScheme::HybridSchnorr25519MlDsa65 => Some(stateless_guardian_seed_zeroizing(
            guardian_seed,
            owner,
            generation,
        )),
        SignatureScheme::SlhDsa256s => Some(stateless_guardian_slh_dsa_256s_seed_zeroizing(
            guardian_seed,
            owner,
            generation,
        )),
        SignatureScheme::HybridMlDsa87 => Some(stateless_guardian_hybrid87_seed_zeroizing(
            guardian_seed,
            owner,
            generation,
        )),
        SignatureScheme::SlhDsa => Some(stateless_guardian_slh_dsa_seed_zeroizing(
            guardian_seed,
            owner,
            generation,
        )),
        SignatureScheme::AccountSchnorr25519
        | SignatureScheme::Ed25519
        | SignatureScheme::WotsPlusMerkle
        | SignatureScheme::HybridMultisig => None,
    }
}

/// Builds the stateless post-quantum vault guardian [`Keypair`] for `scheme`
/// (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`, or `SlhDsa256s`).
#[must_use]
pub fn stateless_guardian_keypair_for_scheme(
    scheme: SignatureScheme,
    guardian_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
) -> Option<Keypair> {
    let seed = stateless_guardian_seed_for_scheme(scheme, guardian_seed, owner, generation)?;
    Some(Keypair::from_seed(scheme, *seed.as_bytes()))
}

/// Pure parsed contents of a `guardian-key.txt` (`XCR_GUARDIAN_KEY_V1`) record.
///
/// Wipes `device_entropy` on drop, redacts `device_entropy` in [`fmt::Debug`], and intentionally
/// omits `Copy` and `Clone` so device entropy is not silently duplicated across memory.
#[derive(PartialEq, Eq)]
pub struct GuardianKeyRecord {
    pub generation: u32,
    pub device_entropy: [u8; 32],
    pub root: Hash32,
}

impl fmt::Debug for GuardianKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardianKeyRecord")
            .field("generation", &self.generation)
            .field("device_entropy", &"[REDACTED]")
            .field("root", &self.root)
            .finish()
    }
}

impl Drop for GuardianKeyRecord {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.device_entropy);
    }
}

/// Errors returned when parsing or formatting `XCR_GUARDIAN_KEY_V1` or `XCR_WOTS_NEXT_LEAF_V1` records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodyRecordError {
    /// The record was written by a newer version of Credits (contains its parsed version number).
    NewerVersion(u32),
    /// The record bytes were malformed or out of range.
    Malformed,
}

impl fmt::Display for CustodyRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NewerVersion(v) => write!(f, "record was written by newer format version {v}"),
            Self::Malformed => f.write_str("malformed custody record"),
        }
    }
}

impl core::error::Error for CustodyRecordError {}

/// Formats a `guardian-key.txt` record (`XCR_GUARDIAN_KEY_V1 <gen> <entropy_hex> <root_hex>\n`).
pub fn format_guardian_key_record(record: &GuardianKeyRecord) -> String {
    format!(
        "{GUARDIAN_KEY_MAGIC} {} {} {}\n",
        record.generation,
        hex_encode(&record.device_entropy),
        hex_encode(record.root.as_bytes()),
    )
}

/// Parses a `guardian-key.txt` (`XCR_GUARDIAN_KEY_V1`) byte record without filesystem I/O.
pub fn parse_guardian_key_record(raw: &[u8]) -> Result<GuardianKeyRecord, CustodyRecordError> {
    if let Some(v) = GUARDIAN_KEY.newer_version(raw) {
        return Err(CustodyRecordError::NewerVersion(v));
    }
    let text = core::str::from_utf8(raw).map_err(|_| CustodyRecordError::Malformed)?;
    let mut parts = text.split_whitespace();
    if parts.next() != Some(GUARDIAN_KEY_MAGIC) {
        return Err(CustodyRecordError::Malformed);
    }
    let generation = parts
        .next()
        .and_then(|g| g.parse::<u32>().ok())
        .ok_or(CustodyRecordError::Malformed)?;
    let device_entropy = parts
        .next()
        .and_then(hex_decode_32)
        .ok_or(CustodyRecordError::Malformed)?;
    let root = parts
        .next()
        .and_then(hex_decode_32)
        .map(Hash32::from_bytes)
        .ok_or(CustodyRecordError::Malformed)?;
    if parts.next().is_some() {
        return Err(CustodyRecordError::Malformed);
    }
    Ok(GuardianKeyRecord {
        generation,
        device_entropy,
        root,
    })
}

/// Formats a WOTS+ leaf-counter record (`XCR_WOTS_NEXT_LEAF_V1 <next_unused_leaf>\n`).
///
/// Refuses values exceeding [`WOTS_MAX_SIGNATURES`].
pub fn format_wots_leaf_counter(next_leaf: u32) -> Result<String, CustodyRecordError> {
    if next_leaf > WOTS_MAX_SIGNATURES {
        return Err(CustodyRecordError::Malformed);
    }
    Ok(format!("{WOTS_LEAF_FILE_MAGIC} {next_leaf}\n"))
}

/// Parses a WOTS+ leaf-counter byte record (`XCR_WOTS_NEXT_LEAF_V1 <next_unused_leaf>\n`)
/// without filesystem I/O.
///
/// Refuses records from newer format versions with [`CustodyRecordError::NewerVersion`] and
/// rejects values exceeding [`WOTS_MAX_SIGNATURES`] or trailing tokens.
pub fn parse_wots_leaf_counter(raw: &[u8]) -> Result<u32, CustodyRecordError> {
    if let Some(v) = WOTS_LEAF_COUNTER.newer_version(raw) {
        return Err(CustodyRecordError::NewerVersion(v));
    }
    let text = core::str::from_utf8(raw).map_err(|_| CustodyRecordError::Malformed)?;
    let mut parts = text.split_whitespace();
    if parts.next() != Some(WOTS_LEAF_FILE_MAGIC) {
        return Err(CustodyRecordError::Malformed);
    }
    let value: u32 = parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or(CustodyRecordError::Malformed)?;
    if parts.next().is_some() || value > WOTS_MAX_SIGNATURES {
        return Err(CustodyRecordError::Malformed);
    }
    Ok(value)
}

/// Durable storage sink for atomic write-before-sign WOTS+ leaf-counter persistence.
pub trait DurableWotsLeafSink {
    type Error;

    /// Atomically persists and fsyncs the encoded `XCR_WOTS_NEXT_LEAF_V1` counter bytes BEFORE
    /// the leaf index is released for signing.
    fn persist_next_leaf_bytes(&mut self, encoded_counter: &[u8]) -> Result<(), Self::Error>;

    /// Monotonic, key-bound persistence hook receiving `(key_root, expected_prev_leaf, next_leaf,
    /// encoded_counter)` so durable sinks can enforce compare-and-swap against rollback and
    /// cross-key confusion. Defaults to [`Self::persist_next_leaf_bytes`] for compatibility.
    fn persist_monotonic_leaf_bytes(
        &mut self,
        _key_root: Hash32,
        _expected_prev_leaf: u32,
        _next_leaf: u32,
        encoded_counter: &[u8],
    ) -> Result<(), Self::Error> {
        self.persist_next_leaf_bytes(encoded_counter)
    }
}

/// Sealed, non-`Copy` capability token proving a WOTS+ one-time leaf index has already been
/// durably advanced in persistent storage before signing.
#[must_use = "ReservedWotsLeaf represents a durably spent one-time WOTS+ leaf; consume it via into_index() or Keypair::sign_with_reserved_leaf()"]
#[derive(Debug, PartialEq, Eq)]
pub struct ReservedWotsLeaf {
    key_root: Hash32,
    index: u32,
}

impl ReservedWotsLeaf {
    /// Returns the durably reserved WOTS+ leaf index.
    #[must_use]
    #[inline]
    pub const fn index(&self) -> u32 {
        self.index
    }

    /// Consumes this linear capability token and returns the reserved WOTS+ leaf index.
    #[must_use]
    #[inline]
    pub const fn into_index(self) -> u32 {
        self.index
    }

    /// Returns the WOTS+ Merkle key root bound to this reserved leaf (`Hash32::ZERO` when created
    /// via legacy [`WotsLeafGuard::new`]).
    #[must_use]
    #[inline]
    pub const fn key_root(&self) -> Hash32 {
        self.key_root
    }
}

/// Errors returned by [`WotsLeafGuard::reserve_leaf`]. No leaf is ever released on error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WotsLeafError<E> {
    /// All one-time leaves (`0..max_leaves`) have been consumed; rotate to a new WOTS+ key.
    Exhausted,
    /// The durable sink failed to persist the incremented counter before releasing the leaf.
    PersistFailed(E),
}

impl<E: fmt::Display> fmt::Display for WotsLeafError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exhausted => f.write_str("WOTS+ one-time leaf tree is exhausted"),
            Self::PersistFailed(e) => {
                write!(f, "failed to durably persist WOTS+ leaf counter: {e}")
            }
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for WotsLeafError<E> {}

/// Pure, `#![no_std]` write-before-sign state machine that enforces monotonic WOTS+ one-time leaf
/// reservation by persisting `next_leaf + 1` through a [`DurableWotsLeafSink`] before releasing
/// `next_leaf` as a sealed [`ReservedWotsLeaf`].
///
/// Intentionally omits `Clone` and `Copy` (`H-01` / `ID-02`) so callers can never duplicate an
/// in-memory leaf cursor and accidentally reuse a WOTS+ one-time leaf.
#[derive(Debug, PartialEq, Eq)]
pub struct WotsLeafGuard {
    key_root: Hash32,
    next_leaf: u32,
    max_leaves: u32,
    last_reserved: Option<u32>,
}

impl WotsLeafGuard {
    /// Constructs a guard starting at `next_leaf` with an upper bound of `max_leaves`
    /// (clamped to [`WOTS_MAX_SIGNATURES`]). Prefer [`Self::new_for_key`] to bind the guard to a
    /// specific WOTS+ Merkle root.
    #[must_use]
    #[inline]
    pub const fn new(next_leaf: u32, max_leaves: u32) -> Self {
        Self::new_for_key_with_max(Hash32::ZERO, next_leaf, max_leaves)
    }

    /// Constructs a key-bound guard for `key_root` starting at `next_leaf` with capacity
    /// [`WOTS_MAX_SIGNATURES`].
    #[must_use]
    #[inline]
    pub const fn new_for_key(key_root: Hash32, next_leaf: u32) -> Self {
        Self::new_for_key_with_max(key_root, next_leaf, WOTS_MAX_SIGNATURES)
    }

    /// Constructs a key-bound guard for `key_root` starting at `next_leaf` with an upper bound of
    /// `max_leaves` (clamped to [`WOTS_MAX_SIGNATURES`]).
    #[must_use]
    #[inline]
    pub const fn new_for_key_with_max(key_root: Hash32, next_leaf: u32, max_leaves: u32) -> Self {
        let clamped_max = if max_leaves > WOTS_MAX_SIGNATURES {
            WOTS_MAX_SIGNATURES
        } else {
            max_leaves
        };
        Self {
            key_root,
            next_leaf,
            max_leaves: clamped_max,
            last_reserved: None,
        }
    }

    /// Restores a [`WotsLeafGuard`] from persisted `XCR_WOTS_NEXT_LEAF_V1` counter bytes.
    ///
    /// Returns `None` if `bytes` is malformed, written by a newer format version, or exceeds the
    /// configured tree capacity.
    #[must_use]
    pub fn from_persisted_bytes(bytes: &[u8], max_leaves: u32) -> Option<Self> {
        Self::from_persisted_bytes_for_key(Hash32::ZERO, bytes, max_leaves)
    }

    /// Restores a key-bound [`WotsLeafGuard`] from persisted `XCR_WOTS_NEXT_LEAF_V1` counter bytes.
    #[must_use]
    pub fn from_persisted_bytes_for_key(
        key_root: Hash32,
        bytes: &[u8],
        max_leaves: u32,
    ) -> Option<Self> {
        let clamped_max = max_leaves.min(WOTS_MAX_SIGNATURES);
        let next_leaf = parse_wots_leaf_counter(bytes).ok()?;
        if next_leaf > clamped_max {
            return None;
        }
        Some(Self {
            key_root,
            next_leaf,
            max_leaves: clamped_max,
            last_reserved: next_leaf.checked_sub(1),
        })
    }

    /// Returns the WOTS+ Merkle key root bound to this guard.
    #[must_use]
    #[inline]
    pub const fn key_root(&self) -> Hash32 {
        self.key_root
    }

    /// Returns the next unused leaf index that will be reserved on the next call to
    /// [`Self::reserve_leaf`].
    #[must_use]
    #[inline]
    pub const fn next_leaf(&self) -> u32 {
        self.next_leaf
    }

    /// Returns the maximum number of one-time leaves allowed for this tree.
    #[must_use]
    #[inline]
    pub const fn max_leaves(&self) -> u32 {
        self.max_leaves
    }

    /// Returns how many unused one-time leaves remain in this tree.
    #[must_use]
    #[inline]
    pub const fn remaining(&self) -> u32 {
        self.max_leaves.saturating_sub(self.next_leaf)
    }

    /// Returns `true` when no unused one-time leaves remain.
    #[must_use]
    #[inline]
    pub const fn is_exhausted(&self) -> bool {
        self.next_leaf >= self.max_leaves
    }

    /// Durably persists `XCR_WOTS_NEXT_LEAF_V1 (next_leaf + 1)` via `sink` **before** advancing
    /// the in-memory counter and releasing the current leaf index as a [`ReservedWotsLeaf`].
    ///
    /// Enforces strict monotonicity (`next_leaf == prev + 1` and strictly greater than any
    /// previously reserved leaf) before invoking `sink`.
    /// If the tree is exhausted, returns [`WotsLeafError::Exhausted`] without invoking `sink`.
    /// If `sink` fails, leaves `next_leaf` unchanged and returns [`WotsLeafError::PersistFailed`].
    pub fn reserve_leaf<S: DurableWotsLeafSink>(
        &mut self,
        sink: &mut S,
    ) -> Result<ReservedWotsLeaf, WotsLeafError<S::Error>> {
        if self.next_leaf >= self.max_leaves {
            return Err(WotsLeafError::Exhausted);
        }
        let index = self.next_leaf;
        if let Some(prev) = self.last_reserved
            && index <= prev
        {
            return Err(WotsLeafError::Exhausted);
        }
        let Some(next_after) = index.checked_add(1) else {
            return Err(WotsLeafError::Exhausted);
        };
        if next_after > self.max_leaves {
            return Err(WotsLeafError::Exhausted);
        }
        let Ok(encoded) = format_wots_leaf_counter(next_after) else {
            return Err(WotsLeafError::Exhausted);
        };
        sink.persist_monotonic_leaf_bytes(self.key_root, index, next_after, encoded.as_bytes())
            .map_err(WotsLeafError::PersistFailed)?;
        self.last_reserved = Some(index);
        self.next_leaf = next_after;
        Ok(ReservedWotsLeaf {
            key_root: self.key_root,
            index,
        })
    }
}

/// Derives the 32-byte shielded-pool spending key seed (`XCR.WALLET.POOL_KEYS.V1`).
#[must_use]
pub fn pool_spending_seed(wallet_seed: &[u8; 32]) -> ZeroizingSeed {
    let mut derived = domain_hash(POOL_KEYS_TAG, &[wallet_seed]).0;
    let seed = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    seed
}

/// Derives the 32-byte symmetric encryption key for the shielded-pool scan cache
/// (`XCR.WALLET.POOL_SCAN_CACHE.V1`) from the incoming viewing key bytes.
#[must_use]
pub fn pool_scan_cache_key(ivk_bytes: &[u8]) -> ZeroizingSeed {
    let mut derived = domain_hash(POOL_SCAN_CACHE_TAG, &[ivk_bytes]).0;
    let key = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    key
}

/// Parsed raw byte payload of an exported shielded-pool viewing key URI (`xcrivk1_` or `xcrfvk1_`).
///
/// Wipes its secret key bytes on drop and redacts its `Debug` output.
#[derive(PartialEq, Eq)]
pub enum PoolViewingKeyBytes {
    Incoming(Vec<u8>),
    Full(Vec<u8>),
}

impl PoolViewingKeyBytes {
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Incoming(b) | Self::Full(b) => b.as_slice(),
        }
    }

    #[inline]
    pub fn is_full(&self) -> bool {
        matches!(self, Self::Full(_))
    }
}

impl fmt::Debug for PoolViewingKeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incoming(_) => f.write_str("PoolViewingKeyBytes::Incoming([REDACTED])"),
            Self::Full(_) => f.write_str("PoolViewingKeyBytes::Full([REDACTED])"),
        }
    }
}

impl Drop for PoolViewingKeyBytes {
    fn drop(&mut self) {
        match self {
            Self::Incoming(b) | Self::Full(b) => zeroize_vec(b),
        }
    }
}

/// Formats raw incoming viewing key bytes as `xcrivk1_<hex>`.
pub fn format_pool_ivk_uri(ivk_bytes: &[u8]) -> String {
    format!("{POOL_IVK_PREFIX}{}", hex_encode(ivk_bytes))
}

/// Formats raw full viewing key bytes as `xcrfvk1_<hex>`.
pub fn format_pool_fvk_uri(fvk_bytes: &[u8]) -> String {
    format!("{POOL_FVK_PREFIX}{}", hex_encode(fvk_bytes))
}

/// Maximum URI length accepted by [`parse_pool_viewing_key_uri`] before hex decoding (`ID-12`).
/// Accommodates ML-KEM-768 (`4,936` chars) and ML-KEM-1024 full viewing-key URIs with headroom.
pub const MAX_POOL_VIEWING_KEY_URI_LEN: usize = 8_192;

/// Parses a shielded-pool viewing key URI (`xcrivk1_<hex>` or `xcrfvk1_<hex>`), rejecting
/// oversized inputs before allocation (`ID-12`).
pub fn parse_pool_viewing_key_uri(uri: &str) -> Option<PoolViewingKeyBytes> {
    let s = uri.trim();
    if s.len() > MAX_POOL_VIEWING_KEY_URI_LEN {
        return None;
    }
    if let Some(h) = s.strip_prefix(POOL_FVK_PREFIX) {
        let bytes = hex_decode(h)?;
        return (!bytes.is_empty()).then_some(PoolViewingKeyBytes::Full(bytes));
    }
    let h = s.strip_prefix(POOL_IVK_PREFIX)?;
    let bytes = hex_decode(h)?;
    (!bytes.is_empty()).then_some(PoolViewingKeyBytes::Incoming(bytes))
}

/// Derives the 32-byte symmetric encryption key for the V2 XChaCha20-Poly1305 shielded-pool scan
/// cache (`XCR.WALLET.POOL_SCAN_CACHE.V2`) from the incoming viewing key bytes.
#[must_use]
pub fn pool_scan_cache_key_v2(ivk_bytes: &[u8]) -> ZeroizingSeed {
    let mut derived = domain_hash(POOL_SCAN_CACHE_TAG_V2, &[ivk_bytes]).0;
    let key = ZeroizingSeed::new(derived);
    zeroize_bytes(&mut derived);
    key
}

/// Fallible, nonce-misuse-resistant V2 (`XCRPSC02`, 24-byte XChaCha20-Poly1305 nonce) pool scan
/// cache sealer rejecting empty `ivk_bytes` and all-zero 24-byte nonces.
///
/// Wire layout: `XCRPSC02 (8B) || nonce (24B) || ciphertext || poly1305_tag (16B)` with AAD =
/// `XCRPSC02`.
pub fn try_seal_pool_scan_cache_v2(
    ivk_bytes: &[u8],
    nonce: &[u8; 24],
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    if ivk_bytes.is_empty() || ct_eq_slice(nonce, &[0u8; 24]) {
        return None;
    }
    let mut body = plaintext.to_vec();
    let key = pool_scan_cache_key_v2(ivk_bytes);
    let tag = xchacha20_seal_in_place(key.as_bytes(), nonce, &POOL_SCAN_CACHE_MAGIC_V2, &mut body);
    let mut out = Vec::with_capacity(8 + 24 + body.len() + 16);
    out.extend_from_slice(&POOL_SCAN_CACHE_MAGIC_V2);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&body);
    out.extend_from_slice(&tag);
    zeroize_vec(&mut body);
    Some(out)
}

/// Seals a shielded-pool scan cache payload under V2 `XCRPSC02` XChaCha20-Poly1305 with a
/// caller-supplied 24-byte `nonce`. Returns empty `Vec` on empty `ivk_bytes` or all-zero nonce.
pub fn seal_pool_scan_cache_v2(ivk_bytes: &[u8], nonce: &[u8; 24], plaintext: &[u8]) -> Vec<u8> {
    try_seal_pool_scan_cache_v2(ivk_bytes, nonce, plaintext).unwrap_or_default()
}

/// Fallible, hardened variant of [`seal_pool_scan_cache`] that rejects empty `ivk_bytes` and
/// all-zero nonces (`ID-12`).
///
/// Wire layout: `XCRPSC01 (8B) || nonce (12B) || ciphertext || poly1305_tag (16B)` with AAD =
/// `XCRPSC01`.
pub fn try_seal_pool_scan_cache(
    ivk_bytes: &[u8],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    if ivk_bytes.is_empty() || ct_eq_slice(nonce, &[0u8; 12]) {
        return None;
    }
    let mut body = plaintext.to_vec();
    let key = pool_scan_cache_key(ivk_bytes);
    let tag = seal_in_place(key.as_bytes(), nonce, &POOL_SCAN_CACHE_MAGIC, &mut body);
    let mut out = Vec::with_capacity(8 + 12 + body.len() + 16);
    out.extend_from_slice(&POOL_SCAN_CACHE_MAGIC);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&body);
    out.extend_from_slice(&tag);
    zeroize_vec(&mut body);
    Some(out)
}

/// Seals a shielded-pool scan cache payload under `ivk_bytes` with caller-supplied 12-byte `nonce`.
///
/// Delegates to [`try_seal_pool_scan_cache`] and returns an empty `Vec` on empty `ivk_bytes` or
/// all-zero nonces (never emitting a zero-nonce AEAD ciphertext).
pub fn seal_pool_scan_cache(ivk_bytes: &[u8], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    try_seal_pool_scan_cache(ivk_bytes, nonce, plaintext).unwrap_or_default()
}

/// Opens a sealed shielded-pool scan cache (`XCRPSC02` XChaCha20-Poly1305 or backward-compatible
/// `XCRPSC01` ChaCha20-Poly1305) under `ivk_bytes`, rejecting empty keys and all-zero nonces.
pub fn open_pool_scan_cache(ivk_bytes: &[u8], raw: &[u8]) -> Option<Vec<u8>> {
    if ivk_bytes.is_empty() {
        return None;
    }
    if raw.len() >= 8 + 24 + 16 && raw[..8] == POOL_SCAN_CACHE_MAGIC_V2 {
        let nonce: [u8; 24] = raw[8..32].try_into().ok()?;
        if ct_eq_slice(&nonce, &[0u8; 24]) {
            return None;
        }
        let tag: [u8; 16] = raw[raw.len() - 16..].try_into().ok()?;
        let mut body = raw[32..raw.len() - 16].to_vec();
        let key = pool_scan_cache_key_v2(ivk_bytes);
        let ok = xchacha20_open_in_place(
            key.as_bytes(),
            &nonce,
            &POOL_SCAN_CACHE_MAGIC_V2,
            &mut body,
            &tag,
        );
        if !ok {
            zeroize_vec(&mut body);
            return None;
        }
        return Some(body);
    }
    if raw.len() < 8 + 12 + 16 || raw[..8] != POOL_SCAN_CACHE_MAGIC {
        return None;
    }
    let nonce: [u8; 12] = raw[8..20].try_into().ok()?;
    if ct_eq_slice(&nonce, &[0u8; 12]) {
        return None;
    }
    let tag: [u8; 16] = raw[raw.len() - 16..].try_into().ok()?;
    let mut body = raw[20..raw.len() - 16].to_vec();
    let key = pool_scan_cache_key(ivk_bytes);
    let ok = open_in_place(
        key.as_bytes(),
        &nonce,
        &POOL_SCAN_CACHE_MAGIC,
        &mut body,
        &tag,
    );
    if !ok {
        zeroize_vec(&mut body);
        return None;
    }
    Some(body)
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    hex_decode_array::<32>(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_seed_is_pinned_and_network_isolated() {
        let master = [9u8; 32];
        let mainnet = network_seed(&master, "xcr-mainnet-2027");
        let testnet = network_seed(&master, "xcr-testnet-beta-2027");
        let devnet = network_seed(&master, "xcr-local-devnet");

        assert_eq!(
            mainnet,
            domain_hash(
                "XCR.WALLET.NETWORK_SEED.V1",
                &[b"xcr-mainnet-2027", &master]
            )
            .0
        );
        assert_eq!(
            mainnet,
            *network_seed_zeroizing(&master, "xcr-mainnet-2027").as_bytes()
        );
        assert_ne!(mainnet, testnet);
        assert_ne!(mainnet, devnet);
        assert_ne!(testnet, devnet);
        assert_ne!(mainnet, master);
    }

    #[test]
    fn seed_version_mark_derivation_and_classification() {
        let seed_a = derive_marked_seed_from_entropy(&[0x11; 32]).unwrap();
        let seed_b = derive_marked_seed_from_entropy(&[0x22; 32]).unwrap();
        assert!(is_current_seed(seed_a.as_bytes()));
        assert!(is_current_seed(seed_b.as_bytes()));
        assert_ne!(seed_a.as_bytes(), seed_b.as_bytes());
        assert!(!is_current_seed(&[42u8; 32]));
    }

    #[test]
    fn stealth_and_guardian_key_derivations_match_pinned_domains() {
        let seed = [42u8; 32];
        assert_eq!(
            stealth_keypair(&seed).meta_address().to_uri(),
            StealthKeypair::from_seed(&domain_hash("XCR.WALLET.STEALTH_KEY.V1", &[&seed]).0)
                .meta_address()
                .to_uri()
        );
        assert_eq!(
            stealth_view_key(&seed).to_bytes(),
            StealthViewKey::from_seed(&domain_hash("XCR.WALLET.STEALTH_KEY.V1", &[&seed]).0)
                .to_bytes()
        );
        assert_eq!(
            pq_guardian_seed(&seed).as_bytes(),
            &domain_hash("XCR.WALLET.PQ_GUARDIAN.V1", &[&seed]).0
        );

        let owner = Address::from_bytes([0x61; 32]);
        let ent = [0x77; 32];
        assert_eq!(
            fresh_guardian_seed(&seed, &owner, 1, &ent),
            domain_hash(
                "XCR.GUARDIAN.FRESH_KEY.V1",
                &[&seed, owner.as_bytes(), &1u32.to_le_bytes(), &ent]
            )
            .0
        );
        assert_eq!(
            stateless_guardian_seed(&seed, &owner, 2),
            domain_hash(
                "XCR.GUARDIAN.STATELESS_HYBRID.V1",
                &[&seed, owner.as_bytes(), &2u32.to_le_bytes()]
            )
            .0
        );

        let kp = fresh_guardian_keypair(&seed, &owner, 1, &ent);
        let rec = GuardianKeyRecord {
            generation: 1,
            device_entropy: ent,
            root: kp.public_key().merkle_root,
        };
        let dbg = format!("{rec:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("51")); // 0x33 = 51 decimal must never leak into Debug
        let text = format_guardian_key_record(&rec);
        assert_eq!(parse_guardian_key_record(text.as_bytes()), Ok(rec));
        assert_eq!(
            parse_guardian_key_record(b"XCR_GUARDIAN_KEY_V2 1 a b\n"),
            Err(CustodyRecordError::NewerVersion(2))
        );

        // XChaCha20-Poly1305 V2 (`XCRPSC02`) pool scan cache round-trips and rejects zero nonce:
        let ivk = [0x99u8; 32];
        assert!(try_seal_pool_scan_cache_v2(&ivk, &[0u8; 24], b"scan-state").is_none());
        assert!(try_seal_pool_scan_cache_v2(&[], &[1u8; 24], b"scan-state").is_none());
        let sealed_v2 = try_seal_pool_scan_cache_v2(&ivk, &[0x24u8; 24], b"scan-state-v2").unwrap();
        assert_eq!(&sealed_v2[..8], &POOL_SCAN_CACHE_MAGIC_V2);
        assert_eq!(
            open_pool_scan_cache(&ivk, &sealed_v2).as_deref(),
            Some(&b"scan-state-v2"[..])
        );
        let mut tampered = sealed_v2.clone();
        tampered[35] ^= 1;
        assert!(open_pool_scan_cache(&ivk, &tampered).is_none());
    }

    #[test]
    fn wots_leaf_counter_codec_enforces_bounds_and_newer_versions() {
        let formatted = format_wots_leaf_counter(0).unwrap();
        assert_eq!(formatted, "XCR_WOTS_NEXT_LEAF_V1 0\n");
        assert_eq!(parse_wots_leaf_counter(formatted.as_bytes()), Ok(0));

        let max_fmt = format_wots_leaf_counter(WOTS_MAX_SIGNATURES).unwrap();
        assert_eq!(
            parse_wots_leaf_counter(max_fmt.as_bytes()),
            Ok(WOTS_MAX_SIGNATURES)
        );
        assert_eq!(
            format_wots_leaf_counter(WOTS_MAX_SIGNATURES + 1),
            Err(CustodyRecordError::Malformed)
        );

        for bad in [
            "",
            "garbage",
            "XCR_WOTS_NEXT_LEAF_V1",
            "XCR_WOTS_NEXT_LEAF_V1 -1",
            "XCR_WOTS_NEXT_LEAF_V1 99999",
            "XCR_WOTS_NEXT_LEAF_V1 5 extra",
        ] {
            assert_eq!(
                parse_wots_leaf_counter(bad.as_bytes()),
                Err(CustodyRecordError::Malformed),
                "bad={bad:?}"
            );
        }
        assert_eq!(
            parse_wots_leaf_counter(b"XCR_WOTS_NEXT_LEAF_V2 5 extra\n"),
            Err(CustodyRecordError::NewerVersion(2))
        );
    }

    struct RecordingSink {
        writes: Vec<Vec<u8>>,
        fail_next: bool,
    }

    impl RecordingSink {
        fn new() -> Self {
            Self {
                writes: Vec::new(),
                fail_next: false,
            }
        }

        fn last_bytes(&self) -> &[u8] {
            self.writes.last().expect("at least one persisted write")
        }
    }

    impl DurableWotsLeafSink for RecordingSink {
        type Error = &'static str;

        fn persist_next_leaf_bytes(&mut self, encoded_counter: &[u8]) -> Result<(), Self::Error> {
            if self.fail_next {
                self.fail_next = false;
                return Err("simulated fsync failure");
            }
            self.writes.push(encoded_counter.to_vec());
            Ok(())
        }
    }

    #[test]
    fn wots_leaf_guard_persists_next_leaf_before_releasing_and_never_repeats() {
        let mut sink = RecordingSink::new();
        let mut guard = WotsLeafGuard::new(0, 4);
        assert_eq!(guard.next_leaf(), 0);
        assert_eq!(guard.max_leaves(), 4);
        assert_eq!(guard.remaining(), 4);
        assert!(!guard.is_exhausted());

        let mut issued = Vec::new();
        for expected in 0..4u32 {
            let leaf = guard
                .reserve_leaf(&mut sink)
                .expect("leaf reservation succeeds");
            assert_eq!(leaf.index(), expected);
            assert_eq!(sink.writes.len(), (expected + 1) as usize);
            assert_eq!(
                parse_wots_leaf_counter(sink.last_bytes()),
                Ok(expected + 1),
                "persisted counter must already record next_leaf + 1 before signing"
            );
            assert_eq!(guard.next_leaf(), expected + 1);
            assert!(!issued.contains(&leaf.index()));
            issued.push(leaf.index());
        }

        assert_eq!(issued, [0, 1, 2, 3]);
        assert!(guard.is_exhausted());
        assert_eq!(guard.remaining(), 0);
    }

    #[test]
    fn wots_leaf_guard_failing_sink_does_not_release_or_advance_leaf() {
        let mut sink = RecordingSink::new();
        let mut guard = WotsLeafGuard::new(3, 8);

        sink.fail_next = true;
        let err = guard
            .reserve_leaf(&mut sink)
            .expect_err("failed persist must refuse to release a leaf");
        assert_eq!(err, WotsLeafError::PersistFailed("simulated fsync failure"));
        assert_eq!(guard.next_leaf(), 3);
        assert!(sink.writes.is_empty());

        // Subsequent reservation after transient I/O recovery safely persists 4 and releases 3.
        let leaf = guard
            .reserve_leaf(&mut sink)
            .expect("reservation succeeds once sink recovers");
        assert_eq!(leaf.index(), 3);
        assert_eq!(guard.next_leaf(), 4);
        assert_eq!(parse_wots_leaf_counter(sink.last_bytes()), Ok(4));
    }

    #[test]
    fn wots_leaf_guard_exhausted_tree_refuses_without_calling_sink() {
        let mut sink = RecordingSink::new();
        let mut guard = WotsLeafGuard::new(2, 2);
        assert!(guard.is_exhausted());

        assert_eq!(guard.reserve_leaf(&mut sink), Err(WotsLeafError::Exhausted));
        assert!(
            sink.writes.is_empty(),
            "exhausted guard must not invoke durable sink"
        );

        // Even if a sink is set to fail, exhaustion is checked first without invoking the sink.
        sink.fail_next = true;
        assert_eq!(guard.reserve_leaf(&mut sink), Err(WotsLeafError::Exhausted));
        assert!(sink.fail_next, "sink must not have been called");
    }

    #[test]
    fn wots_leaf_guard_round_trip_from_persisted_bytes_resumes_monotonically() {
        let mut sink = RecordingSink::new();
        let mut first = WotsLeafGuard::new(0, 5);

        let l0 = first.reserve_leaf(&mut sink).unwrap();
        let l1 = first.reserve_leaf(&mut sink).unwrap();
        assert_eq!((l0.index(), l1.index()), (0, 1));
        assert_eq!(sink.last_bytes(), b"XCR_WOTS_NEXT_LEAF_V1 2\n");

        // Simulate crash & restart from persisted counter bytes.
        let mut resumed =
            WotsLeafGuard::from_persisted_bytes(sink.last_bytes(), 5).expect("valid persisted");
        assert_eq!(resumed.next_leaf(), 2);
        assert_eq!(resumed.remaining(), 3);

        let l2 = resumed.reserve_leaf(&mut sink).unwrap();
        let l3 = resumed.reserve_leaf(&mut sink).unwrap();
        let l4 = resumed.reserve_leaf(&mut sink).unwrap();
        assert_eq!((l2.index(), l3.index(), l4.index()), (2, 3, 4));
        assert_eq!(sink.last_bytes(), b"XCR_WOTS_NEXT_LEAF_V1 5\n");
        assert_eq!(
            resumed.reserve_leaf(&mut sink),
            Err(WotsLeafError::Exhausted)
        );

        // Reloading the exhausted persisted state stays exhausted without invoking the sink.
        let mut reloaded_exhausted =
            WotsLeafGuard::from_persisted_bytes(sink.last_bytes(), 5).expect("exhausted is valid");
        assert!(reloaded_exhausted.is_exhausted());
        let writes_before = sink.writes.len();
        assert_eq!(
            reloaded_exhausted.reserve_leaf(&mut sink),
            Err(WotsLeafError::Exhausted)
        );
        assert_eq!(sink.writes.len(), writes_before);

        // Malformed, newer-version, or out-of-capacity bytes are rejected.
        assert!(WotsLeafGuard::from_persisted_bytes(b"corrupt", 5).is_none());
        assert!(WotsLeafGuard::from_persisted_bytes(b"XCR_WOTS_NEXT_LEAF_V2 2\n", 5).is_none());
        assert!(WotsLeafGuard::from_persisted_bytes(b"XCR_WOTS_NEXT_LEAF_V1 6\n", 5).is_none());
    }

    #[test]
    fn pool_keys_uri_and_scan_cache_codecs() {
        let seed = [0x33u8; 32];
        assert_eq!(
            pool_spending_seed(&seed).as_bytes(),
            &domain_hash("XCR.WALLET.POOL_KEYS.V1", &[&seed]).0
        );

        let ivk = [0xabu8; 64];
        let fvk = [0xcdu8; 96];
        let ivk_uri = format_pool_ivk_uri(&ivk);
        let fvk_uri = format_pool_fvk_uri(&fvk);
        assert!(ivk_uri.starts_with("xcrivk1_"));
        assert!(fvk_uri.starts_with("xcrfvk1_"));

        let parsed_ivk = parse_pool_viewing_key_uri(&format!("  {ivk_uri}\n")).unwrap();
        assert!(!parsed_ivk.is_full());
        assert_eq!(parsed_ivk.as_bytes(), &ivk);
        assert_eq!(
            format!("{parsed_ivk:?}"),
            "PoolViewingKeyBytes::Incoming([REDACTED])"
        );

        let parsed_fvk = parse_pool_viewing_key_uri(&fvk_uri).unwrap();
        assert!(parsed_fvk.is_full());
        assert_eq!(parsed_fvk.as_bytes(), &fvk);
        assert_eq!(
            format!("{parsed_fvk:?}"),
            "PoolViewingKeyBytes::Full([REDACTED])"
        );

        assert!(parse_pool_viewing_key_uri("xcrivk1_").is_none());
        assert!(parse_pool_viewing_key_uri("xcrivk1_abc").is_none());
        assert!(parse_pool_viewing_key_uri("xcrbad1_aabb").is_none());

        let nonce = [0x55u8; 12];
        let payload = b"shielded-pool-commitments-v1";
        let sealed = seal_pool_scan_cache(&ivk, &nonce, payload);
        assert_eq!(&sealed[..8], b"XCRPSC01");
        assert_eq!(
            open_pool_scan_cache(&ivk, &sealed).as_deref(),
            Some(&payload[..])
        );
        assert!(open_pool_scan_cache(&[0x00u8; 64], &sealed).is_none());
        let mut tampered = sealed.clone();
        tampered[22] ^= 1;
        assert!(open_pool_scan_cache(&ivk, &tampered).is_none());

        // ID-12: oversized URI rejected before decode; try_seal rejects empty ivk or zero nonce.
        let oversized = format!("xcrivk1_{}", "aa".repeat(MAX_POOL_VIEWING_KEY_URI_LEN));
        assert!(parse_pool_viewing_key_uri(&oversized).is_none());
        assert!(try_seal_pool_scan_cache(&[], &nonce, payload).is_none());
        assert!(try_seal_pool_scan_cache(&ivk, &[0u8; 12], payload).is_none());
        assert!(try_seal_pool_scan_cache(&ivk, &nonce, payload).is_some());
    }

    #[test]
    fn h01_wots_leaf_guard_binds_key_root_and_enforces_monotonic_cas_sink() {
        struct CasSink {
            expected_root: Hash32,
            persisted_next: u32,
        }
        impl DurableWotsLeafSink for CasSink {
            type Error = &'static str;
            fn persist_next_leaf_bytes(&mut self, _encoded: &[u8]) -> Result<(), Self::Error> {
                Err("must call persist_monotonic_leaf_bytes")
            }
            fn persist_monotonic_leaf_bytes(
                &mut self,
                key_root: Hash32,
                expected_prev_leaf: u32,
                next_leaf: u32,
                encoded_counter: &[u8],
            ) -> Result<(), Self::Error> {
                if key_root != self.expected_root {
                    return Err("wrong key root");
                }
                if expected_prev_leaf != self.persisted_next || next_leaf != expected_prev_leaf + 1
                {
                    return Err("rollback rejected");
                }
                assert_eq!(parse_wots_leaf_counter(encoded_counter), Ok(next_leaf));
                self.persisted_next = next_leaf;
                Ok(())
            }
        }

        let root_a = Hash32([0xaa; 32]);
        let root_b = Hash32([0xbb; 32]);
        let mut sink = CasSink {
            expected_root: root_a,
            persisted_next: 0,
        };
        let mut guard_a = WotsLeafGuard::new_for_key(root_a, 0);
        assert_eq!(guard_a.key_root(), root_a);
        let leaf0 = guard_a.reserve_leaf(&mut sink).expect("leaf 0");
        assert_eq!(leaf0.key_root(), root_a);
        assert_eq!(leaf0.into_index(), 0);

        let mut guard_b = WotsLeafGuard::new_for_key(root_b, 1);
        assert_eq!(
            guard_b.reserve_leaf(&mut sink),
            Err(WotsLeafError::PersistFailed("wrong key root"))
        );

        let mut stale = WotsLeafGuard::new_for_key(root_a, 0);
        assert_eq!(
            stale.reserve_leaf(&mut sink),
            Err(WotsLeafError::PersistFailed("rollback rejected"))
        );
    }

    #[test]
    fn seven_pq_custody_key_derivations_match_canonical_shake256_domains() {
        let seed = [0x88u8; 32];
        let owner = Address::from_bytes([0x61; 32]);
        let generation = 3u32;

        // 1-3: SLH-DSA-256s, Hybrid87, SLH-DSA-128s account derivations
        assert_eq!(
            slh_dsa_256s_account_secret(&seed).as_bytes(),
            &domain_hash_shake256_256(SLH_DSA_256S_ACCOUNT_KEY_TAG, &[&seed]).0
        );
        assert_eq!(
            hybrid87_account_secret(&seed).as_bytes(),
            &domain_hash_shake256_256(HYBRID87_ACCOUNT_KEY_TAG, &[&seed]).0
        );
        assert_eq!(
            slh_dsa_account_secret(&seed).as_bytes(),
            &domain_hash_shake256_256(SLH_DSA_ACCOUNT_KEY_TAG, &[&seed]).0
        );
        assert_eq!(
            account_keypair_for_scheme(&seed, SignatureScheme::SlhDsa256s)
                .unwrap()
                .public_key(),
            slh_dsa_256s_account_keypair(&seed).public_key()
        );
        assert_eq!(
            account_keypair_for_scheme(&seed, SignatureScheme::HybridMlDsa87)
                .unwrap()
                .public_key(),
            hybrid87_account_keypair(&seed).public_key()
        );
        assert_eq!(
            account_keypair_for_scheme(&seed, SignatureScheme::SlhDsa)
                .unwrap()
                .public_key(),
            slh_dsa_account_keypair(&seed).public_key()
        );
        assert!(account_keypair_for_scheme(&seed, SignatureScheme::Ed25519).is_none());

        // 4: Stealth V4 derivation
        assert_eq!(
            stealth_v4_seed(&seed).as_bytes(),
            &domain_hash_shake256_256(STEALTH_V4_KEY_TAG, &[&seed]).0
        );
        assert_eq!(
            stealth_keypair_v4(&seed).meta_address(),
            stealth_view_key_v4(&seed).meta_address()
        );
        assert_eq!(
            stealth_keypair_v4_with_kem(&seed, KemSuiteId::X25519MlKem768)
                .unwrap()
                .meta_address()
                .scan_kem_ek
                .suite,
            KemSuiteId::X25519MlKem768
        );
        assert!(
            stealth_keypair_v4_with_kem(&seed, KemSuiteId::ReservedCodeBasedHqc256McEliece)
                .is_none()
        );

        // 5-7: StatelessGuardian derivations (SLH-DSA-256s, Hybrid87, SLH-DSA-128s)
        assert_eq!(
            stateless_guardian_slh_dsa_256s_seed_zeroizing(&seed, &owner, generation).as_bytes(),
            &domain_hash_shake256_256(
                GUARDIAN_STATELESS_SLH_DSA_256S_TAG,
                &[&seed, owner.as_bytes(), &generation.to_le_bytes()]
            )
            .0
        );
        assert_eq!(
            stateless_guardian_hybrid87_seed_zeroizing(&seed, &owner, generation).as_bytes(),
            &domain_hash_shake256_256(
                GUARDIAN_STATELESS_HYBRID87_TAG,
                &[&seed, owner.as_bytes(), &generation.to_le_bytes()]
            )
            .0
        );
        assert_eq!(
            stateless_guardian_slh_dsa_seed_zeroizing(&seed, &owner, generation).as_bytes(),
            &domain_hash_shake256_256(
                GUARDIAN_STATELESS_SLH_DSA_TAG,
                &[&seed, owner.as_bytes(), &generation.to_le_bytes()]
            )
            .0
        );
        for scheme in [
            SignatureScheme::HybridSchnorr25519MlDsa65,
            SignatureScheme::HybridMlDsa87,
            SignatureScheme::SlhDsa,
            SignatureScheme::SlhDsa256s,
        ] {
            let kp =
                stateless_guardian_keypair_for_scheme(scheme, &seed, &owner, generation).unwrap();
            assert_eq!(kp.public_key().scheme, scheme);
        }
        assert!(
            stateless_guardian_keypair_for_scheme(
                SignatureScheme::Ed25519,
                &seed,
                &owner,
                generation
            )
            .is_none()
        );

        // Verify `seal_pool_scan_cache` never emits a zero-nonce ciphertext and
        // `open_pool_scan_cache` rejects a crafted zero-nonce ciphertext with a valid tag.
        let ivk = [0xaa; 64];
        assert!(try_seal_pool_scan_cache(&ivk, &[0u8; 12], b"payload").is_none());
        assert!(seal_pool_scan_cache(&ivk, &[0u8; 12], b"payload").is_empty());
        assert!(seal_pool_scan_cache(&[], &[0x11; 12], b"payload").is_empty());
        let mut forged_body = b"payload".to_vec();
        let forged_key = pool_scan_cache_key(&ivk);
        let forged_tag = seal_in_place(
            forged_key.as_bytes(),
            &[0u8; 12],
            &POOL_SCAN_CACHE_MAGIC,
            &mut forged_body,
        );
        let mut zero_sealed = Vec::new();
        zero_sealed.extend_from_slice(&POOL_SCAN_CACHE_MAGIC);
        zero_sealed.extend_from_slice(&[0u8; 12]);
        zero_sealed.extend_from_slice(&forged_body);
        zero_sealed.extend_from_slice(&forged_tag);
        assert!(open_pool_scan_cache(&ivk, &zero_sealed).is_none());

        // Verify `Keypair::sign_with_reserved_leaf` consumes `ReservedWotsLeaf` linearly,
        // enforces key-root binding, and verifies the resulting WOTS+ signature.
        let mut wots_kp = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, [0x71; 32]);
        let root = wots_kp.public_key().merkle_root;
        let mut guard = WotsLeafGuard::new_for_key(root, 0);
        let mut sink = RecordingSink {
            writes: Vec::new(),
            fail_next: false,
        };
        let leaf0 = guard.reserve_leaf(&mut sink).unwrap();
        let sig0 = wots_kp
            .sign_with_reserved_leaf(b"linear-wots-msg", leaf0)
            .expect("valid reserved leaf signs cleanly");
        assert!(wots_kp.public_key().verify(b"linear-wots-msg", &sig0));
        // Wrong key root is refused cleanly:
        let mut other_guard = WotsLeafGuard::new_for_key(Hash32::from_bytes([0xee; 32]), 1);
        let wrong_leaf = other_guard.reserve_leaf(&mut sink).unwrap();
        assert!(
            wots_kp
                .sign_with_reserved_leaf(b"wrong-root", wrong_leaf)
                .is_err()
        );
    }
}
