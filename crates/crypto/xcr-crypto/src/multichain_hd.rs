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

//! Pure, zero-I/O, zero-external-dependency `#![no_std]` multichain hierarchical key derivation
//! (BIP-32 secp256k1 & SLIP-0010 Ed25519), external-chain address/export codecs (Bitcoin,
//! Litecoin, Ethereum/Base/Arbitrum, Solana, XRP Ledger), and `XCRXHST1` / `XCRXSTA1`
//! ChaCha20-Poly1305 sealed record helpers.
//!
//! Post-launch change impact: `[CUSTODY-STORAGE-FROZEN]`
//! (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! Changing BIP-32/SLIP-0010 HMAC keys, derivation paths, XRPL family-seed extraction, address
//! encodings, or `XCRXHST1`/`XCRXSTA1` AEAD envelopes strands users' external-chain funds or
//! encrypted multichain history/state files.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::hint::black_box;

use crate::chacha20poly1305::{open_in_place, seal_in_place};
use crate::constant_time::ct_eq_slice;
use crate::domain_hash::domain_hash;
use crate::keccak::keccak_f1600;
use crate::operator_keys::ed25519_public_key_from_seed;
use crate::sha256::{hmac_sha512, sha256, sha512_half};
use crate::zeroize::{zeroize_bytes, zeroize_slice, zeroize_vec};

/// Marks a BIP-32 / SLIP-0010 path step as hardened (`2^31`).
pub const HARDENED: u32 = 0x8000_0000;

/// Returns the hardened path step `n'`.
#[inline]
pub const fn hardened(n: u32) -> u32 {
    n | HARDENED
}

/// The HMAC-SHA512 key of BIP-32 master key generation (secp256k1). Frozen.
pub const BIP32_HMAC_KEY: &[u8] = b"Bitcoin seed";
/// The HMAC-SHA512 key of SLIP-0010 master key generation (Ed25519). Frozen.
pub const SLIP10_ED25519_HMAC_KEY: &[u8] = b"ed25519 seed";

/// BIP-84 purpose: native SegWit accounts on Bitcoin and Litecoin (`84'`).
pub const BIP84_PURPOSE: u32 = hardened(84);
/// `m/44'/60'/0'/0/0`: the Ethereum key, also used on Base and Arbitrum.
pub const EVM_PATH: [u32; 5] = [hardened(44), hardened(60), hardened(0), 0, 0];
/// `m/44'/501'/0'/0'`: the Solana key (SLIP-0010 Ed25519).
pub const SOLANA_PATH: [u32; 4] = [hardened(44), hardened(501), hardened(0), hardened(0)];
/// `m/44'/144'/0'/0'/0'`: the SLIP-0010 Ed25519 key whose first 16 bytes are the XRPL family seed.
pub const XRPL_PATH: [u32; 5] = [
    hardened(44),
    hardened(144),
    hardened(0),
    hardened(0),
    hardened(0),
];
/// BIP-44 gap limit for UTXO address discovery.
pub const GAP_LIMIT: u32 = 20;

/// `xprv`: mainnet BIP-32 extended private key version bytes.
pub const VERSION_XPRV: [u8; 4] = [0x04, 0x88, 0xad, 0xe4];
/// `zprv`: mainnet BIP-84 (native SegWit) account extended private key version bytes.
pub const VERSION_ZPRV: [u8; 4] = [0x04, 0xb2, 0x43, 0x0c];
/// `vprv`: Bitcoin testnet/signet BIP-84 account extended private key version bytes.
pub const VERSION_VPRV: [u8; 4] = [0x04, 0x5f, 0x18, 0xbc];
/// `ttpv`: Litecoin testnet BIP-84 account extended private key version bytes.
pub const VERSION_TTPV: [u8; 4] = [0x04, 0x36, 0xef, 0x7d];

/// Bitcoin Base58 alphabet.
pub const BASE58_BITCOIN: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/// XRP Ledger (Ripple) Base58 alphabet.
pub const BASE58_RIPPLE: &[u8; 58] = b"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";
/// Maximum Base58 string length accepted by [`base58_decode`].
pub const MAX_BASE58_DECODE_CHARS: usize = 128;

/// Domain tag isolating `MultichainNetwork::Practice` external-chain root seeds from live
/// `MultichainNetwork::Mainnet` seeds (`ID-10`), ensuring practice-mode exports and testnet
/// signing NEVER expose mainnet EVM, Solana, XRPL, or UTXO private keys.
pub const MULTICHAIN_PRACTICE_SEED_DOMAIN: &str = "XCR.MULTICHAIN.PRACTICE_SEED.V1";

/// Sealed record magic for encrypted multichain transaction history (`XCRXHST1`).
pub const MULTICHAIN_HISTORY_MAGIC: [u8; 8] = *b"XCRXHST1";
/// Domain tag for the multichain history AEAD key.
pub const MULTICHAIN_HISTORY_KEY_DOMAIN: &str = "XCR.MULTICHAIN.HISTORY_KEY.V1";
/// Domain tag for the deterministic multichain history AEAD nonce.
pub const MULTICHAIN_HISTORY_NONCE_DOMAIN: &str = "XCR.MULTICHAIN.HISTORY_NONCE.V1";

/// Sealed record magic for encrypted multichain wallet state (`XCRXSTA1`).
pub const MULTICHAIN_STATE_MAGIC: [u8; 8] = *b"XCRXSTA1";
/// Domain tag for the multichain state AEAD key.
pub const MULTICHAIN_STATE_KEY_DOMAIN: &str = "XCR.MULTICHAIN.STATE_KEY.V1";
/// Domain tag for the deterministic multichain state AEAD nonce.
pub const MULTICHAIN_STATE_NONCE_DOMAIN: &str = "XCR.MULTICHAIN.STATE_NONCE.V1";

/// Descriptor for one kind of deterministic ChaCha20-Poly1305 sealed multichain record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealedRecordKind {
    /// First 8 bytes of the record, also bound as Poly1305 AAD.
    pub magic: [u8; 8],
    pub key_domain: &'static str,
    pub nonce_domain: &'static str,
}

/// Sealed record descriptor for `XCRXHST1` multichain history files.
pub const MULTICHAIN_HISTORY_RECORD: SealedRecordKind = SealedRecordKind {
    magic: MULTICHAIN_HISTORY_MAGIC,
    key_domain: MULTICHAIN_HISTORY_KEY_DOMAIN,
    nonce_domain: MULTICHAIN_HISTORY_NONCE_DOMAIN,
};

/// Sealed record descriptor for `XCRXSTA1` multichain state files.
pub const MULTICHAIN_STATE_RECORD: SealedRecordKind = SealedRecordKind {
    magic: MULTICHAIN_STATE_MAGIC,
    key_domain: MULTICHAIN_STATE_KEY_DOMAIN,
    nonce_domain: MULTICHAIN_STATE_NONCE_DOMAIN,
};

/// Errors returned by BIP-32 / SLIP-0010 multichain HD derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MultichainHdError {
    /// Derived scalar is zero or `>= n` (secp256k1 order).
    InvalidKey,
    /// SLIP-0010 Ed25519 supports hardened child steps only.
    NotHardened,
    /// Derivation depth exceeded `u8::MAX` (255).
    TooDeep,
}

impl fmt::Display for MultichainHdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey => f.write_str("derived key is not a valid secp256k1 scalar"),
            Self::NotHardened => f.write_str("SLIP-0010 Ed25519 requires hardened path steps"),
            Self::TooDeep => f.write_str("HD derivation depth exceeded 255"),
        }
    }
}

impl core::error::Error for MultichainHdError {}

/// Network class for external chains.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum MultichainNetwork {
    Mainnet = 0,
    Practice = 1,
}

/// Supported external chains derived from a Credits master seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum MultichainId {
    Bitcoin = 0,
    Litecoin = 1,
    Ethereum = 2,
    Base = 3,
    Arbitrum = 4,
    Solana = 5,
    Xrpl = 6,
}

impl MultichainId {
    pub const ALL: [Self; 7] = [
        Self::Bitcoin,
        Self::Litecoin,
        Self::Ethereum,
        Self::Base,
        Self::Arbitrum,
        Self::Solana,
        Self::Xrpl,
    ];
}

/// Receive or change branch of a BIP-84 UTXO account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum UtxoBranch {
    Receive = 0,
    Change = 1,
}

const _: () = {
    assert!(core::mem::size_of::<MultichainNetwork>() == 1);
    assert!(core::mem::size_of::<MultichainId>() == 1);
    assert!(core::mem::size_of::<UtxoBranch>() == 1);
};

/// Per-chain address & export parameters for Bitcoin and Litecoin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UtxoChainParams {
    pub chain: MultichainId,
    pub network: MultichainNetwork,
    pub bech32_hrp: &'static str,
    pub p2pkh_prefix: u8,
    pub p2sh_prefix: u8,
    pub wif_prefix: u8,
    pub coin_type: u32,
    pub account_key_version: [u8; 4],
}

impl UtxoChainParams {
    pub const fn for_chain(chain: MultichainId, network: MultichainNetwork) -> Option<Self> {
        Some(match (chain, network) {
            (MultichainId::Bitcoin, MultichainNetwork::Mainnet) => Self {
                chain,
                network,
                bech32_hrp: "bc",
                p2pkh_prefix: 0x00,
                p2sh_prefix: 0x05,
                wif_prefix: 0x80,
                coin_type: 0,
                account_key_version: VERSION_ZPRV,
            },
            (MultichainId::Bitcoin, MultichainNetwork::Practice) => Self {
                chain,
                network,
                bech32_hrp: "tb",
                p2pkh_prefix: 0x6f,
                p2sh_prefix: 0xc4,
                wif_prefix: 0xef,
                coin_type: 1,
                account_key_version: VERSION_VPRV,
            },
            (MultichainId::Litecoin, MultichainNetwork::Mainnet) => Self {
                chain,
                network,
                bech32_hrp: "ltc",
                p2pkh_prefix: 0x30,
                p2sh_prefix: 0x32,
                wif_prefix: 0xb0,
                coin_type: 2,
                account_key_version: VERSION_ZPRV,
            },
            (MultichainId::Litecoin, MultichainNetwork::Practice) => Self {
                chain,
                network,
                bech32_hrp: "tltc",
                p2pkh_prefix: 0x6f,
                p2sh_prefix: 0x3a,
                wif_prefix: 0xef,
                coin_type: 1,
                account_key_version: VERSION_TTPV,
            },
            _ => return None,
        })
    }
}

/// Returns the BIP-84 account path `m/84'/coin'/0'` for Bitcoin or Litecoin, or `None` otherwise.
pub const fn utxo_account_path(
    chain: MultichainId,
    network: MultichainNetwork,
) -> Option<[u32; 3]> {
    match UtxoChainParams::for_chain(chain, network) {
        Some(params) => Some([BIP84_PURPOSE, hardened(params.coin_type), hardened(0)]),
        None => None,
    }
}

// ============================================================================================== //
// Pure #![no_std] Hash Primitives: SHA-256d, RIPEMD-160, HASH160, Ethereum Keccak-256            //
// ============================================================================================== //

/// Bitcoin double SHA-256 (`SHA256(SHA256(data))`).
#[inline]
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

/// Pure safe Rust RIPEMD-160 digest.
pub fn ripemd160(data: &[u8]) -> [u8; 20] {
    const RL: [usize; 80] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9,
        5, 2, 14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8,
        12, 4, 13, 3, 7, 15, 14, 5, 6, 2, 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
    ];
    const RR: [usize; 80] = [
        5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8,
        12, 4, 9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11,
        15, 0, 5, 12, 2, 13, 9, 7, 10, 14, 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
    ];
    const SL: [u32; 80] = [
        11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12,
        15, 9, 11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14,
        15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11,
        8, 5, 6,
    ];
    const SR: [u32; 80] = [
        8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7,
        12, 7, 6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11,
        14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13,
        11, 11,
    ];

    fn compress(h: &mut [u32; 5], block: &[u8; 64]) {
        let mut x = [0u32; 16];
        for (dst, chunk) in x.iter_mut().zip(block.as_chunks::<4>().0.iter()) {
            *dst = u32::from_le_bytes(*chunk);
        }
        let [mut al, mut bl, mut cl, mut dl, mut el] = *h;
        let [mut ar, mut br, mut cr, mut dr, mut er] = *h;

        for j in 0..80 {
            let (fl, kl) = match j {
                0..=15 => (bl ^ cl ^ dl, 0x0000_0000u32),
                16..=31 => ((bl & cl) | (!bl & dl), 0x5a82_7999),
                32..=47 => ((bl | !cl) ^ dl, 0x6ed9_eba1),
                48..=63 => ((bl & dl) | (cl & !dl), 0x8f1b_bcdc),
                _ => (bl ^ (cl | !dl), 0xa953_fd4e),
            };
            let t = al
                .wrapping_add(fl)
                .wrapping_add(x[RL[j]])
                .wrapping_add(kl)
                .rotate_left(SL[j])
                .wrapping_add(el);
            al = el;
            el = dl;
            dl = cl.rotate_left(10);
            cl = bl;
            bl = t;

            let (fr, kr) = match j {
                0..=15 => (br ^ (cr | !dr), 0x50a2_8be6u32),
                16..=31 => ((br & dr) | (cr & !dr), 0x5c4d_d124),
                32..=47 => ((br | !cr) ^ dr, 0x6d70_3ef3),
                48..=63 => ((br & cr) | (!br & dr), 0x7a6d_76e9),
                _ => (br ^ cr ^ dr, 0x0000_0000),
            };
            let t = ar
                .wrapping_add(fr)
                .wrapping_add(x[RR[j]])
                .wrapping_add(kr)
                .rotate_left(SR[j])
                .wrapping_add(er);
            ar = er;
            er = dr;
            dr = cr.rotate_left(10);
            cr = br;
            br = t;
        }

        let t = h[1].wrapping_add(cl).wrapping_add(dr);
        h[1] = h[2].wrapping_add(dl).wrapping_add(er);
        h[2] = h[3].wrapping_add(el).wrapping_add(ar);
        h[3] = h[4].wrapping_add(al).wrapping_add(br);
        h[4] = h[0].wrapping_add(bl).wrapping_add(cr);
        h[0] = t;
    }

    let mut state: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() >= 56 {
        compress(&mut state, &tail);
        tail = [0u8; 64];
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[56..64].copy_from_slice(&bit_len.to_le_bytes());
    compress(&mut state, &tail);

    let mut out = [0u8; 20];
    for (dst, &w) in out.as_chunks_mut::<4>().0.iter_mut().zip(state.iter()) {
        *dst = w.to_le_bytes();
    }
    out
}

/// `RIPEMD160(SHA256(data))`: Bitcoin/Litecoin key hashes and XRP Ledger account IDs.
#[inline]
pub fn hash160(data: &[u8]) -> [u8; 20] {
    ripemd160(&sha256(data))
}

/// Ethereum pre-NIST Keccak-256 (`0x01` domain separator, NOT FIPS 202 SHA3-256 `0x06`).
pub fn keccak256(mut data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    while data.len() >= RATE {
        let (block, rest) = data.split_at(RATE);
        for (lane, chunk) in state.iter_mut().zip(block.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*chunk);
        }
        keccak_f1600(&mut state);
        data = rest;
    }
    let mut buf = [0u8; RATE];
    buf[..data.len()].copy_from_slice(data);
    buf[data.len()] ^= 0x01;
    buf[RATE - 1] ^= 0x80;
    for (lane, chunk) in state.iter_mut().zip(buf.as_chunks::<8>().0) {
        *lane ^= u64::from_le_bytes(*chunk);
    }
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for (dst, &lane) in out.as_chunks_mut::<8>().0.iter_mut().zip(state.iter()) {
        *dst = lane.to_le_bytes();
    }
    zeroize_slice(&mut state);
    zeroize_bytes(&mut buf);
    out
}

// ============================================================================================== //
// Pure #![no_std] Constant-Time secp256k1 Field, Scalar & Complete Projective Curve Arithmetic   //
// ============================================================================================== //

mod secp256k1 {
    use super::*;

    type Fe = [u64; 4];

    /// secp256k1 field prime `p = 2^256 - 2^32 - 977` (little-endian limbs).
    const P: Fe = [
        0xFFFF_FFFE_FFFF_FC2F,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_FFFF_FFFF,
    ];
    /// `2^256 - p = 2^32 + 977`.
    const C: u128 = 0x0000_0001_0000_03D1;
    /// `p - 2` (for Fermat inversion `a^(p - 2) mod p`).
    const P_MINUS_2: Fe = [
        0xFFFF_FFFE_FFFF_FC2D,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_FFFF_FFFF,
    ];
    /// secp256k1 group order `n` (little-endian limbs).
    const N: Fe = [
        0xBFD2_5E8C_D036_4141,
        0xBAAE_DCE6_AF48_A03B,
        0xFFFF_FFFF_FFFF_FFFE,
        0xFFFF_FFFF_FFFF_FFFF,
    ];
    /// Generator `G.x` (little-endian limbs).
    const GX: Fe = [
        0x59F2_815B_16F8_1798,
        0x029B_FCDB_2DCE_28D9,
        0x55A0_6295_CE87_0B07,
        0x79BE_667E_F9DC_BBAC,
    ];
    /// Generator `G.y` (little-endian limbs).
    const GY: Fe = [
        0x9C47_D08F_FB10_D4B8,
        0xFD17_B448_A685_5419,
        0x5DA4_FBFC_0E11_08A8,
        0x483A_DA77_26A3_C465,
    ];
    const FE_ZERO: Fe = [0, 0, 0, 0];
    const FE_ONE: Fe = [1, 0, 0, 0];
    /// `3 * b = 21` for `y^2 = x^3 + 7`.
    const FE_B3: Fe = [21, 0, 0, 0];

    #[inline(always)]
    fn ct_mask(cond: u64) -> u64 {
        0u64.wrapping_sub(black_box(cond & 1))
    }

    #[inline(always)]
    fn ct_select(a: Fe, b: Fe, choose_b: u64) -> Fe {
        let m = ct_mask(choose_b);
        [
            a[0] ^ (m & (a[0] ^ b[0])),
            a[1] ^ (m & (a[1] ^ b[1])),
            a[2] ^ (m & (a[2] ^ b[2])),
            a[3] ^ (m & (a[3] ^ b[3])),
        ]
    }

    #[inline(always)]
    fn add_limbs(a: Fe, b: Fe) -> (Fe, u64) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let s = (a[i] as u128) + (b[i] as u128) + carry;
            out[i] = s as u64;
            carry = s >> 64;
        }
        (out, carry as u64)
    }

    #[inline(always)]
    fn sub_limbs(a: Fe, b: Fe) -> (Fe, u64) {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let lhs = a[i] as u128;
            let rhs = (b[i] as u128) + borrow;
            out[i] = lhs.wrapping_sub(rhs) as u64;
            borrow = u128::from(lhs < rhs);
        }
        (out, borrow as u64)
    }

    #[inline(always)]
    fn fe_add(a: Fe, b: Fe) -> Fe {
        let (sum, carry) = add_limbs(a, b);
        let (sub, borrow) = sub_limbs(sum, P);
        ct_select(sum, sub, carry | (1 - borrow))
    }

    #[inline(always)]
    fn fe_sub(a: Fe, b: Fe) -> Fe {
        let (diff, borrow) = sub_limbs(a, b);
        let m = ct_mask(borrow);
        let p_masked = [P[0] & m, P[1] & m, P[2] & m, P[3] & m];
        add_limbs(diff, p_masked).0
    }

    fn fe_mul(a: Fe, b: Fe) -> Fe {
        let mut t = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let prod = (a[i] as u128) * (b[j] as u128) + (t[i + j] as u128) + carry;
                t[i + j] = prod as u64;
                carry = prod >> 64;
            }
            t[i + 4] = carry as u64;
        }
        // Fold upper 256 bits using 2^256 ≡ C (mod p).
        let mut carry = 0u128;
        let mut r = [0u64; 4];
        for i in 0..4 {
            let acc = (t[i] as u128) + (t[i + 4] as u128) * C + carry;
            r[i] = acc as u64;
            carry = acc >> 64;
        }
        // Fold remaining carry (< 2^34) * C (< 2^67).
        let mut c2 = carry * C;
        for limb in &mut r {
            let acc = (*limb as u128) + (c2 & 0xFFFF_FFFF_FFFF_FFFF);
            *limb = acc as u64;
            c2 = (c2 >> 64) + (acc >> 64);
        }
        let (sub, borrow) = sub_limbs(r, P);
        ct_select(r, sub, (c2 as u64) | (1 - borrow))
    }

    #[inline(always)]
    fn fe_sq(a: Fe) -> Fe {
        fe_mul(a, a)
    }

    fn fe_inv(a: Fe) -> Fe {
        let mut res = FE_ONE;
        let mut base = a;
        for &word in &P_MINUS_2 {
            for bit in 0..64 {
                let prod = fe_mul(res, base);
                res = ct_select(res, prod, (word >> bit) & 1);
                base = fe_sq(base);
            }
        }
        res
    }

    fn fe_to_be_bytes(a: Fe) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&a[3].to_be_bytes());
        out[8..16].copy_from_slice(&a[2].to_be_bytes());
        out[16..24].copy_from_slice(&a[1].to_be_bytes());
        out[24..32].copy_from_slice(&a[0].to_be_bytes());
        out
    }

    fn limbs_from_be_bytes(bytes: &[u8; 32]) -> Fe {
        let (w, _) = bytes.as_chunks::<8>();
        [
            u64::from_be_bytes(w[3]),
            u64::from_be_bytes(w[2]),
            u64::from_be_bytes(w[1]),
            u64::from_be_bytes(w[0]),
        ]
    }

    fn is_zero(a: Fe) -> bool {
        (a[0] | a[1] | a[2] | a[3]) == 0
    }

    /// Returns `true` iff `bytes` represents a canonical scalar `1 <= k < n`.
    pub(super) fn is_valid_scalar(bytes: &[u8; 32]) -> bool {
        let k = limbs_from_be_bytes(bytes);
        let (_, borrow) = sub_limbs(k, N);
        borrow == 1 && !is_zero(k)
    }

    /// Computes `(il + parent) mod n` for BIP-32 child key derivation.
    ///
    /// Returns `None` if `il >= n`, `parent` is not a valid scalar, or the sum is `0 mod n`.
    pub(super) fn scalar_add_checked(il: &[u8; 32], parent: &[u8; 32]) -> Option<[u8; 32]> {
        let a = limbs_from_be_bytes(il);
        let b = limbs_from_be_bytes(parent);
        // BIP-32 requires il < n (note: il == 0 is allowed by BIP-32 as long as (il+parent) != 0,
        // though Scalar::from_repr accepts 0..n and rejects >= n).
        let (_, borrow_a) = sub_limbs(a, N);
        let (_, borrow_b) = sub_limbs(b, N);
        if borrow_a == 0 || borrow_b == 0 || is_zero(b) {
            return None;
        }
        let (sum, carry) = add_limbs(a, b);
        let (sub, borrow_s) = sub_limbs(sum, N);
        let reduced = ct_select(sum, sub, carry | (1 - borrow_s));
        if is_zero(reduced) {
            return None;
        }
        Some(fe_to_be_bytes(reduced))
    }

    /// Projective point `(X : Y : Z)` representing `(X/Z, Y/Z)`, with infinity `(0 : 1 : 0)`.
    #[derive(Clone, Copy)]
    struct ProjPoint {
        x: Fe,
        y: Fe,
        z: Fe,
    }

    impl ProjPoint {
        const IDENTITY: Self = Self {
            x: FE_ZERO,
            y: FE_ONE,
            z: FE_ZERO,
        };
        const GENERATOR: Self = Self {
            x: GX,
            y: GY,
            z: FE_ONE,
        };

        #[inline(always)]
        fn ct_select(a: Self, b: Self, choose_b: u64) -> Self {
            Self {
                x: ct_select(a.x, b.x, choose_b),
                y: ct_select(a.y, b.y, choose_b),
                z: ct_select(a.z, b.z, choose_b),
            }
        }

        /// Complete projective point addition for `y^2 = x^3 + 7` (Renes-Costello-Batina Alg. 7).
        fn add(p: Self, q: Self) -> Self {
            let mut t0 = fe_mul(p.x, q.x);
            let mut t1 = fe_mul(p.y, q.y);
            let mut t2 = fe_mul(p.z, q.z);
            let mut t3 = fe_add(p.x, p.y);
            let mut t4 = fe_add(q.x, q.y);
            t3 = fe_mul(t3, t4);
            t4 = fe_add(t0, t1);
            t3 = fe_sub(t3, t4);
            t4 = fe_add(p.y, p.z);
            let mut x3 = fe_add(q.y, q.z);
            t4 = fe_mul(t4, x3);
            x3 = fe_add(t1, t2);
            t4 = fe_sub(t4, x3);
            x3 = fe_add(p.x, p.z);
            let mut y3 = fe_add(q.x, q.z);
            x3 = fe_mul(x3, y3);
            y3 = fe_add(t0, t2);
            y3 = fe_sub(x3, y3);
            x3 = fe_add(t0, t0);
            t0 = fe_add(x3, t0);
            t2 = fe_mul(FE_B3, t2);
            let mut z3 = fe_add(t1, t2);
            t1 = fe_sub(t1, t2);
            y3 = fe_mul(FE_B3, y3);
            x3 = fe_mul(t4, y3);
            t2 = fe_mul(t3, t1);
            x3 = fe_sub(t2, x3);
            y3 = fe_mul(y3, t0);
            t1 = fe_mul(t1, z3);
            y3 = fe_add(t1, y3);
            t0 = fe_mul(t0, t3);
            z3 = fe_mul(z3, t4);
            z3 = fe_add(z3, t0);
            Self {
                x: x3,
                y: y3,
                z: z3,
            }
        }

        /// Complete projective point doubling for `y^2 = x^3 + 7` (Renes-Costello-Batina Alg. 9).
        fn double(p: Self) -> Self {
            let mut t0 = fe_sq(p.y);
            let mut z3 = fe_add(t0, t0);
            z3 = fe_add(z3, z3);
            z3 = fe_add(z3, z3);
            let mut t1 = fe_mul(p.y, p.z);
            let mut t2 = fe_sq(p.z);
            t2 = fe_mul(FE_B3, t2);
            let mut x3 = fe_mul(t2, z3);
            let mut y3 = fe_add(t0, t2);
            z3 = fe_mul(t1, z3);
            t1 = fe_add(t2, t2);
            t2 = fe_add(t1, t2);
            t0 = fe_sub(t0, t2);
            y3 = fe_mul(t0, y3);
            y3 = fe_add(x3, y3);
            t1 = fe_mul(p.x, p.y);
            x3 = fe_mul(t0, t1);
            x3 = fe_add(x3, x3);
            Self {
                x: x3,
                y: y3,
                z: z3,
            }
        }

        /// Constant-time scalar multiplication `k * G`.
        fn mul_basepoint(scalar_be: &[u8; 32]) -> (Fe, Fe) {
            let mut acc = Self::IDENTITY;
            for &byte in scalar_be {
                for bit in (0..8).rev() {
                    acc = Self::double(acc);
                    let added = Self::add(acc, Self::GENERATOR);
                    acc = Self::ct_select(acc, added, u64::from((byte >> bit) & 1));
                }
            }
            let z_inv = fe_inv(acc.z);
            let x = fe_mul(acc.x, z_inv);
            let y = fe_mul(acc.y, z_inv);
            (x, y)
        }
    }

    pub(super) fn public_key_compressed(secret_be: &[u8; 32]) -> [u8; 33] {
        let (x, y) = ProjPoint::mul_basepoint(secret_be);
        let mut out = [0u8; 33];
        out[0] = if (y[0] & 1) == 0 { 0x02 } else { 0x03 };
        out[1..].copy_from_slice(&fe_to_be_bytes(x));
        out
    }

    pub(super) fn public_key_uncompressed(secret_be: &[u8; 32]) -> [u8; 65] {
        let (x, y) = ProjPoint::mul_basepoint(secret_be);
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&fe_to_be_bytes(x));
        out[33..65].copy_from_slice(&fe_to_be_bytes(y));
        out
    }
}

/// Derives the 33-byte SEC1 compressed secp256k1 public key for a valid 32-byte secret key.
pub fn secp256k1_public_key_compressed(secret: &[u8; 32]) -> Option<[u8; 33]> {
    secp256k1::is_valid_scalar(secret).then(|| secp256k1::public_key_compressed(secret))
}

/// Derives the 65-byte SEC1 uncompressed secp256k1 public key (`0x04 || X || Y`) for a valid
/// 32-byte secret key.
pub fn secp256k1_public_key_uncompressed(secret: &[u8; 32]) -> Option<[u8; 65]> {
    secp256k1::is_valid_scalar(secret).then(|| secp256k1::public_key_uncompressed(secret))
}

// ============================================================================================== //
// Pure #![no_std] Base58 / Base58Check & Bech32 / Bech32m                                        //
// ============================================================================================== //

/// Base58-encodes `data` under `alphabet` (`BASE58_BITCOIN` or `BASE58_RIPPLE`).
pub fn base58_encode(alphabet: &[u8; 58], data: &[u8]) -> String {
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(data.len() * 138 / 100 + 1);
    for &byte in &data[zeros..] {
        let mut carry = u32::from(byte);
        for d in &mut digits {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push(alphabet[0] as char);
    }
    for &d in digits.iter().rev() {
        out.push(alphabet[d as usize] as char);
    }
    zeroize_vec(&mut digits);
    out
}

/// Base58-decodes `text` under `alphabet`, refusing strings longer than [`MAX_BASE58_DECODE_CHARS`].
pub fn base58_decode(alphabet: &[u8; 58], text: &str) -> Option<Vec<u8>> {
    if text.len() > MAX_BASE58_DECODE_CHARS {
        return None;
    }
    let zeros = text.bytes().take_while(|&c| c == alphabet[0]).count();
    let mut bytes: Vec<u8> = Vec::with_capacity(text.len());
    for c in text.bytes().skip(zeros) {
        let mut carry = alphabet.iter().position(|&a| a == c)? as u32;
        for b in &mut bytes {
            carry += u32::from(*b) * 58;
            *b = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push(carry as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    zeroize_vec(&mut bytes);
    Some(out)
}

/// Appends the 4-byte double-SHA-256 checksum and Base58-encodes `payload`.
pub fn base58_encode_check(alphabet: &[u8; 58], payload: &[u8]) -> String {
    let mut data = Vec::with_capacity(payload.len() + 4);
    data.extend_from_slice(payload);
    data.extend_from_slice(&sha256d(payload)[..4]);
    let out = base58_encode(alphabet, &data);
    zeroize_vec(&mut data);
    out
}

/// Base58Check-decodes `text` and verifies its 4-byte double-SHA-256 checksum.
pub fn base58_decode_check(alphabet: &[u8; 58], text: &str) -> Option<Vec<u8>> {
    let mut data = base58_decode(alphabet, text)?;
    if data.len() < 4 {
        zeroize_vec(&mut data);
        return None;
    }
    let mut sum = data.split_off(data.len() - 4);
    let ok = sha256d(&data)[..4] == sum[..];
    zeroize_vec(&mut sum);
    if ok {
        Some(data)
    } else {
        zeroize_vec(&mut data);
        None
    }
}

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn bech32_polymod(values: impl Iterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> impl Iterator<Item = u8> + '_ {
    hrp.bytes()
        .map(|c| c >> 5)
        .chain(core::iter::once(0))
        .chain(hrp.bytes().map(|c| c & 31))
}

fn bech32_convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let max = (1u32 << to) - 1;
    let mut out = Vec::with_capacity(data.len() * from as usize / to as usize + 1);
    for &v in data {
        if u32::from(v) >> from != 0 {
            return None;
        }
        acc = (acc << from) | u32::from(v);
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & max) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & max) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & max) != 0 {
        return None;
    }
    Some(out)
}

fn valid_segwit_program(version: u8, program: &[u8]) -> bool {
    version <= 16
        && (2..=40).contains(&program.len())
        && (version != 0 || program.len() == 20 || program.len() == 32)
}

/// Encodes a SegWit witness program using Bech32 (version 0) or Bech32m (versions 1..=16).
pub fn bech32_encode_segwit(hrp: &str, version: u8, program: &[u8]) -> Option<String> {
    if !valid_segwit_program(version, program) {
        return None;
    }
    let mut data = vec![version];
    data.extend(bech32_convert_bits(program, 8, 5, true)?);
    let constant = if version == 0 {
        BECH32_CONST
    } else {
        BECH32M_CONST
    };
    let pm = bech32_polymod(
        bech32_hrp_expand(hrp)
            .chain(data.iter().copied())
            .chain([0u8; 6]),
    ) ^ constant;
    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for d in data {
        out.push(BECH32_CHARSET[d as usize] as char);
    }
    for i in 0..6 {
        out.push(BECH32_CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    Some(out)
}

/// Decodes a Bech32/Bech32m SegWit address matching `hrp` into `(version, witness_program)`.
pub fn bech32_decode_segwit(hrp: &str, address: &str) -> Option<(u8, Vec<u8>)> {
    if address.len() > 90 || !address.is_ascii() {
        return None;
    }
    let has_lower = address.bytes().any(|c| c.is_ascii_lowercase());
    let has_upper = address.bytes().any(|c| c.is_ascii_uppercase());
    if has_lower && has_upper {
        return None;
    }
    let lower = address.to_ascii_lowercase();
    let sep = lower.rfind('1')?;
    let (got_hrp, rest) = (&lower[..sep], &lower[sep + 1..]);
    if got_hrp != hrp || rest.len() < 7 {
        return None;
    }
    let data: Vec<u8> = rest
        .bytes()
        .map(|c| BECH32_CHARSET.iter().position(|&x| x == c).map(|p| p as u8))
        .collect::<Option<_>>()?;
    let constant = bech32_polymod(bech32_hrp_expand(got_hrp).chain(data.iter().copied()));
    let version = data[0];
    let want = if version == 0 {
        BECH32_CONST
    } else {
        BECH32M_CONST
    };
    if constant != want {
        return None;
    }
    let program = bech32_convert_bits(&data[1..data.len() - 6], 5, 8, false)?;
    valid_segwit_program(version, &program).then_some((version, program))
}

// ============================================================================================== //
// BIP-32 secp256k1 ExtendedKey & SLIP-0010 Ed25519Node                                           //
// ============================================================================================== //

/// A BIP-32 secp256k1 extended private key. Wiped on drop; intentionally omits `Debug`.
#[derive(Clone)]
pub struct ExtendedKey {
    key: [u8; 32],
    chain_code: [u8; 32],
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
}

impl Drop for ExtendedKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.key);
        zeroize_bytes(&mut self.chain_code);
        zeroize_bytes(&mut self.parent_fingerprint);
        self.depth = 0;
        self.child_number = 0;
    }
}

impl ExtendedKey {
    /// Derives the BIP-32 master extended key from `seed` under [`BIP32_HMAC_KEY`].
    pub fn master(seed: &[u8]) -> Result<Self, MultichainHdError> {
        let mut i = hmac_sha512(BIP32_HMAC_KEY, seed);
        let mut key = [0u8; 32];
        let mut chain_code = [0u8; 32];
        key.copy_from_slice(&i[..32]);
        chain_code.copy_from_slice(&i[32..]);
        zeroize_bytes(&mut i);
        let ok = secp256k1::is_valid_scalar(&key);
        let out = Self {
            key,
            chain_code,
            depth: 0,
            parent_fingerprint: [0; 4],
            child_number: 0,
        };
        zeroize_bytes(&mut key);
        zeroize_bytes(&mut chain_code);
        if ok {
            Ok(out)
        } else {
            Err(MultichainHdError::InvalidKey)
        }
    }

    /// Derives the BIP-32 child key at `index` (hardened when [`HARDENED`] is set).
    pub fn child(&self, index: u32) -> Result<Self, MultichainHdError> {
        if !secp256k1::is_valid_scalar(&self.key) {
            return Err(MultichainHdError::InvalidKey);
        }
        let public = secp256k1::public_key_compressed(&self.key);
        let mut data = Vec::with_capacity(37);
        if index & HARDENED != 0 {
            data.push(0);
            data.extend_from_slice(&self.key);
        } else {
            data.extend_from_slice(&public);
        }
        data.extend_from_slice(&index.to_be_bytes());
        let mut i = hmac_sha512(&self.chain_code, &data);
        zeroize_vec(&mut data);

        let mut il = [0u8; 32];
        il.copy_from_slice(&i[..32]);
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&i[32..]);
        zeroize_bytes(&mut i);

        let Some(mut key) = secp256k1::scalar_add_checked(&il, &self.key) else {
            zeroize_bytes(&mut il);
            zeroize_bytes(&mut chain_code);
            return Err(MultichainHdError::InvalidKey);
        };
        zeroize_bytes(&mut il);

        let mut fingerprint = [0u8; 4];
        fingerprint.copy_from_slice(&hash160(&public)[..4]);
        let depth = self.depth.checked_add(1).ok_or(MultichainHdError::TooDeep);
        let out = depth.map(|depth| Self {
            key,
            chain_code,
            depth,
            parent_fingerprint: fingerprint,
            child_number: index,
        });
        zeroize_bytes(&mut key);
        zeroize_bytes(&mut chain_code);
        out
    }

    /// Follows `path` from this extended key.
    pub fn derive(&self, path: &[u32]) -> Result<Self, MultichainHdError> {
        let mut key = self.clone();
        for &index in path {
            key = key.child(index)?;
        }
        Ok(key)
    }

    /// Raw 32-byte big-endian secp256k1 private scalar.
    #[inline]
    pub fn private_key(&self) -> &[u8; 32] {
        &self.key
    }

    /// 33-byte SEC1 compressed public key.
    pub fn public_key(&self) -> [u8; 33] {
        secp256k1::public_key_compressed(&self.key)
    }

    /// 65-byte SEC1 uncompressed public key (`0x04 || X || Y`).
    pub fn public_key_uncompressed(&self) -> [u8; 65] {
        secp256k1::public_key_uncompressed(&self.key)
    }

    /// Serializes this extended private key under four `version` bytes (`xprv`, `zprv`, `vprv`, `ttpv`).
    pub fn to_extended_private(&self, version: [u8; 4]) -> String {
        let mut raw = Vec::with_capacity(78);
        raw.extend_from_slice(&version);
        raw.push(self.depth);
        raw.extend_from_slice(&self.parent_fingerprint);
        raw.extend_from_slice(&self.child_number.to_be_bytes());
        raw.extend_from_slice(&self.chain_code);
        raw.push(0);
        raw.extend_from_slice(&self.key);
        let out = base58_encode_check(BASE58_BITCOIN, &raw);
        zeroize_vec(&mut raw);
        out
    }
}

/// A SLIP-0010 Ed25519 node (32-byte RFC 8032 secret seed + 32-byte chain code).
///
/// Wiped on drop; intentionally omits `Debug`.
#[derive(Clone)]
pub struct Ed25519Node {
    key: [u8; 32],
    chain_code: [u8; 32],
}

impl Drop for Ed25519Node {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.key);
        zeroize_bytes(&mut self.chain_code);
    }
}

impl Ed25519Node {
    /// Derives the SLIP-0010 Ed25519 master node from `seed` under [`SLIP10_ED25519_HMAC_KEY`].
    pub fn master(seed: &[u8]) -> Self {
        Self::split(hmac_sha512(SLIP10_ED25519_HMAC_KEY, seed))
    }

    /// Derives the hardened child at `index`. Rejects non-hardened indices.
    pub fn child(&self, index: u32) -> Result<Self, MultichainHdError> {
        if index & HARDENED == 0 {
            return Err(MultichainHdError::NotHardened);
        }
        let mut data = Vec::with_capacity(37);
        data.push(0);
        data.extend_from_slice(&self.key);
        data.extend_from_slice(&index.to_be_bytes());
        let node = Self::split(hmac_sha512(&self.chain_code, &data));
        zeroize_vec(&mut data);
        Ok(node)
    }

    /// Follows `path` from this node.
    pub fn derive(&self, path: &[u32]) -> Result<Self, MultichainHdError> {
        let mut node = self.clone();
        for &index in path {
            node = node.child(index)?;
        }
        Ok(node)
    }

    /// The 32-byte RFC 8032 Ed25519 private seed.
    #[inline]
    pub fn secret(&self) -> &[u8; 32] {
        &self.key
    }

    /// The 32-byte RFC 8032 Ed25519 public key.
    pub fn public_key(&self) -> [u8; 32] {
        ed25519_public_key_from_seed(&self.key)
    }

    fn split(mut i: [u8; 64]) -> Self {
        let mut key = [0u8; 32];
        let mut chain_code = [0u8; 32];
        key.copy_from_slice(&i[..32]);
        chain_code.copy_from_slice(&i[32..]);
        zeroize_bytes(&mut i);
        let out = Self { key, chain_code };
        zeroize_bytes(&mut key);
        zeroize_bytes(&mut chain_code);
        out
    }
}

// ============================================================================================== //
// Chain-Specific Address & Secret Export Codecs                                                  //
// ============================================================================================== //

/// Native SegWit (P2WPKH) Bech32 address for a compressed secp256k1 public key.
pub fn p2wpkh_address(params: &UtxoChainParams, compressed_pubkey: &[u8; 33]) -> String {
    #[allow(clippy::expect_used)]
    // INVARIANT: 20-byte witness v0 program and valid UtxoChainParams HRP always encode.
    bech32_encode_segwit(params.bech32_hrp, 0, &hash160(compressed_pubkey))
        .expect("20-byte witness v0 program is always valid")
}

/// Wallet Import Format (compressed) for a UTXO private key.
pub fn to_wif(params: &UtxoChainParams, private_key: &[u8; 32]) -> String {
    let mut payload = Vec::with_capacity(34);
    payload.push(params.wif_prefix);
    payload.extend_from_slice(private_key);
    payload.push(0x01);
    let out = base58_encode_check(BASE58_BITCOIN, &payload);
    zeroize_vec(&mut payload);
    out
}

/// 20-byte Ethereum address derived from an uncompressed secp256k1 public key (`0x04 || X || Y`).
pub fn evm_address_from_uncompressed(uncompressed: &[u8; 65]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out.copy_from_slice(&keccak256(&uncompressed[1..])[12..]);
    out
}

/// Formats a 20-byte Ethereum address with its EIP-55 mixed-case checksum.
pub fn evm_address_to_checksum(address: &[u8; 20]) -> String {
    let lower = hex_encode(address);
    let hash = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in lower.chars().enumerate() {
        let nibble = (hash[i / 2] >> (4 * (1 - i % 2))) & 15;
        out.push(if nibble >= 8 {
            c.to_ascii_uppercase()
        } else {
            c
        });
    }
    out
}

/// Formats a 32-byte Solana Ed25519 public key in Base58.
pub fn solana_address_to_string(pubkey: &[u8; 32]) -> String {
    base58_encode(BASE58_BITCOIN, pubkey)
}

/// Parses a Base58 Solana public key (32..=44 characters, exact 32 bytes).
pub fn solana_parse_address(text: &str) -> Option<[u8; 32]> {
    if !(32..=44).contains(&text.len()) {
        return None;
    }
    base58_decode(BASE58_BITCOIN, text)?.try_into().ok()
}

const XRPL_CLASSIC_PREFIX: u8 = 0x00;
const XRPL_ED25519_SEED_PREFIX: [u8; 3] = [0x01, 0xe1, 0x4b];
const XRPL_X_PREFIX_MAINNET: [u8; 2] = [0x05, 0x44];
const XRPL_X_PREFIX_TESTNET: [u8; 2] = [0x04, 0x93];

/// Derives the 32-byte XRPL Ed25519 private key from a 16-byte family seed (`SHA-512Half(seed)`).
pub fn xrpl_ed25519_secret_from_seed(seed: &[u8; 16]) -> [u8; 32] {
    sha512_half(seed)
}

/// Formats the 33-byte XRPL ledger public key (`0xED || ed25519_pubkey`).
pub fn xrpl_ledger_public_key(ed25519_public: &[u8; 32]) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = 0xed;
    out[1..].copy_from_slice(ed25519_public);
    out
}

/// Computes the 20-byte XRPL AccountId (`HASH160(ledger_public_key)`).
pub fn xrpl_account_id(ledger_public_key: &[u8; 33]) -> [u8; 20] {
    hash160(ledger_public_key)
}

/// Formats a classic XRPL `r...` address.
pub fn xrpl_classic_address(account: &[u8; 20]) -> String {
    let mut payload = Vec::with_capacity(21);
    payload.push(XRPL_CLASSIC_PREFIX);
    payload.extend_from_slice(account);
    base58_encode_check(BASE58_RIPPLE, &payload)
}

/// Parses a classic XRPL `r...` address into its 20-byte AccountId.
pub fn xrpl_parse_classic(text: &str) -> Option<[u8; 20]> {
    let payload = base58_decode_check(BASE58_RIPPLE, text)?;
    if payload.len() != 21 || payload[0] != XRPL_CLASSIC_PREFIX {
        return None;
    }
    payload[1..].try_into().ok()
}

/// Encodes a 16-byte XRPL Ed25519 family seed into its `sEd...` Base58Check string.
pub fn xrpl_encode_ed25519_seed(seed: &[u8; 16]) -> String {
    let mut payload = Vec::with_capacity(19);
    payload.extend_from_slice(&XRPL_ED25519_SEED_PREFIX);
    payload.extend_from_slice(seed);
    let out = base58_encode_check(BASE58_RIPPLE, &payload);
    zeroize_vec(&mut payload);
    out
}

/// Decodes an XRPL `sEd...` Ed25519 family seed string into its 16-byte seed.
pub fn xrpl_decode_ed25519_seed(text: &str) -> Option<[u8; 16]> {
    let mut payload = base58_decode_check(BASE58_RIPPLE, text)?;
    if payload.len() != 19 || payload[..3] != XRPL_ED25519_SEED_PREFIX {
        zeroize_vec(&mut payload);
        return None;
    }
    let out = payload[3..].try_into().ok();
    zeroize_vec(&mut payload);
    out
}

/// Formats an XLS-5 XRPL X-address for `account`, optional destination `tag`, and `network`.
pub fn xrpl_x_address(account: &[u8; 20], tag: Option<u32>, network: MultichainNetwork) -> String {
    let prefix = match network {
        MultichainNetwork::Mainnet => XRPL_X_PREFIX_MAINNET,
        MultichainNetwork::Practice => XRPL_X_PREFIX_TESTNET,
    };
    let mut payload = Vec::with_capacity(31);
    payload.extend_from_slice(&prefix);
    payload.extend_from_slice(account);
    payload.push(u8::from(tag.is_some()));
    payload.extend_from_slice(&tag.unwrap_or(0).to_le_bytes());
    payload.extend_from_slice(&[0u8; 4]);
    base58_encode_check(BASE58_RIPPLE, &payload)
}

/// Parses an XLS-5 XRPL X-address into `(account_id, optional_tag, network)`.
pub fn xrpl_parse_x_address(text: &str) -> Option<([u8; 20], Option<u32>, MultichainNetwork)> {
    let payload = base58_decode_check(BASE58_RIPPLE, text)?;
    if payload.len() != 31 {
        return None;
    }
    let network = if payload[..2] == XRPL_X_PREFIX_MAINNET {
        MultichainNetwork::Mainnet
    } else if payload[..2] == XRPL_X_PREFIX_TESTNET {
        MultichainNetwork::Practice
    } else {
        return None;
    };
    let account: [u8; 20] = payload[2..22].try_into().ok()?;
    let tag = u32::from_le_bytes(payload[23..27].try_into().ok()?);
    let tag = match payload[22] {
        0 if tag == 0 => None,
        1 => Some(tag),
        _ => return None,
    };
    (payload[27..] == [0u8; 4]).then_some((account, tag, network))
}

// ============================================================================================== //
// Unified ExternalKeys Bundle & Secret Export                                                    //
// ============================================================================================== //

/// Exported external-chain secret string(s), wiped on drop. Intentionally omits `Debug`.
pub struct KeyExport {
    pub format: &'static str,
    pub secret: String,
    pub extra_label: &'static str,
    pub extra: Option<String>,
}

impl Drop for KeyExport {
    fn drop(&mut self) {
        let mut s = core::mem::take(&mut self.secret).into_bytes();
        zeroize_vec(&mut s);
        if let Some(extra) = self.extra.take() {
            let mut e = extra.into_bytes();
            zeroize_vec(&mut e);
        }
    }
}

/// One wallet's derived keys across all external chains (Bitcoin, Litecoin, EVM, Solana, XRPL).
///
/// Everything secret is wiped on drop; intentionally omits `Debug`.
pub struct ExternalKeys {
    network: MultichainNetwork,
    bitcoin_account: ExtendedKey,
    litecoin_account: ExtendedKey,
    evm: ExtendedKey,
    solana: Ed25519Node,
    xrpl_seed: [u8; 16],
}

impl Drop for ExternalKeys {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.xrpl_seed);
    }
}

impl ExternalKeys {
    /// Derives every external-chain account key from a Credits 32-byte master seed.
    ///
    /// `MultichainNetwork::Mainnet` derives directly from `master_seed` (matching BIP-32/SLIP-0010
    /// frozen golden vectors). `MultichainNetwork::Practice` domain-separates the root seed under
    /// [`MULTICHAIN_PRACTICE_SEED_DOMAIN`] so practice wallets NEVER derive or export live Mainnet
    /// EVM, Solana, XRPL, or UTXO private keys (`ID-10`).
    pub fn derive(
        master_seed: &[u8; 32],
        network: MultichainNetwork,
    ) -> Result<Self, MultichainHdError> {
        let mut isolated_practice_seed = match network {
            MultichainNetwork::Mainnet => None,
            MultichainNetwork::Practice => {
                Some(domain_hash(MULTICHAIN_PRACTICE_SEED_DOMAIN, &[master_seed]).0)
            }
        };
        let effective_seed: &[u8; 32] = isolated_practice_seed.as_ref().unwrap_or(master_seed);
        let root = ExtendedKey::master(effective_seed);
        let ed = Ed25519Node::master(effective_seed);
        if let Some(ref mut s) = isolated_practice_seed {
            zeroize_bytes(s);
        }
        let root = root?;
        let btc_path = utxo_account_path(MultichainId::Bitcoin, network)
            .ok_or(MultichainHdError::InvalidKey)?;
        let ltc_path = utxo_account_path(MultichainId::Litecoin, network)
            .ok_or(MultichainHdError::InvalidKey)?;
        let xrpl_node = ed.derive(&XRPL_PATH)?;
        let mut xrpl_seed = [0u8; 16];
        xrpl_seed.copy_from_slice(&xrpl_node.secret()[..16]);
        let out = Self {
            network,
            bitcoin_account: root.derive(&btc_path)?,
            litecoin_account: root.derive(&ltc_path)?,
            evm: root.derive(&EVM_PATH)?,
            solana: ed.derive(&SOLANA_PATH)?,
            xrpl_seed,
        };
        zeroize_bytes(&mut xrpl_seed);
        Ok(out)
    }

    #[inline]
    pub fn network(&self) -> MultichainNetwork {
        self.network
    }

    fn utxo_account(&self, chain: MultichainId) -> Option<(&ExtendedKey, UtxoChainParams)> {
        let params = UtxoChainParams::for_chain(chain, self.network)?;
        Some(match chain {
            MultichainId::Bitcoin => (&self.bitcoin_account, params),
            _ => (&self.litecoin_account, params),
        })
    }

    /// Derives the BIP-84 child key for one Bitcoin or Litecoin address (`m/84'/coin'/0'/branch/index`).
    ///
    /// Rejects hardened indices (`index & HARDENED != 0`) because BIP-84 leaf addresses are always
    /// non-hardened (`0..2^31`).
    pub fn utxo_key(
        &self,
        chain: MultichainId,
        branch: UtxoBranch,
        index: u32,
    ) -> Option<ExtendedKey> {
        if index & HARDENED != 0 {
            return None;
        }
        let (account, _) = self.utxo_account(chain)?;
        account.derive(&[branch as u32, index]).ok()
    }

    /// Derives one Bitcoin or Litecoin native-SegWit (P2WPKH) Bech32 address.
    pub fn utxo_address(
        &self,
        chain: MultichainId,
        branch: UtxoBranch,
        index: u32,
    ) -> Option<String> {
        let (_, params) = self.utxo_account(chain)?;
        let key = self.utxo_key(chain, branch, index)?;
        Some(p2wpkh_address(&params, &key.public_key()))
    }

    /// Extended key for Ethereum, Base, and Arbitrum (`m/44'/60'/0'/0/0`).
    #[inline]
    pub fn evm_key(&self) -> &ExtendedKey {
        &self.evm
    }

    /// 20-byte Ethereum / Base / Arbitrum address.
    pub fn evm_address(&self) -> [u8; 20] {
        evm_address_from_uncompressed(&self.evm.public_key_uncompressed())
    }

    /// SLIP-0010 Ed25519 node for Solana (`m/44'/501'/0'/0'`).
    #[inline]
    pub fn solana_node(&self) -> &Ed25519Node {
        &self.solana
    }

    /// 32-byte Solana Ed25519 public key.
    pub fn solana_pubkey(&self) -> [u8; 32] {
        self.solana.public_key()
    }

    /// 16-byte XRPL Ed25519 family seed (`m/44'/144'/0'/0'/0'[..16]`).
    #[inline]
    pub fn xrpl_family_seed(&self) -> &[u8; 16] {
        &self.xrpl_seed
    }

    /// 32-byte XRPL Ed25519 private key derived via `SHA-512Half(family_seed)`.
    pub fn xrpl_ed25519_secret(&self) -> [u8; 32] {
        xrpl_ed25519_secret_from_seed(&self.xrpl_seed)
    }

    /// 33-byte XRPL ledger public key (`0xED || ed25519_pubkey`).
    pub fn xrpl_public_key(&self) -> [u8; 33] {
        let mut secret = self.xrpl_ed25519_secret();
        let pubkey = ed25519_public_key_from_seed(&secret);
        zeroize_bytes(&mut secret);
        xrpl_ledger_public_key(&pubkey)
    }

    /// 20-byte XRPL AccountId.
    pub fn xrpl_account(&self) -> [u8; 20] {
        xrpl_account_id(&self.xrpl_public_key())
    }

    /// Primary receive address for `chain` (first receive address for UTXO chains).
    pub fn address(&self, chain: MultichainId) -> String {
        match chain {
            MultichainId::Bitcoin | MultichainId::Litecoin => {
                #[allow(clippy::expect_used)]
                // INVARIANT: Bitcoin and Litecoin are UTXO chains with valid receive/0 derivation.
                self.utxo_address(chain, UtxoBranch::Receive, 0)
                    .expect("UTXO chain")
            }
            MultichainId::Ethereum | MultichainId::Base | MultichainId::Arbitrum => {
                evm_address_to_checksum(&self.evm_address())
            }
            MultichainId::Solana => solana_address_to_string(&self.solana_pubkey()),
            MultichainId::Xrpl => xrpl_classic_address(&self.xrpl_account()),
        }
    }

    /// Exports the standard wallet-importable secret for `chain`.
    pub fn export(&self, chain: MultichainId) -> KeyExport {
        match chain {
            MultichainId::Bitcoin | MultichainId::Litecoin => {
                #[allow(clippy::expect_used)]
                // INVARIANT: Bitcoin and Litecoin are UTXO chains with valid receive/0 derivation.
                let (account, params) = self.utxo_account(chain).expect("UTXO chain");
                #[allow(clippy::expect_used)]
                // INVARIANT: Bitcoin and Litecoin are UTXO chains with valid receive/0 derivation.
                let first = self
                    .utxo_key(chain, UtxoBranch::Receive, 0)
                    .expect("UTXO chain");
                KeyExport {
                    format: "BIP-84 account private key",
                    secret: account.to_extended_private(params.account_key_version),
                    extra_label: "First address private key (WIF)",
                    extra: Some(to_wif(&params, first.private_key())),
                }
            }
            MultichainId::Ethereum | MultichainId::Base | MultichainId::Arbitrum => {
                let digits = hex_encode(self.evm.private_key());
                let secret = format!("0x{digits}");
                let mut d = digits.into_bytes();
                zeroize_vec(&mut d);
                KeyExport {
                    format: "Private key (hex)",
                    secret,
                    extra_label: "",
                    extra: None,
                }
            }
            MultichainId::Solana => {
                let mut pair = [0u8; 64];
                pair[..32].copy_from_slice(self.solana.secret());
                pair[32..].copy_from_slice(&self.solana.public_key());
                let secret = base58_encode(BASE58_BITCOIN, &pair);
                zeroize_bytes(&mut pair);
                KeyExport {
                    format: "Private key (Base58)",
                    secret,
                    extra_label: "",
                    extra: None,
                }
            }
            MultichainId::Xrpl => KeyExport {
                format: "Family seed",
                secret: xrpl_encode_ed25519_seed(&self.xrpl_seed),
                extra_label: "",
                extra: None,
            },
        }
    }
}

// ============================================================================================== //
// XCRXHST1 / XCRXSTA1 Pure ChaCha20-Poly1305 Deterministic Sealed Record Codecs                  //
// ============================================================================================== //

/// Seals `plaintext` into a deterministic ChaCha20-Poly1305 record under `kind` and `master_seed`.
///
/// Key = `domain_hash(kind.key_domain, &[master_seed]).0`,
/// Nonce = `domain_hash(kind.nonce_domain, &[&key, plaintext]).0[..12]`,
/// AAD = `kind.magic`,
/// Output = `magic (8B) || nonce (12B) || ciphertext || tag (16B)`.
pub fn seal_multichain_record(
    kind: &SealedRecordKind,
    master_seed: &[u8; 32],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut data = plaintext.to_vec();
    let mut key = domain_hash(kind.key_domain, &[master_seed]).0;
    let mut nonce_hash = domain_hash(kind.nonce_domain, &[&key, &data]).0;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_hash[..12]);
    zeroize_bytes(&mut nonce_hash);
    let tag = seal_in_place(&key, &nonce, &kind.magic, &mut data);
    zeroize_bytes(&mut key);
    let mut out = Vec::with_capacity(8 + 12 + data.len() + 16);
    out.extend_from_slice(&kind.magic);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&data);
    out.extend_from_slice(&tag);
    zeroize_vec(&mut data);
    out
}

/// Opens a ChaCha20-Poly1305 record sealed by [`seal_multichain_record`].
///
/// Returns `None` if the magic mismatches, the record is truncated, Poly1305 authentication fails,
/// or the embedded synthetic nonce does not match `domain_hash(kind.nonce_domain, &[&key, plaintext])[..12]`.
pub fn open_multichain_record(
    kind: &SealedRecordKind,
    master_seed: &[u8; 32],
    raw: &[u8],
) -> Option<Vec<u8>> {
    if raw.len() < 8 + 12 + 16 || raw[..8] != kind.magic {
        return None;
    }
    let nonce: [u8; 12] = raw[8..20].try_into().ok()?;
    let tag: [u8; 16] = raw[raw.len() - 16..].try_into().ok()?;
    let mut data = raw[20..raw.len() - 16].to_vec();
    let mut key = domain_hash(kind.key_domain, &[master_seed]).0;
    let ok = open_in_place(&key, &nonce, &kind.magic, &mut data, &tag);
    if !ok {
        zeroize_bytes(&mut key);
        zeroize_vec(&mut data);
        return None;
    }
    let mut expected_nonce_hash = domain_hash(kind.nonce_domain, &[&key, &data]).0;
    let nonce_ok = ct_eq_slice(&nonce, &expected_nonce_hash[..12]);
    zeroize_bytes(&mut expected_nonce_hash);
    zeroize_bytes(&mut key);
    if !nonce_ok {
        zeroize_vec(&mut data);
        return None;
    }
    Some(data)
}

/// Seals a multichain history (`XCRXHST1`) payload.
#[inline]
pub fn seal_multichain_history(master_seed: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    seal_multichain_record(&MULTICHAIN_HISTORY_RECORD, master_seed, plaintext)
}

/// Opens a multichain history (`XCRXHST1`) payload.
#[inline]
pub fn open_multichain_history(master_seed: &[u8; 32], raw: &[u8]) -> Option<Vec<u8>> {
    open_multichain_record(&MULTICHAIN_HISTORY_RECORD, master_seed, raw)
}

/// Seals a multichain state (`XCRXSTA1`) payload.
#[inline]
pub fn seal_multichain_state(master_seed: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    seal_multichain_record(&MULTICHAIN_STATE_RECORD, master_seed, plaintext)
}

/// Opens a multichain state (`XCRXSTA1`) payload.
#[inline]
pub fn open_multichain_state(master_seed: &[u8; 32], raw: &[u8]) -> Option<Vec<u8>> {
    open_multichain_record(&MULTICHAIN_STATE_RECORD, master_seed, raw)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn seed_01_to_20() -> [u8; 32] {
        core::array::from_fn(|i| i as u8 + 1)
    }

    #[test]
    fn hash_primitives_match_standard_vectors() {
        assert_eq!(
            hex_encode(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            hex_encode(&ripemd160(b"")),
            "9c1185a5c5e9fc54612808977ee8f548b2258d31"
        );
        assert_eq!(
            hex_encode(&ripemd160(b"abc")),
            "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
        );
        assert_eq!(
            hex_encode(&sha256d(b"hello")),
            "9595c9df90075148eb06860365df33584b75bff782a510c6cd4883a419833d50"
        );
    }

    #[test]
    fn bip32_test_vectors_1_to_4() {
        // Vector 1
        let m1 = ExtendedKey::master(&unhex("000102030405060708090a0b0c0d0e0f")).unwrap();
        let steps1: [(&[u32], &str); 4] = [
            (
                &[],
                "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
            ),
            (
                &[hardened(0)],
                "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
            ),
            (
                &[hardened(0), 1],
                "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
            ),
            (
                &[hardened(0), 1, hardened(2), 2, 1_000_000_000],
                "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
            ),
        ];
        for (path, xprv) in steps1 {
            assert_eq!(
                m1.derive(path).unwrap().to_extended_private(VERSION_XPRV),
                xprv
            );
        }

        // Vector 2
        let m2 = ExtendedKey::master(&unhex(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
        ))
        .unwrap();
        assert_eq!(
            m2.to_extended_private(VERSION_XPRV),
            "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U"
        );
        assert_eq!(
            m2.derive(&[0, hardened(2_147_483_647), 1, hardened(2_147_483_646), 2])
                .unwrap()
                .to_extended_private(VERSION_XPRV),
            "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j"
        );

        // Vector 3 (leading zero preserved)
        let m3 = ExtendedKey::master(&unhex(
            "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be",
        ))
        .unwrap();
        assert_eq!(
            m3.to_extended_private(VERSION_XPRV),
            "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6"
        );
        assert_eq!(
            m3.derive(&[hardened(0)])
                .unwrap()
                .to_extended_private(VERSION_XPRV),
            "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L"
        );

        // Vector 4
        let m4 = ExtendedKey::master(&unhex(
            "3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678",
        ))
        .unwrap();
        assert_eq!(
            m4.derive(&[hardened(0), hardened(1)])
                .unwrap()
                .to_extended_private(VERSION_XPRV),
            "xprv9xJocDuwtYCMNAo3Zw76WENQeAS6WGXQ55RCy7tDJ8oALr4FWkuVoHJeHVAcAqiZLE7Je3vZJHxspZdFHfnBEjHqU5hG1Jaj32dVoS6XLT1"
        );
    }

    #[test]
    fn slip10_ed25519_vectors_1_and_2() {
        let m1 = Ed25519Node::master(&unhex("000102030405060708090a0b0c0d0e0f"));
        assert_eq!(
            hex_encode(m1.secret()),
            "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7"
        );
        assert_eq!(
            hex_encode(&m1.public_key()),
            "a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed"
        );
        let last1 = m1
            .derive(&[
                hardened(0),
                hardened(1),
                hardened(2),
                hardened(2),
                hardened(1_000_000_000),
            ])
            .unwrap();
        assert_eq!(
            hex_encode(last1.secret()),
            "8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793"
        );
        assert_eq!(
            hex_encode(&last1.public_key()),
            "3c24da049451555d51a7014a37337aa4e12d41e485abccfa46b47dfb2af54b7a"
        );
        assert_eq!(m1.child(0).err(), Some(MultichainHdError::NotHardened));

        let m2 = Ed25519Node::master(&unhex(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
        ));
        let last2 = m2
            .derive(&[
                hardened(0),
                hardened(2_147_483_647),
                hardened(1),
                hardened(2_147_483_646),
                hardened(2),
            ])
            .unwrap();
        assert_eq!(
            hex_encode(last2.secret()),
            "551d333177df541ad876a60ea71f00447931c0a9da16f227c11ea080d7391b8d"
        );
        assert_eq!(
            hex_encode(&last2.public_key()),
            "47150c75db263559a70d5778bf36abbab30fb061ad69f69ece61a72b0cfa4fc0"
        );
    }

    /// Exact frozen golden vectors from `xcr-ui/crates/xcr-multichain/tests/frozen_seed_derivation.rs`
    /// for master seed `01 02 .. 20`. Must remain bit-for-bit identical forever.
    #[test]
    fn frozen_seed_derivation_golden_vectors_mainnet_and_practice() {
        let seed = seed_01_to_20();
        let main = ExternalKeys::derive(&seed, MultichainNetwork::Mainnet).unwrap();
        let practice = ExternalKeys::derive(&seed, MultichainNetwork::Practice).unwrap();

        let mainnet_utxo = [
            (
                MultichainId::Bitcoin,
                [
                    "bc1qdzhknwz3lgkjnfad07qrnvdeqyfamgthajllzx",
                    "bc1qtr6rh04jl055lrmp9f77kltdwh3a27uggmm8ly",
                    "bc1q7gegha7p4r4lrrjtlrehuczp33gjx4ta07c2ry",
                    "bc1qa5k3kle7sdv2z6mslu7z7x5pyu7jzyk7l83a3v",
                ],
            ),
            (
                MultichainId::Litecoin,
                [
                    "ltc1qr0dqutfewkrq0uce9jdxmyf5pehjlcrg8nzk25",
                    "ltc1ql2dnu4tz0yn5ld6ns2lcqrnt5yny9vhpjfcfe3",
                    "ltc1qx622h2w73sjzkpzdwlu8fdn2gefyts0clala0s",
                    "ltc1qfqufgs446qsyvgjj2ru2x28wzttcdfz4yhsxvw",
                ],
            ),
        ];
        for (chain, want) in mainnet_utxo {
            assert_eq!(
                main.utxo_address(chain, UtxoBranch::Receive, 0).as_deref(),
                Some(want[0])
            );
            assert_eq!(
                main.utxo_address(chain, UtxoBranch::Receive, 1).as_deref(),
                Some(want[1])
            );
            assert_eq!(
                main.utxo_address(chain, UtxoBranch::Change, 0).as_deref(),
                Some(want[2])
            );
            assert_eq!(
                main.utxo_address(chain, UtxoBranch::Change, 1).as_deref(),
                Some(want[3])
            );
            assert_eq!(main.address(chain), want[0]);
        }

        // Mainnet EVM, Solana, and XRPL golden vectors remain bit-for-bit identical forever.
        for chain in [
            MultichainId::Ethereum,
            MultichainId::Base,
            MultichainId::Arbitrum,
        ] {
            assert_eq!(
                main.address(chain),
                "0x250Cd076687dbDB7b6B88E83aF5a5d8Eba850f6e"
            );
        }
        assert_eq!(
            main.address(MultichainId::Solana),
            "DVEqKrqiNPB8XLN9UmgLuEjEbdEovS9qKiLfcENTo23F"
        );
        assert_eq!(
            main.address(MultichainId::Xrpl),
            "raH4GCtncpFBZHtxTsZAU5ieinSp9yCchk"
        );

        // `ID-10`: Practice mode MUST isolate its root seed from Mainnet across ALL chains
        // (EVM, Solana, XRPL, Bitcoin, Litecoin) so practice exports never leak mainnet secrets!
        assert!(practice.address(MultichainId::Bitcoin).starts_with("tb1q"));
        assert!(
            practice
                .address(MultichainId::Litecoin)
                .starts_with("tltc1q")
        );
        assert_ne!(
            practice.evm_key().private_key(),
            main.evm_key().private_key()
        );
        assert_ne!(practice.evm_address(), main.evm_address());
        assert_ne!(practice.solana_node().secret(), main.solana_node().secret());
        assert_ne!(practice.solana_pubkey(), main.solana_pubkey());
        assert_ne!(practice.xrpl_family_seed(), main.xrpl_family_seed());
        assert_ne!(practice.xrpl_account(), main.xrpl_account());
        for chain in MultichainId::ALL {
            assert_ne!(
                practice.address(chain),
                main.address(chain),
                "Practice and Mainnet must not share address for {chain:?}"
            );
            assert_ne!(
                practice.export(chain).secret,
                main.export(chain).secret,
                "Practice and Mainnet must not share private key export for {chain:?}"
            );
        }
        // Hardened leaf indices rejected by `utxo_key`:
        assert!(
            main.utxo_key(MultichainId::Bitcoin, UtxoBranch::Receive, HARDENED)
                .is_none()
        );
        assert!(
            main.utxo_key(MultichainId::Bitcoin, UtxoBranch::Receive, hardened(5))
                .is_none()
        );

        // Exported Mainnet secrets match frozen golden vectors bit-for-bit.
        let btc_m = main.export(MultichainId::Bitcoin);
        assert_eq!(
            btc_m.secret,
            "zprvAdjKRGvM2ErMHBjg7AKG6HCLYfFLk2t4vnhRxmPdnqziNJgKSPPda5eu1Y6FP1ungZCRp2YhvWLPrBteSQ3M7uzY7MVXQFwfUSUpfm2ytR7"
        );
        assert_eq!(
            btc_m.extra.as_deref(),
            Some("Kwn46Vs8JAUBzwxJhfY8GzaWVQidvQMZTvTdFVCfNp1ThKZCD3vw")
        );

        let ltc_m = main.export(MultichainId::Litecoin);
        assert_eq!(
            ltc_m.secret,
            "zprvAcfwWwngbxUDPns3oZzqgNFUfkwxMLjPFT1akUs4xSqvKGwFgzyNUBesm3KXCvLh3cdUm5S1i1huUTiNS7VpwJUURHonauLvRvJ4dLnekRB"
        );
        assert_eq!(
            ltc_m.extra.as_deref(),
            Some("T7QvH81sR8HW2ki3r1nqRtizr6ohYbbF7UmFg9dvhEsEhEPrWNda")
        );

        assert!(
            practice
                .export(MultichainId::Bitcoin)
                .secret
                .starts_with("vprv")
        );
        assert!(
            practice
                .export(MultichainId::Litecoin)
                .secret
                .starts_with("ttpv")
        );

        assert_eq!(
            main.export(MultichainId::Ethereum).secret,
            "0x4f7efdb6f999e8f90d09f23c84c9c404f297c92d790dab48307959f3b9fc9cce"
        );
        assert_eq!(
            main.export(MultichainId::Solana).secret,
            "4tMvCfpxGWqtyyoo8mt6Vix1s5pKQCwKn2Zoy7LM7cvwPDSg3kpNHVjsY9UgGLm7aELkmLw5kZ3iSrwnCyHbLr1"
        );
        assert_eq!(
            main.export(MultichainId::Xrpl).secret,
            "sEdT5XZZwwbcxzpgRsvH7XGwPnGfYLZ"
        );
    }

    #[test]
    fn xrpl_reference_seed_and_x_address_vectors() {
        let seed: [u8; 16] = sha512_half(b"masterpassphrase")[..16].try_into().unwrap();
        assert_eq!(
            xrpl_encode_ed25519_seed(&seed),
            "sEdVQ4wvD1AaTG6JA54qt38TengAuiz"
        );
        assert_eq!(
            xrpl_decode_ed25519_seed("sEdVQ4wvD1AaTG6JA54qt38TengAuiz"),
            Some(seed)
        );
        let secret = xrpl_ed25519_secret_from_seed(&seed);
        let lpk = xrpl_ledger_public_key(&ed25519_public_key_from_seed(&secret));
        let account = xrpl_account_id(&lpk);
        assert_eq!(
            xrpl_classic_address(&account),
            "rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf"
        );
        assert_eq!(
            xrpl_parse_classic("rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf"),
            Some(account)
        );
        assert_eq!(
            xrpl_x_address(&account, Some(12345), MultichainNetwork::Practice),
            "TVE26TYGhfLC7tQDno7G8dGtxSkYQn7h4mkJyVSGxTcrDFJ"
        );
        assert_eq!(
            xrpl_parse_x_address("TVE26TYGhfLC7tQDno7G8dGtxSkYQn7h4mkJyVSGxTcrDFJ"),
            Some((account, Some(12345), MultichainNetwork::Practice))
        );
    }

    #[test]
    fn sealed_multichain_history_and_state_records_isolate_kinds_and_reject_tampering() {
        let seed = seed_01_to_20();
        let other = [0x99u8; 32];
        let payload = b"tx-record-payload-v1";

        let hist = seal_multichain_history(&seed, payload);
        let state = seal_multichain_state(&seed, payload);

        assert_eq!(&hist[..8], b"XCRXHST1");
        assert_eq!(&state[..8], b"XCRXSTA1");
        // Deterministic nonce: sealing identical plaintext produces identical bytes.
        assert_eq!(hist, seal_multichain_history(&seed, payload));
        assert_eq!(
            open_multichain_history(&seed, &hist).as_deref(),
            Some(&payload[..])
        );
        assert_eq!(
            open_multichain_state(&seed, &state).as_deref(),
            Some(&payload[..])
        );

        // Cross-kind and wrong-seed opens fail.
        assert!(open_multichain_state(&seed, &hist).is_none());
        assert!(open_multichain_history(&seed, &state).is_none());
        assert!(open_multichain_history(&other, &hist).is_none());
        assert!(open_multichain_state(&other, &state).is_none());

        // Single-bit tamper rejected.
        let mut tampered = hist.clone();
        tampered[20] ^= 0x01;
        assert!(open_multichain_history(&seed, &tampered).is_none());
    }
}
