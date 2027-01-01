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

//! Hash Time-Locked Contract (`HTLC`) preimage generation, verification, and lock digests.

use alloc::vec::Vec;
use core::fmt;
use xcr_crypto::{PublicKey, chain_domain_hash, domain_hash, sha256};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

pub fn generate_htlc_secret(entropy: &[u8; 32]) -> ([u8; 32], Hash32) {
    let preimage = domain_hash("XCR.HTLC.PREIMAGE.V1", &[entropy]).0;
    let hashlock = Hash32(sha256(&preimage));
    (preimage, hashlock)
}

/// Verifies `SHA-256(preimage) == hashlock` (compatible with Bitcoin `OP_SHA256` & Lightning HTLCs).
#[inline]
#[must_use]
pub fn verify_htlc_preimage(preimage: &[u8; 32], hashlock: &Hash32) -> bool {
    Hash32(sha256(preimage)) == *hashlock
}

/// Computes the canonical `escrow_id` and signing digest for locking an on-chain HTLC.
#[allow(clippy::too_many_arguments)]
pub fn htlc_lock_signing_digest(
    chain: &ChainDomain,
    sender: &Address,
    recipient: &Address,
    amount: Amount,
    fee: Amount,
    hashlock: &Hash32,
    expiry_unix: u64,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.HTLC.LOCK_MSG.V2",
        chain,
        &[
            sender.as_bytes(),
            recipient.as_bytes(),
            &amount.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            hashlock.as_bytes(),
            &expiry_unix.to_le_bytes(),
            salt,
        ],
    )
}

/// Signs an `HtlcLock` request with the sender's `Spending Account` keypair.
#[allow(clippy::too_many_arguments)]
pub fn sign_htlc_lock(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    recipient: &Address,
    amount: Amount,
    fee: Amount,
    hashlock: &Hash32,
    expiry_unix: u64,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::account_keypair(master_seed);
    let sender = kp.address();
    let pk = kp.public_key();
    let escrow_id = htlc_lock_signing_digest(
        chain,
        &sender,
        recipient,
        amount,
        fee,
        hashlock,
        expiry_unix,
        &salt,
    );
    let sig_vec = crate::keys::sign_self_contained(&mut kp, escrow_id.as_bytes());
    let signature_bytes = sig_vec;
    (sender, pk, escrow_id, signature_bytes)
}

/// Maximum Bitcoin SPV Merkle branch depth (`2^32` transactions per block).
pub const MAX_BTC_SPV_MERKLE_BRANCH_LEN: usize = 32;

/// Exact byte length of a serialized Bitcoin block header.
pub const BTC_HEADER_BYTES: usize = 80;

/// Maximum consecutive Bitcoin block headers accepted in one [`BtcSpvClaimWitness`] (`~24 hours`
/// of Bitcoin blocks, bounded against witness bloat DoS).
pub const MAX_BTC_SPV_HEADER_CHAIN_LEN: usize = 144;

/// Bitcoin Mainnet easiest allowed compact target (`0x1d00ffff`).
pub const BTC_MAINNET_POW_LIMIT_BITS: u32 = 0x1d00_ffff;

/// Bitcoin Mainnet minimum leading-zero-bit floor for SPV header PoW verification (matches
/// `xcr_consensus::MAINNET_BTC_HEADER_MIN_ZERO_BITS`).
pub const BTC_MAINNET_MIN_POW_ZERO_BITS: u32 = 68;

/// Minimum serialized Bitcoin transaction size in bytes (below any valid non-witness tx).
pub const BTC_MIN_TX_BYTES: usize = 60;

/// Exact 64-byte payload length forbidden for raw Bitcoin transactions to prevent leaf-vs-internal
/// Merkle tree node confusion (`[H-05]`).
pub const BTC_FORBIDDEN_AMBIGUOUS_TX_BYTES: usize = 64;

/// Pure Bitcoin double-SHA-256 (`SHA256(SHA256(data))`) helper with zero upward crate dependencies.
#[inline]
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

/// Extracts `hashPrevBlock` (internal little-endian byte order) from an 80-byte Bitcoin header.
#[inline]
pub fn btc_header_prev_block_hash_le(header: &[u8; BTC_HEADER_BYTES]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&header[4..36]);
    out
}

/// Extracts `hashMerkleRoot` (internal little-endian byte order) from an 80-byte Bitcoin header.
#[inline]
pub fn btc_header_merkle_root_le(header: &[u8; BTC_HEADER_BYTES]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&header[36..68]);
    out
}

/// Extracts `nTime` (unsigned 32-bit Unix seconds mod `2^32`) from an 80-byte Bitcoin header.
#[inline]
pub const fn btc_header_ntime(header: &[u8; BTC_HEADER_BYTES]) -> u32 {
    u32::from_le_bytes([header[68], header[69], header[70], header[71]])
}

/// Extracts compact `nBits` PoW target from an 80-byte Bitcoin header.
#[inline]
pub const fn btc_header_nbits(header: &[u8; BTC_HEADER_BYTES]) -> u32 {
    u32::from_le_bytes([header[72], header[73], header[74], header[75]])
}

/// Computes the canonical Bitcoin header hash `SHA256d(header)` in internal little-endian order.
#[inline]
pub fn btc_header_hash_le(header: &[u8; BTC_HEADER_BYTES]) -> [u8; 32] {
    sha256d(header)
}

/// Unwraps a 32-bit Bitcoin `nTime` timestamp into an extended 64-bit Unix timestamp anchored
/// within `±2^31` seconds (`±68.09` years) of `reference_unix_u64` (`[H-05]`).
///
/// Eliminates the Year-2106 (`2^32 = 4,294,967,296`, Feb 7, 2106) Bitcoin `nTime` wraparound cliff
/// across multi-century HTLC timeout comparisons while remaining exact for pre-2106, rollover-boundary,
/// and Year-3027+ timestamps.
#[inline]
#[must_use]
pub const fn btc_ntime_to_unix_u64(ntime_u32: u32, reference_unix_u64: u64) -> u64 {
    xcr_primitives::unwrap_btc_ntime_u64(ntime_u32, reference_unix_u64)
}

/// Expands a Bitcoin 32-bit compact `nBits` field into a 32-byte big-endian PoW target,
/// rejecting zero, negative, underflowing, or >256-bit overflowing targets.
pub fn expand_btc_compact_target(nbits: u32) -> Option<[u8; 32]> {
    let exp = (nbits >> 24) as usize;
    let mantissa = nbits & 0x007f_ffff;
    let negative = (nbits & 0x0080_0000) != 0;
    if mantissa == 0 || negative || exp == 0 || exp > 34 {
        return None;
    }
    let mut target_be = [0u8; 32];
    if exp <= 3 {
        let shifted = mantissa >> (8 * (3 - exp));
        if shifted == 0 {
            return None;
        }
        target_be[29] = ((shifted >> 16) & 0xff) as u8;
        target_be[30] = ((shifted >> 8) & 0xff) as u8;
        target_be[31] = (shifted & 0xff) as u8;
    } else {
        // Overflow check matching Bitcoin Core `arith_uint256::SetCompact`.
        if (exp == 34 && mantissa > 0x0000_00ff) || (exp == 33 && mantissa > 0x0000_ffff) {
            return None;
        }
        let bytes = [
            ((mantissa >> 16) & 0xff) as u8,
            ((mantissa >> 8) & 0xff) as u8,
            (mantissa & 0xff) as u8,
        ];
        // Byte `i` sits at big-endian index `32 - exp + i`.
        for (i, &b) in bytes.iter().enumerate() {
            let signed_idx = 32isize - (exp as isize) + (i as isize);
            if signed_idx < 0 {
                if b != 0 {
                    return None;
                }
            } else if (signed_idx as usize) < 32 {
                target_be[signed_idx as usize] = b;
            }
        }
    }
    if target_be == [0u8; 32] {
        return None;
    }
    Some(target_be)
}

/// Errors returned during Bitcoin SPV header-chain and claim verification (`[H-05]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtcSpvError {
    /// `expected_min_confirmations` must be `>= 1`.
    InvalidMinConfirmations,
    /// Witness carries zero block headers.
    EmptyHeaderChain,
    /// Header chain exceeds [`MAX_BTC_SPV_HEADER_CHAIN_LEN`].
    HeaderChainTooLong,
    /// Header chain length is shorter than `expected_min_confirmations`.
    InsufficientConfirmations,
    /// First header's `hashPrevBlock` does not match the required anchor block hash.
    AnchorMismatch,
    /// Header `nBits` compact target is zero, negative, or overflows 256 bits.
    InvalidNBits,
    /// Header's declared target or hash is weaker than the required PoW floor.
    DifficultyBelowFloor,
    /// Header's double-SHA-256 hash exceeds its declared compact `nBits` target.
    InsufficientPow,
    /// Consecutive header `i`'s `hashPrevBlock` does not equal header `i - 1`'s SHA-256d hash.
    BrokenChainContinuity,
    /// Merkle inclusion proof failed against the verified block header's `merkle_root`.
    InvalidMerkleProof,
    /// Raw Bitcoin transaction is too short or exactly 64 bytes (ambiguous Merkle internal node).
    InvalidRawTransaction,
    /// `SHA256d(raw_btc_tx)` does not match `expected_btc_txid_le`.
    TxidMismatch,
    /// Verified block's extended `u64` timestamp exceeded the HTLC expiry.
    BlockAfterExpiry,
}

impl fmt::Display for BtcSpvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidMinConfirmations => "Bitcoin SPV witness requires min_confirmations >= 1",
            Self::EmptyHeaderChain => "Bitcoin SPV witness has no block headers",
            Self::HeaderChainTooLong => "Bitcoin SPV header chain exceeds maximum length",
            Self::InsufficientConfirmations => {
                "Bitcoin SPV header chain has fewer confirmations than required"
            }
            Self::AnchorMismatch => "Bitcoin SPV header chain does not link to expected anchor",
            Self::InvalidNBits => "Bitcoin block header has invalid compact nBits target",
            Self::DifficultyBelowFloor => {
                "Bitcoin block header PoW target is weaker than minimum difficulty floor"
            }
            Self::InsufficientPow => "Bitcoin block header SHA-256d exceeds its nBits PoW target",
            Self::BrokenChainContinuity => {
                "Bitcoin SPV header chain has broken prev_block_hash linkage"
            }
            Self::InvalidMerkleProof => {
                "Bitcoin SPV Merkle inclusion proof failed against verified header merkle_root"
            }
            Self::InvalidRawTransaction => {
                "raw Bitcoin transaction must be >= 60 bytes and never 64 bytes"
            }
            Self::TxidMismatch => "raw Bitcoin transaction double-SHA-256 does not match txid",
            Self::BlockAfterExpiry => "Bitcoin inclusion block timestamp exceeds HTLC expiry",
        })
    }
}

impl core::error::Error for BtcSpvError {}

/// Verified cryptographic summary returned after checking a Bitcoin SPV header chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedBtcHeaderChain {
    /// Internal little-endian SHA-256d hash of `header_chain[0]` (block containing the claim tx).
    pub tx_block_hash_le: [u8; 32],
    /// Verified `hashMerkleRoot` extracted directly from `header_chain[0]`.
    pub tx_block_merkle_root_le: [u8; 32],
    /// Year-2106-safe extended `u64` Unix timestamp of `header_chain[0]`.
    pub tx_block_time_unix: u64,
    /// Internal little-endian SHA-256d hash of the chain tip (`header_chain.last()`).
    pub tip_block_hash_le: [u8; 32],
    /// Year-2106-safe extended `u64` Unix timestamp of the chain tip.
    pub tip_block_time_unix: u64,
    /// Number of verified consecutive PoW-valid confirmation headers (`header_chain.len()`).
    pub confirmations: u16,
}

/// Verifies a single 80-byte Bitcoin block header's double-SHA-256 proof-of-work against its
/// compact `nBits` target, `min_pow_zero_bits` floor, and optional `max_target_be` ceiling.
///
/// Returns the verified header's internal little-endian SHA-256d hash on success.
pub fn verify_btc_header_pow(
    header: &[u8; BTC_HEADER_BYTES],
    min_pow_zero_bits: u32,
    max_target_be: Option<&[u8; 32]>,
) -> Result<[u8; 32], BtcSpvError> {
    let target_be =
        expand_btc_compact_target(btc_header_nbits(header)).ok_or(BtcSpvError::InvalidNBits)?;
    if let Some(max_t) = max_target_be
        && target_be > *max_t
    {
        return Err(BtcSpvError::DifficultyBelowFloor);
    }
    if Hash32::from_bytes(target_be).leading_zeros() < min_pow_zero_bits {
        return Err(BtcSpvError::DifficultyBelowFloor);
    }
    let internal_le = sha256d(header);
    let mut hash_be = internal_le;
    hash_be.reverse();
    if hash_be > target_be {
        return Err(BtcSpvError::InsufficientPow);
    }
    if Hash32::from_bytes(hash_be).leading_zeros() < min_pow_zero_bits {
        return Err(BtcSpvError::DifficultyBelowFloor);
    }
    Ok(internal_le)
}

/// Verifies a consecutive Bitcoin block header chain (`headers[0]` = tx block, followed by
/// descendant confirmation headers), checking PoW, difficulty floor, unbroken `prev_block_hash`
/// linkage, confirmation count, and Year-2106-safe `u64` timestamp unwrapping (`[H-05]`).
pub fn verify_btc_spv_header_chain(
    headers: &[[u8; BTC_HEADER_BYTES]],
    min_confirmations: u16,
    min_pow_zero_bits: u32,
    max_target_be: Option<&[u8; 32]>,
    expected_prev_block_hash_le: Option<&[u8; 32]>,
    reference_unix_u64: u64,
) -> Result<VerifiedBtcHeaderChain, BtcSpvError> {
    if min_confirmations == 0 {
        return Err(BtcSpvError::InvalidMinConfirmations);
    }
    if headers.is_empty() {
        return Err(BtcSpvError::EmptyHeaderChain);
    }
    if headers.len() > MAX_BTC_SPV_HEADER_CHAIN_LEN {
        return Err(BtcSpvError::HeaderChainTooLong);
    }
    if headers.len() < usize::from(min_confirmations) {
        return Err(BtcSpvError::InsufficientConfirmations);
    }
    if let Some(anchor) = expected_prev_block_hash_le
        && btc_header_prev_block_hash_le(&headers[0]) != *anchor
    {
        return Err(BtcSpvError::AnchorMismatch);
    }

    let tx_block_hash_le = verify_btc_header_pow(&headers[0], min_pow_zero_bits, max_target_be)?;
    let tx_block_merkle_root_le = btc_header_merkle_root_le(&headers[0]);
    let tx_block_time_unix =
        btc_ntime_to_unix_u64(btc_header_ntime(&headers[0]), reference_unix_u64);

    let mut prev_hash_le = tx_block_hash_le;
    for header in &headers[1..] {
        if btc_header_prev_block_hash_le(header) != prev_hash_le {
            return Err(BtcSpvError::BrokenChainContinuity);
        }
        prev_hash_le = verify_btc_header_pow(header, min_pow_zero_bits, max_target_be)?;
    }

    let tip = &headers[headers.len() - 1];
    let tip_block_time_unix = btc_ntime_to_unix_u64(btc_header_ntime(tip), reference_unix_u64);

    let confirmations =
        u16::try_from(headers.len()).map_err(|_| BtcSpvError::HeaderChainTooLong)?;
    Ok(VerifiedBtcHeaderChain {
        tx_block_hash_le,
        tx_block_merkle_root_le,
        tx_block_time_unix,
        tip_block_hash_le: prev_hash_le,
        tip_block_time_unix,
        confirmations,
    })
}

/// Verifies a pure double-SHA-256 Bitcoin Merkle inclusion proof against `block_merkle_root`,
/// rejecting zero txids, oversized branches, out-of-range `tx_index` bits, and CVE-2012-2459
/// duplicate right-child malleability.
#[must_use]
pub fn verify_btc_merkle_branch(
    txid_le: &[u8; 32],
    tx_index: u32,
    merkle_branch: &[[u8; 32]],
    block_merkle_root: &[u8; 32],
) -> bool {
    let depth = merkle_branch.len();
    if depth > MAX_BTC_SPV_MERKLE_BRANCH_LEN || *txid_le == [0u8; 32] {
        return false;
    }
    if depth < 32 && (tx_index >> depth) != 0 {
        return false;
    }
    let mut current = *txid_le;
    let mut idx = tx_index;
    let mut pair = [0u8; 64];
    for sibling in merkle_branch {
        if (idx & 1) == 0 {
            pair[0..32].copy_from_slice(&current);
            pair[32..64].copy_from_slice(sibling);
        } else {
            // Reject CVE-2012-2459 duplicate right-child malleability.
            if current == *sibling {
                return false;
            }
            pair[0..32].copy_from_slice(sibling);
            pair[32..64].copy_from_slice(&current);
        }
        current = sha256d(&pair);
        idx >>= 1;
    }
    current == *block_merkle_root
}

/// Trustless Bitcoin SPV claim witness (`Stage-2 #6b`, hardened for `[H-05]`) proving both:
/// 1. Inclusion of `expected_btc_txid_le` inside `header_chain[0]`'s Merkle root via double-SHA-256.
/// 2. Proof-of-work validity, difficulty floor, unbroken chain continuity, and `>= expected_min_confirmations`
///    confirmation depth across `header_chain`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcSpvClaimWitness {
    /// Expected Bitcoin transaction ID in internal little-endian byte order.
    pub expected_btc_txid_le: [u8; 32],
    /// Minimum confirmation depth required by the HTLC policy (`>= 1`).
    pub expected_min_confirmations: u16,
    /// Merkle authentication branch siblings from leaf level upward (max 32).
    pub merkle_branch: Vec<[u8; 32]>,
    /// Zero-based transaction index within `header_chain[0]`.
    pub tx_index: u32,
    /// Consecutive 80-byte Bitcoin block headers starting with the block containing the claim
    /// transaction (`header_chain[0]`) followed by descendant confirmation headers (`[H-05]`).
    pub header_chain: Vec<[u8; BTC_HEADER_BYTES]>,
}

impl BtcSpvClaimWitness {
    /// Fixed prefix byte size (`txid(32) + min_conf(2) + tx_index(4) + branch_len(1) = 39`).
    pub const HEADER_LEN: usize = 32 + 2 + 4 + 1;

    /// Canonical encoding:
    /// `expected_btc_txid_le(32) || expected_min_confirmations(2 LE) || tx_index(4 LE) || branch_len(1) || branch(32 * branch_len) || header_count(2 LE) || headers(80 * header_count)`.
    ///
    /// Returns `None` if `expected_min_confirmations == 0`, `merkle_branch.len() > 32`, or
    /// `header_chain.is_empty() || header_chain.len() > MAX_BTC_SPV_HEADER_CHAIN_LEN`.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.expected_min_confirmations == 0
            || self.merkle_branch.len() > MAX_BTC_SPV_MERKLE_BRANCH_LEN
            || self.header_chain.is_empty()
            || self.header_chain.len() > MAX_BTC_SPV_HEADER_CHAIN_LEN
        {
            return None;
        }
        let branch_len = u8::try_from(self.merkle_branch.len()).ok()?;
        let header_count = u16::try_from(self.header_chain.len()).ok()?;
        let total = Self::HEADER_LEN
            .checked_add(self.merkle_branch.len().checked_mul(32)?)?
            .checked_add(2)?
            .checked_add(self.header_chain.len().checked_mul(BTC_HEADER_BYTES)?)?;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.expected_btc_txid_le);
        out.extend_from_slice(&self.expected_min_confirmations.to_le_bytes());
        out.extend_from_slice(&self.tx_index.to_le_bytes());
        out.push(branch_len);
        for node in &self.merkle_branch {
            out.extend_from_slice(node);
        }
        out.extend_from_slice(&header_count.to_le_bytes());
        for header in &self.header_chain {
            out.extend_from_slice(header);
        }
        Some(out)
    }

    /// Decodes a canonical [`BtcSpvClaimWitness`], enforcing the 32-level branch cap,
    /// `expected_min_confirmations >= 1`, `1..=MAX_BTC_SPV_HEADER_CHAIN_LEN` headers, and exact length.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::HEADER_LEN + 2 {
            return None;
        }
        let expected_btc_txid_le: [u8; 32] = bytes[0..32].try_into().ok()?;
        let expected_min_confirmations = u16::from_le_bytes(bytes[32..34].try_into().ok()?);
        if expected_min_confirmations == 0 {
            return None;
        }
        let tx_index = u32::from_le_bytes(bytes[34..38].try_into().ok()?);
        let branch_len = usize::from(bytes[38]);
        if branch_len > MAX_BTC_SPV_MERKLE_BRANCH_LEN {
            return None;
        }
        let header_count_off = Self::HEADER_LEN.checked_add(branch_len.checked_mul(32)?)?;
        let headers_start = header_count_off.checked_add(2)?;
        if bytes.len() < headers_start {
            return None;
        }
        let header_count = usize::from(u16::from_le_bytes(
            bytes[header_count_off..headers_start].try_into().ok()?,
        ));
        if header_count == 0 || header_count > MAX_BTC_SPV_HEADER_CHAIN_LEN {
            return None;
        }
        let expected_len =
            headers_start.checked_add(header_count.checked_mul(BTC_HEADER_BYTES)?)?;
        if bytes.len() != expected_len {
            return None;
        }
        let mut merkle_branch = Vec::with_capacity(branch_len);
        for i in 0..branch_len {
            let off = Self::HEADER_LEN + i * 32;
            let node: [u8; 32] = bytes[off..off + 32].try_into().ok()?;
            merkle_branch.push(node);
        }
        let mut header_chain = Vec::with_capacity(header_count);
        for i in 0..header_count {
            let off = headers_start + i * BTC_HEADER_BYTES;
            let header: [u8; BTC_HEADER_BYTES] =
                bytes[off..off + BTC_HEADER_BYTES].try_into().ok()?;
            header_chain.push(header);
        }
        Some(Self {
            expected_btc_txid_le,
            expected_min_confirmations,
            merkle_branch,
            tx_index,
            header_chain,
        })
    }

    /// Cryptographically verifies the Bitcoin header chain PoW, difficulty floor, chain continuity,
    /// confirmation depth, and Merkle inclusion of `expected_btc_txid_le` inside `header_chain[0]`.
    pub fn verify_with_rules(
        &self,
        min_pow_zero_bits: u32,
        max_target_be: Option<&[u8; 32]>,
        expected_prev_block_hash_le: Option<&[u8; 32]>,
        reference_unix_u64: u64,
    ) -> Result<VerifiedBtcHeaderChain, BtcSpvError> {
        let verified = verify_btc_spv_header_chain(
            &self.header_chain,
            self.expected_min_confirmations,
            min_pow_zero_bits,
            max_target_be,
            expected_prev_block_hash_le,
            reference_unix_u64,
        )?;
        if !verify_btc_merkle_branch(
            &self.expected_btc_txid_le,
            self.tx_index,
            &self.merkle_branch,
            &verified.tx_block_merkle_root_le,
        ) {
            return Err(BtcSpvError::InvalidMerkleProof);
        }
        Ok(verified)
    }

    /// Verifies `self` under Bitcoin Mainnet PoW rules ([`BTC_MAINNET_MIN_POW_ZERO_BITS`] = 68 and
    /// [`BTC_MAINNET_POW_LIMIT_BITS`]).
    pub fn verify_mainnet(
        &self,
        expected_prev_block_hash_le: Option<&[u8; 32]>,
        reference_unix_u64: u64,
    ) -> Result<VerifiedBtcHeaderChain, BtcSpvError> {
        let pow_limit = expand_btc_compact_target(BTC_MAINNET_POW_LIMIT_BITS);
        self.verify_with_rules(
            BTC_MAINNET_MIN_POW_ZERO_BITS,
            pow_limit.as_ref(),
            expected_prev_block_hash_le,
            reference_unix_u64,
        )
    }

    /// Verifies `self` AND checks the raw Bitcoin transaction serialization against 64-byte
    /// leaf/internal-node Merkle confusion (`[H-05]`).
    pub fn verify_with_raw_tx(
        &self,
        raw_btc_tx: &[u8],
        min_pow_zero_bits: u32,
        max_target_be: Option<&[u8; 32]>,
        expected_prev_block_hash_le: Option<&[u8; 32]>,
        reference_unix_u64: u64,
    ) -> Result<VerifiedBtcHeaderChain, BtcSpvError> {
        if raw_btc_tx.len() < BTC_MIN_TX_BYTES
            || raw_btc_tx.len() == BTC_FORBIDDEN_AMBIGUOUS_TX_BYTES
        {
            return Err(BtcSpvError::InvalidRawTransaction);
        }
        if sha256d(raw_btc_tx) != self.expected_btc_txid_le {
            return Err(BtcSpvError::TxidMismatch);
        }
        self.verify_with_rules(
            min_pow_zero_bits,
            max_target_be,
            expected_prev_block_hash_le,
            reference_unix_u64,
        )
    }

    /// Verifies `self` AND enforces that the verified inclusion block's Year-2106-safe `u64`
    /// timestamp does not exceed `htlc_expiry_unix`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_before_expiry(
        &self,
        min_pow_zero_bits: u32,
        max_target_be: Option<&[u8; 32]>,
        expected_prev_block_hash_le: Option<&[u8; 32]>,
        reference_unix_u64: u64,
        htlc_expiry_unix: u64,
    ) -> Result<VerifiedBtcHeaderChain, BtcSpvError> {
        let verified = self.verify_with_rules(
            min_pow_zero_bits,
            max_target_be,
            expected_prev_block_hash_le,
            reference_unix_u64,
        )?;
        if verified.tx_block_time_unix > htlc_expiry_unix {
            return Err(BtcSpvError::BlockAfterExpiry);
        }
        Ok(verified)
    }
}

/// Verifies a [`BtcSpvClaimWitness`] under Bitcoin Mainnet PoW rules (`>= 68` leading zero bits,
/// valid `nBits`, unbroken confirmation header chain, and verified Merkle branch matching
/// `block_merkle_root`).
///
/// For test/devnet PoW rules or anchor/expiry binding, use [`BtcSpvClaimWitness::verify_with_rules`]
/// or [`BtcSpvClaimWitness::verify_before_expiry`].
#[must_use]
pub fn verify_btc_spv_witness(witness: &BtcSpvClaimWitness, block_merkle_root: &[u8; 32]) -> bool {
    witness
        .verify_mainnet(None, 0)
        .is_ok_and(|v| v.tx_block_merkle_root_le == *block_merkle_root)
}

/// Verifies both Bitcoin Mainnet PoW header-chain SPV inclusion and that `observed_confirmations`
/// meets `witness.expected_min_confirmations`.
#[must_use]
pub fn verify_btc_spv_witness_with_confirmations(
    witness: &BtcSpvClaimWitness,
    block_merkle_root: &[u8; 32],
    observed_confirmations: u16,
) -> bool {
    observed_confirmations >= witness.expected_min_confirmations
        && verify_btc_spv_witness(witness, block_merkle_root)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mine_btc_header(
        prev_block_le: [u8; 32],
        merkle_root_le: [u8; 32],
        ntime: u32,
        nbits: u32,
    ) -> [u8; BTC_HEADER_BYTES] {
        let target_be = expand_btc_compact_target(nbits).expect("valid test nBits");
        let mut hdr = [0u8; BTC_HEADER_BYTES];
        hdr[0..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
        hdr[4..36].copy_from_slice(&prev_block_le);
        hdr[36..68].copy_from_slice(&merkle_root_le);
        hdr[68..72].copy_from_slice(&ntime.to_le_bytes());
        hdr[72..76].copy_from_slice(&nbits.to_le_bytes());
        for nonce in 0u32.. {
            hdr[76..80].copy_from_slice(&nonce.to_le_bytes());
            let mut h_be = sha256d(&hdr);
            h_be.reverse();
            if h_be <= target_be {
                return hdr;
            }
        }
        unreachable!("test nBits must be mineable")
    }

    fn mine_chain(
        anchor_le: [u8; 32],
        merkle_root_le: [u8; 32],
        start_ntime: u32,
        nbits: u32,
        count: usize,
    ) -> Vec<[u8; BTC_HEADER_BYTES]> {
        let mut chain = Vec::with_capacity(count);
        let mut prev = anchor_le;
        for i in 0..count {
            let mr = if i == 0 {
                merkle_root_le
            } else {
                sha256d(&(i as u64).to_le_bytes())
            };
            let hdr = mine_btc_header(prev, mr, start_ntime.wrapping_add((i as u32) * 600), nbits);
            prev = btc_header_hash_le(&hdr);
            chain.push(hdr);
        }
        chain
    }

    #[test]
    fn htlc_preimage_verifies_against_hashlock() {
        let (preimage, hashlock) = generate_htlc_secret(&[0x71; 32]);
        assert!(verify_htlc_preimage(&preimage, &hashlock));
        assert!(!verify_htlc_preimage(&[0u8; 32], &hashlock));
    }

    #[test]
    fn btc_spv_claim_witness_verifies_pow_headers_merkle_and_rejects_forgeries() {
        // Test target with 8 leading zero bits: `target_be = [0x00, 0xff, 0xff, 0..]` (`~256` hashes/block).
        const TEST_NBITS_8Z: u32 = 0x2000_ffff;
        const TEST_NBITS_EASY_1Z: u32 = 0x207f_ffff;
        let anchor = [0xaa; 32];
        let ref_unix = 1_800_000_000u64;

        let raw_tx = [0x42u8; 96]; // valid non-64-byte raw Bitcoin transaction
        let tx0 = sha256d(b"btc-coinbase-tx");
        let tx1 = sha256d(&raw_tx);
        let tx2 = sha256d(b"btc-third-tx");

        let hash_pair = |l: &[u8; 32], r: &[u8; 32]| {
            let mut buf = [0u8; 64];
            buf[0..32].copy_from_slice(l);
            buf[32..64].copy_from_slice(r);
            sha256d(&buf)
        };

        // Odd 3-tx Bitcoin block: level 1 is [H(tx0, tx1), H(tx2, tx2)], root = H(n01, n22).
        let n01 = hash_pair(&tx0, &tx1);
        let n22 = hash_pair(&tx2, &tx2);
        let root = hash_pair(&n01, &n22);

        let headers = mine_chain(anchor, root, ref_unix as u32, TEST_NBITS_8Z, 3);
        let w1 = BtcSpvClaimWitness {
            expected_btc_txid_le: tx1,
            expected_min_confirmations: 3,
            merkle_branch: alloc::vec![tx0, n22],
            tx_index: 1,
            header_chain: headers.clone(),
        };

        // Canonical encode/decode roundtrip + trailing-byte rejection.
        let raw = w1.encode().unwrap();
        assert_eq!(BtcSpvClaimWitness::decode(&raw), Some(w1.clone()));
        let mut trailing = raw.clone();
        trailing.push(0);
        assert!(BtcSpvClaimWitness::decode(&trailing).is_none());

        // Valid mined header chain passes verification + raw tx check + expiry check.
        let verified = w1
            .verify_with_raw_tx(&raw_tx, 8, None, Some(&anchor), ref_unix)
            .expect("valid PoW SPV witness must verify");
        assert_eq!(verified.confirmations, 3);
        assert_eq!(verified.tx_block_merkle_root_le, root);
        assert_eq!(verified.tx_block_time_unix, ref_unix);
        assert_eq!(verified.tip_block_time_unix, ref_unix + 1_200);
        assert!(
            w1.verify_before_expiry(8, None, Some(&anchor), ref_unix, ref_unix)
                .is_ok()
        );
        assert_eq!(
            w1.verify_before_expiry(8, None, Some(&anchor), ref_unix, ref_unix - 1),
            Err(BtcSpvError::BlockAfterExpiry)
        );

        // 1. Forged header (tampered nonce breaking PoW) is rejected!
        let mut forged_pow = w1.clone();
        forged_pow.header_chain[0][76] ^= 0xff;
        assert_eq!(
            forged_pow.verify_with_rules(8, None, Some(&anchor), ref_unix),
            Err(BtcSpvError::InsufficientPow)
        );

        // 2. Low-PoW header (mined at easy 1-bit target when floor is 8 bits) is rejected!
        let easy_headers = mine_chain(anchor, root, ref_unix as u32, TEST_NBITS_EASY_1Z, 3);
        let low_pow = BtcSpvClaimWitness {
            header_chain: easy_headers,
            ..w1.clone()
        };
        assert_eq!(
            low_pow.verify_with_rules(8, None, Some(&anchor), ref_unix),
            Err(BtcSpvError::DifficultyBelowFloor)
        );
        // Mainnet verifier (`>= 68` zero bits) unconditionally rejects synthetic 8-bit headers.
        assert!(!verify_btc_spv_witness(&w1, &root));
        assert!(!verify_btc_spv_witness_with_confirmations(&w1, &root, 6));

        // 3. Broken chain continuity (`prev_block_hash != prev_header_hash`) is rejected!
        let mut broken_link = w1.clone();
        let bad_child = mine_btc_header(
            [0xee; 32],
            sha256d(b"detached"),
            (ref_unix as u32) + 600,
            TEST_NBITS_8Z,
        );
        broken_link.header_chain[1] = bad_child;
        assert_eq!(
            broken_link.verify_with_rules(8, None, Some(&anchor), ref_unix),
            Err(BtcSpvError::BrokenChainContinuity)
        );

        // 4. Insufficient confirmation headers (< expected_min_confirmations) is rejected!
        let mut short_chain = w1.clone();
        short_chain.header_chain.pop();
        assert_eq!(
            short_chain.verify_with_rules(8, None, Some(&anchor), ref_unix),
            Err(BtcSpvError::InsufficientConfirmations)
        );

        // 5. Empty header chain is rejected on encode, decode, and verify!
        let mut empty_headers = w1.clone();
        empty_headers.header_chain.clear();
        assert!(empty_headers.encode().is_none());
        assert_eq!(
            empty_headers.verify_with_rules(8, None, Some(&anchor), ref_unix),
            Err(BtcSpvError::EmptyHeaderChain)
        );

        // 6. Anchor mismatch is rejected!
        assert_eq!(
            w1.verify_with_rules(8, None, Some(&[0xbb; 32]), ref_unix),
            Err(BtcSpvError::AnchorMismatch)
        );

        // 7. Invalid nBits (zero, negative bit set, overflow) rejected cleanly!
        for bad_nbits in [0u32, 0x1d80_ffff, 0x2300_0001, 0x2200_0100, 0x0100_0000] {
            assert!(expand_btc_compact_target(bad_nbits).is_none());
        }

        // 8. CVE-2012-2459 duplicate right-child malleability is rejected!
        let w2_valid = BtcSpvClaimWitness {
            expected_btc_txid_le: tx2,
            expected_min_confirmations: 3,
            merkle_branch: alloc::vec![tx2, n01],
            tx_index: 2,
            header_chain: headers.clone(),
        };
        assert!(
            w2_valid
                .verify_with_rules(8, None, Some(&anchor), ref_unix)
                .is_ok()
        );
        let w3_forged = BtcSpvClaimWitness {
            tx_index: 3,
            ..w2_valid
        };
        assert_eq!(
            w3_forged.verify_with_rules(8, None, Some(&anchor), ref_unix),
            Err(BtcSpvError::InvalidMerkleProof)
        );

        // 9. 64-byte raw transaction (leaf/internal Merkle node ambiguity) is rejected!
        let ambiguous_64b = [0x11u8; 64];
        let ambig_txid = sha256d(&ambiguous_64b);
        let ambig_headers = mine_chain(anchor, ambig_txid, ref_unix as u32, TEST_NBITS_8Z, 1);
        let ambig_w = BtcSpvClaimWitness {
            expected_btc_txid_le: ambig_txid,
            expected_min_confirmations: 1,
            merkle_branch: Vec::new(),
            tx_index: 0,
            header_chain: ambig_headers,
        };
        assert_eq!(
            ambig_w.verify_with_raw_tx(&ambiguous_64b, 8, None, Some(&anchor), ref_unix),
            Err(BtcSpvError::InvalidRawTransaction)
        );
    }

    #[test]
    fn btc_ntime_handles_year_2106_and_year_3027_rollovers_without_wrapping() {
        // Year 2106 boundary: `2^32 = 4_294_967_296` (2106-02-07T06:28:16Z).
        let boundary = 1u64 << 32;

        // Reference 16 seconds BEFORE rollover; block mined 32 seconds AFTER rollover (`nTime = 32`).
        let before_ref = boundary - 16;
        assert_eq!(btc_ntime_to_unix_u64(32, before_ref), boundary + 32);

        // Reference 32 seconds AFTER rollover; block mined 16 seconds BEFORE rollover (`nTime = u32::MAX - 15`).
        let after_ref = boundary + 32;
        assert_eq!(
            btc_ntime_to_unix_u64(u32::MAX - 15, after_ref),
            boundary - 16
        );

        // Year 3027 (`~33_355_600_000`, 7 full `2^32` wraparounds past 1970).
        let year_3027_unix = 33_355_600_000u64;
        let block_unix = year_3027_unix + 600;
        let block_ntime_u32 = block_unix as u32;
        assert_eq!(
            btc_ntime_to_unix_u64(block_ntime_u32, year_3027_unix),
            block_unix
        );

        // End-to-end SPV HTLC timeout verification across the exact Year-2106 rollover!
        const TEST_NBITS_8Z: u32 = 0x2000_ffff;
        let txid = sha256d(b"btc-htlc-year-2106-tx");
        let anchor = [0x77; 32];
        // Block 0 at `boundary - 10` (`0xffff_fff6`), Block 1 at `boundary + 590` (`0x0000_024e`).
        let headers = mine_chain(anchor, txid, (boundary - 10) as u32, TEST_NBITS_8Z, 2);
        let w = BtcSpvClaimWitness {
            expected_btc_txid_le: txid,
            expected_min_confirmations: 2,
            merkle_branch: Vec::new(),
            tx_index: 0,
            header_chain: headers,
        };
        let verified = w
            .verify_before_expiry(8, None, Some(&anchor), boundary + 100, boundary + 3_600)
            .expect("Year-2106 rollover HTLC claim must verify");
        assert_eq!(verified.tx_block_time_unix, boundary - 10);
        assert_eq!(verified.tip_block_time_unix, boundary + 590);
        assert!(verified.tip_block_time_unix > verified.tx_block_time_unix);
        // Expiry BEFORE `boundary - 10` rejects cleanly (never wraps to 1970!).
        assert_eq!(
            w.verify_before_expiry(8, None, Some(&anchor), boundary + 100, boundary - 20),
            Err(BtcSpvError::BlockAfterExpiry)
        );
    }
}
