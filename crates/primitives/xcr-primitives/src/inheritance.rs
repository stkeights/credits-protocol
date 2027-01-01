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

//! A legacy (inheritance) split: who receives what share, and the limits on it.

use super::*;
use alloc::vec::Vec;

/// Maximum recipients (`people, charities, foundations, organisations`) in one `LegacySplitPolicy`.
pub const MAX_LEGACY_RECIPIENTS: usize = 32;

/// Exact basis-point sum (`10,000 bps == 100.00%`) required across all legacy recipients.
pub const LEGACY_BPS_TOTAL: u16 = 10_000;

/// Fixed plaintext capacity (`512` UTF-8 zero-padded bytes) of a per-recipient legacy personal note.
pub const LEGACY_NOTE_PLAIN_BYTES: usize = 512;

/// Fixed wire size (`12B` nonce + `512B` padded UTF-8 + `16B` ChaCha20-Poly1305 tag = `540` bytes)
/// of every per-recipient quantum-encrypted personal note, hiding whether a note was written.
pub const LEGACY_NOTE_SEALED_BYTES: usize = 540;

/// Current schema version for [`LegacySplitPolicy`].
pub const LEGACY_POLICY_VERSION_V1: u8 = 1;

/// KEM algorithm tag for ML-KEM-768 (`1,088`-byte ciphertext).
pub const KEM_ALG_ML_KEM_768: u8 = 1;

/// KEM algorithm tag for ML-KEM-1024 (`1,568`-byte ciphertext).
pub const KEM_ALG_ML_KEM_1024: u8 = 2;

/// ML-KEM-768 ciphertext byte length when a legacy allocation uses stealth/post-quantum wrapping.
pub const LEGACY_KEM_CT_BYTES: usize = 1_088;

/// ML-KEM-1024 ciphertext byte length when a legacy allocation uses ML-KEM-1024 wrapping.
pub const LEGACY_KEM_CT_ML_KEM_1024_BYTES: usize = 1_568;

/// Validation errors for a [`LegacySplitPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyPolicyError {
    UnsupportedVersion,
    EmptyRecipients,
    TooManyRecipients,
    ZeroShareBps,
    ShareBpsSumMismatch { actual_sum: u32 },
    InvalidDeedsRecipientIndex,
    InvalidKemCiphertextLen,
    UnsupportedKemAlgorithm { kem_alg: u8 },
    UnexpectedStealthMetadataWithoutKem,
    DuplicateDestination,
    SelfDestination,
    ZeroDestination,
    InactivityWindowOutOfBounds,
    GraceWindowOutOfBounds,
}

impl fmt::Display for LegacyPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion => write!(
                f,
                "unsupported legacy split policy version (expected {LEGACY_POLICY_VERSION_V1})"
            ),
            Self::EmptyRecipients => f.write_str("legacy policy requires at least 1 recipient"),
            Self::TooManyRecipients => write!(
                f,
                "legacy policy allows at most {MAX_LEGACY_RECIPIENTS} recipients"
            ),
            Self::ZeroShareBps => {
                f.write_str("every legacy recipient must receive at least 1 bps (0.01%)")
            }
            Self::ShareBpsSumMismatch { actual_sum } => write!(
                f,
                "legacy recipient percentages must total 100.00% (10,000 bps, got {actual_sum} bps)"
            ),
            Self::InvalidDeedsRecipientIndex => {
                f.write_str("deeds_recipient_index is out of bounds for allocations")
            }
            Self::InvalidKemCiphertextLen => {
                f.write_str("legacy kem_ciphertext length does not match kem_alg")
            }
            Self::UnsupportedKemAlgorithm { kem_alg } => {
                write!(f, "unsupported legacy kem_alg tag ({kem_alg})")
            }
            Self::UnexpectedStealthMetadataWithoutKem => f.write_str(
                "legacy allocation has non-zero ephemeral_pub or view_tag without kem_ciphertext",
            ),
            Self::DuplicateDestination => {
                f.write_str("legacy policy contains duplicate recipient destinations")
            }
            Self::SelfDestination => {
                f.write_str("legacy policy recipient destination cannot equal policy owner")
            }
            Self::ZeroDestination => {
                f.write_str("legacy policy recipient destination cannot be the zero address")
            }
            Self::InactivityWindowOutOfBounds => {
                f.write_str("legacy inactivity_epochs is outside the network's allowed bounds")
            }
            Self::GraceWindowOutOfBounds => {
                f.write_str("legacy grace_epochs is outside the network's allowed bounds")
            }
        }
    }
}

/// One recipient entry in a multi-recipient [`LegacySplitPolicy`].
///
/// When derived from a recipient's stealth address (`address/private:`) or `@handle.xcr`, `destination`
/// is a fresh one-time stealth address (`kem_ciphertext` = 1,088 bytes for ML-KEM-768 or 1,568 bytes
/// for ML-KEM-1024) so **nobody on-chain can tell who is in the plan or what percentage they receive
/// while the owner is alive**, and wallets strictly ignore unfinalized policies until distribution
/// completes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyAllocation {
    /// One-time stealth destination address (recommended) or direct Account / multisig `Address`.
    pub destination: Address,
    /// Exact share in basis points (`1..=10,000`, summing to `10,000` across the policy).
    pub share_bps: u16,
    /// Post-quantum KEM algorithm tag (default [`KEM_ALG_ML_KEM_768`] = `1`).
    pub kem_alg: u8,
    /// X25519 ephemeral public key (`[0; 32]` when targeting a direct non-stealth Account).
    pub ephemeral_pub: [u8; 32],
    /// 1-byte stealth view tag (`0` when targeting a direct non-stealth Account).
    pub view_tag: u8,
    /// Optional KEM ciphertext wrapping both stealth shared secret and note key.
    pub kem_ciphertext: Vec<u8>,
    /// Fixed `540`-byte ChaCha20-Poly1305 ciphertext (`12B` nonce + `512B` padded UTF-8 + `16B` tag).
    pub sealed_note: [u8; LEGACY_NOTE_SEALED_BYTES],
}

/// On-chain Heartbeat Legacy Split configuration attached to an owner's `Account` / `Vault`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacySplitPolicy {
    pub version: u8,
    pub owner: Address,
    pub allocations: Vec<LegacyAllocation>,
    pub inactivity_epochs: u64,
    pub grace_epochs: u64,
    pub deeds_recipient_index: u8,
    /// Optional SHA-256 commitment (`XCR.LEGACY.POOL_OWNER.V1`) to the owner's STARK pool `owner`
    /// digest so `SpendAir` Branch-B estate sweeps route 100% through this exact percentage table.
    pub pool_owner_commitment: Hash32,
}

impl LegacySplitPolicy {
    /// Validates recipient count, `10,000` bps conservation, stealth ciphertext sizes, and epoch windows.
    pub fn validate(
        &self,
        min_inactivity_epochs: u64,
        max_inactivity_epochs: u64,
        min_grace_epochs: u64,
        max_grace_epochs: u64,
    ) -> Result<(), LegacyPolicyError> {
        if self.version != LEGACY_POLICY_VERSION_V1 {
            return Err(LegacyPolicyError::UnsupportedVersion);
        }
        if self.allocations.is_empty() {
            return Err(LegacyPolicyError::EmptyRecipients);
        }
        if self.allocations.len() > MAX_LEGACY_RECIPIENTS {
            return Err(LegacyPolicyError::TooManyRecipients);
        }
        if (self.deeds_recipient_index as usize) >= self.allocations.len() {
            return Err(LegacyPolicyError::InvalidDeedsRecipientIndex);
        }
        if !(min_inactivity_epochs..=max_inactivity_epochs).contains(&self.inactivity_epochs) {
            return Err(LegacyPolicyError::InactivityWindowOutOfBounds);
        }
        if !(min_grace_epochs..=max_grace_epochs).contains(&self.grace_epochs) {
            return Err(LegacyPolicyError::GraceWindowOutOfBounds);
        }
        let mut sum: u32 = 0;
        for (i, a) in self.allocations.iter().enumerate() {
            if a.destination == Address::ZERO {
                return Err(LegacyPolicyError::ZeroDestination);
            }
            if a.destination == self.owner {
                return Err(LegacyPolicyError::SelfDestination);
            }
            if self.allocations[..i]
                .iter()
                .any(|prev| prev.destination == a.destination)
            {
                return Err(LegacyPolicyError::DuplicateDestination);
            }
            if a.share_bps == 0 {
                return Err(LegacyPolicyError::ZeroShareBps);
            }
            if a.kem_ciphertext.is_empty() {
                if a.ephemeral_pub != [0u8; 32] || a.view_tag != 0 {
                    return Err(LegacyPolicyError::UnexpectedStealthMetadataWithoutKem);
                }
            } else {
                let expected_len = match a.kem_alg {
                    KEM_ALG_ML_KEM_768 => LEGACY_KEM_CT_BYTES,
                    KEM_ALG_ML_KEM_1024 => LEGACY_KEM_CT_ML_KEM_1024_BYTES,
                    other => {
                        return Err(LegacyPolicyError::UnsupportedKemAlgorithm { kem_alg: other });
                    }
                };
                if a.kem_ciphertext.len() != expected_len {
                    return Err(LegacyPolicyError::InvalidKemCiphertextLen);
                }
            }
            sum += u32::from(a.share_bps);
        }
        if sum != u32::from(LEGACY_BPS_TOTAL) {
            return Err(LegacyPolicyError::ShareBpsSumMismatch { actual_sum: sum });
        }
        Ok(())
    }

    /// Splits `total` across `self.allocations` with zero dust lost (any `< N`-bit remainder goes
    /// deterministically to `allocations[0]`).
    pub fn split_amount(&self, total: Amount) -> Option<Vec<(Address, Amount)>> {
        let bps: Vec<u16> = self.allocations.iter().map(|a| a.share_bps).collect();
        let shares = split_bits_by_bps(total.bits(), &bps)?;
        Some(
            self.allocations
                .iter()
                .zip(shares)
                .map(|(a, bits)| (a.destination, Amount::from_bits(bits)))
                .collect(),
        )
    }
}

/// Deterministically divides `total_bits` across `bps_list` (`sum == 10,000`) using overflow-free
/// exact division so `out.iter().sum::<u128>() == total_bits` holds unconditionally up to
/// `u128::MAX`.
pub fn split_bits_by_bps(total_bits: u128, bps_list: &[u16]) -> Option<Vec<u128>> {
    if bps_list.is_empty() || bps_list.len() > MAX_LEGACY_RECIPIENTS {
        return None;
    }
    let mut bps_sum: u32 = 0;
    for &bps in bps_list {
        if bps == 0 {
            return None;
        }
        bps_sum += u32::from(bps);
    }
    if bps_sum != u32::from(LEGACY_BPS_TOTAL) {
        return None;
    }
    let denom = u128::from(LEGACY_BPS_TOTAL);
    let q = total_bits / denom;
    let r = total_bits % denom;
    let mut out = Vec::with_capacity(bps_list.len());
    let mut distributed: u128 = 0;
    for &bps in bps_list {
        let num = u128::from(bps);
        let part = q * num + (r * num) / denom;
        distributed = distributed.checked_add(part)?;
        out.push(part);
    }
    let remainder = total_bits.checked_sub(distributed)?;
    out[0] = out[0].checked_add(remainder)?;
    Some(out)
}
