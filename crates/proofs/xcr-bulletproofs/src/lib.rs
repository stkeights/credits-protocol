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

//! Confidential Commitments, **Curve25519 Pedersen Range Proofs**, and **Opt-In Encrypted
//! ISO-20022 Commercial Receipts**.
//!
//! > **QUANTUM-INFLATION L1 PROHIBITION (`[M-04]` / `DEPRECATED_CLASSICAL_ONLY`)**
//! >
//! > Curve25519 Pedersen commitments (`C = v*B + r*H`), Borromean range proofs (`RangeProof64`),
//! > logarithmic Inner-Product Bulletproofs (`BulletproofRange64`), and `ConfidentialTransferProof`
//! > rely on the classical hardness of Curve25519 ECDLP for **computational binding**. A quantum
//! > adversary capable of computing `d = log_B(H)` via Shor's algorithm can open any Pedersen
//! > commitment to an arbitrary value and mint undetectable inflation.
//! >
//! > **These Pedersen primitives are FORBIDDEN on post-quantum Layer-1 Mainnet consensus.**
//! > Mainnet L1 value conservation MUST use hash-based STARK commitments (`BlindedCommitment` /
//! > RPO-256 note commitments verified by `xcr-stark-circuits`). All consensus-adjacent callers
//! > MUST gate Pedersen verification through [`assert_not_mainnet_l1`] or
//! > [`verify_rejects_pq_l1_domain`].
//!
//! - Layer-1 transfers remain private and unfreezable by default.
//! - Proofs of Innocence (clean fund provenance, checked at the edge) are zero-knowledge STARKs
//!   bound to the shielded-pool notes a payment spends: `xcr_stark_circuits::association_set_proof`.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod borromean_range;
pub mod bulletproof;
pub mod confidential_balance;
pub mod iso20022_receipt;
pub mod pedersen;
#[cfg(test)]
pub(crate) mod torsion_vectors;

pub use borromean_range::{BitOrProof, RangeProof64};
pub use bulletproof::*;
pub use confidential_balance::ConfidentialTransferProof;
pub use iso20022_receipt::{EncryptedIso20022Receipt, ISO20022_PADDING_BUCKET_BYTES, Iso20022Memo};
pub use pedersen::{BlindedCommitment, PedersenCommitment};

/// Canonical serialized byte length of a 64-bit [`BulletproofRange64`] (`672` bytes).
pub const BULLETPROOF_64_BYTES: usize = BulletproofRange64::SERIALIZED_SIZE_64BIT;

/// Canonical serialized byte length of a compressed Curve25519 [`PedersenCommitment`] (`32` bytes).
pub const PEDERSEN_COMMITMENT_BYTES: usize = 32;

const _: () = {
    assert!(BULLETPROOF_64_BYTES == 672);
    assert!(PEDERSEN_COMMITMENT_BYTES == 32);
};

/// Explicit compile-time marker (`[M-04]`): Curve25519 Pedersen commitments and Bulletproofs /
/// Borromean range proofs are **classical-only** (computational binding breaks under Shor's
/// algorithm on Curve25519 ECDLP) and MUST NOT be activated on post-quantum Layer-1 consensus.
pub const DEPRECATED_CLASSICAL_ONLY: bool = true;

/// Explicit compile-time flag asserting that Pedersen commitments are forbidden on post-quantum
/// Layer-1 Mainnet consensus (`[M-04]`).
pub const PEDERSEN_L1_CONSENSUS_FORBIDDEN: bool = true;

/// Canonical ASCII-lowercase domain prefixes that are unconditionally prohibited from accepting
/// Curve25519 Pedersen / Bulletproof verification (`[M-04]`).
pub const PEDERSEN_PROHIBITED_PQ_L1_DOMAIN_PREFIXES: &[&str] = &[
    "mainnet",
    "xcr-mainnet",
    "xcr.mainnet",
    "xcr.l1.",
    "xcr.pq.l1.",
    "xcr.consensus.",
    "xcr.seal.",
    "l1-consensus",
    "pq-l1",
];

/// Error returned when a caller attempts to verify or activate Curve25519 Pedersen commitments or
/// Bulletproofs in a prohibited post-quantum L1 / Mainnet consensus domain (`[M-04]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PedersenDomainError {
    /// Target domain or chain is a Mainnet / post-quantum L1 / consensus context where classical
    /// ECDLP-bound Pedersen commitments would permit quantum inflation.
    ProhibitedPqL1Domain,
}

impl core::fmt::Display for PedersenDomainError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ProhibitedPqL1Domain => f.write_str(
                "Curve25519 Pedersen commitments/Bulletproofs are prohibited on post-quantum L1 / Mainnet consensus domains ([M-04])",
            ),
        }
    }
}

impl core::error::Error for PedersenDomainError {}

#[inline]
fn ascii_starts_with_ignore_case(haystack: &str, prefix: &str) -> bool {
    let h = haystack.as_bytes();
    let p = prefix.as_bytes();
    h.len() >= p.len() && h[..p.len()].eq_ignore_ascii_case(p)
}

#[inline]
fn ascii_contains_ignore_case(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Returns `true` if `domain` is empty/unlabelled or names a Mainnet, post-quantum L1, or
/// consensus context where Curve25519 Pedersen commitments are prohibited (`[M-04]`).
pub fn is_prohibited_pq_l1_domain(domain: &str) -> bool {
    let trimmed = domain.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("l1") {
        return true;
    }
    for prefix in PEDERSEN_PROHIBITED_PQ_L1_DOMAIN_PREFIXES {
        if ascii_starts_with_ignore_case(trimmed, prefix) {
            return true;
        }
    }
    for forbidden_token in [
        "mainnet",
        "pq-l1",
        "pq.l1",
        "l1-consensus",
        ".l1.",
        "consensus",
    ] {
        if ascii_contains_ignore_case(trimmed, forbidden_token) {
            return true;
        }
    }
    false
}

/// Runtime L1 consensus prohibition guard (`[M-04]`): returns
/// `Err(PedersenDomainError::ProhibitedPqL1Domain)` if `chain` is Mainnet, PQ-L1, or consensus.
pub fn assert_not_mainnet_l1(
    chain: &xcr_primitives::ChainDomain,
) -> Result<(), PedersenDomainError> {
    if is_prohibited_pq_l1_domain(chain.chain_id) {
        return Err(PedersenDomainError::ProhibitedPqL1Domain);
    }
    Ok(())
}

/// Runtime domain fence (`[M-04]`): rejects any Mainnet / PQ-L1 / consensus / empty domain string
/// so Pedersen commitments can never be silently activated on post-quantum L1.
///
/// # Examples
///
/// ```
/// use xcr_bulletproofs::{PedersenDomainError, verify_rejects_pq_l1_domain};
///
/// assert_eq!(
///     verify_rejects_pq_l1_domain("xcr-mainnet-2027"),
///     Err(PedersenDomainError::ProhibitedPqL1Domain),
/// );
/// assert_eq!(verify_rejects_pq_l1_domain("xcr.classical.ui.receipt.v1"), Ok(()));
/// ```
pub fn verify_rejects_pq_l1_domain(domain: &str) -> Result<(), PedersenDomainError> {
    if is_prohibited_pq_l1_domain(domain) {
        return Err(PedersenDomainError::ProhibitedPqL1Domain);
    }
    Ok(())
}

#[cfg(any(test, feature = "release-suite"))]
mod release_probe;

#[cfg(any(test, feature = "release-suite"))]
pub use release_probe::release_probe;

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_primitives::Amount;

    #[test]
    fn encrypted_iso20022_receipt_opens_only_with_its_view_key() {
        let memo = Iso20022Memo {
            message_id: "PACS-2026-0001".to_owned(),
            purpose_code: *b"GDDS",
            jurisdiction: "AU".to_owned(),
            invoice_ref: "INV-8841".to_owned(),
            tax_amount: Amount::from_chips(250).unwrap(),
        };
        let view_key = [0x55; 32];
        let wrong_key = [0x66; 32];
        let aad = b"tx:0001|epoch:7";
        let receipt = EncryptedIso20022Receipt::encrypt(&memo, &view_key, [0x12; 16], aad).unwrap();
        assert_eq!(receipt.decrypt(&view_key, aad).unwrap(), memo);
        assert!(receipt.decrypt(&wrong_key, aad).is_none());
        assert!(receipt.decrypt(&view_key, b"tx:other|epoch:7").is_none());
    }

    #[test]
    fn pedersen_l1_guard_blocks_mainnet_and_pq_l1_domains_and_allows_classical_only() {
        const {
            assert!(DEPRECATED_CLASSICAL_ONLY);
            assert!(PEDERSEN_L1_CONSENSUS_FORBIDDEN);
            assert!(PedersenCommitment::DEPRECATED_CLASSICAL_ONLY);
            assert!(RangeProof64::DEPRECATED_CLASSICAL_ONLY);
        }

        for forbidden in [
            "",
            "   ",
            "l1",
            "L1",
            "xcr-mainnet-2027",
            "XCR-MAINNET-2027",
            "xcr.mainnet.shielded",
            "xcr.l1.transfer",
            "XCR.PQ.L1.NOTES.V1",
            "xcr.consensus.epoch",
            "xcr.seal.header",
            "custom-l1-consensus",
            "wallet.pq-l1.tx",
        ] {
            assert!(
                is_prohibited_pq_l1_domain(forbidden),
                "expected prohibited domain: {forbidden:?}"
            );
            assert_eq!(
                verify_rejects_pq_l1_domain(forbidden),
                Err(PedersenDomainError::ProhibitedPqL1Domain),
                "expected Err for prohibited domain: {forbidden:?}"
            );
            assert_eq!(
                PedersenCommitment::assert_classical_only_domain(forbidden),
                Err(PedersenDomainError::ProhibitedPqL1Domain)
            );
        }

        let mainnet_chain = xcr_primitives::ChainDomain::new(
            "xcr-mainnet-2027",
            xcr_primitives::Hash32([0xaa; 32]),
        );
        assert_eq!(
            assert_not_mainnet_l1(&mainnet_chain),
            Err(PedersenDomainError::ProhibitedPqL1Domain)
        );
        assert_eq!(
            PedersenCommitment::assert_not_mainnet_l1(&mainnet_chain),
            Err(PedersenDomainError::ProhibitedPqL1Domain)
        );

        for allowed in [
            "xcr.classical.ui.blinding.v1",
            "offchain.auditor.pedersen.v1",
            "xcr-devnet-classical-bench",
        ] {
            assert!(!is_prohibited_pq_l1_domain(allowed));
            assert_eq!(verify_rejects_pq_l1_domain(allowed), Ok(()));
        }

        let offchain_chain = xcr_primitives::ChainDomain::new(
            "xcr-classical-offchain-auditor",
            xcr_primitives::Hash32([0xbb; 32]),
        );
        assert_eq!(assert_not_mainnet_l1(&offchain_chain), Ok(()));
        assert_eq!(
            PedersenCommitment::assert_not_mainnet_l1(&offchain_chain),
            Ok(())
        );
    }
}
