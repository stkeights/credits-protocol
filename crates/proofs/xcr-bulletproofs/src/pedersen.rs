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

//! Homomorphic Curve25519 Pedersen commitments (`v*B + r*H`) and hash-based blinded commitments.

use xcr_crypto::{EdwardsPoint, Scalar, domain_hash};
use xcr_primitives::{Amount, Hash32};

/// Blinded confidential note commitment hiding an `Amount` on-chain.
///
/// # Examples
///
/// ```
/// use xcr_bulletproofs::BlindedCommitment;
/// use xcr_primitives::Amount;
///
/// let blind = [0x42u8; 32];
/// let commit = BlindedCommitment::commit(Amount::from_bits(1_000), &blind);
/// assert!(commit.verify_opening(Amount::from_bits(1_000), &blind));
/// assert!(!commit.verify_opening(Amount::from_bits(999), &blind));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlindedCommitment(pub Hash32);

impl BlindedCommitment {
    pub fn commit(amount: Amount, blinding_factor: &[u8; 32]) -> Self {
        Self(domain_hash(
            "XCR.ZK.COMMIT.V1",
            &[&amount.bits().to_le_bytes(), blinding_factor],
        ))
    }

    #[must_use]
    pub fn verify_opening(&self, amount: Amount, blinding_factor: &[u8; 32]) -> bool {
        Self::commit(amount, blinding_factor) == *self
    }
}

/// Converts a `u128` amount (in bits) into a canonical Curve25519 scalar (`2^128 < l`).
#[inline]
pub(crate) const fn scalar_from_u128(v: u128) -> Scalar {
    let mut out = [0u8; 32];
    let b = v.to_le_bytes();
    let mut i = 0;
    while i < 16 {
        out[i] = b[i];
        i += 1;
    }
    Scalar(out)
}

/// Homomorphic Curve25519 Pedersen commitment (`v*B + r*H`).
///
/// # Quantum-Inflation L1 Prohibition (`[M-04]`)
///
/// Computationally binding ONLY under classical Curve25519 ECDLP. **MUST NOT** be activated for
/// post-quantum L1 Mainnet value conservation (use hash-based STARK commitments such as
/// [`BlindedCommitment`] or RPO-256 note commitments instead).
///
/// # Examples
///
/// ```
/// use xcr_bulletproofs::PedersenCommitment;
/// use xcr_crypto::Scalar;
/// use xcr_primitives::Amount;
///
/// let c = PedersenCommitment::commit(Amount::from_bits(500), Scalar::from_u64(7));
/// let bytes = c.to_bytes();
/// assert_eq!(PedersenCommitment::from_bytes(&bytes), Some(c));
/// assert!(c.is_torsion_free());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PedersenCommitment(pub EdwardsPoint);

impl PedersenCommitment {
    /// Explicit marker that Curve25519 Pedersen commitments are classical-only and prohibited on
    /// post-quantum L1 consensus (`[M-04]`).
    pub const DEPRECATED_CLASSICAL_ONLY: bool = crate::DEPRECATED_CLASSICAL_ONLY;

    /// Runtime L1 domain fence rejecting Mainnet / PQ-L1 chain domains (`[M-04]`).
    #[inline]
    pub fn assert_not_mainnet_l1(
        chain: &xcr_primitives::ChainDomain,
    ) -> Result<(), crate::PedersenDomainError> {
        crate::assert_not_mainnet_l1(chain)
    }

    /// Runtime domain fence rejecting Mainnet / PQ-L1 / consensus domain strings (`[M-04]`).
    #[inline]
    pub fn assert_classical_only_domain(domain: &str) -> Result<(), crate::PedersenDomainError> {
        crate::verify_rejects_pq_l1_domain(domain)
    }

    #[inline]
    pub fn commit(amount: Amount, blinding: Scalar) -> Self {
        let mut val_scalar = scalar_from_u128(amount.bits());
        let pt = EdwardsPoint::mul_double_ct(&val_scalar, &blinding);
        xcr_crypto::zeroize_bytes(&mut val_scalar.0);
        Self(pt)
    }

    #[inline]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Decodes a commitment, accepting only the canonical encoding of a point in the
    /// prime-order subgroup (XCR-20). A torsion component `T` would let `C + T` hash to a
    /// different leaf/output digest while cancelling under homomorphic sums.
    #[inline]
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        EdwardsPoint::from_bytes_torsion_free(bytes).map(Self)
    }

    /// `true` iff the in-memory point lies in the prime-order subgroup. Verifiers call it on
    /// commitments they did not decode themselves (the field is public).
    #[inline]
    pub fn is_torsion_free(&self) -> bool {
        self.0.is_torsion_free()
    }
}
