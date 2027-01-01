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

//! Planned digest widths (`CLAIM-SAFE-14`). Not the genesis [`super::Hash32`] wire type.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Unilateral edits to `ACTIVE_DIGEST_WIDTH` (`Bits256`) or commitment
//!   encodings fork mainnet; widening to `Bits384`/`Bits512` is safe ONLY via governed activation.
//!
//! The active width is 256 bits. 384-bit and 512-bit commitments round-trip as bytes so a
//! later era can widen a root without this type rewriting today's 32-byte hashes.

use alloc::vec::Vec;
/// Width of a state commitment, in bits.
///
/// ```
/// use xcr_primitives::{ACTIVE_DIGEST_WIDTH, DigestCommitment, DigestWidth};
///
/// assert_eq!(ACTIVE_DIGEST_WIDTH, DigestWidth::Bits256);
/// assert_eq!(DigestWidth::Bits384.byte_len(), 48);
/// let c = DigestCommitment::from_bytes(DigestWidth::Bits256, &[0xaa; 32]).unwrap();
/// assert_eq!(c.width(), DigestWidth::Bits256);
/// assert!(DigestCommitment::from_bytes(DigestWidth::Bits384, &[0xaa; 32]).is_none());
/// ```
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestWidth {
    Bits256 = 0,
    Bits384 = 1,
    Bits512 = 2,
}

/// Width in use for genesis commitments.
pub const ACTIVE_DIGEST_WIDTH: DigestWidth = DigestWidth::Bits256;

/// Byte length of a 384-bit post-SHA-256 digest (`SHA3-384` / `SHAKE256-384`, `[E-06]`).
pub const DIGEST_384_BYTES: usize = 48;

/// 384-bit digest payload (`SHA3-384` / `SHAKE256-384`) for Year-150 SHA-256 migration.
pub type Digest384 = [u8; DIGEST_384_BYTES];

impl DigestWidth {
    pub const fn bits(self) -> usize {
        match self {
            Self::Bits256 => 256,
            Self::Bits384 => 384,
            Self::Bits512 => 512,
        }
    }

    pub const fn byte_len(self) -> usize {
        self.bits() / 8
    }
}

/// A commitment at one of the three widths. Decoding the wrong length fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestCommitment {
    Bits256([u8; 32]),
    Bits384([u8; 48]),
    Bits512([u8; 64]),
}

impl DigestCommitment {
    pub const fn width(self) -> DigestWidth {
        match self {
            Self::Bits256(_) => DigestWidth::Bits256,
            Self::Bits384(_) => DigestWidth::Bits384,
            Self::Bits512(_) => DigestWidth::Bits512,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Bits256(b) => b,
            Self::Bits384(b) => b,
            Self::Bits512(b) => b,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }

    /// Decodes `bytes` as a commitment of `width`. The wrong length, or any other width, fails.
    pub fn from_bytes(width: DigestWidth, bytes: &[u8]) -> Option<Self> {
        if bytes.len() != width.byte_len() {
            return None;
        }
        match width {
            DigestWidth::Bits256 => Some(Self::Bits256(bytes.try_into().ok()?)),
            DigestWidth::Bits384 => Some(Self::Bits384(bytes.try_into().ok()?)),
            DigestWidth::Bits512 => Some(Self::Bits512(bytes.try_into().ok()?)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_width_round_trips_and_the_wrong_length_fails() {
        assert_eq!(ACTIVE_DIGEST_WIDTH, DigestWidth::Bits256);
        assert_eq!(ACTIVE_DIGEST_WIDTH.bits(), 256);
        assert_eq!(ACTIVE_DIGEST_WIDTH.byte_len(), 32);

        let cases = [
            DigestCommitment::Bits256([0x11; 32]),
            DigestCommitment::Bits384([0x22; 48]),
            DigestCommitment::Bits512([0x33; 64]),
        ];
        for commitment in cases {
            let bytes = commitment.to_bytes();
            assert_eq!(bytes.len(), commitment.width().byte_len());
            assert_eq!(
                DigestCommitment::from_bytes(commitment.width(), &bytes),
                Some(commitment)
            );
            assert!(
                DigestCommitment::from_bytes(commitment.width(), &bytes[..bytes.len() - 1])
                    .is_none()
            );
            assert!(DigestCommitment::from_bytes(commitment.width(), &[]).is_none());
        }

        let active = DigestCommitment::from_bytes(ACTIVE_DIGEST_WIDTH, &[0xab; 32]).unwrap();
        assert_eq!(active.width(), DigestWidth::Bits256);
        assert!(DigestCommitment::from_bytes(DigestWidth::Bits384, &[0xab; 32]).is_none());
        assert!(DigestCommitment::from_bytes(DigestWidth::Bits256, &[0xab; 48]).is_none());
        assert!(DigestCommitment::from_bytes(DigestWidth::Bits512, &[0xab; 48]).is_none());
    }
}
