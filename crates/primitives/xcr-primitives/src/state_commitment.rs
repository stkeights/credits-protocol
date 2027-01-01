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

//! Versioned cryptographic state-commitment envelope.
//!
//! Consensus digests on the wire today are naked [`Hash32`] values: those bytes are the
//! **V1_256 payload**. [`StateCommitment`] is the reserved agility surface (V2_384 / V3_512
//! suite IDs exist now; activation is signalled later and must not rewrite pinned V1 outputs).

use super::*;
use alloc::vec::Vec;

/// Versioned cryptographic state-commitment envelope (`docs/LONG_TERM_SUSTAINABILITY.md` #14),
/// allowing future protocol eras to widen state roots from 256-bit (`SHA-256` / `RPO-256`) to
/// 384-bit (`SHA-3-384`) or 512-bit (`SHA-3-512`) without rewriting wire structs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateCommitment {
    /// Genesis v1 256-bit state root (`tag = 1`, `32` bytes).
    V1_256(Hash32),
    /// Post-century 384-bit state root (`tag = 2`, `48` bytes).
    V2_384([u8; 48]),
    /// Maximum-margin 512-bit state root (`tag = 3`, `64` bytes).
    V3_512([u8; 64]),
}

impl StateCommitment {
    pub const TAG_V1_256: u8 = 1;
    pub const TAG_V2_384: u8 = 2;
    pub const TAG_V3_512: u8 = 3;

    /// Wraps a naked consensus digest as the genesis V1_256 envelope payload.
    #[inline]
    pub const fn v1(hash: Hash32) -> Self {
        Self::V1_256(hash)
    }

    #[inline]
    pub const fn as_v1_hash32(&self) -> Option<&Hash32> {
        match self {
            Self::V1_256(h) => Some(h),
            _ => None,
        }
    }

    /// Tagged V1 encoding (`tag ‖ hash32`) for freeze pins and future envelope activation.
    #[inline]
    pub fn v1_envelope_bytes(hash: &Hash32) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = Self::TAG_V1_256;
        out[1..].copy_from_slice(hash.as_bytes());
        out
    }

    #[inline]
    pub const fn bit_width(&self) -> u16 {
        match self {
            Self::V1_256(_) => 256,
            Self::V2_384(_) => 384,
            Self::V3_512(_) => 512,
        }
    }

    #[inline]
    pub const fn digest_width(&self) -> DigestWidth {
        match self {
            Self::V1_256(_) => DigestWidth::Bits256,
            Self::V2_384(_) => DigestWidth::Bits384,
            Self::V3_512(_) => DigestWidth::Bits512,
        }
    }

    #[inline]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::V1_256(_) => Self::TAG_V1_256,
            Self::V2_384(_) => Self::TAG_V2_384,
            Self::V3_512(_) => Self::TAG_V3_512,
        }
    }

    #[inline]
    pub fn payload_bytes(&self) -> &[u8] {
        match self {
            Self::V1_256(h) => h.as_bytes(),
            Self::V2_384(b) => b,
            Self::V3_512(b) => b,
        }
    }

    #[inline]
    pub fn is_zero(&self) -> bool {
        self.payload_bytes().iter().all(|&b| b == 0)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::V1_256(h) => {
                let mut out = Vec::with_capacity(33);
                out.push(Self::TAG_V1_256);
                out.extend_from_slice(h.as_bytes());
                out
            }
            Self::V2_384(b) => {
                let mut out = Vec::with_capacity(49);
                out.push(Self::TAG_V2_384);
                out.extend_from_slice(b);
                out
            }
            Self::V3_512(b) => {
                let mut out = Vec::with_capacity(65);
                out.push(Self::TAG_V3_512);
                out.extend_from_slice(b);
                out
            }
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (&tag, rest) = bytes.split_first()?;
        match tag {
            Self::TAG_V1_256 if rest.len() == 32 => {
                Some(Self::V1_256(Hash32::from_bytes(rest.try_into().ok()?)))
            }
            Self::TAG_V2_384 if rest.len() == 48 => Some(Self::V2_384(rest.try_into().ok()?)),
            Self::TAG_V3_512 if rest.len() == 64 => Some(Self::V3_512(rest.try_into().ok()?)),
            _ => None,
        }
    }
}

impl From<Hash32> for StateCommitment {
    #[inline]
    fn from(hash: Hash32) -> Self {
        Self::v1(hash)
    }
}

#[cfg(test)]
mod freeze_pins {
    use super::*;

    #[test]
    fn v1_v2_v3_envelope_tags_widths_and_round_trips_are_pinned() {
        assert_eq!(StateCommitment::TAG_V1_256, 1);
        assert_eq!(StateCommitment::TAG_V2_384, 2);
        assert_eq!(StateCommitment::TAG_V3_512, 3);

        let h = Hash32::from_bytes([0xab; 32]);
        let v1 = StateCommitment::v1(h);
        assert_eq!(v1.bit_width(), 256);
        assert_eq!(v1.as_v1_hash32(), Some(&h));
        assert_eq!(
            v1.to_bytes(),
            StateCommitment::v1_envelope_bytes(&h).to_vec()
        );
        assert_eq!(StateCommitment::from_bytes(&v1.to_bytes()), Some(v1));
        assert_eq!(StateCommitment::from(h), v1);

        let v2 = StateCommitment::V2_384([0xcd; 48]);
        assert_eq!(v2.bit_width(), 384);
        assert!(v2.as_v1_hash32().is_none());
        assert_eq!(StateCommitment::from_bytes(&v2.to_bytes()), Some(v2));

        let v3 = StateCommitment::V3_512([0xef; 64]);
        assert_eq!(v3.bit_width(), 512);
        assert_eq!(StateCommitment::from_bytes(&v3.to_bytes()), Some(v3));

        assert!(StateCommitment::from_bytes(&[9, 0]).is_none());
        assert!(StateCommitment::from_bytes(&[1, 0]).is_none()); // truncated V1
    }

    #[test]
    fn helper_methods_report_width_tag_payload_and_zero_state() {
        assert_eq!(ACTIVE_DIGEST_WIDTH, DigestWidth::Bits256);

        let v1_zero = StateCommitment::V1_256(Hash32::ZERO);
        let v2_zero = StateCommitment::V2_384([0u8; 48]);
        let v3_zero = StateCommitment::V3_512([0u8; 64]);

        assert_eq!(v1_zero.digest_width(), DigestWidth::Bits256);
        assert_eq!(v1_zero.tag(), StateCommitment::TAG_V1_256);
        assert_eq!(v1_zero.payload_bytes(), &[0u8; 32]);
        assert!(v1_zero.is_zero());

        assert_eq!(v2_zero.digest_width(), DigestWidth::Bits384);
        assert_eq!(v2_zero.tag(), StateCommitment::TAG_V2_384);
        assert_eq!(v2_zero.payload_bytes(), &[0u8; 48]);
        assert!(v2_zero.is_zero());

        assert_eq!(v3_zero.digest_width(), DigestWidth::Bits512);
        assert_eq!(v3_zero.tag(), StateCommitment::TAG_V3_512);
        assert_eq!(v3_zero.payload_bytes(), &[0u8; 64]);
        assert!(v3_zero.is_zero());

        let mut b32 = [0u8; 32];
        b32[31] = 1;
        let v1 = StateCommitment::v1(Hash32::from_bytes(b32));
        assert!(!v1.is_zero());
        assert_eq!(v1.payload_bytes(), &b32);
        assert_eq!(v1.to_bytes()[0], v1.tag());
        assert_eq!(&v1.to_bytes()[1..], v1.payload_bytes());
        assert_eq!(v1.payload_bytes().len(), v1.digest_width().byte_len());

        let mut b48 = [0u8; 48];
        b48[47] = 0x80;
        let v2 = StateCommitment::V2_384(b48);
        assert!(!v2.is_zero());
        assert_eq!(v2.payload_bytes(), &b48);
        assert_eq!(v2.to_bytes()[0], v2.tag());
        assert_eq!(&v2.to_bytes()[1..], v2.payload_bytes());
        assert_eq!(v2.payload_bytes().len(), v2.digest_width().byte_len());

        let mut b64 = [0u8; 64];
        b64[0] = 0x01;
        let v3 = StateCommitment::V3_512(b64);
        assert!(!v3.is_zero());
        assert_eq!(v3.payload_bytes(), &b64);
        assert_eq!(v3.to_bytes()[0], v3.tag());
        assert_eq!(&v3.to_bytes()[1..], v3.payload_bytes());
        assert_eq!(v3.payload_bytes().len(), v3.digest_width().byte_len());
    }
}
