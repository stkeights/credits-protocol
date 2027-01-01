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

//! Pure RPO-256 Fiat-Shamir sponge transcript for proof suite `0x05`
//! ([`crate::PROOF_SUITE_GOLDILOCKS_RPO256_V1`]).
//!
//! Operates directly on the 12-element Goldilocks RPO-256 state (`rate = 0..8`, `cap = 8..12`)
//! in overwrite mode so recursive verification inside a STARK AIR needs only 8-row RPO
//! permutation cycles with no SHA-256 bit decomposition.

use crate::field::{Fp, Fp3};
use crate::rpo::{self, CAPACITY_START, RATE_WIDTH, STATE_WIDTH};
use crate::transcript::FiatShamirTranscript;
use alloc::vec::Vec;

/// RPO domain separator placed in `cap[1]` (`state[9]`) at transcript initialization.
pub const DOMAIN_RPO_STARK_TRANSCRIPT: u64 = 0x5930_0000;

/// RPO domain separator for proof-of-work grinding when `grinding_bits > 0`.
pub const DOMAIN_RPO_STARK_POW: u64 = 0x5940_0000;

/// Capacity-word `cap[0]` tag added at the start of `absorb_elements`.
#[inline]
pub const fn absorb_elements_cap_delta(len: usize) -> u64 {
    (len as u64).wrapping_mul(2).wrapping_add(1)
}

/// Capacity-word `cap[0]` tag added at the start of `absorb` (byte slices).
#[inline]
pub const fn absorb_bytes_cap_delta(byte_len: usize) -> u64 {
    (byte_len as u64).wrapping_mul(2).wrapping_add(2)
}

/// Injectively packs arbitrary bytes into Goldilocks field elements at 7 bytes (56 bits) per
/// element, little-endian. Every packed value is strictly below `2^56 < P`.
pub fn pack_bytes_to_elements(bytes: &[u8]) -> Vec<Fp> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(bytes.len().div_ceil(7));
    for chunk in bytes.chunks(7) {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk);
        out.push(Fp::new(u64::from_le_bytes(buf)));
    }
    out
}

/// 12-element RPO-256 overwrite-mode Fiat-Shamir sponge.
#[derive(Clone, Debug)]
pub struct RpoTranscript {
    state: [Fp; STATE_WIDTH],
    squeeze_pos: usize,
}

impl RpoTranscript {
    /// Initializes a transcript with `DOMAIN_RPO_STARK_TRANSCRIPT` in `cap[1]` and absorbs
    /// `label` as a byte string.
    pub fn new(label: &[u8]) -> Self {
        let mut state = [Fp::ZERO; STATE_WIDTH];
        state[CAPACITY_START + 1] = Fp::new(DOMAIN_RPO_STARK_TRANSCRIPT);
        let mut tr = Self {
            state,
            squeeze_pos: RATE_WIDTH,
        };
        tr.absorb(label);
        tr
    }

    /// Returns the current 12-element sponge state (useful for testing and trace generation).
    #[inline]
    pub fn state(&self) -> &[Fp; STATE_WIDTH] {
        &self.state
    }

    fn absorb_raw(&mut self, elems: &[Fp], cap_delta: u64) {
        self.state[CAPACITY_START] += Fp::new(cap_delta);
        if elems.is_empty() {
            self.state[..RATE_WIDTH].fill(Fp::ZERO);
            rpo::permute(&mut self.state);
        } else {
            for chunk in elems.chunks(RATE_WIDTH) {
                self.state[..chunk.len()].copy_from_slice(chunk);
                self.state[chunk.len()..RATE_WIDTH].fill(Fp::ZERO);
                rpo::permute(&mut self.state);
            }
        }
        self.squeeze_pos = 0;
    }

    /// Absorbs an arbitrary byte slice (length- and type-separated from `absorb_elements`).
    pub fn absorb(&mut self, bytes: &[u8]) {
        let packed = pack_bytes_to_elements(bytes);
        self.absorb_raw(&packed, absorb_bytes_cap_delta(bytes.len()));
    }

    /// Absorbs native Goldilocks field elements directly in overwrite mode (8 per permutation).
    pub fn absorb_elements(&mut self, elems: &[Fp]) {
        self.absorb_raw(elems, absorb_elements_cap_delta(elems.len()));
    }

    /// Squeezes a single base-field element directly from the sponge rate (no rejection sampling).
    pub(crate) fn draw_fp(&mut self) -> Fp {
        if self.squeeze_pos >= RATE_WIDTH {
            rpo::permute(&mut self.state);
            self.squeeze_pos = 0;
        }
        let v = self.state[self.squeeze_pos];
        self.squeeze_pos += 1;
        v
    }

    /// Squeezes a cubic extension element (3 consecutive base-field elements).
    pub(crate) fn draw_fp3(&mut self) -> Fp3 {
        Fp3::new(self.draw_fp(), self.draw_fp(), self.draw_fp())
    }

    /// Extracts the low `log2(bound)` bits of a squeezed base-field element (`bound` power of two).
    pub(crate) fn draw_index(&mut self, bound: usize) -> usize {
        debug_assert!(bound.is_power_of_two());
        (self.draw_fp().value() as usize) & (bound - 1)
    }

    fn pow_ok(&self, nonce: u64, bits: u32) -> bool {
        let Some(nonce_fp) = Fp::from_canonical(nonce) else {
            return false;
        };
        if bits == 0 {
            return true;
        }
        let h = rpo::hash_elements_in_domain(
            &[
                self.state[CAPACITY_START],
                self.state[CAPACITY_START + 1],
                self.state[CAPACITY_START + 2],
                self.state[CAPACITY_START + 3],
                nonce_fp,
            ],
            Fp::new(DOMAIN_RPO_STARK_POW),
        );
        h[0].value().leading_zeros() >= bits
    }

    /// Finds the smallest canonical nonce satisfying `bits` leading zero bits in the PoW hash
    /// (always `0` when `bits == 0`), then absorbs it as a single field element.
    pub fn grind(&mut self, bits: u32) -> u64 {
        let nonce = if bits == 0 {
            0
        } else {
            crate::par::first_match(|n| self.pow_ok(n, bits))
        };
        self.absorb_elements(&[Fp::new(nonce)]);
        nonce
    }

    /// Checks a proof-of-work nonce and absorbs it as a single field element.
    #[must_use]
    pub fn check_pow(&mut self, nonce: u64, bits: u32) -> bool {
        let ok = self.pow_ok(nonce, bits);
        if let Some(nonce_fp) = Fp::from_canonical(nonce) {
            self.absorb_elements(&[nonce_fp]);
        }
        ok
    }
}

impl FiatShamirTranscript for RpoTranscript {
    #[inline]
    fn new(label: &[u8]) -> Self {
        Self::new(label)
    }

    #[inline]
    fn absorb(&mut self, bytes: &[u8]) {
        self.absorb(bytes);
    }

    #[inline]
    fn absorb_elements(&mut self, elems: &[Fp]) {
        self.absorb_elements(elems);
    }

    #[inline]
    fn draw_fp3(&mut self) -> Fp3 {
        self.draw_fp3()
    }

    #[inline]
    fn draw_index(&mut self, bound: usize) -> usize {
        self.draw_index(bound)
    }

    #[inline]
    fn grind(&mut self, bits: u32) -> u64 {
        self.grind(bits)
    }

    #[inline]
    fn check_pow(&mut self, nonce: u64, bits: u32) -> bool {
        self.check_pow(nonce, bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcript_determinism_separation_and_pow() {
        let mut a = RpoTranscript::new(b"label-a");
        let mut b = RpoTranscript::new(b"label-a");
        a.absorb_elements(&[Fp::new(1), Fp::new(2), Fp::new(3)]);
        b.absorb_elements(&[Fp::new(1), Fp::new(2), Fp::new(3)]);
        for _ in 0..20 {
            assert_eq!(a.draw_fp3(), b.draw_fp3());
        }

        // Trailing zero separation.
        let mut t1 = RpoTranscript::new(b"lbl");
        let mut t2 = RpoTranscript::new(b"lbl");
        t1.absorb_elements(&[Fp::new(1), Fp::new(2)]);
        t2.absorb_elements(&[Fp::new(1), Fp::new(2), Fp::ZERO]);
        assert_ne!(t1.draw_fp3(), t2.draw_fp3());

        // Bytes vs elements separation.
        let mut tb = RpoTranscript::new(b"lbl");
        let mut te = RpoTranscript::new(b"lbl");
        tb.absorb(&[]);
        te.absorb_elements(&[]);
        assert_ne!(tb.draw_fp3(), te.draw_fp3());

        // Boundary split separation.
        let mut s1 = RpoTranscript::new(b"lbl");
        let mut s2 = RpoTranscript::new(b"lbl");
        s1.absorb(b"ab");
        s1.absorb(b"c");
        s2.absorb(b"a");
        s2.absorb(b"bc");
        assert_ne!(s1.draw_fp3(), s2.draw_fp3());

        // PoW: 0 bits and 4 bits.
        let mut p0 = RpoTranscript::new(b"pow");
        let mut v0 = RpoTranscript::new(b"pow");
        assert_eq!(p0.grind(0), 0);
        assert!(v0.check_pow(0, 0));
        assert_eq!(p0.draw_index(512), v0.draw_index(512));

        let mut p4 = RpoTranscript::new(b"pow");
        let mut v4 = RpoTranscript::new(b"pow");
        let n = p4.grind(4);
        assert!(v4.check_pow(n, 4));
        assert_eq!(p4.draw_fp3(), v4.draw_fp3());
    }
}
