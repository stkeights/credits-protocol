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

//! Fiat-Shamir transcript over SHA-256: the prover's messages are absorbed in order, and every
//! verifier challenge is derived from everything absorbed before it.

use alloc::vec::Vec;
use xcr_crypto::{domain_hash, domain_hash_384};

use crate::field::{Fp, Fp3, P};

pub struct Transcript {
    state: [u8; 32],
    counter: u64,
}

impl Transcript {
    pub fn new(label: &[u8]) -> Self {
        Self {
            state: domain_hash("XCR.STARK.TRANSCRIPT.V1", &[label]).0,
            counter: 0,
        }
    }

    pub fn absorb(&mut self, bytes: &[u8]) {
        self.state = domain_hash("XCR.STARK.ABSORB.V1", &[&self.state, bytes]).0;
        self.counter = 0;
    }

    fn squeeze(&mut self) -> [u8; 32] {
        let block = domain_hash(
            "XCR.STARK.SQUEEZE.V1",
            &[&self.state, &self.counter.to_le_bytes()],
        );
        self.counter += 1;
        block.0
    }

    /// A uniform base-field element (rejection sampling, so no modular bias).
    pub(crate) fn draw_fp(&mut self) -> Fp {
        loop {
            let block = self.squeeze();
            let v = u64::from_le_bytes([
                block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
            ]);
            if v < P {
                return Fp::new(v);
            }
        }
    }

    pub(crate) fn draw_fp3(&mut self) -> Fp3 {
        Fp3::new(self.draw_fp(), self.draw_fp(), self.draw_fp())
    }

    /// A uniform index below `bound` (a power of two).
    pub(crate) fn draw_index(&mut self, bound: usize) -> usize {
        debug_assert!(bound.is_power_of_two());
        let block = self.squeeze();
        (u64::from_le_bytes([
            block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
        ]) as usize)
            & (bound - 1)
    }

    fn pow_ok(&self, nonce: u64, bits: u32) -> bool {
        let h = domain_hash("XCR.STARK.POW.V1", &[&self.state, &nonce.to_le_bytes()]);
        let lead = u64::from_be_bytes([
            h.0[0], h.0[1], h.0[2], h.0[3], h.0[4], h.0[5], h.0[6], h.0[7],
        ])
        .leading_zeros();
        lead >= bits
    }

    /// Proof of work: the prover finds a nonce whose hash with the transcript has `bits`
    /// leading zero bits, adding `bits` of security to the query phase.
    pub fn grind(&mut self, bits: u32) -> u64 {
        // On every core, in fixed blocks, so the nonce is the same smallest one a serial
        // search finds (and proofs don't change).
        let nonce = crate::par::first_match(|n| self.pow_ok(n, bits));
        self.absorb(&nonce.to_le_bytes());
        nonce
    }

    #[must_use]
    pub fn check_pow(&mut self, nonce: u64, bits: u32) -> bool {
        let ok = self.pow_ok(nonce, bits);
        self.absorb(&nonce.to_le_bytes());
        ok
    }
}

/// Fiat-Shamir transcript over SHA3-384 (`48 B` chaining state; 128-bit quantum BHT collision
/// resistance).
pub struct Transcript384 {
    state: [u8; 48],
    counter: u64,
}

impl Transcript384 {
    pub fn new(label: &[u8]) -> Self {
        Self {
            state: domain_hash_384("XCR.STARK.TRANSCRIPT.SHA3_384.V1", &[label]),
            counter: 0,
        }
    }

    pub fn absorb(&mut self, bytes: &[u8]) {
        self.state = domain_hash_384("XCR.STARK.ABSORB.SHA3_384.V1", &[&self.state, bytes]);
        self.counter = 0;
    }

    fn squeeze(&mut self) -> [u8; 48] {
        let block = domain_hash_384(
            "XCR.STARK.SQUEEZE.SHA3_384.V1",
            &[&self.state, &self.counter.to_le_bytes()],
        );
        self.counter += 1;
        block
    }

    pub(crate) fn draw_fp(&mut self) -> Fp {
        loop {
            let block = self.squeeze();
            let v = u64::from_le_bytes([
                block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
            ]);
            if v < P {
                return Fp::new(v);
            }
        }
    }

    pub(crate) fn draw_fp3(&mut self) -> Fp3 {
        Fp3::new(self.draw_fp(), self.draw_fp(), self.draw_fp())
    }

    pub(crate) fn draw_index(&mut self, bound: usize) -> usize {
        debug_assert!(bound.is_power_of_two());
        let block = self.squeeze();
        (u64::from_le_bytes([
            block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
        ]) as usize)
            & (bound - 1)
    }

    fn pow_ok(&self, nonce: u64, bits: u32) -> bool {
        let h = domain_hash_384(
            "XCR.STARK.POW.SHA3_384.V1",
            &[&self.state, &nonce.to_le_bytes()],
        );
        let lead =
            u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]).leading_zeros();
        lead >= bits
    }

    pub fn grind(&mut self, bits: u32) -> u64 {
        let nonce = crate::par::first_match(|n| self.pow_ok(n, bits));
        self.absorb(&nonce.to_le_bytes());
        nonce
    }

    #[must_use]
    pub fn check_pow(&mut self, nonce: u64, bits: u32) -> bool {
        let ok = self.pow_ok(nonce, bits);
        self.absorb(&nonce.to_le_bytes());
        ok
    }
}

/// Crate-internal abstraction over [`Transcript`] (SHA-256, suite `0x01`) and
/// [`Transcript384`] (SHA3-384, suite `0x02`) so prover and verifier share one implementation.
pub(crate) trait FiatShamirTranscript {
    fn new(label: &[u8]) -> Self;
    fn absorb(&mut self, bytes: &[u8]);
    fn absorb_elements(&mut self, elems: &[Fp]) {
        let mut buf = Vec::with_capacity(elems.len() * 8);
        for e in elems {
            buf.extend_from_slice(&e.value().to_le_bytes());
        }
        self.absorb(&buf);
    }
    fn draw_fp3(&mut self) -> Fp3;
    fn draw_index(&mut self, bound: usize) -> usize;
    fn grind(&mut self, bits: u32) -> u64;
    fn check_pow(&mut self, nonce: u64, bits: u32) -> bool;
}

impl FiatShamirTranscript for Transcript {
    #[inline]
    fn new(label: &[u8]) -> Self {
        Self::new(label)
    }

    #[inline]
    fn absorb(&mut self, bytes: &[u8]) {
        self.absorb(bytes);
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

impl FiatShamirTranscript for Transcript384 {
    #[inline]
    fn new(label: &[u8]) -> Self {
        Self::new(label)
    }

    #[inline]
    fn absorb(&mut self, bytes: &[u8]) {
        self.absorb(bytes);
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
