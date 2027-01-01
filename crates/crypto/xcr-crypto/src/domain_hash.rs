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

//! Domain-separated, injective length-prefixed tuple hashing (`domain_hash`,
//! `chain_domain_hash`, and their SHA3-384 / SHA3-512 wide-digest counterparts).

use xcr_primitives::{ChainDomain, Hash32};

use crate::keccak::{Sha3_384, Sha3_512, Shake256, ShakeReader};
use crate::sha256::Sha256;

/// Domain-separated length-prefixed SHA-256 helper preventing cross-protocol hash collisions.
///
/// # Examples
///
/// ```
/// use xcr_crypto::domain_hash;
///
/// let a = domain_hash("XCR.ADDRESS.TEXT.V1", &[b"ab", b"c"]);
/// let b = domain_hash("XCR.ADDRESS.TEXT.V1", &[b"a", b"bc"]);
/// assert_ne!(a, b, "length-prefixed parts are injective");
/// ```
#[inline]
#[must_use]
pub fn domain_hash(domain: &str, parts: &[&[u8]]) -> Hash32 {
    let mut hasher = Sha256::new();
    hasher.update(&(domain.len() as u32).to_le_bytes());
    hasher.update(domain.as_bytes());
    hasher.update(&(parts.len() as u32).to_le_bytes());
    for part in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    Hash32(hasher.finalize())
}

/// [`domain_hash`] for a digest someone signs: `domain_hash(domain, [chain_id, genesis_hash,
/// parts...])`. Every signature a node or wallet checks covers one of these, so no signature
/// carries over to another network or to another run of the same network.
pub fn chain_domain_hash(domain: &str, chain: &ChainDomain, parts: &[&[u8]]) -> Hash32 {
    let mut hasher = Sha256::new();
    hasher.update(&(domain.len() as u32).to_le_bytes());
    hasher.update(domain.as_bytes());
    hasher.update(&((parts.len() + 2) as u32).to_le_bytes());
    for part in [chain.chain_id.as_bytes(), chain.genesis_hash.as_bytes()]
        .into_iter()
        .chain(parts.iter().copied())
    {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    Hash32(hasher.finalize())
}

/// Domain-separated length-prefixed SHA3-384 helper matching [`domain_hash`] framing for 384-bit
/// commitments (`StateCommitment::V2_384`).
#[inline]
pub fn domain_hash_384(domain: &str, parts: &[&[u8]]) -> [u8; 48] {
    let mut hasher = Sha3_384::new();
    hasher.update(&(domain.len() as u32).to_le_bytes());
    hasher.update(domain.as_bytes());
    hasher.update(&(parts.len() as u32).to_le_bytes());
    for part in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hasher.finalize()
}

/// Domain-separated length-prefixed SHA3-512 helper matching [`domain_hash`] framing for 512-bit
/// commitments (`StateCommitment::V3_512`).
#[inline]
pub fn domain_hash_512(domain: &str, parts: &[&[u8]]) -> [u8; 64] {
    let mut hasher = Sha3_512::new();
    hasher.update(&(domain.len() as u32).to_le_bytes());
    hasher.update(domain.as_bytes());
    hasher.update(&(parts.len() as u32).to_le_bytes());
    for part in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hasher.finalize()
}

/// [`domain_hash_384`] bound to `chain`: `domain_hash_384(domain, [chain_id, genesis_hash,
/// parts...])`, matching [`chain_domain_hash`] framing identically.
pub fn chain_domain_hash_384(domain: &str, chain: &ChainDomain, parts: &[&[u8]]) -> [u8; 48] {
    let mut hasher = Sha3_384::new();
    hasher.update(&(domain.len() as u32).to_le_bytes());
    hasher.update(domain.as_bytes());
    hasher.update(&((parts.len() + 2) as u32).to_le_bytes());
    for part in [chain.chain_id.as_bytes(), chain.genesis_hash.as_bytes()]
        .into_iter()
        .chain(parts.iter().copied())
    {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hasher.finalize()
}

/// [`domain_hash_512`] bound to `chain`: `domain_hash_512(domain, [chain_id, genesis_hash,
/// parts...])`, matching [`chain_domain_hash`] framing identically.
pub fn chain_domain_hash_512(domain: &str, chain: &ChainDomain, parts: &[&[u8]]) -> [u8; 64] {
    let mut hasher = Sha3_512::new();
    hasher.update(&(domain.len() as u32).to_le_bytes());
    hasher.update(domain.as_bytes());
    hasher.update(&((parts.len() + 2) as u32).to_le_bytes());
    for part in [chain.chain_id.as_bytes(), chain.genesis_hash.as_bytes()]
        .into_iter()
        .chain(parts.iter().copied())
    {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hasher.finalize()
}

/// Domain-separated length-prefixed `SHAKE256` XOF reader matching [`domain_hash`] framing,
/// resilient against a Year-150 SHA-256 collision break (`[E-06]`).
#[inline]
#[must_use]
pub fn domain_hash_shake256_xof(domain: &str, parts: &[&[u8]]) -> ShakeReader {
    let mut xof = Shake256::new();
    xof.update(&(domain.len() as u32).to_le_bytes());
    xof.update(domain.as_bytes());
    xof.update(&(parts.len() as u32).to_le_bytes());
    for part in parts {
        xof.update(&(part.len() as u64).to_le_bytes());
        xof.update(part);
    }
    xof.finalize_xof()
}

/// Domain-separated length-prefixed 256-bit (`32`-byte) `SHAKE256` digest matching [`domain_hash`]
/// framing (`[E-06]`).
#[inline]
#[must_use]
pub fn domain_hash_shake256_256(domain: &str, parts: &[&[u8]]) -> Hash32 {
    let mut out = [0u8; 32];
    domain_hash_shake256_xof(domain, parts).squeeze(&mut out);
    Hash32(out)
}

/// Domain-separated length-prefixed 384-bit (`48`-byte) `SHAKE256` digest matching [`domain_hash`]
/// framing (`[E-06]`).
#[inline]
#[must_use]
pub fn domain_hash_shake256_384(domain: &str, parts: &[&[u8]]) -> [u8; 48] {
    let mut out = [0u8; 48];
    domain_hash_shake256_xof(domain, parts).squeeze(&mut out);
    out
}

/// [`domain_hash_shake256_256`] bound to `chain`: `domain_hash_shake256_256(domain, [chain_id,
/// genesis_hash, parts...])`.
#[must_use]
pub fn chain_domain_hash_shake256_256(
    domain: &str,
    chain: &ChainDomain,
    parts: &[&[u8]],
) -> Hash32 {
    let mut xof = Shake256::new();
    xof.update(&(domain.len() as u32).to_le_bytes());
    xof.update(domain.as_bytes());
    xof.update(&((parts.len() + 2) as u32).to_le_bytes());
    for part in [chain.chain_id.as_bytes(), chain.genesis_hash.as_bytes()]
        .into_iter()
        .chain(parts.iter().copied())
    {
        xof.update(&(part.len() as u64).to_le_bytes());
        xof.update(part);
    }
    let mut out = [0u8; 32];
    xof.finalize_xof().squeeze(&mut out);
    Hash32(out)
}

/// [`domain_hash_shake256_384`] bound to `chain`: `domain_hash_shake256_384(domain, [chain_id,
/// genesis_hash, parts...])`.
#[must_use]
pub fn chain_domain_hash_shake256_384(
    domain: &str,
    chain: &ChainDomain,
    parts: &[&[u8]],
) -> [u8; 48] {
    let mut xof = Shake256::new();
    xof.update(&(domain.len() as u32).to_le_bytes());
    xof.update(domain.as_bytes());
    xof.update(&((parts.len() + 2) as u32).to_le_bytes());
    for part in [chain.chain_id.as_bytes(), chain.genesis_hash.as_bytes()]
        .into_iter()
        .chain(parts.iter().copied())
    {
        xof.update(&(part.len() as u64).to_le_bytes());
        xof.update(part);
    }
    let mut out = [0u8; 48];
    xof.finalize_xof().squeeze(&mut out);
    out
}

/// Streaming single-part SHA-256 domain hasher producing the exact same digest as
/// `domain_hash(domain, &[payload])` without buffering the entire payload in memory (`BI-M02`).
///
/// The caller MUST supply the exact total payload byte length upfront (`payload_len`); calling
/// [`Self::finalize`] before or after feeding `payload_len` bytes returns `None` rather than
/// silently returning a mis-framed digest.
#[derive(Clone)]
pub struct SinglePartDomainHasher {
    hasher: Sha256,
    expected_len: u64,
    fed_len: u64,
}

impl SinglePartDomainHasher {
    #[must_use]
    pub fn new(domain: &str, payload_len: u64) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(&(domain.len() as u32).to_le_bytes());
        hasher.update(domain.as_bytes());
        hasher.update(&1u32.to_le_bytes());
        hasher.update(&payload_len.to_le_bytes());
        Self {
            hasher,
            expected_len: payload_len,
            fed_len: 0,
        }
    }

    pub fn update(&mut self, chunk: &[u8]) {
        self.fed_len = self.fed_len.saturating_add(chunk.len() as u64);
        self.hasher.update(chunk);
    }

    #[must_use]
    pub fn finalize(self) -> Option<Hash32> {
        if self.fed_len != self.expected_len {
            return None;
        }
        Some(Hash32(self.hasher.finalize()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_domain_hashes_enforce_domain_separation_and_length_prefixing() {
        // Domain separation at 384 and 512 bits.
        assert_ne!(
            domain_hash_384("XCR.TEST.A.V1", &[b"payload"]),
            domain_hash_384("XCR.TEST.B.V1", &[b"payload"])
        );
        assert_ne!(
            domain_hash_512("XCR.TEST.A.V1", &[b"payload"]),
            domain_hash_512("XCR.TEST.B.V1", &[b"payload"])
        );

        // Length-prefix anti-ambiguity across part boundaries and empty parts.
        assert_ne!(
            domain_hash_384("XCR.TEST.V1", &[b"ab", b"c"]),
            domain_hash_384("XCR.TEST.V1", &[b"a", b"bc"])
        );
        assert_ne!(
            domain_hash_384("XCR.TEST.V1", &[b"ab", b"c"]),
            domain_hash_384("XCR.TEST.V1", &[b"abc"])
        );
        assert_ne!(
            domain_hash_384("XCR.TEST.V1", &[b"a", b""]),
            domain_hash_384("XCR.TEST.V1", &[b"a"])
        );
        assert_ne!(
            domain_hash_384("XCR.A", &[b"B"]),
            domain_hash_384("XCR.", &[b"AB"])
        );

        assert_ne!(
            domain_hash_512("XCR.TEST.V1", &[b"ab", b"c"]),
            domain_hash_512("XCR.TEST.V1", &[b"a", b"bc"])
        );
        assert_ne!(
            domain_hash_512("XCR.TEST.V1", &[b"ab", b"c"]),
            domain_hash_512("XCR.TEST.V1", &[b"abc"])
        );
        assert_ne!(
            domain_hash_512("XCR.TEST.V1", &[b"a", b""]),
            domain_hash_512("XCR.TEST.V1", &[b"a"])
        );
        assert_ne!(
            domain_hash_512("XCR.A", &[b"B"]),
            domain_hash_512("XCR.", &[b"AB"])
        );

        // Exact 48B / 64B widths and cryptographic independence from SHA-256 and each other.
        let h256 = domain_hash("XCR.TEST.V1", &[b"hello", b"world"]);
        let h384 = domain_hash_384("XCR.TEST.V1", &[b"hello", b"world"]);
        let h512 = domain_hash_512("XCR.TEST.V1", &[b"hello", b"world"]);
        assert_eq!(h384.len(), 48);
        assert_eq!(h512.len(), 64);
        assert_ne!(h384, [0u8; 48]);
        assert_ne!(h512, [0u8; 64]);
        assert_ne!(&h384[..32], h256.as_bytes());
        assert_ne!(&h512[..32], h256.as_bytes());
        assert_ne!(&h512[..48], &h384);
    }

    #[test]
    fn wide_chain_domain_hashes_match_canonical_framing_and_separate_chains() {
        let chain_a = ChainDomain::new("xcr-test-a", Hash32::from_bytes([0x11; 32]));
        let chain_b = ChainDomain::new("xcr-test-b", Hash32::from_bytes([0x11; 32]));
        let chain_a_rerun = ChainDomain::new("xcr-test-a", Hash32::from_bytes([0x22; 32]));

        // Exact framing equivalence with `domain_hash_{384,512}(domain, [chain_id, genesis_hash, parts...])`.
        let c384 = chain_domain_hash_384("XCR.SIGN.V1", &chain_a, &[b"part1", b"part2"]);
        let direct384 = domain_hash_384(
            "XCR.SIGN.V1",
            &[
                chain_a.chain_id.as_bytes(),
                chain_a.genesis_hash.as_bytes(),
                b"part1",
                b"part2",
            ],
        );
        assert_eq!(c384, direct384);

        let c512 = chain_domain_hash_512("XCR.SIGN.V1", &chain_a, &[b"part1", b"part2"]);
        let direct512 = domain_hash_512(
            "XCR.SIGN.V1",
            &[
                chain_a.chain_id.as_bytes(),
                chain_a.genesis_hash.as_bytes(),
                b"part1",
                b"part2",
            ],
        );
        assert_eq!(c512, direct512);

        // Distinct chain_id and distinct genesis_hash produce distinct digests.
        assert_ne!(
            c384,
            chain_domain_hash_384("XCR.SIGN.V1", &chain_b, &[b"part1", b"part2"])
        );
        assert_ne!(
            c384,
            chain_domain_hash_384("XCR.SIGN.V1", &chain_a_rerun, &[b"part1", b"part2"])
        );
        assert_ne!(
            c512,
            chain_domain_hash_512("XCR.SIGN.V1", &chain_b, &[b"part1", b"part2"])
        );
        assert_ne!(
            c512,
            chain_domain_hash_512("XCR.SIGN.V1", &chain_a_rerun, &[b"part1", b"part2"])
        );

        // 384-bit and 512-bit chain digests are distinct outputs.
        assert_ne!(&c512[..48], &c384);
    }

    #[test]
    fn shake256_domain_hashes_are_injective_and_independent_of_sha256_and_sha3() {
        let chain_a = ChainDomain::new("xcr-shake-a", Hash32::from_bytes([0x31; 32]));
        let chain_b = ChainDomain::new("xcr-shake-b", Hash32::from_bytes([0x31; 32]));

        let s256 = domain_hash_shake256_256("XCR.TEST.V1", &[b"ab", b"c"]);
        let s384 = domain_hash_shake256_384("XCR.TEST.V1", &[b"ab", b"c"]);
        assert_eq!(&s384[..32], s256.as_bytes());
        assert_ne!(
            s256,
            domain_hash_shake256_256("XCR.TEST.V1", &[b"a", b"bc"])
        );
        assert_ne!(s384, domain_hash_shake256_384("XCR.TEST.V1", &[b"abc"]));
        assert_ne!(
            s384,
            domain_hash_shake256_384("XCR.TEST.V2", &[b"ab", b"c"])
        );
        // Independent from SHA-256 and SHA3-384.
        assert_ne!(s256, domain_hash("XCR.TEST.V1", &[b"ab", b"c"]));
        assert_ne!(s384, domain_hash_384("XCR.TEST.V1", &[b"ab", b"c"]));

        // Chain-bound framing matches explicit `[chain_id, genesis_hash, parts...]`.
        let cs256 = chain_domain_hash_shake256_256("XCR.SIGN.V1", &chain_a, &[b"p1", b"p2"]);
        let cs384 = chain_domain_hash_shake256_384("XCR.SIGN.V1", &chain_a, &[b"p1", b"p2"]);
        assert_eq!(
            cs256,
            domain_hash_shake256_256(
                "XCR.SIGN.V1",
                &[
                    chain_a.chain_id.as_bytes(),
                    chain_a.genesis_hash.as_bytes(),
                    b"p1",
                    b"p2"
                ]
            )
        );
        assert_eq!(&cs384[..32], cs256.as_bytes());
        assert_ne!(
            cs384,
            chain_domain_hash_shake256_384("XCR.SIGN.V1", &chain_b, &[b"p1", b"p2"])
        );
    }

    #[test]
    fn single_part_domain_hasher_matches_domain_hash_and_rejects_length_mismatch() {
        let payload = b"streaming-archive-checkpoint-body";
        let mut h = SinglePartDomainHasher::new("XCR.TEST.STREAM.V1", payload.len() as u64);
        h.update(&payload[..10]);
        h.update(&payload[10..]);
        assert_eq!(
            h.finalize(),
            Some(domain_hash("XCR.TEST.STREAM.V1", &[payload]))
        );

        let mut short = SinglePartDomainHasher::new("XCR.TEST.STREAM.V1", payload.len() as u64);
        short.update(&payload[..5]);
        assert_eq!(short.finalize(), None);
    }
}
