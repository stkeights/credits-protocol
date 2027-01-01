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

//! The proof object and its byte encoding.

use alloc::vec;
use alloc::vec::Vec;
use xcr_primitives::Hash32;

use crate::field::{FieldElement, Fp, Fp3};
use crate::merkle::Digest384;
use crate::rpo_merkle::{DigestRpo, digest_from_bytes};

/// The leaves of one Merkle tree opened at the queried positions (distinct leaf indices in
/// increasing order, which the verifier re-derives from the transcript), and one batched
/// Merkle proof for all of them.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Opening<E> {
    /// Every opened leaf's values, concatenated.
    pub values: Vec<E>,
    pub proof: Vec<Hash32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarkProof {
    pub trace_root: Hash32,
    pub composition_root: Hash32,
    /// Trace columns at the out-of-domain point `z`, and at `z g`.
    pub ood_trace: Vec<Fp3>,
    pub ood_trace_next: Vec<Fp3>,
    /// Composition chunks at `z`.
    pub ood_composition: Vec<Fp3>,
    pub fri_roots: Vec<Hash32>,
    /// Coefficients of the last FRI layer.
    pub fri_remainder: Vec<Fp3>,
    pub pow_nonce: u64,
    /// Trace rows at each queried position `p` and its partner `p + lde / 2`.
    pub trace: Opening<Fp>,
    /// Composition chunks and the FRI mask, at the same positions.
    pub composition: Opening<Fp3>,
    /// One opening per committed FRI layer (whole cosets).
    pub fri: Vec<Opening<Fp3>>,
}

/// Same as [`Opening`], carrying 48-byte SHA3-384 Merkle authentication nodes (suite `0x02`).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Opening384<E> {
    /// Every opened leaf's values, concatenated.
    pub values: Vec<E>,
    pub proof: Vec<Digest384>,
}

/// Proof object for suite `0x02` ([`crate::PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`]): identical
/// protocol layout to [`StarkProof`], with 48-byte SHA3-384 Merkle roots and authentication
/// nodes (128-bit quantum BHT collision resistance) instead of 32-byte SHA-256 digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarkProof384 {
    pub trace_root: Digest384,
    pub composition_root: Digest384,
    /// Trace columns at the out-of-domain point `z`, and at `z g`.
    pub ood_trace: Vec<Fp3>,
    pub ood_trace_next: Vec<Fp3>,
    /// Composition chunks at `z`.
    pub ood_composition: Vec<Fp3>,
    pub fri_roots: Vec<Digest384>,
    /// Coefficients of the last FRI layer.
    pub fri_remainder: Vec<Fp3>,
    pub pow_nonce: u64,
    /// Trace rows at each queried position `p` and its partner `p + lde / 2`.
    pub trace: Opening384<Fp>,
    /// Composition chunks and the FRI mask, at the same positions.
    pub composition: Opening384<Fp3>,
    /// One opening per committed FRI layer (whole cosets).
    pub fri: Vec<Opening384<Fp3>>,
}

/// Same as [`Opening`], carrying 32-byte canonical RPO-256 Merkle authentication nodes
/// (suite `0x05`, four little-endian Goldilocks `Fp` limbs per digest).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct OpeningRpo<E> {
    /// Every opened leaf's values, concatenated.
    pub values: Vec<E>,
    pub proof: Vec<DigestRpo>,
}

/// Proof object for suite `0x05` ([`crate::PROOF_SUITE_GOLDILOCKS_RPO256_V1`]): identical
/// protocol layout to [`StarkProof`], with 32-byte RPO-256 Merkle roots and authentication
/// nodes (4 canonical Goldilocks `Fp` limbs each) for STARK-friendly recursion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarkProofRpo {
    pub trace_root: DigestRpo,
    pub composition_root: DigestRpo,
    /// Trace columns at the out-of-domain point `z`, and at `z g`.
    pub ood_trace: Vec<Fp3>,
    pub ood_trace_next: Vec<Fp3>,
    /// Composition chunks at `z`.
    pub ood_composition: Vec<Fp3>,
    pub fri_roots: Vec<DigestRpo>,
    /// Coefficients of the last FRI layer.
    pub fri_remainder: Vec<Fp3>,
    pub pow_nonce: u64,
    /// Trace rows at each queried position `p` and its partner `p + lde / 2`.
    pub trace: OpeningRpo<Fp>,
    /// Composition chunks and the FRI mask, at the same positions.
    pub composition: OpeningRpo<Fp3>,
    /// One opening per committed FRI layer (whole cosets).
    pub fri: Vec<OpeningRpo<Fp3>>,
}

/// Crate-internal digest-generic opening returned by the shared prover core.
pub(crate) struct RawOpening<E, D> {
    pub values: Vec<E>,
    pub proof: Vec<D>,
}

/// Crate-internal digest-generic proof returned by the shared prover core.
pub(crate) struct RawProof<D> {
    pub trace_root: D,
    pub composition_root: D,
    pub ood_trace: Vec<Fp3>,
    pub ood_trace_next: Vec<Fp3>,
    pub ood_composition: Vec<Fp3>,
    pub fri_roots: Vec<D>,
    pub fri_remainder: Vec<Fp3>,
    pub pow_nonce: u64,
    pub trace: RawOpening<Fp, D>,
    pub composition: RawOpening<Fp3, D>,
    pub fri: Vec<RawOpening<Fp3, D>>,
}

impl From<RawProof<Hash32>> for StarkProof {
    fn from(raw: RawProof<Hash32>) -> Self {
        Self {
            trace_root: raw.trace_root,
            composition_root: raw.composition_root,
            ood_trace: raw.ood_trace,
            ood_trace_next: raw.ood_trace_next,
            ood_composition: raw.ood_composition,
            fri_roots: raw.fri_roots,
            fri_remainder: raw.fri_remainder,
            pow_nonce: raw.pow_nonce,
            trace: Opening {
                values: raw.trace.values,
                proof: raw.trace.proof,
            },
            composition: Opening {
                values: raw.composition.values,
                proof: raw.composition.proof,
            },
            fri: raw
                .fri
                .into_iter()
                .map(|o| Opening {
                    values: o.values,
                    proof: o.proof,
                })
                .collect(),
        }
    }
}

impl From<RawProof<Digest384>> for StarkProof384 {
    fn from(raw: RawProof<Digest384>) -> Self {
        Self {
            trace_root: raw.trace_root,
            composition_root: raw.composition_root,
            ood_trace: raw.ood_trace,
            ood_trace_next: raw.ood_trace_next,
            ood_composition: raw.ood_composition,
            fri_roots: raw.fri_roots,
            fri_remainder: raw.fri_remainder,
            pow_nonce: raw.pow_nonce,
            trace: Opening384 {
                values: raw.trace.values,
                proof: raw.trace.proof,
            },
            composition: Opening384 {
                values: raw.composition.values,
                proof: raw.composition.proof,
            },
            fri: raw
                .fri
                .into_iter()
                .map(|o| Opening384 {
                    values: o.values,
                    proof: o.proof,
                })
                .collect(),
        }
    }
}

impl From<RawProof<DigestRpo>> for StarkProofRpo {
    fn from(raw: RawProof<DigestRpo>) -> Self {
        Self {
            trace_root: raw.trace_root,
            composition_root: raw.composition_root,
            ood_trace: raw.ood_trace,
            ood_trace_next: raw.ood_trace_next,
            ood_composition: raw.ood_composition,
            fri_roots: raw.fri_roots,
            fri_remainder: raw.fri_remainder,
            pow_nonce: raw.pow_nonce,
            trace: OpeningRpo {
                values: raw.trace.values,
                proof: raw.trace.proof,
            },
            composition: OpeningRpo {
                values: raw.composition.values,
                proof: raw.composition.proof,
            },
            fri: raw
                .fri
                .into_iter()
                .map(|o| OpeningRpo {
                    values: o.values,
                    proof: o.proof,
                })
                .collect(),
        }
    }
}

/// Borrowed view over an opening, used by the shared verifier core without cloning.
pub(crate) struct OpeningRef<'a, E, D> {
    pub values: &'a [E],
    pub proof: &'a [D],
}

/// Borrowed view over a proof, used by the shared verifier core without cloning.
pub(crate) struct ProofRef<'a, D> {
    pub trace_root: &'a D,
    pub composition_root: &'a D,
    pub ood_trace: &'a [Fp3],
    pub ood_trace_next: &'a [Fp3],
    pub ood_composition: &'a [Fp3],
    pub fri_roots: &'a [D],
    pub fri_remainder: &'a [Fp3],
    pub pow_nonce: u64,
    pub trace: OpeningRef<'a, Fp, D>,
    pub composition: OpeningRef<'a, Fp3, D>,
    pub fri: Vec<OpeningRef<'a, Fp3, D>>,
}

impl StarkProof {
    pub(crate) fn as_ref(&self) -> ProofRef<'_, Hash32> {
        ProofRef {
            trace_root: &self.trace_root,
            composition_root: &self.composition_root,
            ood_trace: &self.ood_trace,
            ood_trace_next: &self.ood_trace_next,
            ood_composition: &self.ood_composition,
            fri_roots: &self.fri_roots,
            fri_remainder: &self.fri_remainder,
            pow_nonce: self.pow_nonce,
            trace: OpeningRef {
                values: &self.trace.values,
                proof: &self.trace.proof,
            },
            composition: OpeningRef {
                values: &self.composition.values,
                proof: &self.composition.proof,
            },
            fri: self
                .fri
                .iter()
                .map(|o| OpeningRef {
                    values: &o.values,
                    proof: &o.proof,
                })
                .collect(),
        }
    }
}

impl StarkProof384 {
    pub(crate) fn as_ref(&self) -> ProofRef<'_, Digest384> {
        ProofRef {
            trace_root: &self.trace_root,
            composition_root: &self.composition_root,
            ood_trace: &self.ood_trace,
            ood_trace_next: &self.ood_trace_next,
            ood_composition: &self.ood_composition,
            fri_roots: &self.fri_roots,
            fri_remainder: &self.fri_remainder,
            pow_nonce: self.pow_nonce,
            trace: OpeningRef {
                values: &self.trace.values,
                proof: &self.trace.proof,
            },
            composition: OpeningRef {
                values: &self.composition.values,
                proof: &self.composition.proof,
            },
            fri: self
                .fri
                .iter()
                .map(|o| OpeningRef {
                    values: &o.values,
                    proof: &o.proof,
                })
                .collect(),
        }
    }
}

impl StarkProofRpo {
    pub(crate) fn as_ref(&self) -> ProofRef<'_, DigestRpo> {
        ProofRef {
            trace_root: &self.trace_root,
            composition_root: &self.composition_root,
            ood_trace: &self.ood_trace,
            ood_trace_next: &self.ood_trace_next,
            ood_composition: &self.ood_composition,
            fri_roots: &self.fri_roots,
            fri_remainder: &self.fri_remainder,
            pow_nonce: self.pow_nonce,
            trace: OpeningRef {
                values: &self.trace.values,
                proof: &self.trace.proof,
            },
            composition: OpeningRef {
                values: &self.composition.values,
                proof: &self.composition.proof,
            },
            fri: self
                .fri
                .iter()
                .map(|o| OpeningRef {
                    values: &o.values,
                    proof: &o.proof,
                })
                .collect(),
        }
    }
}

/// Largest proof the decoder accepts.
pub const MAX_PROOF_BYTES: usize = 4 * 1024 * 1024;

struct Writer(Vec<u8>);

impl Writer {
    fn hash(&mut self, h: &Hash32) {
        self.0.extend_from_slice(h.as_bytes());
    }
    fn hashes(&mut self, hs: &[Hash32]) {
        let len = u32::try_from(hs.len()).unwrap_or(u32::MAX);
        self.0.extend_from_slice(&len.to_le_bytes());
        hs.iter().for_each(|h| self.hash(h));
    }
    fn elems<E: FieldElement>(&mut self, es: &[E]) {
        let len = u32::try_from(es.len()).unwrap_or(u32::MAX);
        self.0.extend_from_slice(&len.to_le_bytes());
        es.iter().for_each(|e| e.write_bytes(&mut self.0));
    }
    fn opening<E: FieldElement>(&mut self, o: &Opening<E>) {
        self.elems(&o.values);
        self.hashes(&o.proof);
    }
    fn hash384(&mut self, h: &Digest384) {
        self.0.extend_from_slice(h);
    }
    fn hashes384(&mut self, hs: &[Digest384]) {
        let len = u32::try_from(hs.len()).unwrap_or(u32::MAX);
        self.0.extend_from_slice(&len.to_le_bytes());
        hs.iter().for_each(|h| self.hash384(h));
    }
    fn opening384<E: FieldElement>(&mut self, o: &Opening384<E>) {
        self.elems(&o.values);
        self.hashes384(&o.proof);
    }
    fn hash_rpo(&mut self, h: &DigestRpo) {
        self.0.extend_from_slice(h);
    }
    fn hashes_rpo(&mut self, hs: &[DigestRpo]) {
        let len = u32::try_from(hs.len()).unwrap_or(u32::MAX);
        self.0.extend_from_slice(&len.to_le_bytes());
        hs.iter().for_each(|h| self.hash_rpo(h));
    }
    fn opening_rpo<E: FieldElement>(&mut self, o: &OpeningRpo<E>) {
        self.elems(&o.values);
        self.hashes_rpo(&o.proof);
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let s = self.bytes.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(s)
    }
    fn u32(&mut self) -> Option<usize> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?) as usize)
    }
    fn hash(&mut self) -> Option<Hash32> {
        Some(Hash32(self.take(32)?.try_into().ok()?))
    }
    fn hashes(&mut self) -> Option<Vec<Hash32>> {
        let n = self.u32()?;
        let raw = self.take(n.checked_mul(32)?)?;
        Some(raw.as_chunks::<32>().0.iter().map(|c| Hash32(*c)).collect())
    }
    fn elems<E: FieldElement>(&mut self) -> Option<Vec<E>> {
        let n = self.u32()?;
        let raw = self.take(n.checked_mul(E::BYTES)?)?;
        raw.chunks_exact(E::BYTES).map(E::read_bytes).collect()
    }
    fn opening<E: FieldElement>(&mut self) -> Option<Opening<E>> {
        Some(Opening {
            values: self.elems()?,
            proof: self.hashes()?,
        })
    }
    fn hash384(&mut self) -> Option<Digest384> {
        self.take(48)?.try_into().ok()
    }
    fn hashes384(&mut self) -> Option<Vec<Digest384>> {
        let n = self.u32()?;
        let raw = self.take(n.checked_mul(48)?)?;
        Some(raw.as_chunks::<48>().0.to_vec())
    }
    fn opening384<E: FieldElement>(&mut self) -> Option<Opening384<E>> {
        Some(Opening384 {
            values: self.elems()?,
            proof: self.hashes384()?,
        })
    }
    fn hash_rpo(&mut self) -> Option<DigestRpo> {
        let raw: DigestRpo = self.take(32)?.try_into().ok()?;
        let _ = digest_from_bytes(&raw)?;
        Some(raw)
    }
    fn hashes_rpo(&mut self) -> Option<Vec<DigestRpo>> {
        let n = self.u32()?;
        let raw = self.take(n.checked_mul(32)?)?;
        let mut out = Vec::with_capacity(n);
        for chunk in raw.as_chunks::<32>().0 {
            let _ = digest_from_bytes(chunk)?;
            out.push(*chunk);
        }
        Some(out)
    }
    fn opening_rpo<E: FieldElement>(&mut self) -> Option<OpeningRpo<E>> {
        Some(OpeningRpo {
            values: self.elems()?,
            proof: self.hashes_rpo()?,
        })
    }
}

impl StarkProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.hash(&self.trace_root);
        w.hash(&self.composition_root);
        w.elems(&self.ood_trace);
        w.elems(&self.ood_trace_next);
        w.elems(&self.ood_composition);
        w.hashes(&self.fri_roots);
        w.elems(&self.fri_remainder);
        w.0.extend_from_slice(&self.pow_nonce.to_le_bytes());
        w.opening(&self.trace);
        w.opening(&self.composition);
        w.0.push(u8::try_from(self.fri.len()).unwrap_or(u8::MAX));
        self.fri.iter().for_each(|o| w.opening(o));
        w.0
    }

    /// Parses a proof. Field elements must be canonical; shapes are checked by the verifier.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_PROOF_BYTES {
            return None;
        }
        let mut r = Reader { bytes, pos: 0 };
        let trace_root = r.hash()?;
        let composition_root = r.hash()?;
        let ood_trace = r.elems()?;
        let ood_trace_next = r.elems()?;
        let ood_composition = r.elems()?;
        let fri_roots = r.hashes()?;
        let fri_remainder = r.elems()?;
        let pow_nonce = u64::from_le_bytes(r.take(8)?.try_into().ok()?);
        let trace = r.opening()?;
        let composition = r.opening()?;
        let layers = r.take(1)?[0];
        let fri = (0..layers)
            .map(|_| r.opening())
            .collect::<Option<Vec<_>>>()?;
        (r.pos == bytes.len()).then_some(Self {
            trace_root,
            composition_root,
            ood_trace,
            ood_trace_next,
            ood_composition,
            fri_roots,
            fri_remainder,
            pow_nonce,
            trace,
            composition,
            fri,
        })
    }
}

impl StarkProof384 {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.hash384(&self.trace_root);
        w.hash384(&self.composition_root);
        w.elems(&self.ood_trace);
        w.elems(&self.ood_trace_next);
        w.elems(&self.ood_composition);
        w.hashes384(&self.fri_roots);
        w.elems(&self.fri_remainder);
        w.0.extend_from_slice(&self.pow_nonce.to_le_bytes());
        w.opening384(&self.trace);
        w.opening384(&self.composition);
        w.0.push(u8::try_from(self.fri.len()).unwrap_or(u8::MAX));
        self.fri.iter().for_each(|o| w.opening384(o));
        w.0
    }

    /// Parses a suite `0x02` proof. Field elements must be canonical; shapes are checked by the
    /// verifier.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_PROOF_BYTES {
            return None;
        }
        let mut r = Reader { bytes, pos: 0 };
        let trace_root = r.hash384()?;
        let composition_root = r.hash384()?;
        let ood_trace = r.elems()?;
        let ood_trace_next = r.elems()?;
        let ood_composition = r.elems()?;
        let fri_roots = r.hashes384()?;
        let fri_remainder = r.elems()?;
        let pow_nonce = u64::from_le_bytes(r.take(8)?.try_into().ok()?);
        let trace = r.opening384()?;
        let composition = r.opening384()?;
        let layers = r.take(1)?[0];
        let fri = (0..layers)
            .map(|_| r.opening384())
            .collect::<Option<Vec<_>>>()?;
        (r.pos == bytes.len()).then_some(Self {
            trace_root,
            composition_root,
            ood_trace,
            ood_trace_next,
            ood_composition,
            fri_roots,
            fri_remainder,
            pow_nonce,
            trace,
            composition,
            fri,
        })
    }
}

impl StarkProofRpo {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.hash_rpo(&self.trace_root);
        w.hash_rpo(&self.composition_root);
        w.elems(&self.ood_trace);
        w.elems(&self.ood_trace_next);
        w.elems(&self.ood_composition);
        w.hashes_rpo(&self.fri_roots);
        w.elems(&self.fri_remainder);
        w.0.extend_from_slice(&self.pow_nonce.to_le_bytes());
        w.opening_rpo(&self.trace);
        w.opening_rpo(&self.composition);
        w.0.push(u8::try_from(self.fri.len()).unwrap_or(u8::MAX));
        self.fri.iter().for_each(|o| w.opening_rpo(o));
        w.0
    }

    /// Parses a suite `0x05` proof. Every field element and RPO-256 digest limb must be
    /// canonical (`< P`); shapes are checked by the verifier.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_PROOF_BYTES {
            return None;
        }
        let mut r = Reader { bytes, pos: 0 };
        let trace_root = r.hash_rpo()?;
        let composition_root = r.hash_rpo()?;
        let ood_trace = r.elems()?;
        let ood_trace_next = r.elems()?;
        let ood_composition = r.elems()?;
        let fri_roots = r.hashes_rpo()?;
        let fri_remainder = r.elems()?;
        let pow_nonce = u64::from_le_bytes(r.take(8)?.try_into().ok()?);
        let trace = r.opening_rpo()?;
        let composition = r.opening_rpo()?;
        let layers = r.take(1)?[0];
        let fri = (0..layers)
            .map(|_| r.opening_rpo())
            .collect::<Option<Vec<_>>>()?;
        (r.pos == bytes.len()).then_some(Self {
            trace_root,
            composition_root,
            ood_trace,
            ood_trace_next,
            ood_composition,
            fri_roots,
            fri_remainder,
            pow_nonce,
            trace,
            composition,
            fri,
        })
    }
}

pub(crate) fn row_bytes<E: FieldElement>(lo: &[E], hi: &[E]) -> Vec<u8> {
    let mut out = Vec::with_capacity((lo.len() + hi.len()) * E::BYTES);
    lo.iter().chain(hi).for_each(|e| e.write_bytes(&mut out));
    out
}

/// Query positions per tree: the layer-0 positions, then each committed FRI layer's leaf
/// indices (given each layer's leaf count), as sorted distinct lists. Prover and verifier
/// both derive them from the transcript's query positions.
pub(crate) fn query_leaves(positions: &[usize], layer_leaves: &[usize]) -> Vec<Vec<usize>> {
    let dedup = |v: &[usize]| {
        let mut s = v.to_vec();
        s.sort_unstable();
        s.dedup();
        s
    };
    let mut out = vec![dedup(positions)];
    let mut pos = positions.to_vec();
    for &leaves in layer_leaves {
        pos.iter_mut().for_each(|p| *p %= leaves);
        out.push(dedup(&pos));
    }
    out
}
