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

//! Public inputs are committed before the first Fiat-Shamir challenge.
//!
//! [`Layout::transcript`] absorbs the circuit id, [`Air::public_inputs`], the parameter
//! bytes, and the shape, then returns. `prove` and `verify` absorb the trace commitment
//! and only then draw a challenge. These tests draw at that same point.
//!
//! `Transcript::new` and `Transcript::absorb` each call `domain_hash`, which writes every
//! part's length before its bytes. The length of `public_inputs()` is therefore committed
//! as its own field. Circuit ids use a separate domain and the same length prefix.
//! Parameter bytes are a fixed 20-byte record. The shape is three little-endian `u64`s
//! (rows, width, constraint count). [`RpoChainAir::public_inputs`] is fixed width as well:
//! one `u64` step count and [`DIGEST_WIDTH`] `u64` digest limbs. That encoding is already
//! canonical, so the absorb path is left unchanged.

use crate::air::{Air, BoundaryConstraint};
use crate::field::{FieldElement, Fp, Fp3};
use crate::rpo::DIGEST_WIDTH;
use crate::rpo_air::RpoChainAir;
use crate::transcript::Transcript;
use crate::{Layout, StarkParams};

#[derive(Clone, Copy)]
struct Statement {
    circuit_id: &'static str,
    public: &'static [u8],
    rows: usize,
    width: usize,
    num_constraints: usize,
}

fn statement(circuit_id: &'static str, public: &'static [u8]) -> Statement {
    Statement {
        circuit_id,
        public,
        rows: 2,
        width: 1,
        num_constraints: 1,
    }
}

impl crate::__sealed::Sealed for Statement {}

impl Air for Statement {
    fn id(&self) -> &'static str {
        self.circuit_id
    }
    fn width(&self) -> usize {
        self.width
    }
    fn trace_rows(&self) -> usize {
        self.rows
    }
    fn constraint_degree(&self) -> usize {
        1
    }
    fn num_constraints(&self) -> usize {
        self.num_constraints
    }
    fn evaluate<E: FieldElement>(&self, _: &[E], _: &[E], _: &[E], out: &mut [E]) {
        out.fill(E::ZERO);
    }
    fn boundaries(&self) -> Vec<BoundaryConstraint> {
        Vec::new()
    }
    fn public_inputs(&self) -> Vec<u8> {
        self.public.to_vec()
    }
}

fn params() -> StarkParams {
    StarkParams {
        blowup: 16,
        queries: 1,
        grinding_bits: 0,
        fri_arity: 2,
        remainder_degree: 4,
    }
}

/// Challenge drawn where `prove` and `verify` draw their first one.
fn challenge<A: Air>(air: &A, params: &StarkParams) -> Fp3 {
    let layout = Layout::new(air, params).expect("valid layout");
    let mut transcript = layout.transcript(air, params);
    transcript.absorb(&[0x11; 32]);
    transcript.draw_fp3()
}

fn draws_after(label: &[u8], parts: &[&[u8]]) -> Fp3 {
    let mut transcript = Transcript::new(label);
    for part in parts {
        transcript.absorb(part);
    }
    transcript.draw_fp3()
}

#[test]
fn public_input_bytes_draw_different_challenges() {
    let p = params();
    let left = statement("circuit", b"alpha");
    let right = statement("circuit", b"alphb");
    let longer = statement("circuit", b"alpha!");
    assert_eq!(left.public_inputs().len(), right.public_inputs().len());
    assert_ne!(left.public_inputs(), right.public_inputs());
    assert_eq!(challenge(&left, &p), challenge(&left, &p));
    assert_ne!(challenge(&left, &p), challenge(&right, &p));
    assert_ne!(challenge(&left, &p), challenge(&longer, &p));
}

#[test]
fn circuit_id_bytes_draw_different_challenges() {
    let p = params();
    let left = statement("circuit-a", b"public");
    let right = statement("circuit-b", b"public");
    let longer = statement("circuit-aa", b"public");
    assert_eq!(left.public_inputs(), right.public_inputs());
    assert_ne!(challenge(&left, &p), challenge(&right, &p));
    assert_ne!(left.id().len(), longer.id().len());
    assert_ne!(challenge(&left, &p), challenge(&longer, &p));
}

#[test]
fn absorb_is_length_aware() {
    // Each absorb is its own length-prefixed field, so these splits of the same
    // bytes are different transcripts.
    assert_ne!(
        draws_after(b"stmt", &[b"ab", b"c"]),
        draws_after(b"stmt", &[b"a", b"bc"])
    );
    assert_ne!(
        draws_after(b"stmt", &[b"abc"]),
        draws_after(b"stmt", &[b"ab", b"c"])
    );
    assert_ne!(draws_after(b"ab", &[b"c"]), draws_after(b"a", &[b"bc"]));
    // A zero-length field is committed. Skipping it would drop an empty public input.
    assert_ne!(
        draws_after(b"stmt", &[b"", b"c"]),
        draws_after(b"stmt", &[b"c"])
    );
    assert_ne!(draws_after(b"stmt", &[b""]), draws_after(b"stmt", &[]));

    // `Layout::transcript` keeps the circuit id and the public-input bytes in
    // separate length-prefixed fields.
    let p = params();
    assert_ne!(
        challenge(&statement("ab", b"c"), &p),
        challenge(&statement("a", b"bc"), &p)
    );
    assert_ne!(
        challenge(&statement("id", b""), &p),
        challenge(&statement("id", b"c"), &p)
    );
}

#[test]
fn params_and_shape_absorbed_before_challenges() {
    let air = statement("circuit", b"public");
    let base = params();
    // Fixed-width parameter record: blowup, queries, grinding bits, FRI arity, remainder.
    assert_eq!(base.to_bytes().len(), 20);

    let changed_params = [
        StarkParams { blowup: 32, ..base },
        StarkParams { queries: 2, ..base },
        StarkParams {
            grinding_bits: 1,
            ..base
        },
        StarkParams {
            fri_arity: 4,
            ..base
        },
        StarkParams {
            remainder_degree: 2,
            ..base
        },
    ];
    for changed in changed_params {
        assert_ne!(base.to_bytes(), changed.to_bytes());
        let left = Layout::new(&air, &base).expect("base layout");
        let right = Layout::new(&air, &changed).expect("changed layout");
        assert_eq!(left.rows, right.rows);
        assert_eq!(left.width, right.width);
        assert_eq!(left.num_constraints, right.num_constraints);
        assert_ne!(challenge(&air, &base), challenge(&air, &changed));
    }

    let changed_shape = [
        Statement { rows: 4, ..air },
        Statement { width: 2, ..air },
        Statement {
            num_constraints: 2,
            ..air
        },
    ];
    for changed in changed_shape {
        assert_eq!(air.id(), changed.id());
        assert_eq!(air.public_inputs(), changed.public_inputs());
        let left = Layout::new(&air, &base).expect("base layout");
        let right = Layout::new(&changed, &base).expect("changed layout");
        assert!(
            left.rows != right.rows
                || left.width != right.width
                || left.num_constraints != right.num_constraints
        );
        assert_ne!(challenge(&air, &base), challenge(&changed, &base));
    }
}

#[test]
fn rpo_public_inputs_length_is_committed() {
    // Fixed widths: the step count occupies bytes 0..8 and each digest limb occupies
    // the next 8 bytes. One parse of the blob. `absorb` then commits that blob's length.
    let digest = [Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)];
    let air = RpoChainAir { steps: 1, digest };
    let bytes = air.public_inputs();
    assert_eq!(bytes.len(), 8 + DIGEST_WIDTH * 8);
    assert_eq!(&bytes[..8], &1u64.to_le_bytes());
    for (i, limb) in digest.iter().enumerate() {
        let start = 8 + i * 8;
        assert_eq!(&bytes[start..start + 8], &limb.value().to_le_bytes());
    }

    let other = RpoChainAir {
        steps: 1,
        digest: [Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(5)],
    };
    let p = params();
    let left = Layout::new(&air, &p).expect("rpo layout");
    let right = Layout::new(&other, &p).expect("rpo layout");
    assert_eq!(air.id(), other.id());
    assert_eq!(left.rows, right.rows);
    assert_eq!(left.width, right.width);
    assert_eq!(left.num_constraints, right.num_constraints);
    assert_eq!(other.public_inputs().len(), bytes.len());
    assert_ne!(other.public_inputs(), bytes);
    assert_eq!(challenge(&air, &p), challenge(&air, &p));
    assert_ne!(challenge(&air, &p), challenge(&other, &p));

    // A proper prefix of those canonical bytes is a different public input, so the
    // committed length distinguishes it from the full step count.
    let prefix = statement(air.id(), b"\x01");
    let step_count = statement(air.id(), b"\x01\x00\x00\x00\x00\x00\x00\x00");
    assert_eq!(step_count.public, &bytes[..8]);
    assert!(bytes.starts_with(prefix.public));
    assert_ne!(prefix.public.len(), step_count.public.len());
    assert_ne!(challenge(&prefix, &p), challenge(&step_count, &p));
}

#[test]
fn transcript_384_binds_statement_and_separates_from_sha256() {
    let p = params();
    let air = statement("circuit", b"public");
    let layout = Layout::new(&air, &p).expect("layout");
    let mut t256 = layout.transcript(&air, &p);
    let mut t384 = layout.transcript_384(&air, &p);
    t256.absorb(&[0x11; 32]);
    t384.absorb(&[0x11; 48]);
    assert_ne!(t256.draw_fp3(), t384.draw_fp3());

    let other = statement("circuit", b"publid");
    let other_layout = Layout::new(&other, &p).expect("other layout");
    let mut t384_other = other_layout.transcript_384(&other, &p);
    t384_other.absorb(&[0x11; 48]);
    let mut t384_again = layout.transcript_384(&air, &p);
    t384_again.absorb(&[0x11; 48]);
    assert_ne!(t384_again.draw_fp3(), t384_other.draw_fp3());

    // Length-prefixed split separation holds on SHA3-384 transcript as well.
    let split_a = statement("ab", b"c");
    let split_b = statement("a", b"bc");
    let mut ta = Layout::new(&split_a, &p)
        .unwrap()
        .transcript_384(&split_a, &p);
    let mut tb = Layout::new(&split_b, &p)
        .unwrap()
        .transcript_384(&split_b, &p);
    assert_ne!(ta.draw_fp3(), tb.draw_fp3());
}
