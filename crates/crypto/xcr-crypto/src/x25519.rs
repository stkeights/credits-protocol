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

//! Radix-2^51 arithmetic in GF(2^255 - 19) and RFC 7748 X25519 key agreement.

use alloc::vec;
/// 5-limb 64-bit radix-`2^51` field element (`x = sum_{i=0..4} o[i] * 2^(51*i) mod 2^255-19`).
pub(crate) type Fe25519 = [u64; 5];

pub(crate) const MASK51: u64 = (1u64 << 51) - 1;

/// `2 * p` in radix-`2^51`, preventing unsigned underflow when subtracting a reduced `Fe25519`.
pub(crate) const TWO_P: Fe25519 = [
    0x000f_ffff_ffff_ffda,
    0x000f_ffff_ffff_fffe,
    0x000f_ffff_ffff_fffe,
    0x000f_ffff_ffff_fffe,
    0x000f_ffff_ffff_fffe,
];

/// `4 * p` in radix-`2^51`, preventing unsigned underflow when subtracting a 2-way lazy sum.
pub(crate) const FOUR_P: Fe25519 = [
    0x001f_ffff_ffff_ffb4,
    0x001f_ffff_ffff_fffc,
    0x001f_ffff_ffff_fffc,
    0x001f_ffff_ffff_fffc,
    0x001f_ffff_ffff_fffc,
];

/// `8 * p` in radix-`2^51`, preventing unsigned underflow during subtraction (`b[i] < 2^54`).
pub(crate) const EIGHT_P: Fe25519 = [
    0x003f_ffff_ffff_ff68,
    0x003f_ffff_ffff_fff8,
    0x003f_ffff_ffff_fff8,
    0x003f_ffff_ffff_fff8,
    0x003f_ffff_ffff_fff8,
];

#[inline]
pub(crate) fn carry25519(o: &mut Fe25519) {
    let c0 = o[0] >> 51;
    o[0] &= MASK51;
    o[1] += c0;
    let c1 = o[1] >> 51;
    o[1] &= MASK51;
    o[2] += c1;
    let c2 = o[2] >> 51;
    o[2] &= MASK51;
    o[3] += c2;
    let c3 = o[3] >> 51;
    o[3] &= MASK51;
    o[4] += c3;
    let c4 = o[4] >> 51;
    o[4] &= MASK51;
    o[0] += c4 * 19;
    let c0b = o[0] >> 51;
    o[0] &= MASK51;
    o[1] += c0b;
}

#[inline]
pub(crate) fn sel25519(p: &mut Fe25519, q: &mut Fe25519, b: u64) {
    let mask = core::hint::black_box(b.wrapping_neg());
    for i in 0..5 {
        let t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

#[inline]
pub(crate) fn load_u64_le(slice: &[u8]) -> u64 {
    u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ])
}

pub(crate) fn unpack25519(n: &[u8; 32]) -> Fe25519 {
    [
        load_u64_le(&n[0..8]) & MASK51,
        (load_u64_le(&n[6..14]) >> 3) & MASK51,
        (load_u64_le(&n[12..20]) >> 6) & MASK51,
        (load_u64_le(&n[19..27]) >> 1) & MASK51,
        (load_u64_le(&n[24..32]) >> 12) & MASK51,
    ]
}

pub(crate) fn pack25519(n: &Fe25519) -> [u8; 32] {
    let mut t = *n;
    carry25519(&mut t);
    carry25519(&mut t);

    // Constant-time final reduction modulo `p = 2^255 - 19` (`q == 1` iff `t >= p`):
    let mut q = (t[0] + 19) >> 51;
    q = (t[1] + q) >> 51;
    q = (t[2] + q) >> 51;
    q = (t[3] + q) >> 51;
    q = (t[4] + q) >> 51;

    t[0] += 19 * q;
    let c0 = t[0] >> 51;
    t[0] &= MASK51;
    t[1] += c0;
    let c1 = t[1] >> 51;
    t[1] &= MASK51;
    t[2] += c1;
    let c2 = t[2] >> 51;
    t[2] &= MASK51;
    t[3] += c2;
    let c3 = t[3] >> 51;
    t[3] &= MASK51;
    t[4] = (t[4] + c3) & MASK51;

    let w0 = t[0] | (t[1] << 51);
    let w1 = (t[1] >> 13) | (t[2] << 38);
    let w2 = (t[2] >> 26) | (t[3] << 25);
    let w3 = (t[3] >> 39) | (t[4] << 12);

    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&w0.to_le_bytes());
    out[8..16].copy_from_slice(&w1.to_le_bytes());
    out[16..24].copy_from_slice(&w2.to_le_bytes());
    out[24..32].copy_from_slice(&w3.to_le_bytes());
    out
}

#[inline]
pub(crate) fn fe_add_lazy(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    [
        a[0] + b[0],
        a[1] + b[1],
        a[2] + b[2],
        a[3] + b[3],
        a[4] + b[4],
    ]
}

#[inline]
pub(crate) fn fe_sub_lazy(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    [
        (a[0] + TWO_P[0]) - b[0],
        (a[1] + TWO_P[1]) - b[1],
        (a[2] + TWO_P[2]) - b[2],
        (a[3] + TWO_P[3]) - b[3],
        (a[4] + TWO_P[4]) - b[4],
    ]
}

#[inline]
pub(crate) fn fe_sub_lazy4(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    [
        (a[0] + FOUR_P[0]) - b[0],
        (a[1] + FOUR_P[1]) - b[1],
        (a[2] + FOUR_P[2]) - b[2],
        (a[3] + FOUR_P[3]) - b[3],
        (a[4] + FOUR_P[4]) - b[4],
    ]
}

/// 5x5 Radix-`2^51` schoolbook multiplication using native `u128` accumulators (25 muls vs 256).
#[inline]
pub(crate) fn fe_mul(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    let a0 = a[0] as u128;
    let a1 = a[1] as u128;
    let a2 = a[2] as u128;
    let a3 = a[3] as u128;
    let a4 = a[4] as u128;

    let b0 = b[0] as u128;
    let b1 = b[1] as u128;
    let b2 = b[2] as u128;
    let b3 = b[3] as u128;
    let b4 = b[4] as u128;

    let b1_19 = b1 * 19;
    let b2_19 = b2 * 19;
    let b3_19 = b3 * 19;
    let b4_19 = b4 * 19;

    let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
    let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
    let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
    let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
    let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

    let mask = MASK51 as u128;
    let c0 = t0 >> 51;
    t0 &= mask;
    t1 += c0;
    let c1 = t1 >> 51;
    t1 &= mask;
    t2 += c1;
    let c2 = t2 >> 51;
    t2 &= mask;
    t3 += c2;
    let c3 = t3 >> 51;
    t3 &= mask;
    t4 += c3;
    let c4 = t4 >> 51;
    t4 &= mask;
    t0 += c4 * 19;
    let c0b = t0 >> 51;
    t0 &= mask;
    t1 += c0b;

    [t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64]
}

/// Symmetric 5-limb squaring using only 15 `u128` multiplications (17x fewer than naive 16-limb).
#[inline]
pub(crate) fn fe_sq(a: &Fe25519) -> Fe25519 {
    let a0 = a[0] as u128;
    let a1 = a[1] as u128;
    let a2 = a[2] as u128;
    let a3 = a[3] as u128;
    let a4 = a[4] as u128;

    let a0_2 = a0 * 2;
    let a1_2 = a1 * 2;
    let a1_38 = a1 * 38;
    let a2_38 = a2 * 38;
    let a3_19 = a3 * 19;
    let a3_38 = a3 * 38;
    let a4_19 = a4 * 19;

    let mut t0 = a0 * a0 + a1_38 * a4 + a2_38 * a3;
    let mut t1 = a0_2 * a1 + a2_38 * a4 + a3_19 * a3;
    let mut t2 = a0_2 * a2 + a1 * a1 + a3_38 * a4;
    let mut t3 = a0_2 * a3 + a1_2 * a2 + a4_19 * a4;
    let mut t4 = a0_2 * a4 + a1_2 * a3 + a2 * a2;

    let mask = MASK51 as u128;
    let c0 = t0 >> 51;
    t0 &= mask;
    t1 += c0;
    let c1 = t1 >> 51;
    t1 &= mask;
    t2 += c1;
    let c2 = t2 >> 51;
    t2 &= mask;
    t3 += c2;
    let c3 = t3 >> 51;
    t3 &= mask;
    t4 += c3;
    let c4 = t4 >> 51;
    t4 &= mask;
    t0 += c4 * 19;
    let c0b = t0 >> 51;
    t0 &= mask;
    t1 += c0b;

    [t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64]
}

#[inline]
pub(crate) fn fe_mul121665(a: &Fe25519) -> Fe25519 {
    const C: u128 = 121_665;
    let mut t0 = (a[0] as u128) * C;
    let mut t1 = (a[1] as u128) * C;
    let mut t2 = (a[2] as u128) * C;
    let mut t3 = (a[3] as u128) * C;
    let mut t4 = (a[4] as u128) * C;

    let mask = MASK51 as u128;
    let c0 = t0 >> 51;
    t0 &= mask;
    t1 += c0;
    let c1 = t1 >> 51;
    t1 &= mask;
    t2 += c1;
    let c2 = t2 >> 51;
    t2 &= mask;
    t3 += c2;
    let c3 = t3 >> 51;
    t3 &= mask;
    t4 += c3;
    let c4 = t4 >> 51;
    t4 &= mask;
    t0 += c4 * 19;
    let c0b = t0 >> 51;
    t0 &= mask;
    t1 += c0b;

    [t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64]
}

#[inline]
pub(crate) fn fe_sq_n(x: &Fe25519, n: usize) -> Fe25519 {
    let mut r = fe_sq(x);
    for _ in 1..n {
        r = fe_sq(&r);
    }
    r
}

/// Shared DJB addition-chain core computing `(z^(2^250 - 1), z^11)` in `249S + 10M`.
#[inline]
pub(crate) fn fe_pow_2_250_minus_1(z: &Fe25519) -> (Fe25519, Fe25519) {
    let z2 = fe_sq(z); // 2
    let t0 = fe_sq_n(&z2, 2); // 8
    let z9 = fe_mul(&t0, z); // 9
    let z11 = fe_mul(&z9, &z2); // 11
    let t0 = fe_sq(&z11); // 22
    let z_5_0 = fe_mul(&t0, &z9); // 2^5 - 1

    let t0 = fe_sq_n(&z_5_0, 5);
    let z_10_0 = fe_mul(&t0, &z_5_0); // 2^10 - 1

    let t0 = fe_sq_n(&z_10_0, 10);
    let z_20_0 = fe_mul(&t0, &z_10_0); // 2^20 - 1

    let t0 = fe_sq_n(&z_20_0, 20);
    let t0 = fe_mul(&t0, &z_20_0); // 2^40 - 1
    let t0 = fe_sq_n(&t0, 10);
    let z_50_0 = fe_mul(&t0, &z_10_0); // 2^50 - 1

    let t0 = fe_sq_n(&z_50_0, 50);
    let z_100_0 = fe_mul(&t0, &z_50_0); // 2^100 - 1

    let t0 = fe_sq_n(&z_100_0, 100);
    let t0 = fe_mul(&t0, &z_100_0); // 2^200 - 1
    let t0 = fe_sq_n(&t0, 50);
    let z_250_0 = fe_mul(&t0, &z_50_0); // 2^250 - 1

    (z_250_0, z11)
}

/// Constant-time field inversion `z^(p - 2) = z^(2^255 - 21) mod p` via DJB addition chain (`254S + 11M`).
#[inline]
pub(crate) fn fe_inv(i: &Fe25519) -> Fe25519 {
    let (z_250_0, z11) = fe_pow_2_250_minus_1(i);
    fe_mul(&fe_sq_n(&z_250_0, 5), &z11)
}

/// Montgomery batch inversion over `GF(2^255 - 19)` (`1` inversion + `3*(n-1)` multiplications).
pub(crate) fn fe_batch_inv(elems: &mut [Fe25519]) {
    let n = elems.len();
    if n == 0 {
        return;
    }
    if n == 1 {
        elems[0] = fe_inv(&elems[0]);
        return;
    }
    if n <= 64 {
        let mut prefix = [[0u64; 5]; 64];
        prefix[0] = elems[0];
        for i in 1..n {
            prefix[i] = fe_mul(&prefix[i - 1], &elems[i]);
        }
        if pack25519(&prefix[n - 1]) == [0u8; 32] {
            for e in elems.iter_mut() {
                *e = fe_inv(e);
            }
            return;
        }
        let mut inv_acc = fe_inv(&prefix[n - 1]);
        for i in (1..n).rev() {
            let orig = elems[i];
            elems[i] = fe_mul(&inv_acc, &prefix[i - 1]);
            inv_acc = fe_mul(&inv_acc, &orig);
        }
        elems[0] = inv_acc;
        return;
    }

    let mut prefix = vec![[0u64; 5]; n];
    prefix[0] = elems[0];
    for i in 1..n {
        prefix[i] = fe_mul(&prefix[i - 1], &elems[i]);
    }
    if pack25519(&prefix[n - 1]) == [0u8; 32] {
        for e in elems.iter_mut() {
            *e = fe_inv(e);
        }
        return;
    }
    let mut inv_acc = fe_inv(&prefix[n - 1]);
    for i in (1..n).rev() {
        let orig = elems[i];
        elems[i] = fe_mul(&inv_acc, &prefix[i - 1]);
        inv_acc = fe_mul(&inv_acc, &orig);
    }
    elems[0] = inv_acc;
}

/// RFC 7748 X25519 scalar multiplication over Curve25519.
pub fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] = (z[31] & 127) | 64;

    let x = unpack25519(point);
    let mut a: Fe25519 = [1, 0, 0, 0, 0];
    let mut b = x;
    let mut c: Fe25519 = [0, 0, 0, 0, 0];
    let mut d: Fe25519 = [1, 0, 0, 0, 0];
    let mut prev_bit = 0u64;

    for pos in (0..=254).rev() {
        let bit = ((z[pos >> 3] >> (pos & 7)) & 1) as u64;
        let swap = bit ^ prev_bit;
        prev_bit = bit;
        sel25519(&mut a, &mut b, swap);
        sel25519(&mut c, &mut d, swap);

        let e = fe_add_lazy(&a, &c);
        let a_sub = fe_sub_lazy(&a, &c);
        let c_add = fe_add_lazy(&b, &d);
        let b_sub = fe_sub_lazy(&b, &d);
        let d_sq = fe_sq(&e);
        let f_sq = fe_sq(&a_sub);
        let a_mul = fe_mul(&c_add, &a_sub);
        let c_mul = fe_mul(&b_sub, &e);
        let e_sum = fe_add_lazy(&a_mul, &c_mul);
        let a_diff = fe_sub_lazy(&a_mul, &c_mul);
        let b_sq = fe_sq(&a_diff);
        let c_diff = fe_sub_lazy(&d_sq, &f_sq);
        let a_c121 = fe_mul121665(&c_diff);
        let a_sum = fe_add_lazy(&a_c121, &d_sq);
        c = fe_mul(&c_diff, &a_sum);
        a = fe_mul(&d_sq, &f_sq);
        d = fe_mul(&b_sq, &x);
        b = fe_sq(&e_sum);
    }
    sel25519(&mut a, &mut b, prev_bit);
    sel25519(&mut c, &mut d, prev_bit);

    let mut inv_c = fe_inv(&c);
    let mut prod = fe_mul(&a, &inv_c);
    let out = pack25519(&prod);
    crate::zeroize_bytes(&mut z);
    crate::zeroize_slice(&mut a);
    crate::zeroize_slice(&mut b);
    crate::zeroize_slice(&mut c);
    crate::zeroize_slice(&mut d);
    crate::zeroize_slice(&mut inv_c);
    crate::zeroize_slice(&mut prod);
    out
}

/// Checked X25519 scalar multiplication enforcing canonical high-order Curve25519 points (`K-07`).
///
/// Rejects non-canonical encodings (`>= 2^255 - 19` or bit 255 set), all five low-order torsion
/// points ([`X25519_LOW_ORDER_POINTS`]), and any all-zero shared secret output.
#[must_use]
pub fn x25519_checked(scalar: &[u8; 32], point: &[u8; 32]) -> Option<[u8; 32]> {
    if !is_canonical_high_order_x25519_point(point) {
        return None;
    }
    let out = x25519(scalar, point);
    if crate::ct_eq_slice(&out, &[0u8; 32]) {
        return None;
    }
    Some(out)
}

/// Canonical low-order Curve25519 (and quadratic-twist) u-coordinates `< 2^255 - 19` (`NODE-03`).
///
/// Together with rejecting non-canonical encodings `>= 2^255 - 19` (including any encoding with
/// bit 255 set), rejecting these five values excludes every u-coordinate that maps a clamped
/// RFC 7748 scalar to the all-zero shared secret.
pub const X25519_LOW_ORDER_POINTS: [[u8; 32]; 5] = [
    // Order 2: `0`
    [0u8; 32],
    // Order 4 (Curve25519): `1`
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    // Order 4 (quadratic twist): `p - 1` (`2^255 - 20`)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // Order 8 (Curve25519): canonical u-coordinates `< p`
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
];

/// Returns `true` iff `bytes` is a canonical (`< 2^255 - 19`, bit 255 clear) Curve25519
/// u-coordinate outside the low-order torsion subgroups ([`X25519_LOW_ORDER_POINTS`]).
pub fn is_canonical_high_order_x25519_point(bytes: &[u8; 32]) -> bool {
    if (bytes[31] & 0x80) != 0 {
        return false;
    }
    // Reject non-canonical encodings `>= 2^255 - 19` (`ed ff .. ff 7f`):
    if bytes[31] == 0x7f && bytes[1..31].iter().all(|&b| b == 0xff) && bytes[0] >= 0xed {
        return false;
    }
    !X25519_LOW_ORDER_POINTS.contains(bytes)
}

/// Returns `true` if `point` is one of the RFC 7748 Curve25519 (or quadratic-twist) low-order
/// u-coordinates that map every clamped scalar to the all-zero output.
///
/// Retained strictly for unit tests cross-checking [`is_canonical_high_order_x25519_point`];
/// production callers MUST use [`is_canonical_high_order_x25519_point`] so non-canonical encodings
/// (`>= 2^255 - 19` or bit 255 set) are also rejected.
#[cfg(test)]
pub(crate) fn is_low_order_point(point: &[u8; 32]) -> bool {
    // Fixed non-zero probe scalar; after RFC 7748 clamping (`8 * k'`), it is coprime to both the
    // prime subgroup order `l` and the quadratic-twist prime order, so `x25519` yields all zeros
    // iff `point` lies in the 8-torsion (or 4-torsion twist) subgroup.
    const PROBE: [u8; 32] = [0x55; 32];
    let out = x25519(&PROBE, point);
    crate::constant_time::ct_eq_slice(&out, &[0u8; 32])
}

/// Computes `x25519(scalar, 9)` public key on Curve25519 basepoint `u = 9`.
pub fn x25519_basepoint(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_high_order_rejects_all_low_order_and_non_canonical_encodings() {
        for pt in &X25519_LOW_ORDER_POINTS {
            assert!(
                !is_canonical_high_order_x25519_point(pt),
                "low-order point must be rejected: {pt:02x?}"
            );
            assert!(
                is_low_order_point(pt),
                "every X25519_LOW_ORDER_POINTS entry must map to zero under X25519: {pt:02x?}"
            );
            let mut with_high_bit = *pt;
            with_high_bit[31] |= 0x80;
            assert!(!is_canonical_high_order_x25519_point(&with_high_bit));
        }

        // Non-canonical field encodings `>= p = 2^255 - 19` (`ed ff .. ff 7f`):
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        assert!(!is_canonical_high_order_x25519_point(&p));
        assert!(is_low_order_point(&p));

        let mut p_plus_1 = p;
        p_plus_1[0] = 0xee;
        assert!(!is_canonical_high_order_x25519_point(&p_plus_1));
        assert!(is_low_order_point(&p_plus_1));

        let mut max_255 = [0xffu8; 32];
        max_255[31] = 0x7f;
        assert!(!is_canonical_high_order_x25519_point(&max_255));

        // High-order basepoint `u = 9` is accepted canonically, rejected with bit 255 set or `+ p`.
        let mut base = [0u8; 32];
        base[0] = 9;
        assert!(is_canonical_high_order_x25519_point(&base));
        assert!(!is_low_order_point(&base));

        let mut base_high_bit = base;
        base_high_bit[31] = 0x80;
        assert!(!is_canonical_high_order_x25519_point(&base_high_bit));

        let mut p_plus_9 = p;
        p_plus_9[0] = 0xf6;
        assert!(!is_canonical_high_order_x25519_point(&p_plus_9));

        // `p - 2` (`eb ff .. ff 7f`) is canonical and high-order.
        let mut p_minus_2 = p;
        p_minus_2[0] = 0xeb;
        assert!(is_canonical_high_order_x25519_point(&p_minus_2));
        assert!(!is_low_order_point(&p_minus_2));

        // Generated X25519 public keys are canonical high-order points.
        for seed in 1u8..=8 {
            let pk = x25519_basepoint(&[seed; 32]);
            assert!(is_canonical_high_order_x25519_point(&pk));
            assert!(!is_low_order_point(&pk));
            assert_eq!(
                x25519_checked(&[0x42; 32], &pk),
                Some(x25519(&[0x42; 32], &pk))
            );
        }
        // `K-07`: `x25519_checked` rejects all low-order points, `u >= p`, and bit-255-set.
        for pt in &X25519_LOW_ORDER_POINTS {
            assert_eq!(x25519_checked(&[0x42; 32], pt), None);
        }
        assert_eq!(x25519_checked(&[0x42; 32], &p), None);
        assert_eq!(x25519_checked(&[0x42; 32], &base_high_bit), None);
    }
}
