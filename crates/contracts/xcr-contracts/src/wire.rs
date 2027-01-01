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

//! Field codecs for the domain types (addresses, hashes, amounts, keys, signatures), plus
//! everything in [`xcr_codec::wire`]. Message and record tables import from here.

use alloc::vec::Vec;
use xcr_crypto::{
    HYBRID_KEY_BUNDLE_BYTES, HybridKeyBundle, Keypair, ML_KEM_768, ML_KEM_1024, PublicKey,
    STEALTH_KEM_CT_BYTES, SignatureScheme,
};
use xcr_primitives::{Address, Amount, EpochId, Hash32};

pub use xcr_codec::wire::*;

/// A 32-byte account address.
pub struct Addr;
impl Codec<Address> for Addr {
    fn put(&self, value: &Address, out: &mut Vec<u8>) {
        out.extend_from_slice(value.as_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Address> {
        take_n(bytes, pos).map(Address::from_bytes)
    }
    fn len(&self, _: &Address) -> usize {
        32
    }
    fn min_encoded_bytes(&self) -> usize {
        32
    }
    fn sample(&self, s: &mut Sampler) -> Address {
        Address::from_bytes(Raw.sample(s))
    }
}

/// A 32-byte hash or id.
pub struct Hash;
impl Codec<Hash32> for Hash {
    fn put(&self, value: &Hash32, out: &mut Vec<u8>) {
        out.extend_from_slice(value.as_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Hash32> {
        take_n(bytes, pos).map(Hash32::from_bytes)
    }
    fn len(&self, _: &Hash32) -> usize {
        32
    }
    fn min_encoded_bytes(&self) -> usize {
        32
    }
    fn sample(&self, s: &mut Sampler) -> Hash32 {
        Hash32::from_bytes(Raw.sample(s))
    }
}

/// An amount, as its `u128` bits (12 decimal places, little-endian).
pub struct Amt;
impl Codec<Amount> for Amt {
    fn put(&self, value: &Amount, out: &mut Vec<u8>) {
        out.extend_from_slice(&value.bits().to_le_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Amount> {
        U128.take(bytes, pos).map(Amount::from_bits)
    }
    fn len(&self, _: &Amount) -> usize {
        16
    }
    fn min_encoded_bytes(&self) -> usize {
        16
    }
    fn sample(&self, s: &mut Sampler) -> Amount {
        Amount::from_bits(U128.sample(s))
    }
}

/// An epoch number, as a `u64`.
pub struct Epoch;
impl Codec<EpochId> for Epoch {
    fn put(&self, value: &EpochId, out: &mut Vec<u8>) {
        out.extend_from_slice(&value.0.to_le_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<EpochId> {
        U64.take(bytes, pos).map(EpochId)
    }
    fn len(&self, _: &EpochId) -> usize {
        8
    }
    fn min_encoded_bytes(&self) -> usize {
        8
    }
    fn sample(&self, s: &mut Sampler) -> EpochId {
        EpochId(s.next())
    }
}

/// A signature scheme byte; an unknown scheme is refused.
pub struct Scheme;
impl Codec<SignatureScheme> for Scheme {
    fn put(&self, value: &SignatureScheme, out: &mut Vec<u8>) {
        out.push(*value as u8);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SignatureScheme> {
        SignatureScheme::from_u8(U8.take(bytes, pos)?)
    }
    fn len(&self, _: &SignatureScheme) -> usize {
        1
    }
    fn sample(&self, s: &mut Sampler) -> SignatureScheme {
        loop {
            if let Some(scheme) = SignatureScheme::from_u8((s.next() % 9) as u8) {
                return scheme;
            }
        }
    }
}

/// A public key: scheme byte, then the 32-byte key root.
pub struct Pubkey;
impl Codec<PublicKey> for Pubkey {
    fn put(&self, value: &PublicKey, out: &mut Vec<u8>) {
        Scheme.put(&value.scheme, out);
        Hash.put(&value.merkle_root, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<PublicKey> {
        let scheme = Scheme.take(bytes, pos)?;
        let merkle_root = Hash.take(bytes, pos)?;
        Some(PublicKey {
            scheme,
            merkle_root,
        })
    }
    fn len(&self, _: &PublicKey) -> usize {
        33
    }
    fn min_encoded_bytes(&self) -> usize {
        33
    }
    fn sample(&self, s: &mut Sampler) -> PublicKey {
        PublicKey {
            scheme: Scheme.sample(s),
            merkle_root: Hash.sample(s),
        }
    }
}

/// An account signature: 65 bytes for Schnorr keys, 3,375 or 5,359 bytes for hybrid
/// Schnorr + ML-DSA-65 keys (`docs/QUANTUM_READINESS.md` item 6), 7,317 bytes for Hybrid
/// ML-DSA-87, 7,857 / 17,089 bytes for SLH-DSA-SHAKE-128s/f, or 29,857 bytes for NIST Level-5
/// `SLH-DSA-SHAKE-256s` (`0x07`), up to [`MAX_ACCOUNT_SIG_BYTES`] (`36,864` bytes, `[E-04]`).
pub const MAX_ACCOUNT_SIG_BYTES: usize = xcr_primitives::MAX_AGILE_SIG_BYTES;

const _: () = assert!(MAX_ACCOUNT_SIG_BYTES >= xcr_crypto::MAX_AGILE_SIG_BYTES);

/// Maximum wire bytes for a legacy hybrid ML-DSA-65 `HybridMultisig` signature (`149,568` bytes).
pub const MAX_MULTISIG_SIG_BYTES: usize = xcr_crypto::MAX_MULTISIG_SIGNATURE_BYTES;

/// Maximum wire bytes for a suite-agile `HybridMultisig` signature including `SLH-DSA-256s`
/// (`0x07`) members (`295,204` bytes, `[E-04]`).
pub const MAX_MULTISIG_AGILE_SIG_BYTES: usize = xcr_crypto::MAX_MULTISIG_AGILE_SIGNATURE_BYTES;

pub struct Sig;
impl Codec<Vec<u8>> for Sig {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        Bytes(MAX_ACCOUNT_SIG_BYTES).put(value, out);
    }
    fn try_put(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), WireError> {
        Bytes(MAX_ACCOUNT_SIG_BYTES).try_put(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(MAX_ACCOUNT_SIG_BYTES).take(bytes, pos)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn min_encoded_bytes(&self) -> usize {
        4
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = match s.mode {
            SampleMode::Smallest => 0,
            SampleMode::Typical => 65,
            SampleMode::Largest => MAX_ACCOUNT_SIG_BYTES,
        };
        s.bytes(len)
    }
}

/// Wire codec for suite-agile `HybridMultisig` signature payloads up to
/// [`MAX_MULTISIG_AGILE_SIG_BYTES`] (`295,204` bytes), accommodating `SLH-DSA-256s` members.
pub struct MultisigSig;
impl Codec<Vec<u8>> for MultisigSig {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        Bytes(MAX_MULTISIG_AGILE_SIG_BYTES).put(value, out);
    }
    fn try_put(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), WireError> {
        Bytes(MAX_MULTISIG_AGILE_SIG_BYTES).try_put(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(MAX_MULTISIG_AGILE_SIG_BYTES).take(bytes, pos)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn min_encoded_bytes(&self) -> usize {
        4
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = match s.mode {
            SampleMode::Smallest => 0,
            SampleMode::Typical => 65,
            SampleMode::Largest => MAX_MULTISIG_AGILE_SIG_BYTES,
        };
        s.bytes(len)
    }
}

/// A stealth output's ML-KEM-768 ciphertext: exactly `STEALTH_KEM_CT_BYTES`.
pub struct Kem;
impl Codec<Vec<u8>> for Kem {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        ExactBytes(STEALTH_KEM_CT_BYTES).put(value, out);
    }
    fn try_put(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), WireError> {
        ExactBytes(STEALTH_KEM_CT_BYTES).try_put(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        ExactBytes(STEALTH_KEM_CT_BYTES).take(bytes, pos)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn min_encoded_bytes(&self) -> usize {
        4 + STEALTH_KEM_CT_BYTES
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        s.bytes(STEALTH_KEM_CT_BYTES)
    }
}

/// Agile ML-KEM ciphertext codec accepting either `ML-KEM-768` (`1,088` B) or `ML-KEM-1024`
/// (`1,568` B) ciphertexts, length-prefixed with a `u32` (wire-compatible with [`Kem`]).
pub struct AgileKem;
impl Codec<Vec<u8>> for AgileKem {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        #[allow(clippy::expect_used)]
        // FAIL-CLOSED: infallible-signature Codec::put; fallible callers use try_put.
        self.try_put(value, out).expect(
            "AgileKem ciphertext length must be ML-KEM-768 (1,088 B) or ML-KEM-1024 (1,568 B)",
        );
    }
    fn try_put(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), WireError> {
        let len = value.len();
        if len == ML_KEM_768.ciphertext_bytes || len == ML_KEM_1024.ciphertext_bytes {
            Bytes(ML_KEM_1024.ciphertext_bytes).try_put(value, out)
        } else if len < ML_KEM_768.ciphertext_bytes {
            Err(WireError::LengthUnderflow {
                len,
                min: ML_KEM_768.ciphertext_bytes,
            })
        } else if len > ML_KEM_1024.ciphertext_bytes {
            Err(WireError::LengthOverflow {
                len,
                max: ML_KEM_1024.ciphertext_bytes,
            })
        } else {
            Err(WireError::LengthOverflow {
                len,
                max: ML_KEM_768.ciphertext_bytes,
            })
        }
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        let ct = Bytes(ML_KEM_1024.ciphertext_bytes).take(bytes, pos)?;
        (ct.len() == ML_KEM_768.ciphertext_bytes || ct.len() == ML_KEM_1024.ciphertext_bytes)
            .then_some(ct)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn min_encoded_bytes(&self) -> usize {
        4 + ML_KEM_768.ciphertext_bytes
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = match s.mode {
            SampleMode::Smallest | SampleMode::Typical => ML_KEM_768.ciphertext_bytes,
            SampleMode::Largest => ML_KEM_1024.ciphertext_bytes,
        };
        s.bytes(len)
    }
}

/// A hybrid account's key bundle: its two public keys, refused unless the first is a valid
/// curve point.
pub struct Bundle;
impl Codec<HybridKeyBundle> for Bundle {
    fn put(&self, value: &HybridKeyBundle, out: &mut Vec<u8>) {
        out.extend_from_slice(&value.to_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<HybridKeyBundle> {
        let raw: [u8; HYBRID_KEY_BUNDLE_BYTES] = take_n(bytes, pos)?;
        HybridKeyBundle::from_bytes(&raw)
    }
    fn len(&self, _: &HybridKeyBundle) -> usize {
        HYBRID_KEY_BUNDLE_BYTES
    }
    fn min_encoded_bytes(&self) -> usize {
        HYBRID_KEY_BUNDLE_BYTES
    }
    fn sample(&self, s: &mut Sampler) -> HybridKeyBundle {
        let mut seed = [0u8; 32];
        s.fill(&mut seed);
        #[allow(clippy::expect_used)]
        // INVARIANT: HybridSchnorr25519MlDsa65 keypair always has a hybrid_key_bundle.
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, seed)
            .hybrid_key_bundle()
            .expect("a hybrid key has a bundle")
            .clone()
    }
}

/// A 32-byte slot that is usually unset. Unset (all zero) is the single byte 0; a set slot is
/// the byte 1 and its 32 bytes. A set slot of all zeros is refused, so each value has one form.
pub struct ZeroIsUnset;
impl Codec<Hash32> for ZeroIsUnset {
    fn put(&self, value: &Hash32, out: &mut Vec<u8>) {
        if *value == Hash32::ZERO {
            out.push(0);
        } else {
            out.push(1);
            out.extend_from_slice(value.as_bytes());
        }
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Hash32> {
        match U8.take(bytes, pos)? {
            0 => Some(Hash32::ZERO),
            1 => Hash.take(bytes, pos).filter(|h| *h != Hash32::ZERO),
            _ => None,
        }
    }
    fn len(&self, value: &Hash32) -> usize {
        if *value == Hash32::ZERO { 1 } else { 33 }
    }
    fn sample(&self, s: &mut Sampler) -> Hash32 {
        match s.mode {
            SampleMode::Smallest => Hash32::ZERO,
            _ => Hash.sample(s),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slh_dsa_256s_signature_roundtrips_through_wire_sig_and_scheme_codecs() {
        const { assert!(MAX_ACCOUNT_SIG_BYTES >= xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES) };
        assert_eq!(MAX_ACCOUNT_SIG_BYTES, xcr_primitives::MAX_AGILE_SIG_BYTES);

        let mut kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x29; 32]);
        let pk = kp.public_key();
        let sig_bytes = crate::keys::sign_self_contained(&mut kp, b"slh-dsa-256s-wire-roundtrip");
        assert_eq!(sig_bytes.len(), xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES);

        let mut buf = Vec::new();
        Pubkey.try_put(&pk, &mut buf).unwrap();
        Sig.try_put(&sig_bytes, &mut buf).unwrap();

        let mut pos = 0usize;
        let dec_pk = Pubkey.take(&buf, &mut pos).unwrap();
        let dec_sig = Sig.take(&buf, &mut pos).unwrap();
        assert_eq!(pos, buf.len());
        assert_eq!(dec_pk, pk);
        assert_eq!(dec_sig, sig_bytes);
        assert!(xcr_crypto::verify_agile_signature(
            &dec_pk,
            b"slh-dsa-256s-wire-roundtrip",
            &dec_sig
        ));

        // Oversized signature past MAX_ACCOUNT_SIG_BYTES is cleanly refused.
        let too_big = alloc::vec![0u8; MAX_ACCOUNT_SIG_BYTES + 1];
        assert!(Sig.try_put(&too_big, &mut Vec::new()).is_err());

        // Agile multisig codec accepts payloads up to MAX_MULTISIG_AGILE_SIG_BYTES.
        let msig_payload = alloc::vec![0x5a; MAX_MULTISIG_SIG_BYTES];
        let mut mbuf = Vec::new();
        MultisigSig.try_put(&msig_payload, &mut mbuf).unwrap();
        let mut mpos = 0;
        assert_eq!(MultisigSig.take(&mbuf, &mut mpos).unwrap(), msig_payload);
    }

    #[test]
    fn agile_kem_accepts_ml_kem_768_and_ml_kem_1024_and_rejects_other_lengths() {
        for valid_len in [ML_KEM_768.ciphertext_bytes, ML_KEM_1024.ciphertext_bytes] {
            let ct = alloc::vec![0xab; valid_len];
            let mut buf = Vec::new();
            AgileKem.try_put(&ct, &mut buf).unwrap();
            assert_eq!(buf.len(), 4 + valid_len);
            let mut pos = 0usize;
            assert_eq!(AgileKem.take(&buf, &mut pos), Some(ct));
            assert_eq!(pos, buf.len());
        }
        for bad_len in [0usize, 1, 1087, 1089, 1567, 1569] {
            let bad = alloc::vec![0xcd; bad_len];
            let mut buf = alloc::vec![0xff];
            assert!(AgileKem.try_put(&bad, &mut buf).is_err());
            assert_eq!(
                buf,
                alloc::vec![0xff],
                "try_put must not mutate out on error"
            );

            let mut raw = Vec::new();
            raw.extend_from_slice(&(bad_len as u32).to_le_bytes());
            raw.extend_from_slice(&bad);
            assert_eq!(AgileKem.take(&raw, &mut 0), None);
        }
    }

    #[test]
    #[should_panic(expected = "AgileKem ciphertext length")]
    fn agile_kem_put_fails_closed_on_invalid_length() {
        let mut buf = Vec::new();
        AgileKem.put(&alloc::vec![0xcd; 100], &mut buf);
    }
}
