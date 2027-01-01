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

//! Stateless hash-based signature verifier dispatching to FIPS 205 SLH-DSA (`SHAKE-128s` /
//! `SHAKE-128f` under [`SLH_DSA_ACCOUNT_CONTEXT`], and NIST Level-5 `SHAKE-256s` under
//! [`SLH_DSA_256S_ACCOUNT_CONTEXT`]).

use xcr_primitives::Hash32;

use crate::constant_time::ct_eq_slice;
use crate::slh_dsa::{
    SLH_DSA_256S_PK_BYTES, SLH_DSA_PK_BYTES, SLH_DSA_SHAKE_128F_SIG_BYTES,
    SLH_DSA_SHAKE_128S_SIG_BYTES, SLH_DSA_SHAKE_256S_SIG_BYTES, SlhDsa256sPublicKey, SlhDsaParams,
};

/// FIPS 205 pure-mode context string for Credits `SLH-DSA-SHAKE-128{s,f}` account and escape
/// signatures (`SigSuiteId = 0x03`).
pub const SLH_DSA_ACCOUNT_CONTEXT: &[u8] = b"XCR.SLH_DSA.ACCOUNT.V1";

/// FIPS 205 pure-mode context string for Credits NIST Level-5 `SLH-DSA-SHAKE-256s` account and
/// escape signatures (`SigSuiteId = 0x07`).
pub const SLH_DSA_256S_ACCOUNT_CONTEXT: &[u8] = b"XCR.SLH_DSA_256S.ACCOUNT.V1";

/// Self-contained `SLH-DSA-SHAKE-256s` signature payload length (`pk64 || sig29792 = 29,856 B`).
pub const SLH_DSA_256S_SIG_WITH_PK_BYTES: usize =
    SLH_DSA_256S_PK_BYTES + SLH_DSA_SHAKE_256S_SIG_BYTES;

/// Verifies a stateless hash-based (FIPS 205 SLH-DSA) signature over `message`.
///
/// Accepts:
/// - `public_key.len() == 32` with `signature.len() == 7_856` (`SLH-DSA-SHAKE-128s`) or
///   `17_088` (`SLH-DSA-SHAKE-128f`), verified under [`SLH_DSA_ACCOUNT_CONTEXT`].
/// - `public_key.len() == 64` with `signature.len() == 29_792` (`SLH-DSA-SHAKE-256s`), verified
///   under [`SLH_DSA_256S_ACCOUNT_CONTEXT`].
///
/// All other lengths return `false`.
#[must_use]
pub fn verify_hash_signature(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match (public_key.len(), signature.len()) {
        (SLH_DSA_PK_BYTES, SLH_DSA_SHAKE_128S_SIG_BYTES) => {
            let Ok(pk) = <&[u8; SLH_DSA_PK_BYTES]>::try_from(public_key) else {
                return false;
            };
            crate::slh_dsa::verify(
                SlhDsaParams::SHAKE_128S,
                pk,
                message,
                SLH_DSA_ACCOUNT_CONTEXT,
                signature,
            )
        }
        (SLH_DSA_PK_BYTES, SLH_DSA_SHAKE_128F_SIG_BYTES) => {
            let Ok(pk) = <&[u8; SLH_DSA_PK_BYTES]>::try_from(public_key) else {
                return false;
            };
            crate::slh_dsa::verify(
                SlhDsaParams::SHAKE_128F,
                pk,
                message,
                SLH_DSA_ACCOUNT_CONTEXT,
                signature,
            )
        }
        (SLH_DSA_256S_PK_BYTES, SLH_DSA_SHAKE_256S_SIG_BYTES) => {
            let Ok(pk) = <&[u8; SLH_DSA_256S_PK_BYTES]>::try_from(public_key) else {
                return false;
            };
            crate::slh_dsa::verify_256s(pk, message, SLH_DSA_256S_ACCOUNT_CONTEXT, signature)
        }
        _ => false,
    }
}

/// Verifies a self-contained `SLH-DSA-SHAKE-256s` account signature (`pk64 || sig29792`,
/// [`SLH_DSA_256S_SIG_WITH_PK_BYTES`] bytes) against a 32-byte [`crate::PublicKey::merkle_root`]
/// commitment under [`SLH_DSA_256S_ACCOUNT_CONTEXT`].
#[must_use]
pub fn verify_hash_signature_256s(commitment: &Hash32, message: &[u8], sig_with_pk: &[u8]) -> bool {
    if sig_with_pk.len() != SLH_DSA_256S_SIG_WITH_PK_BYTES {
        return false;
    }
    let Some(pk) = SlhDsa256sPublicKey::from_slice(&sig_with_pk[..SLH_DSA_256S_PK_BYTES]) else {
        return false;
    };
    let expected = pk.commitment();
    ct_eq_slice(expected.as_bytes(), commitment.as_bytes())
        && pk.verify(
            message,
            SLH_DSA_256S_ACCOUNT_CONTEXT,
            &sig_with_pk[SLH_DSA_256S_PK_BYTES..],
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slh_dsa::SlhDsaSecretKey;

    #[test]
    fn hash_signature_verifier_rejects_every_malformed_signature() {
        assert!(!verify_hash_signature(&[1; 32], b"pay", &[2; 64]));
        assert!(!verify_hash_signature(&[], &[], &[]));
        assert!(!verify_hash_signature(&[0xff; 64], b"rotate", &[0xab; 128]));
        assert!(!verify_hash_signature(
            &[1; 32],
            b"pay",
            &vec![0u8; SLH_DSA_SHAKE_128S_SIG_BYTES - 1]
        ));
    }

    #[test]
    fn hash_signature_verifier_round_trips_slh_dsa_shake_128f() {
        let sk = SlhDsaSecretKey::keygen_from_seed(SlhDsaParams::SHAKE_128F, [0x3c; 48]);
        let pk = sk.public_key().to_bytes();
        let msg = b"post-lattice-account-spend";
        let sig = sk.sign(msg, SLH_DSA_ACCOUNT_CONTEXT, None).unwrap();
        assert_eq!(sig.len(), SLH_DSA_SHAKE_128F_SIG_BYTES);
        assert!(verify_hash_signature(&pk, msg, &sig));
        assert!(!verify_hash_signature(&pk, b"tampered", &sig));
        let mut flipped = sig.clone();
        flipped[100] ^= 1;
        assert!(!verify_hash_signature(&pk, msg, &flipped));
    }

    #[test]
    fn hash_signature_verifier_round_trips_slh_dsa_shake_256s() {
        let sk = crate::slh_dsa::SlhDsa256sSecretKey::keygen_from_seed([0x6d; 96]);
        let pk = sk.public_key();
        let pk_bytes = pk.to_bytes();
        let msg = b"post-lattice-level5-spend";
        let sig = sk.sign(msg, SLH_DSA_256S_ACCOUNT_CONTEXT, None).unwrap();
        assert_eq!(sig.len(), SLH_DSA_SHAKE_256S_SIG_BYTES);
        assert!(verify_hash_signature(&pk_bytes, msg, &sig));
        assert!(!verify_hash_signature(&pk_bytes, b"tampered", &sig));

        // Context separation: signing under 128s context fails 256s verifier.
        let wrong_ctx_sig = sk.sign(msg, SLH_DSA_ACCOUNT_CONTEXT, None).unwrap();
        assert!(!verify_hash_signature(&pk_bytes, msg, &wrong_ctx_sig));

        let mut sig_with_pk = Vec::with_capacity(SLH_DSA_256S_SIG_WITH_PK_BYTES);
        sig_with_pk.extend_from_slice(&pk_bytes);
        sig_with_pk.extend_from_slice(&sig);
        let commitment = pk.commitment();
        assert!(verify_hash_signature_256s(&commitment, msg, &sig_with_pk));
        assert!(!verify_hash_signature_256s(
            &Hash32([0u8; 32]),
            msg,
            &sig_with_pk
        ));
        let mut flipped = sig_with_pk.clone();
        flipped[200] ^= 1;
        assert!(!verify_hash_signature_256s(&commitment, msg, &flipped));
    }
}
