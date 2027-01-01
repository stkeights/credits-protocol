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

//! The account key every contract authorization is signed with: how it derives from a wallet
//! seed, how it signs, and how anyone checks the signature.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use xcr_codec::hex::{hex_decode, hex_encode};
use xcr_crypto::{
    Keypair, MAX_MULTISIG_MEMBERS, PublicKey, Signature, SignatureScheme, domain_hash,
};
use xcr_primitives::{Address, Hash32};

/// Domain tag for the public account (spending and signing) key.
pub const ACCOUNT_KEY_TAG: &str = "XCR.WALLET.POCKET_KEY.V1";
/// The account key's 32-byte secret seed.
pub fn account_secret(master_seed: &[u8; 32]) -> [u8; 32] {
    domain_hash(ACCOUNT_KEY_TAG, &[master_seed]).0
}

/// Signature scheme of every wallet account: hybrid Schnorr25519 + ML-DSA-65, both required
/// (`docs/QUANTUM_READINESS.md` D1, D2). Mainnet refuses to register accounts of any other scheme.
pub const ACCOUNT_SCHEME: SignatureScheme = SignatureScheme::HybridSchnorr25519MlDsa65;

/// The wallet's account keypair: its public address and the key that signs its transactions.
pub fn account_keypair(master_seed: &[u8; 32]) -> Keypair {
    Keypair::from_seed(ACCOUNT_SCHEME, account_secret(master_seed))
}

/// The Schnorr-only account keypair that wallets used before hybrid accounts. Same seed, different
/// address: kept only so funds still held at old testnet addresses can be swept to the new one.
pub fn legacy_account_keypair(master_seed: &[u8; 32]) -> Keypair {
    Keypair::from_seed(
        SignatureScheme::AccountSchnorr25519,
        account_secret(master_seed),
    )
}

/// Signs `message` so that anyone can check it from the signer's 33-byte public key alone, with
/// no chain state: hybrid Schnorr + ML-DSA-65 keys embed their key bundle (5,359 bytes), other
/// keys produce their normal signature. Used for contract authorizations and for offline
/// instruments (checks, swap offers, vouchers) that are verified before or without the chain.
pub fn sign_self_contained(kp: &mut Keypair, message: &[u8]) -> Vec<u8> {
    kp.sign_publishing_key_bundle(message)
        .unwrap_or_else(|| kp.sign(message))
        .to_bytes()
}

/// Checks a [`sign_self_contained`] signature `signature_bytes` over `digest`: `pubkey` must hash to
/// `owner` and verify the signature.
///
/// Stateless: valid if the account has not rotated its key. A node checks through the
/// ledger with [`verify_address_sig_in`] (`docs/KEY_ROTATION_PLAN.md` §4, problem 1).
#[must_use]
pub fn verify_address_sig(
    pubkey: &PublicKey,
    owner: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    verify_address_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        owner,
        digest,
        signature_bytes,
    )
}

/// [`verify_address_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `owner` now ([`crate::key_rotation::authorised_spend_key`]).
#[must_use]
pub fn verify_address_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    owner: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, owner, pubkey, digest, signature_bytes)
}

/// Canonical disambiguated URI prefix for `k`-of-`n` multisig signature shares (`xcrmsigshare1_`),
/// distinct from Shamir Guardian Share backup URIs ([`crate::shamir_codec::SHAMIR_URI_PREFIX`],
/// `"xcrshare1_"`).
pub const MULTISIG_SHARE_PREFIX: &str = "xcrmsigshare1_";

/// One multisig member's signature share over a transaction digest (`tx_id`), encoded under the
/// disambiguated [`MULTISIG_SHARE_PREFIX`] (`xcrmsigshare1_<hex: tx_id(32) || idx(1) || sig>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigShare {
    pub tx_id: Hash32,
    pub member_index: u8,
    pub signature: Signature,
}

impl MultisigShare {
    /// Canonical URI prefix (`"xcrmsigshare1_"`), guaranteed distinct from `"xcrshare1_"`.
    pub const PREFIX: &'static str = MULTISIG_SHARE_PREFIX;
    /// Maximum canonical raw byte length (`tx_id(32) + member_index(1) + MAX_ACCOUNT_SIG_BYTES`).
    pub const MAX_RAW_LEN: usize = 33 + crate::wire::MAX_ACCOUNT_SIG_BYTES;

    /// Encodes as `xcrmsigshare1_<hex: tx_id(32) || member_index(1) || agile PQ signature>`.
    pub fn to_uri(&self) -> String {
        let sig = self.signature.to_bytes();
        let mut raw = Vec::with_capacity(33 + sig.len());
        raw.extend_from_slice(self.tx_id.as_bytes());
        raw.push(self.member_index);
        raw.extend_from_slice(&sig);
        format!("{}{}", Self::PREFIX, hex_encode(&raw))
    }

    /// Parses an `xcrmsigshare1_` URI, checking length bounds **before** hex decoding and
    /// accepting only stateless post-quantum single-signer member signatures (`Hybrid`,
    /// `Hybrid87`, or `SlhDsa` including `SLH-DSA-256s`).
    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        if hex_part.len() > Self::MAX_RAW_LEN * 2 {
            return None;
        }
        let raw = hex_decode(hex_part)?;
        if raw.len() <= 33 || raw.len() > Self::MAX_RAW_LEN {
            return None;
        }
        let member_index = raw[32];
        if usize::from(member_index) >= MAX_MULTISIG_MEMBERS {
            return None;
        }
        let signature = Signature::from_bytes(&raw[33..])?;
        if !matches!(
            signature,
            Signature::Hybrid { .. } | Signature::Hybrid87 { .. } | Signature::SlhDsa(_)
        ) {
            return None;
        }
        Some(Self {
            tx_id: Hash32::from_bytes(raw[..32].try_into().ok()?),
            member_index,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multisig_share_prefix_is_disambiguated_from_shamir_and_supports_agile_pq_members() {
        assert_ne!(
            MULTISIG_SHARE_PREFIX,
            crate::shamir_codec::SHAMIR_URI_PREFIX
        );
        assert_eq!(MultisigShare::PREFIX, "xcrmsigshare1_");

        let tx_id = Hash32([0x42; 32]);
        for (scheme, seed) in [
            (SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]),
            (SignatureScheme::HybridMlDsa87, [0x22; 32]),
            (SignatureScheme::SlhDsa, [0x33; 32]),
            (SignatureScheme::SlhDsa256s, [0x44; 32]),
        ] {
            let mut kp = Keypair::from_seed(scheme, seed);
            let sig = kp
                .sign_self_contained(tx_id.as_bytes())
                .expect("stateless PQ member signs");
            let share = MultisigShare {
                tx_id,
                member_index: 1,
                signature: sig,
            };
            let uri = share.to_uri();
            assert!(uri.starts_with("xcrmsigshare1_"));
            assert_eq!(MultisigShare::from_uri(&uri), Some(share));
            // Must NOT parse as a Shamir Guardian Share!
            assert!(crate::shamir_codec::ShamirShare::from_uri(&uri).is_err());
        }

        // Classical Schnorr share and Shamir-prefixed URI are both refused.
        let mut classical = legacy_account_keypair(&[0x55; 32]);
        let bad = MultisigShare {
            tx_id,
            member_index: 0,
            signature: classical.sign(tx_id.as_bytes()),
        };
        assert!(MultisigShare::from_uri(&bad.to_uri()).is_none());
        let shamir =
            crate::shamir_codec::split_secret_shamir(&[0x77; 32], 2, 3, &[0x88; 32]).unwrap();
        assert!(MultisigShare::from_uri(&shamir[0].to_uri()).is_none());
    }
}
