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

//! Third-party transaction fee sponsorship (`covered_fee_digest`, `sign_covered_fee`,
//! and `F-03` [`PaymasterVoucher`]).

use alloc::vec::Vec;
use xcr_codec::wire::{Codec, NonEmptyBytes, VarU64, VarU128, WireError};
use xcr_crypto::{PublicKey, Signature, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};

use crate::wire::{Addr, Hash, MAX_MULTISIG_AGILE_SIG_BYTES};

/// Maximum encoded byte length of a [`PaymasterVoucher::sponsor_sig`], sized for suite-agile
/// `HybridMultisig` sponsors (`295,204 B`).
pub const MAX_PAYMASTER_SIG_BYTES: usize = MAX_MULTISIG_AGILE_SIG_BYTES;

/// Domain tag for [`paymaster_voucher_digest`].
pub const PAYMASTER_VOUCHER_TAG: &str = "XCR.PAYMASTER.VOUCHER.V2";

/// Pre-signed paymaster fee-sponsorship voucher (`F-03`).
///
/// Allows a sponsor to cover `payer`'s `XCR` transaction fee up to `max_xcr_fee` in exchange for
/// up to `max_token_fee` units of `token_id` (or `0` for pure sponsorship) until `expiry_epoch`,
/// bound to `payer`, `nonce`, and `tx_id` for replay protection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymasterVoucher {
    pub sponsor: Address,
    pub payer: Address,
    pub nonce: u64,
    pub tx_id: Hash32,
    pub token_id: Hash32,
    pub max_token_fee: Amount,
    pub max_xcr_fee: Amount,
    pub expiry_epoch: EpochId,
    pub sponsor_sig: Vec<u8>,
}

impl PaymasterVoucher {
    /// Canonical wire encoding using `VarU128` for amounts, `VarU64` for `nonce`/`expiry_epoch`,
    /// and a bounded non-empty `u32`-prefixed `sponsor_sig`. Leaves `out` unchanged on error.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        let start = out.len();
        let res = (|| {
            Addr.try_put(&self.sponsor, out)?;
            Addr.try_put(&self.payer, out)?;
            VarU64.try_put(&self.nonce, out)?;
            Hash.try_put(&self.tx_id, out)?;
            Hash.try_put(&self.token_id, out)?;
            VarU128.try_put(&self.max_token_fee.bits(), out)?;
            VarU128.try_put(&self.max_xcr_fee.bits(), out)?;
            VarU64.try_put(&self.expiry_epoch.0, out)?;
            NonEmptyBytes(MAX_PAYMASTER_SIG_BYTES).try_put(&self.sponsor_sig, out)?;
            Ok(())
        })();
        if res.is_err() {
            out.truncate(start);
        }
        res
    }

    /// Encodes into a fresh byte vector.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.sponsor_sig.len() > MAX_PAYMASTER_SIG_BYTES {
            return Err(WireError::LengthOverflow {
                len: self.sponsor_sig.len(),
                max: MAX_PAYMASTER_SIG_BYTES,
            });
        }
        if self.sponsor_sig.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Decodes a canonical [`PaymasterVoucher`] at `*pos`, leaving `*pos` unchanged on failure.
    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let mut cur = *pos;
        let sponsor = Addr.take(bytes, &mut cur)?;
        let payer = Addr.take(bytes, &mut cur)?;
        let nonce = VarU64.take(bytes, &mut cur)?;
        let tx_id = Hash.take(bytes, &mut cur)?;
        let token_id = Hash.take(bytes, &mut cur)?;
        let max_token_fee = Amount::from_bits(VarU128.take(bytes, &mut cur)?);
        let max_xcr_fee = Amount::from_bits(VarU128.take(bytes, &mut cur)?);
        let expiry_epoch = EpochId(VarU64.take(bytes, &mut cur)?);
        let sponsor_sig = NonEmptyBytes(MAX_PAYMASTER_SIG_BYTES).take(bytes, &mut cur)?;
        *pos = cur;
        Some(Self {
            sponsor,
            payer,
            nonce,
            tx_id,
            token_id,
            max_token_fee,
            max_xcr_fee,
            expiry_epoch,
            sponsor_sig,
        })
    }

    /// Exact canonical encoded length in bytes.
    pub fn encoded_len(&self) -> usize {
        32 + 32
            + VarU64.len(&self.nonce)
            + 32
            + 32
            + VarU128.len(&self.max_token_fee.bits())
            + VarU128.len(&self.max_xcr_fee.bits())
            + VarU64.len(&self.expiry_epoch.0)
            + NonEmptyBytes(MAX_PAYMASTER_SIG_BYTES).len(&self.sponsor_sig)
    }

    /// Verifies `sponsor_sig` against `sponsor_pubkey` for this voucher on `chain`.
    #[must_use]
    pub fn verify_signature(&self, chain: &ChainDomain, sponsor_pubkey: &PublicKey) -> bool {
        self.verify_signature_in(&crate::key_rotation::NotRotated, chain, sponsor_pubkey)
    }

    /// Verifies `sponsor_sig` against the sponsor's active key in `keys`.
    #[must_use]
    pub fn verify_signature_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
        sponsor_pubkey: &PublicKey,
    ) -> bool {
        let digest = paymaster_voucher_digest(chain, self);
        crate::key_rotation::may_act(keys, &self.sponsor, sponsor_pubkey)
            && Signature::from_bytes(&self.sponsor_sig)
                .is_some_and(|sig| sponsor_pubkey.verify(digest.as_bytes(), &sig))
    }
}

/// Canonical domain-separated digest signed by `voucher.sponsor` (excluding `sponsor_sig`).
pub fn paymaster_voucher_digest(chain: &ChainDomain, voucher: &PaymasterVoucher) -> Hash32 {
    chain_domain_hash(
        PAYMASTER_VOUCHER_TAG,
        chain,
        &[
            voucher.sponsor.as_bytes(),
            voucher.payer.as_bytes(),
            &voucher.nonce.to_le_bytes(),
            voucher.tx_id.as_bytes(),
            voucher.token_id.as_bytes(),
            &voucher.max_token_fee.bits().to_le_bytes(),
            &voucher.max_xcr_fee.bits().to_le_bytes(),
            &voucher.expiry_epoch.0.to_le_bytes(),
        ],
    )
}

pub fn covered_fee_digest(chain: &ChainDomain, spend_id: &Hash32, fee: Amount) -> Hash32 {
    chain_domain_hash(
        "XCR.COVERED_FEE.V2",
        chain,
        &[spend_id.as_bytes(), &fee.bits().to_le_bytes()],
    )
}

pub fn sign_covered_fee(
    chain: &ChainDomain,
    sponsor_master_seed: &[u8; 32],
    spend_id: &Hash32,
    fee: Amount,
) -> (Address, PublicKey, Vec<u8>) {
    let mut kp = crate::keys::account_keypair(sponsor_master_seed);
    let msg = covered_fee_digest(chain, spend_id, fee);
    let sig_vec = crate::keys::sign_self_contained(&mut kp, msg.as_bytes());
    let signature_bytes = sig_vec;
    (kp.address(), kp.public_key(), signature_bytes)
}
