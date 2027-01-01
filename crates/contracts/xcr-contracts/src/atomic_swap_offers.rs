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

//! P2P cross-chain atomic swap offer intents (`AtomicSwapOffer`) and counter-asset launch gates.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use xcr_codec::hex::{hex_decode, hex_encode};
use xcr_crypto::{PublicKey, Signature, SignatureScheme, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

pub const EVM_SWAP_CONTRACT_AUDITED: bool = false;

/// Whether a swap against `counter_asset` settles with a script HTLC that needs no contract of
/// ours on the other chain. Bitcoin, Lightning and Litecoin are that kind of swap (`BTC`,
/// `BTC-LN`, `LTC`). Every other asset (ETH, ERC-20 tokens, rollups, and any code not recognised)
/// needs the EVM swap contract. The reading matches the gateway's (`CounterChain::of_asset`).
/// Launch lists Bitcoin, Litecoin and Lightning; see [`swap_offer_open_on_mainnet`].
pub fn counter_asset_is_script_htlc(counter_asset: &str) -> bool {
    let code = counter_asset.trim().to_ascii_uppercase();
    let mut parts = code
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|p| !p.is_empty())
        .peekable();
    parts.peek().is_some()
        && parts.all(|p| ["BTC", "LN", "LTC", "BITCOIN", "LITECOIN", "LIGHTNING"].contains(&p))
}

/// Whether `counter_asset` is Bitcoin, Litecoin or Lightning, the swaps Mainnet lists at launch.
fn launch_bitcoin_swap(counter_asset: &str) -> bool {
    let code = counter_asset.trim().to_ascii_uppercase();
    let mut parts = code
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|p| !p.is_empty())
        .peekable();
    parts.peek().is_some()
        && parts.all(|p| ["BTC", "LN", "LTC", "BITCOIN", "LITECOIN", "LIGHTNING"].contains(&p))
}

/// Whether Mainnet lists a swap offer against `counter_asset`. Launch lists Bitcoin, Litecoin
/// and Lightning. Ethereum, tokens and every other coin stay closed until that coin has been
/// reviewed and added here. [`EVM_SWAP_CONTRACT_AUDITED`] does not open them on its own.
/// Practice networks list every offer, so the other coins keep being exercised there.
pub fn swap_offer_open_on_mainnet(counter_asset: &str) -> bool {
    launch_bitcoin_swap(counter_asset)
}

/// Why Mainnet refuses an offer that [`swap_offer_open_on_mainnet`] rejects.
pub const EVM_SWAPS_CLOSED_ON_MAINNET: &str = "At launch, Mainnet lists swaps with Bitcoin, Litecoin and Lightning. Other coins stay closed until they have been reviewed.";

/// Cryptographically signed, non-custodial P2P Atomic Swap Order Intent (`xcroffer1_`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicSwapOffer {
    pub offer_id: Hash32,
    pub maker_address: Address,
    pub maker_pubkey: PublicKey,
    pub xcr_amount: Amount,
    pub counter_asset: String,
    pub counter_amount: String,
    pub hashlock: Hash32,
    pub timelock_secs: u64,
    pub expiry_unix: u64,
    pub signature_bytes: Vec<u8>,
}

impl AtomicSwapOffer {
    pub const PREFIX: &'static str = "xcroffer1_";
    /// Largest canonical wire encoding of a signed [`AtomicSwapOffer`], accommodating all
    /// suite-agile post-quantum signatures up to [`crate::wire::MAX_ACCOUNT_SIG_BYTES`]
    /// (`36,864` bytes, including `SLH-DSA-256s` `0x07`).
    pub const MAX_RAW_LEN: usize =
        32 + 32 + 1 + 32 + 16 + 1 + 24 + 1 + 32 + 32 + 8 + 8 + crate::wire::MAX_ACCOUNT_SIG_BYTES;

    /// Creates and signs a new P2P Atomic Swap intent using `master_seed`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(
        chain: &ChainDomain,
        master_seed: &[u8; 32],
        xcr_amount: Amount,
        counter_asset: &str,
        counter_amount: &str,
        hashlock: Hash32,
        timelock_secs: u64,
        expiry_unix: u64,
    ) -> Result<Self, &'static str> {
        let asset = counter_asset.trim();
        let c_amt = counter_amount.trim();
        if xcr_amount.is_zero()
            || asset.is_empty()
            || asset.len() > 24
            || c_amt.is_empty()
            || c_amt.len() > 32
        {
            return Err("invalid swap offer asset or amount");
        }
        let mut kp = crate::keys::account_keypair(master_seed);
        let maker_address = kp.address();
        let maker_pubkey = kp.public_key();
        let offer_id = Self::compute_id(
            chain,
            &maker_address,
            &maker_pubkey,
            xcr_amount,
            asset,
            c_amt,
            &hashlock,
            timelock_secs,
            expiry_unix,
        );
        let sig_vec = crate::keys::sign_self_contained(&mut kp, offer_id.as_bytes());
        let signature_bytes = sig_vec;
        Ok(Self {
            offer_id,
            maker_address,
            maker_pubkey,
            xcr_amount,
            counter_asset: asset.to_owned(),
            counter_amount: c_amt.to_owned(),
            hashlock,
            timelock_secs,
            expiry_unix,
            signature_bytes,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn compute_id(
        chain: &ChainDomain,
        maker_address: &Address,
        maker_pubkey: &PublicKey,
        xcr_amount: Amount,
        counter_asset: &str,
        counter_amount: &str,
        hashlock: &Hash32,
        timelock_secs: u64,
        expiry_unix: u64,
    ) -> Hash32 {
        chain_domain_hash(
            "XCR.SWAP.OFFER_ID.V2",
            chain,
            &[
                maker_address.as_bytes(),
                &[maker_pubkey.scheme as u8],
                maker_pubkey.merkle_root.as_bytes(),
                &xcr_amount.bits().to_le_bytes(),
                counter_asset.as_bytes(),
                counter_amount.as_bytes(),
                hashlock.as_bytes(),
                &timelock_secs.to_le_bytes(),
                &expiry_unix.to_le_bytes(),
            ],
        )
    }

    /// Verifies maker key ownership, canonical `offer_id`, and the maker's signature.
    ///
    ///
    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    #[must_use]
    pub fn verify(&self, chain: &ChainDomain) -> bool {
        self.verify_in(&crate::key_rotation::NotRotated, chain)
    }

    /// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
    #[must_use]
    pub fn verify_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
    ) -> bool {
        if self.xcr_amount.is_zero()
            || self.counter_asset.is_empty()
            || self.counter_asset.len() > 24
            || self.counter_amount.is_empty()
            || self.counter_amount.len() > 32
            || !crate::key_rotation::may_act(keys, &self.maker_address, &self.maker_pubkey)
        {
            return false;
        }
        let expected_id = Self::compute_id(
            chain,
            &self.maker_address,
            &self.maker_pubkey,
            self.xcr_amount,
            &self.counter_asset,
            &self.counter_amount,
            &self.hashlock,
            self.timelock_secs,
            self.expiry_unix,
        );
        if expected_id != self.offer_id {
            return false;
        }
        let Some(sig) = Signature::from_bytes(&self.signature_bytes) else {
            return false;
        };
        self.maker_pubkey.verify(self.offer_id.as_bytes(), &sig)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(240);
        out.extend_from_slice(self.offer_id.as_bytes());
        out.extend_from_slice(self.maker_address.as_bytes());
        out.push(self.maker_pubkey.scheme as u8);
        out.extend_from_slice(self.maker_pubkey.merkle_root.as_bytes());
        out.extend_from_slice(&self.xcr_amount.bits().to_le_bytes());
        let asset_len = u8::try_from(self.counter_asset.len()).unwrap_or(u8::MAX);
        out.push(asset_len);
        out.extend_from_slice(&self.counter_asset.as_bytes()[..usize::from(asset_len)]);
        let amount_len = u8::try_from(self.counter_amount.len()).unwrap_or(u8::MAX);
        out.push(amount_len);
        out.extend_from_slice(&self.counter_amount.as_bytes()[..usize::from(amount_len)]);
        out.extend_from_slice(self.hashlock.as_bytes());
        out.extend_from_slice(&self.timelock_secs.to_le_bytes());
        out.extend_from_slice(&self.expiry_unix.to_le_bytes());
        out.extend_from_slice(&self.signature_bytes);
        out
    }

    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    pub fn from_bytes(chain: &ChainDomain, raw: &[u8]) -> Option<Self> {
        Self::from_bytes_in(&crate::key_rotation::NotRotated, chain, raw)
    }

    /// [`Self::from_bytes`], checking the maker's key as the ledger `keys` says.
    pub fn from_bytes_in(
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
        raw: &[u8],
    ) -> Option<Self> {
        if raw.len() < 32 + 32 + 1 + 32 + 16 + 2 + 32 + 16 + 65 {
            return None;
        }
        let offer_id = Hash32::from_bytes(raw[0..32].try_into().ok()?);
        let maker_address = Address::from_bytes(raw[32..64].try_into().ok()?);
        let scheme = SignatureScheme::from_u8(raw[64])?;
        let merkle_root = Hash32::from_bytes(raw[65..97].try_into().ok()?);
        let xcr_amount = Amount::from_bits(u128::from_le_bytes(raw[97..113].try_into().ok()?));
        let mut pos = 113usize;
        let asset_len = *raw.get(pos)? as usize;
        pos += 1;
        if asset_len == 0 || asset_len > 24 || pos + asset_len > raw.len() {
            return None;
        }
        let counter_asset = String::from_utf8(raw[pos..pos + asset_len].to_vec()).ok()?;
        pos += asset_len;
        let amt_len = *raw.get(pos)? as usize;
        pos += 1;
        if amt_len == 0
            || amt_len > 32
            || pos + amt_len + 32 + 16 + 65 > raw.len()
            || raw.len() > pos + amt_len + 32 + 16 + crate::wire::MAX_ACCOUNT_SIG_BYTES
        {
            return None;
        }
        let counter_amount = String::from_utf8(raw[pos..pos + amt_len].to_vec()).ok()?;
        pos += amt_len;
        let hashlock = Hash32::from_bytes(raw[pos..pos + 32].try_into().ok()?);
        pos += 32;
        let timelock_secs = u64::from_le_bytes(raw[pos..pos + 8].try_into().ok()?);
        pos += 8;
        let expiry_unix = u64::from_le_bytes(raw[pos..pos + 8].try_into().ok()?);
        pos += 8;
        // Signature: 65 bytes (Schnorr) or 5,359 (hybrid, with embedded key bundle).
        let signature_bytes = raw[pos..].to_vec();
        let offer = Self {
            offer_id,
            maker_address,
            maker_pubkey: PublicKey {
                scheme,
                merkle_root,
            },
            xcr_amount,
            counter_asset,
            counter_amount,
            hashlock,
            timelock_secs,
            expiry_unix,
            signature_bytes,
        };
        offer.verify_in(keys, chain).then_some(offer)
    }

    pub fn to_uri(&self) -> String {
        format!("{}{}", Self::PREFIX, hex_encode(&self.to_bytes()))
    }

    pub fn from_uri(chain: &ChainDomain, uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        let raw = hex_decode(hex_part)?;
        Self::from_bytes(chain, &raw)
    }
}

#[cfg(test)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::htlc::generate_htlc_secret;

    #[test]
    fn signed_swap_offer_uri_roundtrip() {
        let (_preimage, hashlock) = generate_htlc_secret(&[0x71; 32]);
        let offer = AtomicSwapOffer::sign_new(
            &crate::TEST_CHAIN,
            &[0x33; 32],
            Amount::from_credits(100).unwrap(),
            "BTC-LN",
            "0.00125000",
            hashlock,
            3_600,
            1_900_000_000,
        )
        .unwrap();
        assert!(offer.verify(&crate::TEST_CHAIN));
        let uri = offer.to_uri();
        let parsed =
            AtomicSwapOffer::from_uri(&crate::TEST_CHAIN, &uri).expect("valid swap offer URI");
        assert_eq!(parsed, offer);
    }
    /// Launch lists Bitcoin, Litecoin and Lightning. Ethereum and the other coins stay closed.
    #[test]
    fn mainnet_lists_bitcoin_litecoin_and_lightning() {
        for asset in [
            "BTC",
            "btc-ln",
            "BTC-LN",
            " Bitcoin ",
            "LIGHTNING",
            "LTC",
            "LITECOIN",
        ] {
            assert!(counter_asset_is_script_htlc(asset), "{asset}");
            assert!(swap_offer_open_on_mainnet(asset), "{asset}");
        }
        for asset in [
            "ETH",
            "USDC-ERC20",
            "USDT",
            "USDC-BASE",
            "ETH-ARB",
            "WBTC",
            "BTC-ERC20",
            "XRP",
            "",
            "-",
        ] {
            assert!(!swap_offer_open_on_mainnet(asset), "{asset}");
        }
        const { assert!(!EVM_SWAP_CONTRACT_AUDITED) };
    }
}
