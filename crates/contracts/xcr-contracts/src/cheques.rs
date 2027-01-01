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

//! **Pre-Authorized "Up-To-Max" Digital Checks** (`xcrcheck1_`).
//!
//! Solves hotel check-ins, EV charging, gas pumps, and B2B invoice pre-authorizations without
//! locking or moving coins upfront:
//! - Funds remain **100% inside the drawer's `Spending Account`** until cashed.
//! - Authorizes a specific `payee` to claim **any `actual_amount <= max_amount`** once before `expiry_unix`.
//! - Drawer can revoke an uncashed check in `1-RTT` (`~200 ms`) via [`sign_check_cancel`].

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use xcr_crypto::{
    Keypair, PublicKey, Signature, SignatureScheme, chain_domain_hash, domain_hash,
    is_agile_pq_scheme, sign_agile_envelope, verify_agile_account_signature_bytes,
};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

use xcr_codec::hex::{hex_decode, hex_encode};

/// Signed pre-authorized digital check (`xcrcheck1_<hex>`): a 161-byte body followed by the
/// drawer's signature (65 bytes for Schnorr keys, 5,359 for hybrid keys, which embed their key
/// bundle so the check verifies offline).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigitalCheque {
    pub check_id: Hash32,
    pub drawer: Address,
    pub drawer_pubkey: PublicKey,
    pub payee: Address,
    pub max_amount: Amount,
    pub expiry_unix: u64,
    pub salt: [u8; 16],
    pub drawer_signature_bytes: Vec<u8>,
}

impl DigitalCheque {
    pub const PREFIX: &'static str = "xcrcheck1_";
    /// Length of the fixed body before the drawer signature.
    pub const BODY_LEN: usize = 32 + 32 + 1 + 32 + 32 + 16 + 8 + 16; // 169 bytes
    /// Largest encoded check (suite-agile PQ drawer signature up to `MAX_ACCOUNT_SIG_BYTES`,
    /// including `SLH-DSA-256s` `0x07`).
    pub const MAX_RAW_LEN: usize = Self::BODY_LEN + crate::wire::MAX_ACCOUNT_SIG_BYTES;

    pub fn compute_id(
        chain: &ChainDomain,
        drawer: &Address,
        drawer_pubkey: &PublicKey,
        payee: &Address,
        max_amount: Amount,
        expiry_unix: u64,
        salt: &[u8; 16],
    ) -> Hash32 {
        chain_domain_hash(
            "XCR.CHECK.ID.V2",
            chain,
            &[
                drawer.as_bytes(),
                &[drawer_pubkey.scheme as u8],
                drawer_pubkey.merkle_root.as_bytes(),
                payee.as_bytes(),
                &max_amount.bits().to_le_bytes(),
                &expiry_unix.to_le_bytes(),
                salt,
            ],
        )
    }

    /// Issues and signs an "up-to-`max_amount`" `DigitalCheque` with an explicit drawer
    /// `Keypair` (supporting rotated accounts and `SLH-DSA-256s` `0x07`).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_keypair(
        chain: &ChainDomain,
        drawer: Address,
        drawer_kp: &mut Keypair,
        payee: Address,
        max_amount: Amount,
        expiry_unix: u64,
        salt: [u8; 16],
    ) -> Result<Self, &'static str> {
        if max_amount.is_zero() {
            return Err("check max_amount must be > 0");
        }
        let drawer_pubkey = drawer_kp.public_key();
        let check_id = Self::compute_id(
            chain,
            &drawer,
            &drawer_pubkey,
            &payee,
            max_amount,
            expiry_unix,
            &salt,
        );
        let drawer_signature_bytes =
            crate::keys::sign_self_contained(drawer_kp, check_id.as_bytes());
        Ok(Self {
            check_id,
            drawer,
            drawer_pubkey,
            payee,
            max_amount,
            expiry_unix,
            salt,
            drawer_signature_bytes,
        })
    }

    /// Issues and signs an "up-to-`max_amount`" `DigitalCheque` without moving funds yet.
    pub fn issue(
        chain: &ChainDomain,
        drawer_master_seed: &[u8; 32],
        payee: Address,
        max_amount: Amount,
        expiry_unix: u64,
        salt: [u8; 16],
    ) -> Result<Self, &'static str> {
        if max_amount.is_zero() {
            return Err("check max_amount must be > 0");
        }
        let mut kp = crate::keys::account_keypair(drawer_master_seed);
        let drawer = kp.address();
        let drawer_pubkey = kp.public_key();
        let check_id = Self::compute_id(
            chain,
            &drawer,
            &drawer_pubkey,
            &payee,
            max_amount,
            expiry_unix,
            &salt,
        );
        let drawer_signature_bytes = crate::keys::sign_self_contained(&mut kp, check_id.as_bytes());
        Ok(Self {
            check_id,
            drawer,
            drawer_pubkey,
            payee,
            max_amount,
            expiry_unix,
            salt,
            drawer_signature_bytes,
        })
    }

    /// Verifies drawer identity and the drawer's signature over `check_id`.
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
        if self.max_amount.is_zero()
            || !crate::key_rotation::may_act(keys, &self.drawer, &self.drawer_pubkey)
        {
            return false;
        }
        let expected_id = Self::compute_id(
            chain,
            &self.drawer,
            &self.drawer_pubkey,
            &self.payee,
            self.max_amount,
            self.expiry_unix,
            &self.salt,
        );
        if expected_id != self.check_id {
            return false;
        }
        let Some(sig) = Signature::from_bytes(&self.drawer_signature_bytes) else {
            return false;
        };
        self.drawer_pubkey.verify(self.check_id.as_bytes(), &sig)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut raw = vec![0u8; Self::BODY_LEN];
        raw[0..32].copy_from_slice(self.check_id.as_bytes());
        raw[32..64].copy_from_slice(self.drawer.as_bytes());
        raw[64] = self.drawer_pubkey.scheme as u8;
        raw[65..97].copy_from_slice(self.drawer_pubkey.merkle_root.as_bytes());
        raw[97..129].copy_from_slice(self.payee.as_bytes());
        raw[129..145].copy_from_slice(&self.max_amount.bits().to_le_bytes());
        raw[145..153].copy_from_slice(&self.expiry_unix.to_le_bytes());
        raw[153..169].copy_from_slice(&self.salt);
        raw.extend_from_slice(&self.drawer_signature_bytes);
        raw
    }

    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    pub fn from_bytes(chain: &ChainDomain, raw: &[u8]) -> Option<Self> {
        Self::from_bytes_in(&crate::key_rotation::NotRotated, chain, raw)
    }

    /// [`Self::from_bytes`], checking the drawer's key as the ledger `keys` says.
    pub fn from_bytes_in(
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
        raw: &[u8],
    ) -> Option<Self> {
        if raw.len() <= Self::BODY_LEN || raw.len() > Self::MAX_RAW_LEN {
            return None;
        }
        let check_id = Hash32::from_bytes(raw[0..32].try_into().ok()?);
        let drawer = Address::from_bytes(raw[32..64].try_into().ok()?);
        let scheme = SignatureScheme::from_u8(raw[64])?;
        let merkle_root = Hash32::from_bytes(raw[65..97].try_into().ok()?);
        let payee = Address::from_bytes(raw[97..129].try_into().ok()?);
        let max_amount = Amount::from_bits(u128::from_le_bytes(raw[129..145].try_into().ok()?));
        let expiry_unix = u64::from_le_bytes(raw[145..153].try_into().ok()?);
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&raw[153..169]);
        let drawer_signature_bytes = raw[Self::BODY_LEN..].to_vec();
        let chk = Self {
            check_id,
            drawer,
            drawer_pubkey: PublicKey {
                scheme,
                merkle_root,
            },
            payee,
            max_amount,
            expiry_unix,
            salt,
            drawer_signature_bytes,
        };
        chk.verify_in(keys, chain).then_some(chk)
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

/// Digest signed by `payee` when cashing `actual_amount <= check.max_amount`.
#[inline]
#[must_use]
pub fn check_cash_digest(chain: &ChainDomain, check_id: &Hash32, actual_amount: Amount) -> Hash32 {
    chain_domain_hash(
        "XCR.CHECK.CASH.V2",
        chain,
        &[check_id.as_bytes(), &actual_amount.bits().to_le_bytes()],
    )
}

/// Digest signed by `payee` when cashing `actual_amount <= check.max_amount`, binding `max_fee`.
#[inline]
#[must_use]
pub fn check_cash_digest_with_fee(
    chain: &ChainDomain,
    check_id: &Hash32,
    actual_amount: Amount,
    max_fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.CHECK.CASH.V3",
        chain,
        &[
            check_id.as_bytes(),
            &actual_amount.bits().to_le_bytes(),
            &max_fee.bits().to_le_bytes(),
        ],
    )
}

/// Digest signed by `drawer` to cancel an uncashed `check_id` on-chain in 1-RTT.
#[inline]
#[must_use]
pub fn check_cancel_digest(chain: &ChainDomain, check_id: &Hash32) -> Hash32 {
    chain_domain_hash("XCR.CHECK.CANCEL.V2", chain, &[check_id.as_bytes()])
}

/// Digest signed by `drawer` to cancel `check_id`, binding `max_fee`.
#[inline]
#[must_use]
pub fn check_cancel_digest_with_fee(
    chain: &ChainDomain,
    check_id: &Hash32,
    max_fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.CHECK.CANCEL.V3",
        chain,
        &[check_id.as_bytes(), &max_fee.bits().to_le_bytes()],
    )
}

/// Signs a `CashCheck` claim as `payee` for `actual_amount <= check.max_amount`.
pub fn sign_check_cash(
    chain: &ChainDomain,
    payee_master_seed: &[u8; 32],
    check: &DigitalCheque,
    actual_amount: Amount,
) -> Result<(PublicKey, Vec<u8>), &'static str> {
    if actual_amount.is_zero() || actual_amount > check.max_amount {
        return Err("actual_amount must be > 0 and <= check.max_amount");
    }
    let mut kp = crate::keys::account_keypair(payee_master_seed);
    if kp.address() != check.payee {
        return Err("wallet Pocket address does not match check payee");
    }
    let digest = check_cash_digest(chain, &check.check_id, actual_amount);
    let sig_vec = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
    let signature_bytes = sig_vec;
    Ok((kp.public_key(), signature_bytes))
}

/// Signs a 1-RTT `CancelCheck` revocation as `drawer`.
pub fn sign_check_cancel(
    chain: &ChainDomain,
    drawer_master_seed: &[u8; 32],
    check_id: &Hash32,
) -> (Address, PublicKey, Vec<u8>) {
    let mut kp = crate::keys::account_keypair(drawer_master_seed);
    let digest = check_cancel_digest(chain, check_id);
    let sig_vec = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
    let signature_bytes = sig_vec;
    (kp.address(), kp.public_key(), signature_bytes)
}

/// A cheque (plain or metered) neither cashed nor cancelled on chain.
pub const CHECK_STATUS_OPEN: u8 = 0;
/// The payee cashed the cheque.
pub const CHECK_STATUS_CASHED: u8 = 1;
/// The drawer cancelled the cheque.
pub const CHECK_STATUS_CANCELLED: u8 = 2;

/// The second spent id a cancel records beside the cheque's own id, so the chain tells a
/// cancelled cheque from a cashed one (both put the cheque's id among the spent ids). It is
/// not a signing digest and is the same on every network.
pub fn cheque_cancelled_marker(check_id: &Hash32) -> Hash32 {
    xcr_crypto::domain_hash("XCR.CHECK.CANCELLED.V1", &[check_id.as_bytes()])
}

/// What happened to the cheque `check_id`, given which ids are spent on chain.
pub fn cheque_status(is_spent: impl Fn(&Hash32) -> bool, check_id: &Hash32) -> u8 {
    if !is_spent(check_id) {
        CHECK_STATUS_OPEN
    } else if is_spent(&cheque_cancelled_marker(check_id)) {
        CHECK_STATUS_CANCELLED
    } else {
        CHECK_STATUS_CASHED
    }
}

/// Delay-Tolerant Offline Store-and-Forward Voucher (`Stage-2 #16b`, hardened for `[H-06]`) for
/// interplanetary, satellite-relay, and disaster-recovery settlement across partitioned networks.
///
/// Carries the issuer's [`PublicKey`] and a suite-agile post-quantum cryptographic signature
/// (up to [`DtnOfflineVoucher::MAX_SIGNATURE_BYTES`] = `36,864` bytes, supporting
/// `HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`, and `SLH-DSA-256s` `0x07`) over the
/// canonical chain-bound [`DtnOfflineVoucher::signing_digest`] committing to `voucher_id`,
/// `replay_id`, and all settlement terms so offline vouchers cannot be forged across DTN hops.
///
/// Implements a canonical total [`Ord`] merge-priority order so independent partitions reconnecting
/// after arbitrary delay deterministically resolve conflicting vouchers in the exact same order
/// (earlier `issued_epoch`, then `tie_breaker`, then `voucher_id`, then remaining fields).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtnOfflineVoucher {
    pub voucher_id: Hash32,
    pub issuer: Address,
    pub issuer_pubkey: PublicKey,
    pub recipient: Address,
    pub amount: Amount,
    pub issued_epoch: u64,
    pub valid_until_epoch: u64,
    pub max_hops: u8,
    pub tie_breaker: Hash32,
    pub signature: Vec<u8>,
}

impl Ord for DtnOfflineVoucher {
    fn cmp(&self, other: &Self) -> Ordering {
        self.issued_epoch
            .cmp(&other.issued_epoch)
            .then_with(|| {
                self.tie_breaker
                    .as_bytes()
                    .cmp(other.tie_breaker.as_bytes())
            })
            .then_with(|| self.voucher_id.as_bytes().cmp(other.voucher_id.as_bytes()))
            .then_with(|| self.valid_until_epoch.cmp(&other.valid_until_epoch))
            .then_with(|| self.amount.bits().cmp(&other.amount.bits()))
            .then_with(|| self.issuer.as_bytes().cmp(other.issuer.as_bytes()))
            .then_with(|| self.recipient.as_bytes().cmp(other.recipient.as_bytes()))
            .then_with(|| self.max_hops.cmp(&other.max_hops))
            .then_with(|| {
                (self.issuer_pubkey.scheme as u8).cmp(&(other.issuer_pubkey.scheme as u8))
            })
            .then_with(|| {
                self.issuer_pubkey
                    .merkle_root
                    .as_bytes()
                    .cmp(other.issuer_pubkey.merkle_root.as_bytes())
            })
            .then_with(|| self.signature.cmp(&other.signature))
    }
}

impl PartialOrd for DtnOfflineVoucher {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl DtnOfflineVoucher {
    /// Domain separation tag for [`Self::signing_digest`].
    pub const SIGNING_DOMAIN: &'static str = "XCR.DTN_VOUCHER.SIGN.V1";
    /// Fixed byte length of the unsigned voucher body before `sig_len(4) || signature`:
    /// `voucher_id(32) + issuer(32) + issuer_pubkey(33) + recipient(32) + amount(16) + issued_epoch(8) + valid_until_epoch(8) + max_hops(1) + tie_breaker(32) = 194`.
    pub const BODY_LEN: usize = 32 + 32 + 33 + 32 + 16 + 8 + 8 + 1 + 32;
    /// Maximum allowed issuer signature length (`36,864` bytes, accommodating `SLH-DSA-256s` `0x07`).
    pub const MAX_SIGNATURE_BYTES: usize = crate::wire::MAX_ACCOUNT_SIG_BYTES;
    /// Maximum canonical encoded byte length (`BODY_LEN + 4 + MAX_SIGNATURE_BYTES`).
    pub const MAX_ENCODED_LEN: usize = Self::BODY_LEN + 4 + Self::MAX_SIGNATURE_BYTES;

    /// Computes the canonical chain-bound `voucher_id` for a DTN offline voucher.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_voucher_id(
        chain: &ChainDomain,
        issuer: &Address,
        recipient: &Address,
        amount: Amount,
        issued_epoch: u64,
        valid_until_epoch: u64,
        max_hops: u8,
        tie_breaker: &Hash32,
    ) -> Hash32 {
        chain_domain_hash(
            "XCR.DTN_VOUCHER.ID.V1",
            chain,
            &[
                issuer.as_bytes(),
                recipient.as_bytes(),
                &amount.bits().to_le_bytes(),
                &issued_epoch.to_le_bytes(),
                &valid_until_epoch.to_le_bytes(),
                &[max_hops],
                tie_breaker.as_bytes(),
            ],
        )
    }

    /// Domain-separated replay-protection identifier recorded on settlement so re-relayed DTN
    /// store-and-forward copies can never settle twice.
    pub fn replay_id(&self) -> Hash32 {
        domain_hash(
            "XCR.DTN_VOUCHER.REPLAY.V1",
            &[
                self.voucher_id.as_bytes(),
                self.issuer.as_bytes(),
                self.recipient.as_bytes(),
                &self.amount.bits().to_le_bytes(),
                &self.issued_epoch.to_le_bytes(),
                &self.valid_until_epoch.to_le_bytes(),
                self.tie_breaker.as_bytes(),
            ],
        )
    }

    /// Canonical chain-domain-separated signing digest binding `voucher_id`, `replay_id`,
    /// `issuer`, `issuer_pubkey`, `recipient`, `amount`, epoch bounds, `max_hops`, and
    /// `tie_breaker` (`[H-06]`).
    pub fn signing_digest(&self, chain: &ChainDomain) -> Hash32 {
        let replay = self.replay_id();
        chain_domain_hash(
            Self::SIGNING_DOMAIN,
            chain,
            &[
                self.voucher_id.as_bytes(),
                replay.as_bytes(),
                self.issuer.as_bytes(),
                &[self.issuer_pubkey.scheme as u8],
                self.issuer_pubkey.merkle_root.as_bytes(),
                self.recipient.as_bytes(),
                &self.amount.bits().to_le_bytes(),
                &self.issued_epoch.to_le_bytes(),
                &self.valid_until_epoch.to_le_bytes(),
                &[self.max_hops],
                self.tie_breaker.as_bytes(),
            ],
        )
    }

    /// Creates and signs a [`DtnOfflineVoucher`] for `issuer` using any suite-agile stateless PQ
    /// keypair (`HybridSchnorr25519MlDsa65`, `HybridMlDsa87`, `SlhDsa`, or `SLH-DSA-256s` `0x07`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        chain: &ChainDomain,
        issuer_kp: &mut Keypair,
        issuer: Address,
        recipient: Address,
        amount: Amount,
        issued_epoch: u64,
        valid_until_epoch: u64,
        max_hops: u8,
        tie_breaker: Hash32,
    ) -> Result<Self, &'static str> {
        if amount.is_zero() {
            return Err("DTN voucher amount must be > 0");
        }
        if valid_until_epoch < issued_epoch {
            return Err("DTN voucher valid_until_epoch must be >= issued_epoch");
        }
        let issuer_pubkey = issuer_kp.public_key();
        if !is_agile_pq_scheme(issuer_pubkey.scheme) {
            return Err("DTN voucher issuer key must be a stateless agile PQ scheme");
        }
        let voucher_id = Self::compute_voucher_id(
            chain,
            &issuer,
            &recipient,
            amount,
            issued_epoch,
            valid_until_epoch,
            max_hops,
            &tie_breaker,
        );
        let mut voucher = Self {
            voucher_id,
            issuer,
            issuer_pubkey,
            recipient,
            amount,
            issued_epoch,
            valid_until_epoch,
            max_hops,
            tie_breaker,
            signature: Vec::new(),
        };
        let digest = voucher.signing_digest(chain);
        voucher.signature = sign_agile_envelope(issuer_kp, digest.as_bytes())
            .map_err(|_| "failed to sign DTN offline voucher")?;
        Ok(voucher)
    }

    /// Convenience wrapper over [`Self::sign`] using `issuer_kp.address()` as `issuer`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_for_own_address(
        chain: &ChainDomain,
        issuer_kp: &mut Keypair,
        recipient: Address,
        amount: Amount,
        issued_epoch: u64,
        valid_until_epoch: u64,
        max_hops: u8,
        tie_breaker: Hash32,
    ) -> Result<Self, &'static str> {
        let issuer = issuer_kp.address();
        Self::sign(
            chain,
            issuer_kp,
            issuer,
            recipient,
            amount,
            issued_epoch,
            valid_until_epoch,
            max_hops,
            tie_breaker,
        )
    }

    /// Returns `true` when the voucher has positive amount, valid epoch window, is active at
    /// `current_epoch`, and has not exceeded `max_hops`.
    #[inline]
    pub const fn is_valid_at(&self, current_epoch: u64, hop_count: u8) -> bool {
        !self.amount.is_zero()
            && self.valid_until_epoch >= self.issued_epoch
            && current_epoch >= self.issued_epoch
            && current_epoch <= self.valid_until_epoch
            && hop_count <= self.max_hops
    }

    /// Cryptographically verifies `voucher_id`, issuer ownership (assuming an unrotated account),
    /// and the suite-agile issuer signature over [`Self::signing_digest`] (`[H-06]`).
    ///
    /// Nodes checking rotated accounts must call [`Self::verify_in`].
    #[must_use]
    pub fn verify(&self, chain: &ChainDomain) -> bool {
        self.verify_in(&crate::key_rotation::NotRotated, chain)
    }

    /// Cryptographically verifies `self` against the ledger's [`crate::key_rotation::AccountKeys`]
    /// view, accepting suite-agile PQ signatures up to [`Self::MAX_SIGNATURE_BYTES`] (`36,864 B`,
    /// including `SLH-DSA-256s` `0x07`).
    #[must_use]
    pub fn verify_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
    ) -> bool {
        if self.amount.is_zero()
            || self.valid_until_epoch < self.issued_epoch
            || self.signature.is_empty()
            || self.signature.len() > Self::MAX_SIGNATURE_BYTES
        {
            return false;
        }
        if !crate::key_rotation::may_act(keys, &self.issuer, &self.issuer_pubkey) {
            return false;
        }
        let expected_id = Self::compute_voucher_id(
            chain,
            &self.issuer,
            &self.recipient,
            self.amount,
            self.issued_epoch,
            self.valid_until_epoch,
            self.max_hops,
            &self.tie_breaker,
        );
        if expected_id != self.voucher_id {
            return false;
        }
        let digest = self.signing_digest(chain);
        verify_agile_account_signature_bytes(
            &self.issuer_pubkey,
            digest.as_bytes(),
            &self.signature,
            None,
            None,
        )
        .is_ok()
    }

    /// Verifies epoch/hop window AND full cryptographic signature validity against `keys`.
    #[must_use]
    pub fn verify_at_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
        current_epoch: u64,
        hop_count: u8,
    ) -> bool {
        self.is_valid_at(current_epoch, hop_count) && self.verify_in(keys, chain)
    }

    /// Appends canonical bytes (`BODY_LEN + 4 + signature.len()`) into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.voucher_id.as_bytes());
        out.extend_from_slice(self.issuer.as_bytes());
        out.push(self.issuer_pubkey.scheme as u8);
        out.extend_from_slice(self.issuer_pubkey.merkle_root.as_bytes());
        out.extend_from_slice(self.recipient.as_bytes());
        out.extend_from_slice(&self.amount.bits().to_le_bytes());
        out.extend_from_slice(&self.issued_epoch.to_le_bytes());
        out.extend_from_slice(&self.valid_until_epoch.to_le_bytes());
        out.push(self.max_hops);
        out.extend_from_slice(self.tie_breaker.as_bytes());
        let sig_len = u32::try_from(self.signature.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&sig_len.to_le_bytes());
        out.extend_from_slice(&self.signature[..sig_len as usize]);
    }

    /// Checked canonical encoding returning `None` if `signature` is empty or exceeds
    /// [`Self::MAX_SIGNATURE_BYTES`].
    pub fn try_encode(&self) -> Option<Vec<u8>> {
        if self.signature.is_empty() || self.signature.len() > Self::MAX_SIGNATURE_BYTES {
            return None;
        }
        let mut out = Vec::with_capacity(Self::BODY_LEN + 4 + self.signature.len());
        self.encode_into(&mut out);
        Some(out)
    }

    /// Encodes `self` into canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BODY_LEN + 4 + self.signature.len());
        self.encode_into(&mut out);
        out
    }

    /// Decodes a [`DtnOfflineVoucher`] at `*pos`, rejecting empty/oversized signatures, unknown
    /// signature schemes, and truncated inputs; leaves `*pos` unchanged on failure.
    pub fn decode_at(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let header_end = pos.checked_add(Self::BODY_LEN + 4)?;
        let slice = bytes.get(*pos..header_end)?;
        let voucher_id = Hash32::from_bytes(slice[0..32].try_into().ok()?);
        let issuer = Address::from_bytes(slice[32..64].try_into().ok()?);
        let scheme = SignatureScheme::from_u8(slice[64])?;
        let merkle_root = Hash32::from_bytes(slice[65..97].try_into().ok()?);
        let recipient = Address::from_bytes(slice[97..129].try_into().ok()?);
        let amount = Amount::from_bits(u128::from_le_bytes(slice[129..145].try_into().ok()?));
        let issued_epoch = u64::from_le_bytes(slice[145..153].try_into().ok()?);
        let valid_until_epoch = u64::from_le_bytes(slice[153..161].try_into().ok()?);
        let max_hops = slice[161];
        let tie_breaker = Hash32::from_bytes(slice[162..194].try_into().ok()?);
        let sig_len = u32::from_le_bytes(slice[194..198].try_into().ok()?) as usize;
        if sig_len == 0 || sig_len > Self::MAX_SIGNATURE_BYTES {
            return None;
        }
        let end = header_end.checked_add(sig_len)?;
        let signature = bytes.get(header_end..end)?.to_vec();
        *pos = end;
        Some(Self {
            voucher_id,
            issuer,
            issuer_pubkey: PublicKey {
                scheme,
                merkle_root,
            },
            recipient,
            amount,
            issued_epoch,
            valid_until_epoch,
            max_hops,
            tie_breaker,
            signature,
        })
    }

    /// Decodes a canonical [`DtnOfflineVoucher`], rejecting short inputs, missing/oversized
    /// signatures, and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let voucher = Self::decode_at(bytes, &mut pos)?;
        (pos == bytes.len()).then_some(voucher)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digital_check_up_to_max_issue_cash_and_cancel_verify() {
        let alice = [0x12; 32];
        let bob = [0x34; 32];
        let bob_account = crate::keys::account_keypair(&bob).address();

        let chk = DigitalCheque::issue(
            &crate::TEST_CHAIN,
            &alice,
            bob_account,
            Amount::from_credits(50).unwrap(),
            1_900_000_000,
            [9u8; 16],
        )
        .unwrap();
        let parsed = DigitalCheque::from_uri(&crate::TEST_CHAIN, &chk.to_uri()).unwrap();
        assert_eq!(parsed, chk);

        // Bob can cash 42.50 XCR (<= 50.00 XCR max), but NOT 51.00 XCR!
        let (bob_pk, cash_sig) = sign_check_cash(
            &crate::TEST_CHAIN,
            &bob,
            &parsed,
            Amount::from_chips(4_250).unwrap(),
        )
        .unwrap();
        assert!(
            bob_pk.verify(
                check_cash_digest(
                    &crate::TEST_CHAIN,
                    &parsed.check_id,
                    Amount::from_chips(4_250).unwrap()
                )
                .as_bytes(),
                &Signature::from_bytes(&cash_sig).unwrap()
            )
        );
        assert!(
            sign_check_cash(
                &crate::TEST_CHAIN,
                &bob,
                &parsed,
                Amount::from_credits(51).unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn a_cancel_marker_tells_cancelled_from_cashed() {
        let id = Hash32::from_bytes([3; 32]);
        let marker = cheque_cancelled_marker(&id);
        assert_ne!(marker, id);
        assert_eq!(cheque_status(|_| false, &id), CHECK_STATUS_OPEN);
        assert_eq!(cheque_status(|h| *h == id, &id), CHECK_STATUS_CASHED);
        assert_eq!(
            cheque_status(|h| *h == id || *h == marker, &id),
            CHECK_STATUS_CANCELLED
        );
        // A marker alone (never written without the id) does not make a cheque spent.
        assert_eq!(cheque_status(|h| *h == marker, &id), CHECK_STATUS_OPEN);
    }

    #[test]
    fn dtn_offline_voucher_roundtrip_merge_priority_signature_and_replay_id() {
        let mut issuer_kp = crate::keys::account_keypair(&[0x10; 32]);
        let recipient = Address::from_bytes([0x20; 32]);
        let mut mk = |issued_epoch: u64, tie: u8| {
            let tie_breaker = Hash32([tie; 32]);
            let amount = Amount::from_bits(5_000);
            let valid_until_epoch = issued_epoch + 1_000;
            DtnOfflineVoucher::sign_for_own_address(
                &crate::TEST_CHAIN,
                &mut issuer_kp,
                recipient,
                amount,
                issued_epoch,
                valid_until_epoch,
                8,
                tie_breaker,
            )
            .unwrap()
        };

        let v_early = mk(100, 0x99);
        let v_tie_low = mk(200, 0x01);
        let v_tie_high = mk(200, 0x02);

        // Cryptographic verification succeeds on authentic voucher and rejects any tampering/forgery.
        assert!(v_early.verify(&crate::TEST_CHAIN));
        assert!(v_early.verify_at_in(&crate::key_rotation::NotRotated, &crate::TEST_CHAIN, 100, 0));
        assert!(!v_early.verify(&ChainDomain::new("other-chain", Hash32([0x55; 32]))));

        let mut forged_amount = v_early.clone();
        forged_amount.amount = Amount::from_bits(9_999);
        assert!(!forged_amount.verify(&crate::TEST_CHAIN));

        let mut forged_sig = v_early.clone();
        forged_sig.signature[10] ^= 0xff;
        assert!(!forged_sig.verify(&crate::TEST_CHAIN));

        let mut unsigned = v_early.clone();
        unsigned.signature.clear();
        assert!(!unsigned.verify(&crate::TEST_CHAIN));
        assert!(unsigned.try_encode().is_none());

        // Impersonation by a different keypair fails `may_act` + signature check.
        let mut mallory = crate::keys::account_keypair(&[0x99; 32]);
        let forged_impersonator = DtnOfflineVoucher::sign(
            &crate::TEST_CHAIN,
            &mut mallory,
            issuer_kp.address(),
            recipient,
            Amount::from_bits(5_000),
            100,
            1_100,
            8,
            Hash32([0x99; 32]),
        )
        .unwrap();
        assert!(!forged_impersonator.verify(&crate::TEST_CHAIN));

        // Canonical encode/decode roundtrip + trailing byte rejection.
        let raw = v_early.try_encode().unwrap();
        assert_eq!(DtnOfflineVoucher::decode(&raw), Some(v_early.clone()));
        assert!(DtnOfflineVoucher::decode(&raw[..raw.len() - 1]).is_none());
        let mut trailing = raw;
        trailing.push(0);
        assert!(DtnOfflineVoucher::decode(&trailing).is_none());

        // Deterministic merge-priority ordering is invariant to partition arrival order.
        let mut partition_a = vec![v_tie_high.clone(), v_early.clone(), v_tie_low.clone()];
        let mut partition_b = vec![v_tie_low.clone(), v_tie_high.clone(), v_early.clone()];
        partition_a.sort();
        partition_b.sort();
        assert_eq!(
            partition_a,
            vec![v_early.clone(), v_tie_low.clone(), v_tie_high.clone()]
        );
        assert_eq!(partition_a, partition_b);

        // Replay ID is domain-separated from voucher_id and unique across vouchers.
        assert_ne!(v_early.replay_id(), v_early.voucher_id);
        assert_ne!(v_tie_low.replay_id(), v_tie_high.replay_id());

        // Epoch window and hop cap enforcement.
        assert!(v_early.is_valid_at(100, 0));
        assert!(v_early.is_valid_at(1_100, 8));
        assert!(!v_early.is_valid_at(99, 0));
        assert!(!v_early.is_valid_at(1_101, 0));
        assert!(!v_early.is_valid_at(150, 9));

        // NIST Level-5 SLH-DSA-256s (`0x07`, 29,857 B) DTN voucher signing, roundtrip & verify!
        let mut slh256_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x77; 32]);
        let v_slh = DtnOfflineVoucher::sign_for_own_address(
            &crate::TEST_CHAIN,
            &mut slh256_kp,
            recipient,
            Amount::from_credits(10).unwrap(),
            500,
            1_500,
            4,
            Hash32([0xab; 32]),
        )
        .unwrap();
        assert_eq!(
            v_slh.signature.len(),
            xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES
        );
        let raw_slh = v_slh.try_encode().unwrap();
        let dec_slh = DtnOfflineVoucher::decode(&raw_slh).unwrap();
        assert_eq!(dec_slh, v_slh);
        assert!(dec_slh.verify(&crate::TEST_CHAIN));
    }
}
