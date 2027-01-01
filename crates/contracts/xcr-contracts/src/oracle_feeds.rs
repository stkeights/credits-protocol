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

//! Trimmed-median oracle price feeds (`compute_trimmed_median_micros`, `price_report_digest`).

use alloc::string::String;
use alloc::vec::Vec;
use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_primitives::{Address, Amount, BITS_PER_CREDIT, ChainDomain, EpochId, Hash32};

/// Minimum distinct reporter signatures required for an [`AggregatedOracleReport`] (`E-04`).
pub const MIN_ORACLE_QUORUM: usize = 7;

/// Minimum active, bonded reporters required on a price feed before the deviation circuit breaker
/// activates (`C-20`: prevents a single 100-XCR reporter from locking a new/quiet feed at
/// `price_micros = 1` before an honest quorum forms).
pub const MIN_ORACLE_CIRCUIT_BREAKER_REPORTERS: usize = 3;

/// Default Oracle Security Module (OSM) delay in epochs before a newly accepted price takes effect.
pub const DEFAULT_OSM_DELAY_EPOCHS: u64 = 5;

/// Maximum single-update price deviation in basis points (`1,500 bps = 15%`).
pub const MAX_ORACLE_DEVIATION_BPS: u16 = 1_500;

/// Minimum reporter bond denominated in whole `XCR`.
pub const ORACLE_REPORTER_BOND_XCR: u128 = 100;

/// Minimum reporter bond denominated in base `bits` (`100 * 10^12`).
pub const ORACLE_REPORTER_BOND_BITS: u128 = ORACLE_REPORTER_BOND_XCR * BITS_PER_CREDIT;

/// One reporter's signature inside an [`AggregatedOracleReport`] or [`OracleCurse`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleReporterSig {
    pub reporter: Address,
    pub pubkey: PublicKey,
    pub signature_bytes: Vec<u8>,
}

/// Quorum-signed median oracle report (`E-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregatedOracleReport {
    pub feed_id: String,
    pub median_price_micros: u64,
    pub timestamp_unix: u64,
    pub epoch: EpochId,
    pub reporter_count: u16,
    pub reporter_sigs: Vec<OracleReporterSig>,
}

/// Risk-management-network (RMN) emergency curse / circuit-breaker pausing a compromised feed (`E-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleCurse {
    pub feed_id: String,
    pub reason_code: u16,
    pub pause_epochs: u64,
    pub epoch: EpochId,
    pub rmn_sigs: Vec<OracleReporterSig>,
}

/// Compact attested oracle snapshot consumed by downstream contracts (`E-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleAttestation {
    pub feed_id: String,
    pub price_micros: u64,
    pub epoch: EpochId,
    pub expiry_epoch: EpochId,
    pub attestation_digest: Hash32,
}

impl AggregatedOracleReport {
    /// Canonical domain-separated digest signed by `reporter_sigs` (excluding `reporter_sigs`).
    pub fn digest(&self, chain: &ChainDomain) -> Hash32 {
        chain_domain_hash(
            "XCR.ORACLE.AGGREGATED_REPORT.V1",
            chain,
            &[
                self.feed_id.as_bytes(),
                &self.median_price_micros.to_le_bytes(),
                &self.timestamp_unix.to_le_bytes(),
                &self.epoch.0.to_le_bytes(),
                &self.reporter_count.to_le_bytes(),
            ],
        )
    }
}

impl OracleCurse {
    /// Canonical domain-separated digest signed by `rmn_sigs` (excluding `rmn_sigs`).
    pub fn digest(&self, chain: &ChainDomain) -> Hash32 {
        chain_domain_hash(
            "XCR.ORACLE.CURSE.V1",
            chain,
            &[
                self.feed_id.as_bytes(),
                &self.reason_code.to_le_bytes(),
                &self.pause_epochs.to_le_bytes(),
                &self.epoch.0.to_le_bytes(),
            ],
        )
    }
}

impl OracleAttestation {
    /// Canonical domain-separated digest committing to the attestation payload (excluding
    /// `attestation_digest`).
    pub fn digest(&self, chain: &ChainDomain) -> Hash32 {
        chain_domain_hash(
            "XCR.ORACLE.ATTESTATION.V1",
            chain,
            &[
                self.feed_id.as_bytes(),
                &self.price_micros.to_le_bytes(),
                &self.epoch.0.to_le_bytes(),
                &self.expiry_epoch.0.to_le_bytes(),
            ],
        )
    }
}

/// Returns `true` when `new_price_micros` deviates from `prev_price_micros` by at most
/// `max_deviation_bps` basis points (using exact `u128` arithmetic).
///
/// Whenever `max_deviation_bps > 0`, clamps the allowed deviation floor to at least `1` micro-unit
/// so tiny reference prices (`prev_price_micros < 7`, such as `price_micros = 1`) never truncate
/// `limit` to `0` and permanently deadlock the feed (`C-20`).
pub const fn oracle_deviation_within_bounds(
    prev_price_micros: u64,
    new_price_micros: u64,
    max_deviation_bps: u16,
) -> bool {
    if prev_price_micros == 0 || new_price_micros == 0 {
        return false;
    }
    let diff = prev_price_micros.abs_diff(new_price_micros) as u128;
    let raw_limit = (prev_price_micros as u128) * (max_deviation_bps as u128) / 10_000;
    let limit = if max_deviation_bps > 0 && raw_limit == 0 {
        1u128
    } else {
        raw_limit
    };
    diff <= limit
}

/// Checks whether an incoming reporter observation `new_price_micros` passes the deviation circuit
/// breaker given the currently active, bonded prior `active_observations` (`C-20`).
///
/// - Rejects `new_price_micros == 0`.
/// - Does **not** activate the deviation circuit breaker until at least
///   [`MIN_ORACLE_CIRCUIT_BREAKER_REPORTERS`] (`3`) active observations exist, ensuring a single
///   100-XCR reporter submitting `price_micros = 1` can never permanently lock out honest reporters
///   from forming a quorum.
/// - Once `>= 3` active observations exist, enforces [`oracle_deviation_within_bounds`] against
///   their outlier-trimmed median ([`compute_trimmed_median_micros`]).
pub fn oracle_report_passes_circuit_breaker(
    active_observations: &[u64],
    new_price_micros: u64,
    max_deviation_bps: u16,
) -> bool {
    if new_price_micros == 0 {
        return false;
    }
    if active_observations.len() < MIN_ORACLE_CIRCUIT_BREAKER_REPORTERS {
        return true;
    }
    match compute_trimmed_median_micros(active_observations) {
        Some(prev_med) => {
            oracle_deviation_within_bounds(prev_med, new_price_micros, max_deviation_bps)
        }
        None => true,
    }
}

/// Validates canonical feed tickers (`"USD/XCR"`, `"EUR/XCR"`, `"BTC/USD"`, `"CPI-BASKET"`).
pub fn is_valid_feed_id(feed_id: &str) -> bool {
    let b = feed_id.as_bytes();
    (3..=20).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'/' || *c == b'-')
}

/// Computes an outlier-resistant trimmed median over reporter observations (`price_micros`).
/// When `n >= 3`, drops both the minimum and maximum observation so a compromised reporter
/// submitting `0` or `u64::MAX` cannot skew the feed!
pub fn compute_trimmed_median_micros(observations: &[u64]) -> Option<u64> {
    if observations.is_empty() {
        return None;
    }
    let mut sorted = observations.to_vec();
    sorted.sort_unstable();
    let window = if sorted.len() >= 3 {
        &sorted[1..sorted.len() - 1]
    } else {
        &sorted[..]
    };
    let mid = window.len() / 2;
    if window.len() % 2 == 1 {
        Some(window[mid])
    } else {
        Some(((window[mid - 1] as u128 + window[mid] as u128) / 2) as u64)
    }
}

/// Converts `fiat_cents` (e.g. `1500` = `\$15.00`) into exact `XCR` given `fiat_micros_per_xcr`
/// (e.g. `2_500_000` = `\$2.50` per `1.000000000000 XCR` -> returns `6.000000000000 XCR`).
pub fn fiat_cents_to_xcr(fiat_cents: u64, fiat_micros_per_xcr: u64) -> Option<Amount> {
    if fiat_cents == 0 || fiat_micros_per_xcr == 0 {
        return None;
    }
    // fiat_micros = fiat_cents * 10_000; xcr_bits = (fiat_micros * BITS_PER_CREDIT) / fiat_micros_per_xcr
    let total_micros = u128::from(fiat_cents).checked_mul(10_000)?;
    let xcr_bits = crate::amm_pools::mul_div_floor_u128(
        total_micros,
        BITS_PER_CREDIT,
        u128::from(fiat_micros_per_xcr),
    )?;
    (xcr_bits > 0).then_some(Amount::from_bits(xcr_bits))
}

pub fn price_report_digest(
    chain: &ChainDomain,
    reporter: &Address,
    feed_id: &str,
    price_micros: u64,
    timestamp_unix: u64,
) -> Hash32 {
    chain_domain_hash(
        "XCR.PRICE.REPORT.V2",
        chain,
        &[
            reporter.as_bytes(),
            feed_id.as_bytes(),
            &price_micros.to_le_bytes(),
            &timestamp_unix.to_le_bytes(),
        ],
    )
}

pub fn sign_price_report(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    feed_id: &str,
    price_micros: u64,
    timestamp_unix: u64,
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if !is_valid_feed_id(feed_id) || price_micros == 0 {
        return Err("invalid feed_id or zero price_micros");
    }
    let mut kp = crate::keys::account_keypair(master_seed);
    let reporter = kp.address();
    let tx_id = price_report_digest(chain, &reporter, feed_id, price_micros, timestamp_unix);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((reporter, kp.public_key(), tx_id, signature_bytes))
}

#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn verify_price_sig(
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    verify_price_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        actor,
        digest,
        signature_bytes,
    )
}

/// [`verify_price_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `actor` now ([`crate::key_rotation::authorised_spend_key`]).
#[must_use]
pub fn verify_price_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, actor, pubkey, digest, signature_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trimmed_median_ignores_byzantine_outliers_and_prices_usd_invoices() {
        // 5 reporters: [1, 2_490_000, 2_500_000, 2_510_000, 999_999_999_999] -> median = 2_500_000 ($2.50)
        let med =
            compute_trimmed_median_micros(&[999_999_999_999, 2_510_000, 1, 2_500_000, 2_490_000])
                .unwrap();
        assert_eq!(med, 2_500_000);
        // $15.00 USD (1500 cents) at $2.50/XCR = 6.000000 XCR:
        assert_eq!(
            fiat_cents_to_xcr(1_500, med),
            Some(Amount::from_credits(6).unwrap())
        );
    }

    #[test]
    fn price_micros_one_cannot_permanently_lock_out_oracle_feed() {
        // C-20 regression 1: `prev_price_micros = 1` (or any `< 7`) must never truncate `limit`
        // to `0` when `max_deviation_bps > 0`.
        assert!(oracle_deviation_within_bounds(
            1,
            2,
            MAX_ORACLE_DEVIATION_BPS
        ));
        assert!(oracle_deviation_within_bounds(
            6,
            7,
            MAX_ORACLE_DEVIATION_BPS
        ));
        assert!(!oracle_deviation_within_bounds(
            1,
            3,
            MAX_ORACLE_DEVIATION_BPS
        ));
        // Zero prices remain rejected, and explicit 0 bps still enforces exact equality.
        assert!(!oracle_deviation_within_bounds(
            0,
            1,
            MAX_ORACLE_DEVIATION_BPS
        ));
        assert!(!oracle_deviation_within_bounds(
            1,
            0,
            MAX_ORACLE_DEVIATION_BPS
        ));
        assert!(!oracle_deviation_within_bounds(1, 2, 0));
        assert!(oracle_deviation_within_bounds(1, 1, 0));

        // C-20 regression 2: A single malicious reporter submitting `price_micros = 1` must NOT
        // activate the circuit breaker before `MIN_ORACLE_CIRCUIT_BREAKER_REPORTERS` (3) active
        // observations establish an anchor.
        assert!(oracle_report_passes_circuit_breaker(
            &[1],
            2_500_000,
            MAX_ORACLE_DEVIATION_BPS
        ));
        assert!(oracle_report_passes_circuit_breaker(
            &[1, 2_500_000],
            2_510_000,
            MAX_ORACLE_DEVIATION_BPS
        ));
        // Once 3 reporters are active (`[1, 2_500_000, 2_510_000]`), trimmed median drops the
        // attacker's `1` and `2_510_000`, anchoring at `2_500_000`, so honest reports pass and
        // attacker `price_micros = 1` is blocked!
        let quorum = [1, 2_500_000, 2_510_000];
        assert!(oracle_report_passes_circuit_breaker(
            &quorum,
            2_600_000,
            MAX_ORACLE_DEVIATION_BPS
        ));
        assert!(!oracle_report_passes_circuit_breaker(
            &quorum,
            1,
            MAX_ORACLE_DEVIATION_BPS
        ));
        assert!(!oracle_report_passes_circuit_breaker(
            &quorum,
            0,
            MAX_ORACLE_DEVIATION_BPS
        ));
    }
}
