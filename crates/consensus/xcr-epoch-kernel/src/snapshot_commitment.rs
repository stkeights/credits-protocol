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

//! Canonical attested catch-up snapshot commitments and streamed item digests.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Canonical snapshot item coverage, ordering, and attested state-root
//!   digests (`StateCommitment`) are checked against committee seal certificates; diverging them
//!   breaks catch-up consensus.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use xcr_consensus::ProtocolRules;
use xcr_crypto::{
    HybridKeyBundle, PublicKey, Sha3_256, Sha3_384, Sha3_512, Sha256, SignatureScheme, domain_hash,
    domain_hash_384, domain_hash_512,
};
use xcr_primitives::{
    Address, DigestWidth, EpochId, Hash32, SecurityEndurancePool, StateCommitment,
};
use xcr_state::{LedgerState, StoredAccount, WalRecord};
use xcr_wire_protocol::p2p::SyncItem;

use crate::seal_chain::{SealLink, SealProof};

/// Domain tag for V1 256-bit attested snapshot roots (`SHA-256`).
pub const SNAPSHOT_ROOT_V1_DOMAIN: &str = "XCR.NODE.SNAPSHOT_ROOT.V1";
/// Domain tag for V2/V3 wide attested snapshot commitments (`SHA3-384` / `SHA3-512`).
pub const SNAPSHOT_ROOT_V2_DOMAIN: &str = "XCR.NODE.SNAPSHOT_ROOT.V2";
/// Domain tag for V1 256-bit streamed snapshot item digests (`SHA-256`).
pub const SNAPSHOT_ITEMS_V1_DOMAIN: &str = "XCR.NODE.SNAPSHOT_ITEMS.V1";
/// Domain tag for V2/V3 wide streamed snapshot item digests (`SHA3-384` / `SHA3-512`).
pub const SNAPSHOT_ITEMS_V2_DOMAIN: &str = "XCR.NODE.SNAPSHOT_ITEMS.V2";
/// Domain tag for canonical `state_diff_root` Merkle leaves (`06 MEDIUM-07`, unified with `xcr-state`).
pub const STATE_DIFF_LEAF_DOMAIN: &str = "XCR.STATE.DIFF_LEAF.V1";
/// Domain tag for canonical `state_diff_root` Merkle internal nodes (`06 MEDIUM-07`, unified with `xcr-state`).
pub const STATE_DIFF_NODE_DOMAIN: &str = "XCR.STATE.DIFF_NODE.V1";
/// Domain tag for canonical `state_diff_root` empty padding leaves (`06 MEDIUM-07`, unified with `xcr-state`).
pub const STATE_DIFF_EMPTY_DOMAIN: &str = "XCR.STATE.DIFF_EMPTY.V1";
/// Domain tag binding a sealed snapshot digest to its per-epoch `state_diff_root` (`#13a`).
pub const SNAPSHOT_WITH_DIFF_V1_DOMAIN: &str = "XCR.NODE.SNAPSHOT_WITH_DIFF.V1";
/// Maximum supported Merkle proof depth for [`StateDiffInclusionProof`] (matches `xcr-state`).
pub const MAX_STATE_DIFF_PROOF_DEPTH: usize = xcr_state::MAX_STATE_DIFF_PROOF_DEPTH;
/// Maximum Merkle proof depth supported by [`SnapshotPageManifest`] (`2^32` pages).
pub const MAX_SNAPSHOT_PAGE_PROOF_DEPTH: usize = 32;

/// 32-byte legacy projection of a [`StateCommitment`] (`V1_256` directly, or the leading 32
/// bytes of a wide `V2_384`/`V3_512` commitment).
pub fn commitment_root_prefix(commitment: &StateCommitment) -> Hash32 {
    match commitment {
        StateCommitment::V1_256(h) => *h,
        StateCommitment::V2_384(b) => {
            let mut out = [0u8; 32];
            out.copy_from_slice(&b[..32]);
            Hash32::from_bytes(out)
        }
        StateCommitment::V3_512(b) => {
            let mut out = [0u8; 32];
            out.copy_from_slice(&b[..32]);
            Hash32::from_bytes(out)
        }
    }
}

/// Width-matched digest of a snapshot's covered [`SyncItem`] stream (`CLAIM-SAFE-14`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotItemsDigest {
    Bits256(Hash32),
    Bits384([u8; 48]),
    Bits512([u8; 64]),
}

impl SnapshotItemsDigest {
    /// Returns the digest width of this value.
    pub const fn width(&self) -> DigestWidth {
        match self {
            Self::Bits256(_) => DigestWidth::Bits256,
            Self::Bits384(_) => DigestWidth::Bits384,
            Self::Bits512(_) => DigestWidth::Bits512,
        }
    }

    /// 32-byte legacy projection (`Bits256` directly, or the leading 32 bytes for wide digests).
    pub fn prefix_hash32(&self) -> Hash32 {
        match self {
            Self::Bits256(h) => *h,
            Self::Bits384(b) => {
                let mut out = [0u8; 32];
                out.copy_from_slice(&b[..32]);
                Hash32::from_bytes(out)
            }
            Self::Bits512(b) => {
                let mut out = [0u8; 32];
                out.copy_from_slice(&b[..32]);
                Hash32::from_bytes(out)
            }
        }
    }
}

/// The root a validator's precommit attests for the state it held right after a seal: the
/// ledger's state root together with the digest of every item of its catch-up snapshot
/// ([`SnapshotDigest`]). The state root alone leaves out what the ledger tree does not hold,
/// such as the fees waiting for the next seal, the finalized transaction ids and the reward
/// tallies; with the digest, nothing a joiner adopts from a snapshot is left unproven.
pub fn attested_snapshot_root(ledger_root: &Hash32, items_digest: &Hash32) -> Hash32 {
    domain_hash(
        SNAPSHOT_ROOT_V1_DOMAIN,
        &[ledger_root.as_bytes(), items_digest.as_bytes()],
    )
}

/// Full-width versioned snapshot commitment failing closed (`None`) on width mismatch
/// (`06 MEDIUM-06`):
/// - `V1_256`: bit-identical to [`attested_snapshot_root`];
/// - `V2_384`: `SHA3-384` under `"XCR.NODE.SNAPSHOT_ROOT.V2"` over the 48-byte ledger commitment
///   and 48-byte streamed items digest (no 256-bit choke point);
/// - `V3_512`: `SHA3-512` under `"XCR.NODE.SNAPSHOT_ROOT.V2"` over the 64-byte ledger commitment
///   and 64-byte streamed items digest.
pub fn try_attested_snapshot_commitment(
    ledger_commitment: &StateCommitment,
    items_digest: &SnapshotItemsDigest,
) -> Option<StateCommitment> {
    match (ledger_commitment, items_digest) {
        (StateCommitment::V1_256(lr), SnapshotItemsDigest::Bits256(id)) => {
            Some(StateCommitment::V1_256(attested_snapshot_root(lr, id)))
        }
        (StateCommitment::V2_384(lr), SnapshotItemsDigest::Bits384(id)) => Some(
            StateCommitment::V2_384(domain_hash_384(SNAPSHOT_ROOT_V2_DOMAIN, &[lr, id])),
        ),
        (StateCommitment::V3_512(lr), SnapshotItemsDigest::Bits512(id)) => Some(
            StateCommitment::V3_512(domain_hash_512(SNAPSHOT_ROOT_V2_DOMAIN, &[lr, id])),
        ),
        _ => None,
    }
}

/// Full-width versioned snapshot commitment delegating to [`try_attested_snapshot_commitment`].
/// Callers should prefer [`try_attested_snapshot_commitment`] to fail closed explicitly on width
/// mismatch (`06 MEDIUM-06`).
pub fn attested_snapshot_commitment(
    ledger_commitment: &StateCommitment,
    items_digest: &SnapshotItemsDigest,
) -> StateCommitment {
    match try_attested_snapshot_commitment(ledger_commitment, items_digest) {
        Some(c) => c,
        None => {
            debug_assert!(
                false,
                "ledger_commitment and items_digest widths must match"
            );
            // Return an explicit domain-separated mismatch commitment rather than echoing
            // `ledger_commitment` unchanged so release builds can never accidentally match a valid
            // attested commitment when widths diverge.
            let mismatched = domain_hash(
                SNAPSHOT_ROOT_V1_DOMAIN,
                &[
                    b"width-mismatch",
                    &[ledger_commitment.digest_width() as u8],
                    &[items_digest.width() as u8],
                    commitment_root_prefix(ledger_commitment).as_bytes(),
                    items_digest.prefix_hash32().as_bytes(),
                ],
            );
            StateCommitment::V1_256(mismatched)
        }
    }
}

enum SnapshotHasher {
    Sha256(Sha256),
    Sha3_384(Sha3_384),
    Sha3_512(Sha3_512),
}

/// A running digest of a snapshot's state items, in the order they are served. It leaves out
/// what is proven another way: the chain of seals and the validator key bundles its
/// certificates need (checked against the certificates), and hybrid account key bundles (each
/// must hash to its account's key commitment, `LedgerState::key_bundle_fits`).
pub struct SnapshotDigest {
    hasher: SnapshotHasher,
    buf: Vec<u8>,
}

impl Default for SnapshotDigest {
    fn default() -> Self {
        Self::new()
    }
}

impl SnapshotDigest {
    pub fn new() -> Self {
        Self::new_for_width(DigestWidth::Bits256)
    }

    pub fn new_for_width(width: DigestWidth) -> Self {
        let hasher = match width {
            DigestWidth::Bits256 => {
                let mut h = Sha256::new();
                let domain = SNAPSHOT_ITEMS_V1_DOMAIN;
                let dom_len = u32::try_from(domain.len()).unwrap_or(u32::MAX);
                h.update(&dom_len.to_le_bytes());
                h.update(domain.as_bytes());
                SnapshotHasher::Sha256(h)
            }
            DigestWidth::Bits384 => {
                let mut h = Sha3_384::new();
                let domain = SNAPSHOT_ITEMS_V2_DOMAIN;
                let dom_len = u32::try_from(domain.len()).unwrap_or(u32::MAX);
                h.update(&dom_len.to_le_bytes());
                h.update(domain.as_bytes());
                SnapshotHasher::Sha3_384(h)
            }
            DigestWidth::Bits512 => {
                let mut h = Sha3_512::new();
                let domain = SNAPSHOT_ITEMS_V2_DOMAIN;
                let dom_len = u32::try_from(domain.len()).unwrap_or(u32::MAX);
                h.update(&dom_len.to_le_bytes());
                h.update(domain.as_bytes());
                SnapshotHasher::Sha3_512(h)
            }
        };
        Self {
            hasher,
            buf: Vec::new(),
        }
    }

    /// Whether `item` is part of the attested snapshot digest (`[C-25]`).
    ///
    /// Delegates directly to [`xcr_wire_protocol::sync_machine::sync_item_covered_by_digest`] so
    /// streaming joiners, `digest_seal_snapshot_for_width`, and `WanSyncMachine` share one single
    /// source of truth and can never diverge on coverage.
    #[must_use]
    pub fn covers(item: &SyncItem) -> bool {
        xcr_wire_protocol::sync_machine::sync_item_covered_by_digest(item)
    }

    /// Checked variant of [`Self::add`] returning `Err` if `item` fails canonical wire encoding
    /// instead of panicking.
    pub fn try_add(&mut self, item: &SyncItem) -> Result<(), &'static str> {
        if !Self::covers(item) {
            return Ok(());
        }
        self.buf.clear();
        item.try_encode_into(&mut self.buf)
            .map_err(|_| "snapshot sync item failed canonical wire encoding")?;
        let len_le = (self.buf.len() as u64).to_le_bytes();
        match &mut self.hasher {
            SnapshotHasher::Sha256(h) => {
                h.update(&len_le);
                h.update(&self.buf);
            }
            SnapshotHasher::Sha3_384(h) => {
                h.update(&len_le);
                h.update(&self.buf);
            }
            SnapshotHasher::Sha3_512(h) => {
                h.update(&len_le);
                h.update(&self.buf);
            }
        }
        Ok(())
    }

    /// Feeds one [`SyncItem`] into the running digest without panicking; malformed items that
    /// fail [`SyncItem::try_encode_into`] hash a fail-closed sentinel (`u64::MAX` impossible
    /// length prefix + error tag) so the digest can never accidentally match a valid snapshot.
    pub fn add(&mut self, item: &SyncItem) {
        if self.try_add(item).is_err() {
            let sentinel_len = u64::MAX.to_le_bytes();
            let sentinel_tag = b"XCR.SNAPSHOT.ENCODE_ERR";
            match &mut self.hasher {
                SnapshotHasher::Sha256(h) => {
                    h.update(&sentinel_len);
                    h.update(sentinel_tag);
                }
                SnapshotHasher::Sha3_384(h) => {
                    h.update(&sentinel_len);
                    h.update(sentinel_tag);
                }
                SnapshotHasher::Sha3_512(h) => {
                    h.update(&sentinel_len);
                    h.update(sentinel_tag);
                }
            }
        }
    }

    pub fn finish(self) -> Hash32 {
        self.finish_typed().prefix_hash32()
    }

    pub fn finish_typed(self) -> SnapshotItemsDigest {
        match self.hasher {
            SnapshotHasher::Sha256(h) => SnapshotItemsDigest::Bits256(Hash32(h.finalize())),
            SnapshotHasher::Sha3_384(h) => SnapshotItemsDigest::Bits384(h.finalize()),
            SnapshotHasher::Sha3_512(h) => SnapshotItemsDigest::Bits512(h.finalize()),
        }
    }
}

/// Streams incoming catch-up sync items into `SHA-256`, `SHA3-384`, and `SHA3-512` simultaneously
/// with a single encoding pass so the joiner can verify the snapshot at whichever [`DigestWidth`]
/// the attesting epoch's rules require (`CLAIM-SAFE-14`).
pub struct MultiWidthSnapshotDigest {
    sha256: Sha256,
    sha384: Sha3_384,
    sha512: Sha3_512,
    buf: Vec<u8>,
}

impl Default for MultiWidthSnapshotDigest {
    fn default() -> Self {
        Self::new()
    }
}

impl MultiWidthSnapshotDigest {
    pub fn new() -> Self {
        let mut sha256 = Sha256::new();
        let d1 = SNAPSHOT_ITEMS_V1_DOMAIN;
        let d1_len = u32::try_from(d1.len()).unwrap_or(u32::MAX).to_le_bytes();
        sha256.update(&d1_len);
        sha256.update(d1.as_bytes());

        let d2 = SNAPSHOT_ITEMS_V2_DOMAIN;
        let d2_len = u32::try_from(d2.len()).unwrap_or(u32::MAX).to_le_bytes();
        let mut sha384 = Sha3_384::new();
        sha384.update(&d2_len);
        sha384.update(d2.as_bytes());

        let mut sha512 = Sha3_512::new();
        sha512.update(&d2_len);
        sha512.update(d2.as_bytes());

        Self {
            sha256,
            sha384,
            sha512,
            buf: Vec::new(),
        }
    }

    /// Checked variant of [`Self::add`] returning `Err` if `item` fails canonical wire encoding.
    pub fn try_add(&mut self, item: &SyncItem) -> Result<(), &'static str> {
        if !SnapshotDigest::covers(item) {
            return Ok(());
        }
        self.buf.clear();
        item.try_encode_into(&mut self.buf)
            .map_err(|_| "snapshot sync item failed canonical wire encoding")?;
        let len_le = (self.buf.len() as u64).to_le_bytes();
        self.sha256.update(&len_le);
        self.sha256.update(&self.buf);
        self.sha384.update(&len_le);
        self.sha384.update(&self.buf);
        self.sha512.update(&len_le);
        self.sha512.update(&self.buf);
        Ok(())
    }

    pub fn add(&mut self, item: &SyncItem) {
        if self.try_add(item).is_err() {
            let sentinel_len = u64::MAX.to_le_bytes();
            let sentinel_tag = b"XCR.SNAPSHOT.ENCODE_ERR";
            self.sha256.update(&sentinel_len);
            self.sha256.update(sentinel_tag);
            self.sha384.update(&sentinel_len);
            self.sha384.update(sentinel_tag);
            self.sha512.update(&sentinel_len);
            self.sha512.update(sentinel_tag);
        }
    }

    pub fn finish(self) -> (Hash32, [u8; 48], [u8; 64]) {
        (
            Hash32(self.sha256.finalize()),
            self.sha384.finalize(),
            self.sha512.finalize(),
        )
    }

    /// Selects the digest matching `width` from the completed triple.
    pub fn finish_for_width(self, width: DigestWidth) -> SnapshotItemsDigest {
        let (d256, d384, d512) = self.finish();
        match width {
            DigestWidth::Bits256 => SnapshotItemsDigest::Bits256(d256),
            DigestWidth::Bits384 => SnapshotItemsDigest::Bits384(d384),
            DigestWidth::Bits512 => SnapshotItemsDigest::Bits512(d512),
        }
    }
}

/// Canonical snapshot anchor transaction ID derived from `ledger` for anchoring contract snapshot
/// records: prefers the first spent nullifier that is also in `finalized_txs`, falling back to the
/// first spent nullifier in canonical order.
pub fn snapshot_contract_anchor(ledger: &LedgerState) -> Option<Hash32> {
    ledger
        .spent_nullifiers
        .iter()
        .find(|h| ledger.finalized_txs.contains(h))
        .or_else(|| ledger.spent_nullifiers.iter().next())
        .copied()
}

/// Digests a slice of [`SyncItem`]s at `width` in slice order.
pub fn digest_sync_items(width: DigestWidth, items: &[SyncItem]) -> SnapshotItemsDigest {
    let mut digest = SnapshotDigest::new_for_width(width);
    for item in items {
        digest.add(item);
    }
    digest.finish_typed()
}

/// Digests a sealed catch-up snapshot at `width` using a caller-supplied streaming account source
/// `stream_accounts` that MUST yield every live `(Address, &StoredAccount)` in strictly ascending
/// canonical `Address` order (`DA-C3 F-01C`).
///
/// Enables `O(1)`-RAM streaming over merged hot RAM + cold-evicted disk accounts (matching
/// `PersistentLedger::for_each_account_hot_and_cold` and `stream_seal_snapshot_to_disk`
/// bit-for-bit).
#[allow(clippy::too_many_arguments)]
pub fn try_digest_seal_snapshot_for_width_with_accounts<E, F>(
    width: DigestWidth,
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i128,
    seal_time_unix: u64,
    ledger: &LedgerState,
    body: &SyncItem,
    contract_records: &[WalRecord],
    stream_accounts: F,
) -> Result<SnapshotItemsDigest, E>
where
    F: FnOnce(&mut dyn FnMut(Address, &StoredAccount) -> Result<(), E>) -> Result<(), E>,
{
    let mut digest = SnapshotDigest::new_for_width(width);
    let header = SyncItem::Header {
        active_epoch,
        settled_epoch: ledger.latest_epoch,
        active_epoch_seed,
        circulating_supply: ledger.circulating_supply,
        total_burned: ledger.total_burned,
        endurance_balance: endurance_pool.balance,
        unsettled_fee_bits,
        seal_time_unix,
    };
    digest.add(&header);
    digest.add(body);
    stream_accounts(&mut |address, sp| {
        digest.add(&SyncItem::Account {
            address,
            public_key: sp.public_key,
            state: sp.state.clone(),
        });
        Ok(())
    })?;
    // Key bundles are excluded from the digest (`SnapshotDigest::covers`).
    for (&address, &amount) in &ledger.stealth_utxos {
        digest.add(&SyncItem::StealthUtxo { address, amount });
    }
    for &nullifier in &ledger.spent_nullifiers {
        digest.add(&SyncItem::SpentNullifier(nullifier));
    }
    for rec in contract_records {
        digest.add(&SyncItem::ContractRecord(rec.to_tagged_bytes()));
    }
    for (&address, &amount) in &ledger.miner_balances {
        digest.add(&SyncItem::MinerBalance { address, amount });
    }
    for &tx_id in &ledger.finalized_txs {
        digest.add(&SyncItem::FinalizedTx(tx_id));
    }
    Ok(digest.finish_typed())
}

/// Digests a sealed catch-up snapshot at `width` by streaming-merging hot RAM `ledger.accounts`
/// with `cold_accounts` (which MUST be ordered in ascending `Address` order) in canonical
/// ascending `Address` order (`DA-C3 F-01C`), matching `stream_seal_snapshot_to_disk` bit-for-bit.
///
/// Whenever an address appears in both `ledger.accounts` and `cold_accounts`, the hot RAM entry in
/// `ledger.accounts` supersedes the cold entry.
#[allow(clippy::too_many_arguments)]
pub fn digest_seal_snapshot_for_width_with_cold_accounts<I>(
    width: DigestWidth,
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i128,
    seal_time_unix: u64,
    ledger: &LedgerState,
    cold_accounts: I,
    body: &SyncItem,
    contract_records: &[WalRecord],
) -> SnapshotItemsDigest
where
    I: IntoIterator<Item = (Address, StoredAccount)>,
{
    let Ok(digest) = try_digest_seal_snapshot_for_width_with_accounts::<core::convert::Infallible, _>(
        width,
        active_epoch,
        active_epoch_seed,
        endurance_pool,
        unsettled_fee_bits,
        seal_time_unix,
        ledger,
        body,
        contract_records,
        |emit| {
            let mut hot_iter = ledger.accounts.iter().peekable();
            let mut last_cold: Option<Address> = None;
            for (cold_addr, cold_stored) in cold_accounts {
                if last_cold == Some(cold_addr) {
                    continue;
                }
                last_cold = Some(cold_addr);
                while let Some(&(&hot_addr, hot_stored)) = hot_iter.peek() {
                    if hot_addr < cold_addr {
                        emit(hot_addr, hot_stored)?;
                        hot_iter.next();
                    } else {
                        break;
                    }
                }
                if hot_iter
                    .peek()
                    .is_some_and(|&(&hot_addr, _)| hot_addr == cold_addr)
                {
                    if let Some((&hot_addr, hot_stored)) = hot_iter.next() {
                        emit(hot_addr, hot_stored)?;
                    }
                } else {
                    emit(cold_addr, &cold_stored)?;
                }
            }
            for (&hot_addr, hot_stored) in hot_iter {
                emit(hot_addr, hot_stored)?;
            }
            Ok(())
        },
    );
    digest
}

/// Digests a sealed catch-up snapshot at `width` without materializing one [`SyncItem`] per
/// nullifier or finalized transaction.
///
/// Canonical item order:
/// 1. `SyncItem::Header`
/// 2. `body`
/// 3. `ledger.accounts` (`SyncItem::Account`, ascending address order)
/// 4. `ledger.stealth_utxos` (`SyncItem::StealthUtxo`, ascending address order)
/// 5. `ledger.spent_nullifiers` (`SyncItem::SpentNullifier`, canonical order)
/// 6. `contract_records` (`SyncItem::ContractRecord(rec.to_tagged_bytes())`, slice order)
/// 7. `ledger.miner_balances` (`SyncItem::MinerBalance`, ascending address order)
/// 8. `ledger.finalized_txs` (`SyncItem::FinalizedTx`, canonical order)
#[allow(clippy::too_many_arguments)]
pub fn digest_seal_snapshot_for_width(
    width: DigestWidth,
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i128,
    seal_time_unix: u64,
    ledger: &LedgerState,
    body: &SyncItem,
    contract_records: &[WalRecord],
) -> SnapshotItemsDigest {
    digest_seal_snapshot_for_width_with_cold_accounts(
        width,
        active_epoch,
        active_epoch_seed,
        endurance_pool,
        unsettled_fee_bits,
        seal_time_unix,
        ledger,
        core::iter::empty(),
        body,
        contract_records,
    )
}

/// Digests a sealed catch-up snapshot at 256-bit V1 width.
#[allow(clippy::too_many_arguments)]
pub fn digest_seal_snapshot(
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i128,
    seal_time_unix: u64,
    ledger: &LedgerState,
    body: &SyncItem,
    contract_records: &[WalRecord],
) -> Hash32 {
    match digest_seal_snapshot_for_width(
        DigestWidth::Bits256,
        active_epoch,
        active_epoch_seed,
        endurance_pool,
        unsettled_fee_bits,
        seal_time_unix,
        ledger,
        body,
        contract_records,
    ) {
        SnapshotItemsDigest::Bits256(h) => h,
        _ => unreachable!("requested Bits256"),
    }
}

// ============================================================================================== //
// Per-page streaming snapshot commitments (`[C-25]`)
// ============================================================================================== //

/// Checked variant of [`compute_snapshot_page_hash`] returning `Err` if any `SyncItem` fails
/// canonical wire encoding.
pub fn try_compute_snapshot_page_hash(
    page_index: u64,
    items: &[SyncItem],
) -> Result<Hash32, &'static str> {
    let mut hasher = Sha256::new();
    let dom_len = u32::try_from(SNAPSHOT_ITEMS_V1_DOMAIN.len()).unwrap_or(u32::MAX);
    hasher.update(&dom_len.to_le_bytes());
    hasher.update(SNAPSHOT_ITEMS_V1_DOMAIN.as_bytes());
    hasher.update(b"page");
    hasher.update(&page_index.to_le_bytes());
    hasher.update(&(items.len() as u64).to_le_bytes());
    let mut buf = Vec::new();
    for item in items {
        buf.clear();
        item.try_encode_into(&mut buf)
            .map_err(|_| "snapshot page item failed canonical wire encoding")?;
        hasher.update(&(buf.len() as u64).to_le_bytes());
        hasher.update(&buf);
    }
    Ok(Hash32(hasher.finalize()))
}

/// Computes the deterministic SHA-256 commitment for one snapshot sync page (`page_index`,
/// `items`) so catch-up clients (`WanSyncMachine` / `state_sync_client`) can verify every page
/// immediately on arrival instead of buffering gigabytes of unverified pages (`[C-25]`).
pub fn compute_snapshot_page_hash(page_index: u64, items: &[SyncItem]) -> Hash32 {
    try_compute_snapshot_page_hash(page_index, items).unwrap_or_else(|_| {
        let mut hasher = Sha256::new();
        let dom_len = u32::try_from(SNAPSHOT_ITEMS_V1_DOMAIN.len()).unwrap_or(u32::MAX);
        hasher.update(&dom_len.to_le_bytes());
        hasher.update(SNAPSHOT_ITEMS_V1_DOMAIN.as_bytes());
        hasher.update(b"page");
        hasher.update(&page_index.to_le_bytes());
        hasher.update(&u64::MAX.to_le_bytes());
        hasher.update(b"XCR.SNAPSHOT.ENCODE_ERR");
        Hash32(hasher.finalize())
    })
}

#[inline]
fn snapshot_page_leaf(page_index: u64, page_hash: &Hash32) -> Hash32 {
    domain_hash(
        SNAPSHOT_ITEMS_V1_DOMAIN,
        &[
            b"page-leaf",
            &page_index.to_le_bytes(),
            page_hash.as_bytes(),
        ],
    )
}

#[inline]
fn snapshot_page_node(left: &Hash32, right: &Hash32) -> Hash32 {
    domain_hash(
        SNAPSHOT_ITEMS_V1_DOMAIN,
        &[b"page-node", left.as_bytes(), right.as_bytes()],
    )
}

#[inline]
fn snapshot_page_manifest_root(page_count: u64, top: &Hash32) -> Hash32 {
    domain_hash(
        SNAPSHOT_ITEMS_V1_DOMAIN,
        &[b"page-root", &page_count.to_le_bytes(), top.as_bytes()],
    )
}

/// Merkle inclusion proof showing that a snapshot page `(page_index, items)` belongs to a
/// committed [`SnapshotPageManifest`] root (`[C-25]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotPageProof {
    pub page_count: u64,
    pub page_index: u64,
    pub siblings: Vec<Hash32>,
}

fn build_snapshot_page_tree_levels(page_hashes: &[Hash32]) -> (Vec<Vec<Hash32>>, Hash32) {
    if page_hashes.is_empty() {
        return (Vec::new(), Hash32::ZERO);
    }
    let page_count = page_hashes.len() as u64;
    let leaves: Vec<Hash32> = page_hashes
        .iter()
        .enumerate()
        .map(|(i, h)| snapshot_page_leaf(i as u64, h))
        .collect();
    let mut levels: Vec<Vec<Hash32>> = Vec::new();
    levels.push(leaves);
    while let Some(prev) = levels.last() {
        if prev.len() <= 1 {
            break;
        }
        let mut next = Vec::with_capacity(prev.len().div_ceil(2));
        let mut i = 0usize;
        while i + 1 < prev.len() {
            next.push(snapshot_page_node(&prev[i], &prev[i + 1]));
            i += 2;
        }
        if i < prev.len() {
            next.push(prev[i]);
        }
        levels.push(next);
    }
    let root = levels
        .last()
        .and_then(|top| top.first())
        .map_or(Hash32::ZERO, |top| {
            snapshot_page_manifest_root(page_count, top)
        });
    (levels, root)
}

/// Ordered per-page hash manifest enabling immediate `O(page_bytes)` arrival verification and
/// `O(log P)` Merkle inclusion proofs for streamed snapshot pages (`[C-25]`, `S4-05`).
///
/// The internal binary Merkle tree levels (`tree_levels`) and root (`cached_root`) are built
/// once in `O(P)` during [`Self::from_page_hashes`] / [`Self::from_pages`], so
/// [`Self::prove_page`] extracts sibling hashes in `O(log P)` array lookups without rebuilding
/// the tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapshotPageManifest {
    page_hashes: Vec<Hash32>,
    tree_levels: Vec<Vec<Hash32>>,
    cached_root: Hash32,
}

impl SnapshotPageManifest {
    /// Builds a manifest from precomputed page hashes in ascending `page_index` order (`0..N`),
    /// precomputing the binary Merkle tree levels once in `O(N)` (`S4-05`).
    #[must_use]
    pub fn from_page_hashes(page_hashes: Vec<Hash32>) -> Self {
        let (tree_levels, cached_root) = build_snapshot_page_tree_levels(&page_hashes);
        Self {
            page_hashes,
            tree_levels,
            cached_root,
        }
    }

    /// Builds a manifest directly from ordered snapshot pages, precomputing the binary Merkle
    /// tree levels once in `O(N)` (`S4-05`).
    #[must_use]
    pub fn from_pages(pages: &[&[SyncItem]]) -> Self {
        let page_hashes = pages
            .iter()
            .enumerate()
            .map(|(idx, items)| compute_snapshot_page_hash(idx as u64, items))
            .collect();
        Self::from_page_hashes(page_hashes)
    }

    /// Returns the ordered per-page hashes committed by this manifest.
    #[must_use]
    #[inline]
    pub fn page_hashes(&self) -> &[Hash32] {
        &self.page_hashes
    }

    /// Total number of pages committed by this manifest.
    #[must_use]
    #[inline]
    pub fn page_count(&self) -> usize {
        self.page_hashes.len()
    }

    /// Returns the canonical 32-byte Merkle root committing to `(page_count, page_hashes[0..N])`
    /// in `O(1)` from the cached tree (`Hash32::ZERO` when empty).
    #[must_use]
    #[inline]
    pub const fn root(&self) -> Hash32 {
        self.cached_root
    }

    /// Alias for [`Self::root`].
    #[must_use]
    #[inline]
    pub const fn pages_root(&self) -> Hash32 {
        self.cached_root
    }

    /// Verifies an incoming snapshot page immediately against this manifest in `O(page_bytes)`.
    #[must_use]
    pub fn verify_page(&self, page_index: u64, items: &[SyncItem]) -> bool {
        let Ok(idx) = usize::try_from(page_index) else {
            return false;
        };
        let Some(&expected) = self.page_hashes.get(idx) else {
            return false;
        };
        compute_snapshot_page_hash(page_index, items) == expected
    }

    /// Extracts an `O(log N)` [`SnapshotPageProof`] proving `page_index` belongs to
    /// [`Self::root`] directly from the cached Merkle levels (`S4-05`: `<= 32` array reads,
    /// zero hashing).
    #[must_use]
    pub fn prove_page(&self, page_index: u64) -> Option<SnapshotPageProof> {
        let page_count = self.page_hashes.len() as u64;
        if page_count == 0
            || page_index >= page_count
            || page_count > (1u64 << MAX_SNAPSHOT_PAGE_PROOF_DEPTH)
        {
            return None;
        }
        let mut idx = usize::try_from(page_index).ok()?;
        let mut siblings = Vec::with_capacity(self.tree_levels.len().saturating_sub(1));
        for level in &self.tree_levels {
            if level.len() <= 1 {
                break;
            }
            let promoted = idx == level.len() - 1 && !level.len().is_multiple_of(2);
            if !promoted {
                let sibling = *level.get(idx ^ 1)?;
                siblings.push(sibling);
            }
            idx /= 2;
        }
        Some(SnapshotPageProof {
            page_count,
            page_index,
            siblings,
        })
    }
}

/// Verifies a [`SnapshotPageProof`] binding `(page_index, items)` directly to `manifest_root`
/// (`[C-25]`) so a sync client can verify every page immediately on arrival without storing all
/// page hashes or buffering gigabytes of unverified pages.
#[must_use]
pub fn verify_snapshot_page_proof(
    manifest_root: &Hash32,
    page_index: u64,
    items: &[SyncItem],
    proof: &SnapshotPageProof,
) -> bool {
    if *manifest_root == Hash32::ZERO
        || proof.page_count == 0
        || proof.page_count > (1u64 << MAX_SNAPSHOT_PAGE_PROOF_DEPTH)
        || proof.page_index != page_index
        || proof.page_index >= proof.page_count
        || proof.siblings.len() > MAX_SNAPSHOT_PAGE_PROOF_DEPTH
    {
        return false;
    }
    let page_hash = compute_snapshot_page_hash(page_index, items);
    let mut current = snapshot_page_leaf(page_index, &page_hash);
    let mut idx = proof.page_index;
    let mut level_len = proof.page_count;
    let mut sibs = proof.siblings.iter();
    while level_len > 1 {
        let promoted = idx == level_len - 1 && !level_len.is_multiple_of(2);
        if !promoted {
            let Some(sibling) = sibs.next() else {
                return false;
            };
            current = if idx.is_multiple_of(2) {
                snapshot_page_node(&current, sibling)
            } else {
                snapshot_page_node(sibling, &current)
            };
        }
        idx /= 2;
        level_len = level_len.div_ceil(2);
    }
    if sibs.next().is_some() {
        return false;
    }
    snapshot_page_manifest_root(proof.page_count, &current) == *manifest_root
}

// ============================================================================================== //
// Unified per-epoch `state_diff_root` (`06 MEDIUM-07`, bit-exact with `xcr-state`)
// ============================================================================================== //

#[inline]
fn sha3_256_domain(domain: &str, parts: &[&[u8]]) -> Hash32 {
    let mut hasher = Sha3_256::new();
    let dom_len = u32::try_from(domain.len()).unwrap_or(u32::MAX);
    let parts_len = u32::try_from(parts.len()).unwrap_or(u32::MAX);
    hasher.update(&dom_len.to_le_bytes());
    hasher.update(domain.as_bytes());
    hasher.update(&parts_len.to_le_bytes());
    for part in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    Hash32::from_bytes(hasher.finalize())
}

#[inline]
fn state_diff_leaf(key: &Hash32) -> Hash32 {
    domain_hash(STATE_DIFF_LEAF_DOMAIN, &[key.as_bytes()])
}

#[inline]
fn state_diff_node(left: &Hash32, right: &Hash32) -> Hash32 {
    domain_hash(STATE_DIFF_NODE_DOMAIN, &[left.as_bytes(), right.as_bytes()])
}

#[inline]
fn state_diff_empty() -> Hash32 {
    domain_hash(STATE_DIFF_EMPTY_DOMAIN, &[])
}

fn build_unified_state_diff_levels(sorted_unique_keys: &[Hash32]) -> Vec<Vec<Hash32>> {
    debug_assert!(!sorted_unique_keys.is_empty());
    let padded = sorted_unique_keys.len().next_power_of_two();
    let mut lvl0 = Vec::with_capacity(padded);
    for key in sorted_unique_keys {
        lvl0.push(state_diff_leaf(key));
    }
    if lvl0.len() < padded {
        lvl0.resize(padded, state_diff_empty());
    }
    let mut levels = alloc::vec![lvl0];
    while let Some(prev) = levels.last() {
        if prev.len() <= 1 {
            break;
        }
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.as_chunks::<2>().0 {
            next.push(state_diff_node(&pair[0], &pair[1]));
        }
        levels.push(next);
    }
    levels
}

/// Merkle inclusion proof showing that a mutated state key belongs to an epoch's canonical
/// `state_diff_root` (`06 MEDIUM-07`, unified bit-for-bit with `xcr-state`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateDiffInclusionProof {
    /// Total number of unique mutated keys in the epoch's sorted state-diff tree.
    pub leaf_count: u64,
    /// Zero-based index of the proven key in the canonical ascending unique-key order.
    pub index: u64,
    /// Bottom-up sibling hashes along the power-of-two padded Merkle path.
    pub siblings: Vec<Hash32>,
}

/// Computes the canonical per-epoch `state_diff_root` (`06 MEDIUM-07`), unified bit-for-bit with
/// [`LedgerState::compute_epoch_state_diff_root`] (`XCR.STATE.DIFF_LEAF.V1` /
/// `XCR.STATE.DIFF_NODE.V1` / `XCR.STATE.DIFF_EMPTY.V1`).
///
/// Returns [`Hash32::ZERO`] when `mutated_keys` is empty.
///
/// ```
/// use xcr_epoch_kernel::{
///     compute_state_diff_root, prove_state_diff_inclusion, verify_state_diff_inclusion,
/// };
/// use xcr_primitives::Hash32;
///
/// let k1 = Hash32::from_bytes([0x01; 32]);
/// let k2 = Hash32::from_bytes([0x02; 32]);
/// let root = compute_state_diff_root(&[k2, k1]);
/// let proof = prove_state_diff_inclusion(&[k1, k2], &k1).expect("key included");
/// assert!(verify_state_diff_inclusion(&root, &k1, &proof));
/// assert!(!verify_state_diff_inclusion(&root, &Hash32::from_bytes([0x03; 32]), &proof));
/// ```
#[must_use]
pub fn compute_state_diff_root(mutated_keys: &[Hash32]) -> Hash32 {
    if mutated_keys.is_empty() {
        return Hash32::ZERO;
    }
    let mut keys = mutated_keys.to_vec();
    keys.sort_unstable();
    keys.dedup();
    let levels = build_unified_state_diff_levels(&keys);
    levels
        .last()
        .and_then(|top| top.first().copied())
        .unwrap_or(Hash32::ZERO)
}

/// Constructs a [`StateDiffInclusionProof`] for `target_key` inside the canonical sorted unique
/// set derived from `mutated_keys`, matching [`LedgerState::prove_state_diff_key`] bit-for-bit.
pub fn prove_state_diff_inclusion(
    mutated_keys: &[Hash32],
    target_key: &Hash32,
) -> Option<StateDiffInclusionProof> {
    if mutated_keys.is_empty() {
        return None;
    }
    let mut keys = mutated_keys.to_vec();
    keys.sort_unstable();
    keys.dedup();
    let leaf_count = keys.len() as u64;
    if leaf_count > (1u64 << MAX_STATE_DIFF_PROOF_DEPTH) {
        return None;
    }
    let pos = keys.binary_search(target_key).ok()?;
    let levels = build_unified_state_diff_levels(&keys);
    let depth = levels.len().saturating_sub(1);
    let mut siblings = Vec::with_capacity(depth);
    let mut idx = pos;
    for lvl in levels.iter().take(depth) {
        siblings.push(lvl[idx ^ 1]);
        idx >>= 1;
    }
    Some(StateDiffInclusionProof {
        leaf_count,
        index: pos as u64,
        siblings,
    })
}

/// Verifies a [`StateDiffInclusionProof`] proving that `key` is included in `root`, delegating
/// directly to [`xcr_state::verify_state_diff_inclusion`] (`06 MEDIUM-07`).
#[must_use]
pub fn verify_state_diff_inclusion(
    root: &Hash32,
    key: &Hash32,
    proof: &StateDiffInclusionProof,
) -> bool {
    if *root == Hash32::ZERO
        || proof.leaf_count == 0
        || proof.leaf_count > (1u64 << MAX_STATE_DIFF_PROOF_DEPTH)
        || proof.index >= proof.leaf_count
        || proof.siblings.len() > MAX_STATE_DIFF_PROOF_DEPTH
    {
        return false;
    }
    let Ok(leaf_count_usize) = usize::try_from(proof.leaf_count) else {
        return false;
    };
    let expected_depth = leaf_count_usize.next_power_of_two().trailing_zeros() as usize;
    if proof.siblings.len() != expected_depth {
        return false;
    }
    let steps: Vec<(Hash32, bool)> = proof
        .siblings
        .iter()
        .enumerate()
        .map(|(lvl, &sib)| (sib, ((proof.index >> lvl) & 1) == 1))
        .collect();
    xcr_state::verify_state_diff_inclusion(root, key, &steps)
}

/// Digests a sealed catch-up snapshot together with the epoch's per-epoch `state_diff_root`
/// (`#13a`), binding the canonical snapshot items digest and `state_diff_root` via domain-separated
/// `SHA3-256`.
#[allow(clippy::too_many_arguments)]
pub fn digest_seal_snapshot_with_diff_root(
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i128,
    seal_time_unix: u64,
    ledger: &LedgerState,
    body: &SyncItem,
    contract_records: &[WalRecord],
    state_diff_root: Hash32,
) -> Hash32 {
    let base_digest = digest_seal_snapshot(
        active_epoch,
        active_epoch_seed,
        endurance_pool,
        unsettled_fee_bits,
        seal_time_unix,
        ledger,
        body,
        contract_records,
    );
    sha3_256_domain(
        SNAPSHOT_WITH_DIFF_V1_DOMAIN,
        &[base_digest.as_bytes(), state_diff_root.as_bytes()],
    )
}

/// Converts one [`SealLink`] into its canonical wire [`SyncItem`].
pub fn link_item(link: &SealLink) -> SyncItem {
    match &link.proof {
        SealProof::Genesis(shares) => SyncItem::GenesisSealLink {
            header: link.header.clone(),
            shares: shares.clone(),
            next_committee: link.next_committee.clone(),
        },
        SealProof::Certified(certificate) => SyncItem::SealLink {
            header: link.header.clone(),
            certificate: certificate.clone(),
            next_committee: link.next_committee.clone(),
        },
        SealProof::Handover(handover) => SyncItem::HandoverSealLink {
            header: link.header.clone(),
            handover: handover.clone(),
            next_committee: link.next_committee.clone(),
        },
    }
}

/// Converts a seal-link [`SyncItem`] back into a [`SealLink`], returning `None` for other items.
pub fn item_link(item: SyncItem) -> Option<SealLink> {
    match item {
        SyncItem::GenesisSealLink {
            header,
            shares,
            next_committee,
        } => Some(SealLink {
            header,
            proof: SealProof::Genesis(shares),
            next_committee,
        }),
        SyncItem::SealLink {
            header,
            certificate,
            next_committee,
        } => Some(SealLink {
            header,
            proof: SealProof::Certified(certificate),
            next_committee,
        }),
        SyncItem::HandoverSealLink {
            header,
            handover,
            next_committee,
        } => Some(SealLink {
            header,
            proof: SealProof::Handover(handover),
            next_committee,
        }),
        _ => None,
    }
}

/// Canonical validator address derived from a [`HybridKeyBundle`].
pub fn bundle_address(bundle: &HybridKeyBundle) -> Address {
    PublicKey {
        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: bundle.commitment(),
    }
    .to_address()
}

/// Pure per-account authorization, key-record commitment, and quantum-safety invariant check.
fn validate_synced_account_entry(
    addr: &Address,
    sp: &StoredAccount,
    key_state: &LedgerState,
    target_rules: &ProtocolRules,
) -> Result<(), &'static str> {
    let authorized = match key_state.key_records.get(addr) {
        None => sp.public_key.to_address() == *addr,
        Some(record) => record.active_pubkey == sp.public_key,
    };
    if !authorized {
        return Err("a synced account's public key is not authorized for its address");
    }
    if sp.state.aux_commitment != key_state.key_commitment(addr) {
        return Err("a synced account's aux_commitment does not match its key record");
    }
    if target_rules.hybrid_accounts_only && !sp.public_key.scheme.is_quantum_safe_account() {
        return Err("a synced account uses a non-quantum-safe key scheme");
    }
    Ok(())
}

/// Validates every account in a synced [`LedgerState`] against its active key record (if any)
/// and `target_rules` (`docs/KEY_ROTATION_PLAN.md` §4, problem 2):
///
/// 1. The account's `public_key` must be the authorized spend key for `address` (either hashing
///    to `address` when no key record exists, or matching `record.active_pubkey` after rotation).
/// 2. `state.aux_commitment` must equal `state.key_commitment(&address)` (zero without a key
///    record, or the canonical `XCR.ACCOUNT.KEY_RECORD.V1` commitment otherwise).
/// 3. When `target_rules.hybrid_accounts_only` is true, `public_key.scheme` must satisfy
///    [`SignatureScheme::is_quantum_safe_account`].
pub fn validate_synced_account_keys(
    state: &LedgerState,
    target_rules: &ProtocolRules,
) -> Result<(), &'static str> {
    for (addr, sp) in &state.accounts {
        validate_synced_account_entry(addr, sp, state, target_rules)?;
    }
    Ok(())
}

/// Validates raw synced `accounts` against the `WalRecord::SetKeyRecord` entries present in
/// `contract_records` and `target_rules` before staging the snapshot to disk.
pub fn validate_synced_accounts_with_records(
    accounts: &BTreeMap<Address, StoredAccount>,
    contract_records: &[WalRecord],
    target_rules: &ProtocolRules,
) -> Result<(), &'static str> {
    let mut key_state = LedgerState::new();
    for rec in contract_records {
        if let WalRecord::SetKeyRecord {
            address, record, ..
        } = rec
        {
            key_state.key_records.insert(*address, *record);
        }
    }
    for (addr, sp) in accounts {
        validate_synced_account_entry(addr, sp, &key_state, target_rules)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::Keypair;
    use xcr_primitives::{AccountState, Amount};
    use xcr_wire_protocol::p2p::SealReserves;

    #[test]
    fn commitment_root_prefix_preserves_v1_and_truncates_wide_prefix() {
        let h256 = Hash32([0x42; 32]);
        assert_eq!(commitment_root_prefix(&StateCommitment::V1_256(h256)), h256);

        let mut b384 = [0u8; 48];
        for (i, byte) in b384.iter_mut().enumerate() {
            *byte = i as u8;
        }
        let mut expected32 = [0u8; 32];
        expected32.copy_from_slice(&b384[..32]);
        assert_eq!(
            commitment_root_prefix(&StateCommitment::V2_384(b384)),
            Hash32::from_bytes(expected32)
        );

        let mut b512 = [0u8; 64];
        for (i, byte) in b512.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_add(0x80);
        }
        expected32.copy_from_slice(&b512[..32]);
        assert_eq!(
            commitment_root_prefix(&StateCommitment::V3_512(b512)),
            Hash32::from_bytes(expected32)
        );
    }

    #[test]
    fn attested_snapshot_root_and_commitment_match_domain_hashes_bit_for_bit() {
        let lr256 = Hash32([0x11; 32]);
        let id256 = Hash32([0x22; 32]);
        let expected_v1 = domain_hash(
            "XCR.NODE.SNAPSHOT_ROOT.V1",
            &[lr256.as_bytes(), id256.as_bytes()],
        );
        assert_eq!(attested_snapshot_root(&lr256, &id256), expected_v1);
        assert_eq!(
            attested_snapshot_commitment(
                &StateCommitment::V1_256(lr256),
                &SnapshotItemsDigest::Bits256(id256),
            ),
            StateCommitment::V1_256(expected_v1)
        );

        let lr384 = [0x33u8; 48];
        let id384 = [0x44u8; 48];
        let expected_v2 = domain_hash_384("XCR.NODE.SNAPSHOT_ROOT.V2", &[&lr384, &id384]);
        assert_eq!(
            attested_snapshot_commitment(
                &StateCommitment::V2_384(lr384),
                &SnapshotItemsDigest::Bits384(id384),
            ),
            StateCommitment::V2_384(expected_v2)
        );

        let lr512 = [0x55u8; 64];
        let id512 = [0x66u8; 64];
        let expected_v3 = domain_hash_512("XCR.NODE.SNAPSHOT_ROOT.V2", &[&lr512, &id512]);
        assert_eq!(
            attested_snapshot_commitment(
                &StateCommitment::V3_512(lr512),
                &SnapshotItemsDigest::Bits512(id512),
            ),
            StateCommitment::V3_512(expected_v3)
        );
    }

    #[test]
    fn snapshot_digest_and_multi_width_match_exactly_and_skip_uncovered_items() {
        let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x77; 32]);
        let bundle = kp.hybrid_key_bundle().expect("hybrid bundle").clone();
        let addr = bundle_address(&bundle);
        assert_eq!(addr, kp.address());

        let header = SyncItem::Header {
            active_epoch: EpochId(5),
            settled_epoch: EpochId(4),
            active_epoch_seed: Hash32([0xaa; 32]),
            circulating_supply: Amount::from_bits(1_000_000),
            total_burned: Amount::from_bits(500),
            endurance_balance: Amount::from_bits(250),
            unsettled_fee_bits: 123,
            seal_time_unix: 1_800_000_000,
        };
        let account = SyncItem::Account {
            address: addr,
            public_key: kp.public_key(),
            state: AccountState::new(Amount::from_bits(999), Amount::from_bits(500)),
        };
        let uncovered_key = SyncItem::KeyBundle {
            address: addr,
            bundle: bundle.clone(),
        };
        let uncovered_val = SyncItem::ValidatorKeyBundle(bundle);
        let uncovered_stealth_v3 = SyncItem::StealthOutputV3 {
            one_time_address: addr,
            kem_ciphertext: vec![0x55; 64],
            ephemeral_x25519: [0x66; 32],
            view_tag: 0x77,
            memo_encrypted: vec![0x88; 16],
            janus_tag: [0x99; 16],
            out_ciphertext: vec![0xaa; 32],
            epoch: EpochId(5),
        };
        let uncovered_unknown = SyncItem::Unrecognized {
            critical: false,
            body: vec![1, 2, 3],
        };
        let tx = SyncItem::FinalizedTx(Hash32([0xbb; 32]));

        assert!(SnapshotDigest::covers(&header));
        assert!(SnapshotDigest::covers(&account));
        assert!(SnapshotDigest::covers(&tx));
        assert!(!SnapshotDigest::covers(&uncovered_val));
        assert!(!SnapshotDigest::covers(&uncovered_stealth_v3));
        assert!(!SnapshotDigest::covers(&uncovered_key));
        assert!(!SnapshotDigest::covers(&uncovered_unknown));
        // Parity lock: `SnapshotDigest::covers` and `sync_item_covered_by_digest` must agree 1:1.
        for sample in [
            &header,
            &account,
            &tx,
            &uncovered_val,
            &uncovered_stealth_v3,
            &uncovered_key,
            &uncovered_unknown,
        ] {
            assert_eq!(
                SnapshotDigest::covers(sample),
                xcr_wire_protocol::sync_machine::sync_item_covered_by_digest(sample)
            );
        }

        let items_with_uncovered = vec![
            header.clone(),
            uncovered_key,
            account.clone(),
            uncovered_val,
            uncovered_stealth_v3,
            uncovered_unknown,
            tx.clone(),
        ];
        let items_covered_only = vec![header, account, tx];

        let mut multi = MultiWidthSnapshotDigest::new();
        for item in &items_with_uncovered {
            multi.add(item);
        }
        let (m256, m384, m512) = multi.finish();

        assert_eq!(
            digest_sync_items(DigestWidth::Bits256, &items_covered_only),
            SnapshotItemsDigest::Bits256(m256)
        );
        assert_eq!(
            digest_sync_items(DigestWidth::Bits384, &items_covered_only),
            SnapshotItemsDigest::Bits384(m384)
        );
        assert_eq!(
            digest_sync_items(DigestWidth::Bits512, &items_covered_only),
            SnapshotItemsDigest::Bits512(m512)
        );

        // Verify exact domain framing matches manual Sha256 stream.
        let mut raw = Sha256::new();
        let d = "XCR.NODE.SNAPSHOT_ITEMS.V1";
        raw.update(&(d.len() as u32).to_le_bytes());
        raw.update(d.as_bytes());
        for item in &items_covered_only {
            let mut enc = Vec::new();
            item.encode_into(&mut enc);
            raw.update(&(enc.len() as u64).to_le_bytes());
            raw.update(&enc);
        }
        assert_eq!(m256, Hash32(raw.finalize()));
    }

    #[test]
    fn digest_seal_snapshot_matches_streamed_item_order() {
        let mut ledger = LedgerState::new();
        let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x09; 32]);
        let addr = kp.address();
        let state = AccountState::new(Amount::from_bits(5_000), Amount::from_bits(1_000));
        ledger.apply_in_memory(
            WalRecord::UpsertAccount {
                address: addr,
                public_key: kp.public_key(),
                state: state.clone(),
            },
            true,
        );
        let nullifier = Hash32([0xcc; 32]);
        let fast_tx = Hash32([0xdd; 32]);
        ledger.apply_in_memory(
            WalRecord::RecordSpentNullifiers {
                nullifiers: vec![nullifier],
            },
            true,
        );
        // `DA-P3-3`: `spent_nullifiers` entries are not duplicated into `finalized_txs`, so
        // record a distinct fast-path tx ID in `finalized_txs` alongside `nullifier`.
        ledger.record_finalized_tx(fast_tx);
        assert_eq!(snapshot_contract_anchor(&ledger), Some(nullifier));

        let body = SyncItem::SealBody {
            epoch: EpochId(0),
            ops: Vec::new(),
            reserves: SealReserves::default(),
            settled_fees: Amount::ZERO,
            shares: Vec::new(),
        };
        let endurance = SecurityEndurancePool::default();
        let seed = Hash32([0x55; 32]);
        let contract_rec = WalRecord::SetWorkRate {
            work_per_credit_micros_ema: 100,
            last_verified_work: 50,
            last_distributed_bits: 25,
        };

        let via_helper = digest_seal_snapshot(
            EpochId(1),
            seed,
            &endurance,
            7,
            1_700_000_123,
            &ledger,
            &body,
            core::slice::from_ref(&contract_rec),
        );

        let manual_items = vec![
            SyncItem::Header {
                active_epoch: EpochId(1),
                settled_epoch: ledger.latest_epoch,
                active_epoch_seed: seed,
                circulating_supply: ledger.circulating_supply,
                total_burned: ledger.total_burned,
                endurance_balance: endurance.balance,
                unsettled_fee_bits: 7,
                seal_time_unix: 1_700_000_123,
            },
            body,
            SyncItem::Account {
                address: addr,
                public_key: kp.public_key(),
                state,
            },
            SyncItem::SpentNullifier(nullifier),
            SyncItem::ContractRecord(contract_rec.to_tagged_bytes()),
            SyncItem::FinalizedTx(fast_tx),
        ];
        let mut expected = SnapshotDigest::new();
        for item in &manual_items {
            expected.add(item);
        }
        assert_eq!(via_helper, expected.finish());
    }

    #[test]
    fn seal_link_sync_item_round_trips_all_proof_variants() {
        use xcr_consensus::{HandoverCertificate, SealCertificate};
        use xcr_wire_protocol::p2p::{SEAL_HEADER_VERSION_V2, SealHeader};

        let header = SealHeader {
            version: SEAL_HEADER_VERSION_V2,
            shard_id: 0,
            epoch: EpochId(1),
            epoch_seed: Hash32([0x01; 32]),
            prev_seal_id: Hash32([0x02; 32]),
            time_unix: 1_700_000_000,
            chain_domain_hash: Hash32::ZERO,
            state_root: Hash32::ZERO,
            cumulative_ponc_work: 100,
            payout_root: Hash32::ZERO,
            relay_context_digest: Hash32::ZERO,
            body_digest: Hash32([0x03; 32]),
            next_epoch_seed: Hash32([0x04; 32]),
            next_committee_root: Hash32([0x05; 32]),
            endurance_after: Amount::ZERO,
            extensions: Vec::new(),
        };

        let links = [
            SealLink {
                header: header.clone(),
                proof: SealProof::Genesis(Vec::new()),
                next_committee: Vec::new(),
            },
            SealLink {
                header: header.clone(),
                proof: SealProof::Certified(SealCertificate {
                    epoch: EpochId(1),
                    round: 0,
                    seal_id: Hash32([0x10; 32]),
                    precommits: Vec::new(),
                }),
                next_committee: Vec::new(),
            },
            SealLink {
                header,
                proof: SealProof::Handover(HandoverCertificate {
                    from_epoch: EpochId(0),
                    to_epoch: EpochId(8),
                    from_seal_id: Hash32([0x11; 32]),
                    to_seal_id: Hash32([0x22; 32]),
                    signatures: Vec::new(),
                }),
                next_committee: Vec::new(),
            },
        ];

        for link in &links {
            let item = link_item(link);
            assert!(!SnapshotDigest::covers(&item));
            assert_eq!(item_link(item).as_ref(), Some(link));
        }
        assert_eq!(item_link(SyncItem::FinalizedTx(Hash32::ZERO)), None);
    }

    #[test]
    fn state_diff_root_and_inclusion_proofs_cover_empty_single_and_multi_key_sets() {
        // Empty set commits to [0; 32] and never accepts any inclusion proof.
        let empty_root = compute_state_diff_root(&[]);
        assert_eq!(empty_root, Hash32::ZERO);
        assert!(prove_state_diff_inclusion(&[], &Hash32([0x01; 32])).is_none());
        let bogus_proof = StateDiffInclusionProof {
            leaf_count: 1,
            index: 0,
            siblings: Vec::new(),
        };
        assert!(!verify_state_diff_inclusion(
            &empty_root,
            &Hash32([0x01; 32]),
            &bogus_proof
        ));

        // Single-key diff root and inclusion proof.
        let k0 = Hash32([0x10; 32]);
        let single_root = compute_state_diff_root(&[k0]);
        assert_ne!(single_root, Hash32::ZERO);
        let single_proof = prove_state_diff_inclusion(&[k0], &k0).expect("single proof");
        assert_eq!(single_proof.leaf_count, 1);
        assert_eq!(single_proof.index, 0);
        assert!(single_proof.siblings.is_empty());
        assert!(verify_state_diff_inclusion(
            &single_root,
            &k0,
            &single_proof
        ));
        assert!(!verify_state_diff_inclusion(
            &single_root,
            &Hash32([0x11; 32]),
            &single_proof
        ));

        // Multi-key diff roots (odd and even sizes): order-independent and deduplicated.
        for count in [2usize, 3, 5, 8, 13] {
            let keys: Vec<Hash32> = (0..count).map(|i| Hash32([0xa0 + i as u8; 32])).collect();
            let root = compute_state_diff_root(&keys);
            let mut scrambled = keys.clone();
            scrambled.reverse();
            scrambled.push(keys[0]);
            scrambled.push(keys[count - 1]);
            assert_eq!(
                compute_state_diff_root(&scrambled),
                root,
                "canonical root must be order- and duplicate-independent for count={count}"
            );

            for key in &keys {
                let proof = prove_state_diff_inclusion(&scrambled, key).expect("proof exists");
                assert!(
                    verify_state_diff_inclusion(&root, key, &proof),
                    "valid proof failed for count={count}"
                );
                // Mutating index out of range, depth, key, or any sibling invalidates verification.
                let mut bad_index = proof.clone();
                bad_index.index = bad_index.leaf_count;
                assert!(!verify_state_diff_inclusion(&root, key, &bad_index));
                let mut bad_depth = proof.clone();
                bad_depth.siblings.push(Hash32([0x42; 32]));
                assert!(!verify_state_diff_inclusion(&root, key, &bad_depth));
                if !proof.siblings.is_empty() {
                    let mut bad_sib = proof.clone();
                    bad_sib.siblings[0].0[0] ^= 0x01;
                    assert!(!verify_state_diff_inclusion(&root, key, &bad_sib));
                }
            }
            assert!(prove_state_diff_inclusion(&keys, &Hash32([0xff; 32])).is_none());
        }

        // [06 MEDIUM-07]: Cross-crate bit-exact parity with `LedgerState::compute_epoch_state_diff_root`
        // and `LedgerState::prove_state_diff_key`.
        let mut ledger_diff = LedgerState::new();
        for i in 1u8..=5 {
            let kp = Keypair::from_seed(SignatureScheme::Ed25519, [i; 32]);
            ledger_diff.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(
                        Amount::from_bits(u128::from(i) * 100),
                        Amount::from_bits(1_000),
                    ),
                },
                true,
            );
        }
        let mutated: Vec<Hash32> = ledger_diff.epoch_mutated_keys.iter().copied().collect();
        assert!(!mutated.is_empty());
        let state_root_diff = ledger_diff.compute_epoch_state_diff_root();
        let kernel_root_diff = compute_state_diff_root(&mutated);
        assert_eq!(
            kernel_root_diff, state_root_diff,
            "xcr-epoch-kernel and xcr-state MUST compute bit-identical state_diff_root"
        );
        for key in &mutated {
            let state_proof = ledger_diff.prove_state_diff_key(key).expect("state proof");
            let kernel_proof = prove_state_diff_inclusion(&mutated, key).expect("kernel proof");
            assert!(verify_state_diff_inclusion(
                &state_root_diff,
                key,
                &kernel_proof
            ));
            assert_eq!(
                kernel_proof.siblings.len(),
                state_proof.len(),
                "proof depth must match xcr-state"
            );
        }

        // [06 MEDIUM-06]: `try_attested_snapshot_commitment` fails closed (`None`) on width mismatch.
        assert_eq!(
            try_attested_snapshot_commitment(
                &StateCommitment::V2_384([0x11; 48]),
                &SnapshotItemsDigest::Bits256(Hash32([0x22; 32])),
            ),
            None
        );

        // [C-25]: Per-page snapshot manifest and streaming Merkle page verification reject any
        // tampered page, swapped page index, or injected rogue ValidatorKeyBundle immediately.
        let p0 = vec![SyncItem::FinalizedTx(Hash32([0x01; 32]))];
        let p1 = vec![
            SyncItem::FinalizedTx(Hash32([0x02; 32])),
            SyncItem::SpentNullifier(Hash32([0x03; 32])),
        ];
        let p2 = vec![SyncItem::FinalizedTx(Hash32([0x04; 32]))];
        let pages: [&[SyncItem]; 3] = [&p0, &p1, &p2];
        let manifest = SnapshotPageManifest::from_pages(&pages);
        let mroot = manifest.root();
        assert_ne!(mroot, Hash32::ZERO);
        for (idx, page) in pages.iter().enumerate() {
            assert!(manifest.verify_page(idx as u64, page));
            let proof = manifest.prove_page(idx as u64).expect("page proof");
            assert!(verify_snapshot_page_proof(&mroot, idx as u64, page, &proof));
            // Wrong page index MUST fail immediately.
            assert!(!verify_snapshot_page_proof(
                &mroot,
                (idx as u64 + 1) % 3,
                page,
                &proof
            ));
        }
        // Mutating a single item on page 1 fails immediate arrival check!
        let tampered_p1 = vec![
            SyncItem::FinalizedTx(Hash32([0x02; 32])),
            SyncItem::SpentNullifier(Hash32([0xff; 32])),
        ];
        let p1_proof = manifest.prove_page(1).unwrap();
        assert!(!manifest.verify_page(1, &tampered_p1));
        assert!(!verify_snapshot_page_proof(
            &mroot,
            1,
            &tampered_p1,
            &p1_proof
        ));

        // Snapshot commitment with diff root binds both base snapshot digest and state_diff_root.
        let ledger = LedgerState::new();
        let body = SyncItem::SealBody {
            epoch: EpochId(0),
            ops: Vec::new(),
            reserves: SealReserves::default(),
            settled_fees: Amount::ZERO,
            shares: Vec::new(),
        };
        let endurance = SecurityEndurancePool::default();
        let seed = Hash32([0x55; 32]);
        let diff_a = compute_state_diff_root(&[Hash32([0x01; 32]), Hash32([0x02; 32])]);
        let diff_b = compute_state_diff_root(&[Hash32([0x01; 32]), Hash32([0x03; 32])]);
        let snap_base = digest_seal_snapshot(
            EpochId(1),
            seed,
            &endurance,
            0,
            1_700_000_000,
            &ledger,
            &body,
            &[],
        );
        let snap_a = digest_seal_snapshot_with_diff_root(
            EpochId(1),
            seed,
            &endurance,
            0,
            1_700_000_000,
            &ledger,
            &body,
            &[],
            diff_a,
        );
        let snap_b = digest_seal_snapshot_with_diff_root(
            EpochId(1),
            seed,
            &endurance,
            0,
            1_700_000_000,
            &ledger,
            &body,
            &[],
            diff_b,
        );
        assert_ne!(snap_a, snap_base);
        assert_ne!(snap_a, snap_b);
        assert_eq!(
            snap_a,
            sha3_256_domain(
                SNAPSHOT_WITH_DIFF_V1_DOMAIN,
                &[snap_base.as_bytes(), diff_a.as_bytes()],
            )
        );
    }

    fn encode_set_key_record(
        address: Address,
        generation: u32,
        active_pubkey: PublicKey,
        escape_root: Option<Hash32>,
        escape_signed_only: bool,
    ) -> WalRecord {
        let mut bytes = Vec::new();
        bytes.push(xcr_state::TAG_SET_KEY_RECORD);
        bytes.push(0); // tx_id: None
        bytes.extend_from_slice(address.as_bytes());
        bytes.extend_from_slice(&generation.to_le_bytes());
        bytes.push(active_pubkey.scheme as u8);
        bytes.extend_from_slice(active_pubkey.merkle_root.as_bytes());
        match escape_root {
            None => bytes.push(0),
            Some(root) => {
                bytes.push(1);
                bytes.extend_from_slice(root.as_bytes());
            }
        }
        bytes.push(u8::from(escape_signed_only));
        bytes.extend_from_slice(&0u128.to_le_bytes()); // fee_burned
        bytes.push(0); // account_updates: Many var-count = 0
        WalRecord::from_tagged_bytes(&bytes).expect("valid SetKeyRecord bytes")
    }

    #[test]
    fn validate_synced_account_keys_enforces_auth_commitment_and_hybrid_rules() {
        use xcr_consensus::{NetworkProfile, RuleSchedule};
        use xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT;

        let mainnet_rules =
            *RuleSchedule::for_network(NetworkProfile::Mainnet).rules_at(EpochId(0));
        let devnet_rules =
            *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(EpochId(0));
        assert!(mainnet_rules.hybrid_accounts_only);
        assert!(!devnet_rules.hybrid_accounts_only);

        let hybrid_orig =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let hybrid_new = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
        let ed_kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x33; 32]);

        // 1. Valid unrotated hybrid account passes both Mainnet and Devnet rules.
        let mut state = LedgerState::new();
        state.accounts.insert(
            hybrid_orig.address(),
            StoredAccount {
                public_key: hybrid_orig.public_key(),
                state: AccountState::new(Amount::from_bits(1_000), DEFAULT_ACCOUNT_DAILY_LIMIT),
            },
        );
        assert_eq!(validate_synced_account_keys(&state, &mainnet_rules), Ok(()));
        assert_eq!(
            validate_synced_accounts_with_records(&state.accounts, &[], &mainnet_rules),
            Ok(())
        );

        // 2. Wrong public key for unrotated address is rejected.
        let mut wrong_pk = state.clone();
        wrong_pk
            .accounts
            .get_mut(&hybrid_orig.address())
            .unwrap()
            .public_key = hybrid_new.public_key();
        assert!(validate_synced_account_keys(&wrong_pk, &mainnet_rules).is_err());

        // 3. Non-zero aux_commitment without a key record is rejected.
        let mut bad_aux = state.clone();
        bad_aux
            .accounts
            .get_mut(&hybrid_orig.address())
            .unwrap()
            .state
            .aux_commitment = Hash32([0xee; 32]);
        assert!(validate_synced_account_keys(&bad_aux, &mainnet_rules).is_err());

        // 4. Classical Ed25519 account rejected under hybrid_accounts_only, accepted on Devnet.
        let mut ed_state = LedgerState::new();
        ed_state.accounts.insert(
            ed_kp.address(),
            StoredAccount {
                public_key: ed_kp.public_key(),
                state: AccountState::new(Amount::from_bits(500), DEFAULT_ACCOUNT_DAILY_LIMIT),
            },
        );
        assert!(validate_synced_account_keys(&ed_state, &mainnet_rules).is_err());
        assert_eq!(
            validate_synced_account_keys(&ed_state, &devnet_rules),
            Ok(())
        );

        // 5. Rotated account with genuine SetKeyRecord:
        //    - Active rotated key + matching key_commitment passes;
        //    - Original pre-rotation key fails;
        //    - Zero/stale aux_commitment fails.
        let set_key_rec = encode_set_key_record(
            hybrid_orig.address(),
            1,
            hybrid_new.public_key(),
            Some(Hash32([0x99; 32])),
            true,
        );
        let mut rotated = LedgerState::new();
        rotated.apply_in_memory(set_key_rec.clone(), false);
        let expected_commitment = rotated.key_commitment(&hybrid_orig.address());
        assert_ne!(expected_commitment, Hash32::ZERO);

        let mut acc_state =
            AccountState::new(Amount::from_bits(2_000), DEFAULT_ACCOUNT_DAILY_LIMIT);
        acc_state.aux_commitment = expected_commitment;
        rotated.accounts.insert(
            hybrid_orig.address(),
            StoredAccount {
                public_key: hybrid_new.public_key(),
                state: acc_state.clone(),
            },
        );
        assert_eq!(
            validate_synced_account_keys(&rotated, &mainnet_rules),
            Ok(())
        );
        assert_eq!(
            validate_synced_accounts_with_records(
                &rotated.accounts,
                core::slice::from_ref(&set_key_rec),
                &mainnet_rules,
            ),
            Ok(())
        );

        // Pre-rotation key rejected once rotated.
        let mut rotated_old_key = rotated.clone();
        rotated_old_key
            .accounts
            .get_mut(&hybrid_orig.address())
            .unwrap()
            .public_key = hybrid_orig.public_key();
        assert!(validate_synced_account_keys(&rotated_old_key, &mainnet_rules).is_err());

        // Stale zero aux_commitment rejected once rotated.
        let mut rotated_zero_aux = rotated;
        rotated_zero_aux
            .accounts
            .get_mut(&hybrid_orig.address())
            .unwrap()
            .state
            .aux_commitment = Hash32::ZERO;
        assert!(validate_synced_account_keys(&rotated_zero_aux, &mainnet_rules).is_err());
    }

    #[test]
    fn s4_05_snapshot_page_manifest_proves_4096_pages_in_o_log_p_bit_exact() {
        // Reference uncached O(P) root & proof builder to confirm bit-exact identity across
        // even, power-of-two, and odd page counts (including promoted trailing leaves).
        fn reference_root_and_proof(
            page_hashes: &[Hash32],
            page_index: u64,
        ) -> (Hash32, SnapshotPageProof) {
            let page_count = page_hashes.len() as u64;
            let mut level: Vec<Hash32> = page_hashes
                .iter()
                .enumerate()
                .map(|(i, h)| snapshot_page_leaf(i as u64, h))
                .collect();
            let mut idx = page_index as usize;
            let mut siblings = Vec::new();
            while level.len() > 1 {
                let promoted = idx == level.len() - 1 && !level.len().is_multiple_of(2);
                if !promoted {
                    siblings.push(level[idx ^ 1]);
                }
                let mut next = Vec::with_capacity(level.len().div_ceil(2));
                let mut i = 0usize;
                while i + 1 < level.len() {
                    next.push(snapshot_page_node(&level[i], &level[i + 1]));
                    i += 2;
                }
                if i < level.len() {
                    next.push(level[i]);
                }
                level = next;
                idx /= 2;
            }
            let root = snapshot_page_manifest_root(page_count, &level[0]);
            (
                root,
                SnapshotPageProof {
                    page_count,
                    page_index,
                    siblings,
                },
            )
        }

        // Empty manifest returns Hash32::ZERO and refuses any page proof.
        let empty = SnapshotPageManifest::from_page_hashes(Vec::new());
        assert_eq!(empty.root(), Hash32::ZERO);
        assert_eq!(empty.pages_root(), Hash32::ZERO);
        assert_eq!(empty.prove_page(0), None);

        // Edge & odd page counts: exact bit-for-bit parity with reference algorithm.
        for count in [1usize, 2, 3, 5, 7, 17, 63, 64, 65] {
            let pages: Vec<Vec<SyncItem>> = (0..count)
                .map(|i| {
                    let mut b = [0u8; 32];
                    b[..8].copy_from_slice(&(i as u64).to_le_bytes());
                    b[8] = count as u8;
                    vec![SyncItem::FinalizedTx(Hash32(b))]
                })
                .collect();
            let refs: Vec<&[SyncItem]> = pages.iter().map(|p| p.as_slice()).collect();
            let manifest = SnapshotPageManifest::from_pages(&refs);
            assert_eq!(manifest.page_count(), count);
            assert_eq!(manifest.root(), manifest.pages_root());
            for (idx, page) in pages.iter().enumerate() {
                let (ref_root, ref_proof) =
                    reference_root_and_proof(manifest.page_hashes(), idx as u64);
                assert_eq!(manifest.root(), ref_root);
                let proof = manifest.prove_page(idx as u64).expect("proof");
                assert_eq!(proof, ref_proof);
                assert!(verify_snapshot_page_proof(
                    &ref_root, idx as u64, page, &proof
                ));
            }
            assert_eq!(manifest.prove_page(count as u64), None);
        }

        // 4,096 pages (and odd 4,095 / 4,097): building once in O(P) and extracting ALL 4,096
        // proofs in O(log P) must complete effortlessly in milliseconds and match bit-for-bit.
        for total_pages in [4_095usize, 4_096, 4_097] {
            let page_items: Vec<Vec<SyncItem>> = (0..total_pages)
                .map(|i| {
                    let mut b = [0u8; 32];
                    b[..8].copy_from_slice(&(i as u64).to_le_bytes());
                    b[16..24].copy_from_slice(&(total_pages as u64).to_le_bytes());
                    vec![SyncItem::FinalizedTx(Hash32(b))]
                })
                .collect();
            let page_hashes: Vec<Hash32> = page_items
                .iter()
                .enumerate()
                .map(|(i, items)| compute_snapshot_page_hash(i as u64, items))
                .collect();
            let manifest = SnapshotPageManifest::from_page_hashes(page_hashes.clone());
            let root = manifest.pages_root();
            assert_ne!(root, Hash32::ZERO);

            // Prove EVERY single page (4,096 proofs in O(P log P) array reads, zero re-hashing).
            for (idx, items) in page_items.iter().enumerate() {
                let proof = manifest.prove_page(idx as u64).expect("cached page proof");
                assert!(proof.siblings.len() <= 13);
                // Spot-check verification + bit-exact reference parity on boundaries & stride.
                if idx == 0 || idx == total_pages - 1 || idx % 511 == 0 {
                    assert!(verify_snapshot_page_proof(&root, idx as u64, items, &proof));
                    let (ref_root, ref_proof) = reference_root_and_proof(&page_hashes, idx as u64);
                    assert_eq!(root, ref_root);
                    assert_eq!(proof, ref_proof);
                }
            }
        }
    }

    /// `DA-C3 F-01C`: A ledger whose accounts are split between hot RAM `ledger.accounts` and
    /// cold-evicted `cold_accounts` (including an address with a stale cold copy superseded by a
    /// newer hot RAM copy) MUST produce the bit-identical `SnapshotItemsDigest` as a full-RAM
    /// ledger holding all live accounts in `ledger.accounts` across all three digest widths.
    #[test]
    fn da_c3_f01c_merged_hot_and_cold_snapshot_digest_matches_full_ram_bit_for_bit() {
        use xcr_primitives::{AccountState, Amount, DEFAULT_ACCOUNT_DAILY_LIMIT};

        let mk_stored = |tag: u8, balance: u128, nonce: u64| {
            let mut state =
                AccountState::new(Amount::from_bits(balance), DEFAULT_ACCOUNT_DAILY_LIMIT);
            state.nonce = nonce;
            let pk = PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32([tag; 32]),
            };
            StoredAccount {
                public_key: pk,
                state,
            }
        };

        let addr_01 = Address::from_bytes([0x01; 32]); // cold only (before all hot)
        let addr_02 = Address::from_bytes([0x02; 32]); // hot only
        let addr_03 = Address::from_bytes([0x03; 32]); // cold only (between hot entries)
        let addr_04 = Address::from_bytes([0x04; 32]); // BOTH hot (newer) and cold (stale)
        let addr_05 = Address::from_bytes([0x05; 32]); // hot only
        let addr_06 = Address::from_bytes([0x06; 32]); // cold only (after all hot)

        let sp_01 = mk_stored(1, 100, 1);
        let sp_02 = mk_stored(2, 200, 2);
        let sp_03 = mk_stored(3, 300, 3);
        let sp_04_stale = mk_stored(4, 400, 4);
        let sp_04_hot = mk_stored(4, 444, 5);
        let sp_05 = mk_stored(5, 500, 6);
        let sp_06 = mk_stored(6, 600, 7);

        let mut full_ram = LedgerState::new();
        full_ram.latest_epoch = EpochId(42);
        full_ram.circulating_supply = Amount::from_bits(2_144);
        full_ram.total_burned = Amount::from_bits(55);
        full_ram
            .stealth_utxos
            .insert(Address::from_bytes([0x99; 32]), Amount::from_bits(77));
        full_ram.spent_nullifiers.insert(Hash32([0xab; 32]));
        full_ram.finalized_txs.insert(Hash32([0xcd; 32]));
        for (addr, sp) in [
            (addr_01, sp_01.clone()),
            (addr_02, sp_02.clone()),
            (addr_03, sp_03.clone()),
            (addr_04, sp_04_hot.clone()),
            (addr_05, sp_05.clone()),
            (addr_06, sp_06.clone()),
        ] {
            full_ram.accounts.insert(addr, sp);
        }

        let mut split_hot = full_ram.clone();
        split_hot.accounts.clear();
        split_hot.accounts.insert(addr_02, sp_02);
        split_hot.accounts.insert(addr_04, sp_04_hot);
        split_hot.accounts.insert(addr_05, sp_05);

        let mut cold_map: BTreeMap<Address, StoredAccount> = BTreeMap::new();
        cold_map.insert(addr_01, sp_01);
        cold_map.insert(addr_03, sp_03);
        cold_map.insert(addr_04, sp_04_stale); // stale copy superseded by hot RAM
        cold_map.insert(addr_06, sp_06);

        let body = SyncItem::FinalizedTx(Hash32([0xef; 32]));
        let endurance = SecurityEndurancePool {
            balance: Amount::from_bits(9_999),
        };
        let seed = Hash32([0x12; 32]);

        for width in [
            DigestWidth::Bits256,
            DigestWidth::Bits384,
            DigestWidth::Bits512,
        ] {
            let full_digest = digest_seal_snapshot_for_width(
                width,
                EpochId(43),
                seed,
                &endurance,
                321,
                1_800_000_000,
                &full_ram,
                &body,
                &[],
            );
            let hot_only_digest = digest_seal_snapshot_for_width(
                width,
                EpochId(43),
                seed,
                &endurance,
                321,
                1_800_000_000,
                &split_hot,
                &body,
                &[],
            );
            assert_ne!(
                hot_only_digest, full_digest,
                "omitting cold accounts must diverge from full-RAM digest"
            );

            let merged_digest = digest_seal_snapshot_for_width_with_cold_accounts(
                width,
                EpochId(43),
                seed,
                &endurance,
                321,
                1_800_000_000,
                &split_hot,
                cold_map.clone(),
                &body,
                &[],
            );
            assert_eq!(
                merged_digest, full_digest,
                "DA-C3 F-01C: merged hot+cold digest must match full-RAM digest bit-for-bit at {width:?}"
            );

            let streamed_digest =
                try_digest_seal_snapshot_for_width_with_accounts::<&'static str, _>(
                    width,
                    EpochId(43),
                    seed,
                    &endurance,
                    321,
                    1_800_000_000,
                    &split_hot,
                    &body,
                    &[],
                    |visit| {
                        for (&addr, sp) in &full_ram.accounts {
                            visit(addr, sp)?;
                        }
                        Ok(())
                    },
                )
                .expect("streaming account digest succeeds");
            assert_eq!(streamed_digest, full_digest);
        }

        // Verify fallible stream error propagation.
        let err = try_digest_seal_snapshot_for_width_with_accounts::<&'static str, _>(
            DigestWidth::Bits256,
            EpochId(43),
            seed,
            &endurance,
            321,
            1_800_000_000,
            &split_hot,
            &body,
            &[],
            |_| Err("disk read failure"),
        );
        assert_eq!(err, Err("disk read failure"));
    }

    #[test]
    fn da_p5_tg1_worst_case_snapshot_records_encode_as_sync_items_and_digest_cleanly() {
        let mut ledger = LedgerState::new();
        // 1. 3,000 finalized fast-payment tx orders (previously > 98,304 B at 2,458 entries)
        for i in 0..3_000u64 {
            let mut tx = [0u8; 32];
            tx[..8].copy_from_slice(&i.to_le_bytes());
            tx[8] = 0x51;
            let tx_id = Hash32::from_bytes(tx);
            ledger.finalized_txs.insert(tx_id);
            ledger
                .finalized_tx_order
                .insert((EpochId(1 + (i / 100)), tx_id));
        }
        // 2. 3,000 daily release-handover compute authors (previously > 98,304 B at 2,433)
        for i in 0..3_000u64 {
            let mut raw = [0u8; 32];
            raw[..8].copy_from_slice(&i.to_le_bytes());
            raw[9] = 0x62;
            ledger
                .release_handover
                .day_compute
                .insert(Address::from_bytes(raw), 100 + i);
        }
        // 3. 16 max-size 4,092-B OMR V3 notes + 2,048 rolling pool roots (previously 99,330 B)
        for i in 0..16u64 {
            let mut note = alloc::vec![0x7au8; 4_092];
            note[..8].copy_from_slice(&i.to_le_bytes());
            ledger.pq_pool_notes.push(note);
        }
        for i in 0..2_048u64 {
            let mut root = [0u8; 32];
            root[..8].copy_from_slice(&i.to_le_bytes());
            root[10] = 0x73;
            ledger
                .pq_pool_recent_roots
                .push_back(Hash32::from_bytes(root));
        }
        // 4. 2,000 frozen competing fast-pool spends (previously 591,881 B unchunked)
        for i in 0..2_000u64 {
            let mut nf = [0u8; 32];
            let mut sid = [0u8; 32];
            nf[..8].copy_from_slice(&i.to_le_bytes());
            nf[11] = 0x84;
            sid[..8].copy_from_slice(&i.to_le_bytes());
            sid[12] = 0x95;
            ledger.pq_pool_fast.frozen.push((
                Hash32::from_bytes(nf),
                EpochId(5),
                Hash32::from_bytes(sid),
            ));
        }

        // Every emitted `contract_snapshot_records()` entry must fit strictly under
        // `MAX_SYNC_CONTRACT_RECORD_BYTES` and round-trip through `SyncItem::ContractRecord`!
        let mut count = 0usize;
        for rec in ledger.contract_snapshot_records(None) {
            let bytes = rec.to_tagged_bytes();
            assert!(
                bytes.len() <= xcr_wire_protocol::p2p::MAX_SYNC_CONTRACT_RECORD_BYTES,
                "DA-P5-TG1: snapshot record length {} exceeds MAX_SYNC_CONTRACT_RECORD_BYTES",
                bytes.len()
            );
            let item = SyncItem::ContractRecord(bytes);
            let encoded = item
                .try_encode()
                .expect("DA-P5-TG1: SyncItem::ContractRecord::try_encode must succeed");
            let mut pos = 0usize;
            let decoded = SyncItem::decode_from(&encoded, &mut pos)
                .expect("DA-P5-TG1: SyncItem::ContractRecord::decode_from must roundtrip");
            assert_eq!(pos, encoded.len());
            assert_eq!(decoded, item);
            count += 1;
        }
        assert!(
            count >= 10,
            "expected chunked snapshot records, got {count}"
        );

        // Full `digest_seal_snapshot_for_width` must succeed without panicking across widths.
        let body = SyncItem::FinalizedTx(Hash32([0xef; 32]));
        let endurance = SecurityEndurancePool::new();
        let seed = Hash32([0x33; 32]);
        let d256 = digest_seal_snapshot_for_width(
            DigestWidth::Bits256,
            EpochId(43),
            seed,
            &endurance,
            10,
            1_800_000_000,
            &ledger,
            &body,
            &[],
        );
        let d384 = digest_seal_snapshot_for_width(
            DigestWidth::Bits384,
            EpochId(43),
            seed,
            &endurance,
            10,
            1_800_000_000,
            &ledger,
            &body,
            &[],
        );
        assert_ne!(d256, d384);
    }
}
