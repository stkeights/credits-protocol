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

//! **Sovereign Dormant Account Cold-Archival & `<1 KB` Stateless Revival** (`archival`).
//!
//! Keeps validator hot RAM flat on consumer laptops over decades without ever confiscating,
//! taxing, or freezing inactive user funds:
//! - Accounts untouched for `>= dormant_threshold_epochs` (default `1,051,200` = 2 years of
//!   1-minute epochs) are compacted out of hot `PersistentLedger.accounts` into an immutable
//!   32-byte `ArchiveRoot` (`DormantArchiveTree`).
//! - Whenever the owner returns—even 50 years later—presenting `(ArchivedAccountLeaf,
//!   ArchiveInclusionProof)` revives 100% of their `balance`, `nonce`, and `public_key` into hot
//!   state in 1 RTT while recording a one-time `revival_nullifier` so the snapshot cannot be
//!   replayed twice.
//!
//! # What stays in hot state
//!
//! Archiving is part of the ledger: [`LedgerState::archive_plan`] and
//! [`LedgerState::revival_record`] give the records that are logged ([`ArchiveRecord`]), replayed, kept by
//! compaction, sent in catch-up sync and covered by the state root.
//!
//! An archived address keeps a 20-byte [`ArchivedAccountStub`] in hot state until every one of
//! its archived accounts has been revived. The stub holds the address's **nonce floor**: the
//! highest nonce it had reached when archived. An account created for that address while the stub
//! exists (someone pays it before its owner returns) starts at the floor, never at `0`, so none
//! of the owner's earlier signed payments can be replayed against the new balance. Reviving
//! then **merges** the archived balance into whatever the address holds by now and keeps the
//! higher nonce.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use xcr_crypto::{
    HybridKeyBundle, MAX_AGILE_SIG_BYTES, PublicKey, SignatureScheme, chain_domain_hash,
    domain_hash, verify_agile_account_signature_bytes,
};
use xcr_primitives::{AccountState, Address, Amount, ChainDomain, EpochId, Hash32};

use crate::radix_merkle::RadixMerkleSet;
use crate::{LedgerState, StoredAccount, WalRecord};

pub mod wire;

/// WAL tag of [`WalRecord::Archive`].
pub const TAG_ARCHIVE: u8 = 47;
/// Most accounts one [`ArchiveRecord::Archive`] may compact. Keeps the record (64 KiB) within
/// what catch-up sync carries in one contract record (96 KiB).
pub const MAX_ARCHIVE_BATCH: usize = 2_048;
/// Maximum roots and stubs accepted per [`ArchiveRecord::Snapshot`] on decode (preserved at `800`
/// for wire/golden-vector compatibility; snapshot emission chunks at [`EMIT_SNAPSHOT_CHUNK`]).
const SNAPSHOT_CHUNK: usize = 800;
/// Snapshot emission chunk size for [`ArchiveRecord::Snapshot`] (`<= 48 KiB` per record).
const EMIT_SNAPSHOT_CHUNK: usize = 512;
/// Maximum items per list accepted in [`ArchiveRecord::StateSnapshot`] on decode (preserved at
/// `512` for wire/golden-vector compatibility; snapshot emission chunks at
/// [`EMIT_EXTENDED_SNAPSHOT_CHUNK`]).
pub(crate) const EXTENDED_SNAPSHOT_CHUNK: usize = 512;
/// Snapshot emission chunk size for [`ArchiveRecord::StateSnapshot`] (`<= 58.4 KiB` per record,
/// `DA-P5-1`).
const EMIT_EXTENDED_SNAPSHOT_CHUNK: usize = 256;

/// Canonical daily archival / hygiene cadence in 1-minute epochs (`1,440` epochs = 24 hours).
/// Matches `xcr_epoch_kernel::consensus_driver::DAILY_ARCHIVAL_INTERVAL_EPOCHS`.
pub const DAILY_ARCHIVAL_INTERVAL: u64 = 1_440;

/// Default inactivity horizon before cold-archiving (`2 years` = `1,051,200` 1-minute epochs).
pub const DEFAULT_DORMANT_THRESHOLD_EPOCHS: u64 = 1_051_200;
/// Dust-tier account balance threshold (`0.001 XCR` = `1_000_000_000` bits). Accounts holding
/// strictly less than this amount (and `> 0`) are eligible for the shorter
/// [`DUST_ACCOUNT_ARCHIVAL_EPOCHS`] dormancy tier so 1B 1-bit dust accounts cannot pin hot RAM
/// for 25 years.
pub const DUST_ACCOUNT_THRESHOLD_BITS: u128 = 1_000_000_000;
/// Dormancy horizon for dust-tier accounts (`90 days` = `129_600` 1-minute epochs).
pub const DUST_ACCOUNT_ARCHIVAL_EPOCHS: u64 = 129_600;
/// Maximum number of recent non-nullifier fast-payment transaction IDs retained in hot RAM
/// (`SR-15`). Older fast-payment replay remains prevented by `AccountState::nonce` and
/// `ArchivedAccountStub::nonce_floor`.
pub const MAX_RECENT_FAST_TX_IDS: usize = 65_536;

/// Minimum daily archival sweep floor when any dormant accounts exist (`[S2-CRIT-1]`).
pub const MIN_DAILY_ARCHIVAL_SWEEP: usize = 512;
/// Proportional daily archival sweep rate in basis points (`500 bps = 5%` of current dormant
/// backlog per day, draining 1B dormant accounts in days rather than 5,351 years, `[S2-CRIT-1]`).
pub const PROPORTIONAL_ARCHIVAL_SWEEP_BPS: u64 = 500;
/// Safe upper ceiling on accounts evicted in a single epoch archival sweep cycle (`S2-3.4`):
/// `16,384` = `8` batches of `2,048` accounts = `23.6M`/day = `8.6B`/year in `< 300 ms/seal`,
/// preventing a single-seal `50,000,000`-account stall.
pub const MAX_EPOCH_ARCHIVAL_SWEEP: usize = 16_384;
/// Safe upper ceiling on accounts evicted in a single archival sweep cycle (`S2-3.4`, bounded to
/// [`MAX_EPOCH_ARCHIVAL_SWEEP`] = `16,384`).
pub const MAX_DAILY_ARCHIVAL_SWEEP: usize = MAX_EPOCH_ARCHIVAL_SWEEP;
/// Suite-agile signature byte ceiling for archival revival authorizations (`36,864 B`, admitting
/// `SLH-DSA-256s` `0x07` at `29,857 B`, `[E-04]`).
pub const MAX_ARCHIVAL_REVIVAL_SIG_BYTES: usize = MAX_AGILE_SIG_BYTES;

/// Computes the proportional daily archival sweep limit for `dormant_count` eligible accounts
/// (`[S2-CRIT-1]`): returns `0` if empty, otherwise drains `5%` of the dormant backlog (at least
/// `512` up to `dormant_count`, capped at [`MAX_DAILY_ARCHIVAL_SWEEP`]).
#[inline]
pub const fn proportional_archival_sweep_limit(dormant_count: usize) -> usize {
    if dormant_count == 0 {
        return 0;
    }
    let proportional = ((dormant_count as u128) * (PROPORTIONAL_ARCHIVAL_SWEEP_BPS as u128))
        .div_ceil(10_000) as usize;
    let floored = if proportional < MIN_DAILY_ARCHIVAL_SWEEP {
        MIN_DAILY_ARCHIVAL_SWEEP
    } else {
        proportional
    };
    let capped_to_dormant = if floored > dormant_count {
        dormant_count
    } else {
        floored
    };
    if capped_to_dormant > MAX_DAILY_ARCHIVAL_SWEEP {
        MAX_DAILY_ARCHIVAL_SWEEP
    } else {
        capped_to_dormant
    }
}

/// Canonical chain-bound signing digest for a suite-agile cold-archive revival authorization
/// (`[E-04]`).
#[inline]
pub fn archival_revival_signing_digest(
    chain: &ChainDomain,
    archive_root: &Hash32,
    leaf: &ArchivedAccountLeaf,
) -> Hash32 {
    chain_domain_hash(
        "XCR.ARCHIVE.REVIVE_AUTH.V1",
        chain,
        &[archive_root.as_bytes(), &leaf.to_bytes()],
    )
}

/// Verifies a suite-agile revival authorization signature (up to [`MAX_ARCHIVAL_REVIVAL_SIG_BYTES`]
/// = `36,864 B`, including `SLH-DSA-256s` `0x07`) against `active_pubkey` (`[E-04]`).
pub fn verify_revival_authorization(
    chain: &ChainDomain,
    archive_root: &Hash32,
    leaf: &ArchivedAccountLeaf,
    active_pubkey: &PublicKey,
    signature_bytes: &[u8],
) -> Result<(), RevivalError> {
    if signature_bytes.is_empty()
        || (active_pubkey.scheme != xcr_crypto::SignatureScheme::HybridMultisig
            && signature_bytes.len() > MAX_ARCHIVAL_REVIVAL_SIG_BYTES)
    {
        return Err(RevivalError::InvalidRevivalSignature);
    }
    let digest = archival_revival_signing_digest(chain, archive_root, leaf);
    let ok = if active_pubkey.scheme == xcr_crypto::SignatureScheme::Ed25519 {
        xcr_crypto::Signature::from_bytes(signature_bytes)
            .is_some_and(|sig| active_pubkey.verify(digest.as_bytes(), &sig))
    } else {
        verify_agile_account_signature_bytes(
            active_pubkey,
            digest.as_bytes(),
            signature_bytes,
            None,
            None,
        )
        .is_ok()
    };
    if !ok {
        return Err(RevivalError::InvalidRevivalSignature);
    }
    Ok(())
}

/// Cold-archival storage mode (`T-02`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ArchiveMode {
    /// Evicts dormant accounts with `0 B` hot stub per account, recording only the 32-byte batch
    /// root ([`ArchivedBatchRoot`]) and sweeping sub-fee dust to `dust_swept_bits`.
    #[default]
    RootOnly = 0,
    /// Legacy mode keeping a per-address [`ArchivedAccountStub`] carrying `nonce_floor`.
    WithStub = 1,
}

const _: () = assert!(core::mem::size_of::<ArchiveMode>() == 1);

/// Summary of one root-only cold-archive batch stored in [`LedgerState::archived_batch_roots`]
/// (`T-02`). Only one 32-byte root entry is kept per batch, regardless of how many accounts were
/// evicted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchivedBatchRoot {
    pub epoch: EpochId,
    pub root: Hash32,
    pub leaf_count: u64,
    pub total_archived_bits: u128,
}

impl ArchivedBatchRoot {
    /// Canonical state-root leaf for a root-only cold-archive batch.
    #[inline]
    pub fn leaf_hash(&self) -> Hash32 {
        domain_hash(
            "XCR.STATE.ARCHIVE_BATCH_ROOT.V1",
            &[
                &self.epoch.0.to_le_bytes(),
                self.root.as_bytes(),
                &self.leaf_count.to_le_bytes(),
                &self.total_archived_bits.to_le_bytes(),
            ],
        )
    }
}

/// Compact permanent state commitment replacing all hot spent nullifiers of a retired
/// shielded-pool era once its post-retirement grace period has elapsed (`Upgrade #15b`, `S3-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetiredEraRecord {
    pub era: u32,
    pub frozen_note_root: Hash32,
    pub retired_at_epoch: u64,
    pub unspent_archive_root: Hash32,
    pub evicted_nullifier_count: u64,
    /// Frozen depth-32 `SHAKE256-384` emergency backup note root for this retired era (`S3-04`).
    pub retired_backup_root_384: [u8; 48],
}

impl RetiredEraRecord {
    /// Canonical state-root leaf committing this compacted retired era.
    #[inline]
    pub fn leaf_hash(&self) -> Hash32 {
        domain_hash(
            "XCR.STATE.RETIRED_ERA_ARCHIVE.V1",
            &[
                &self.era.to_le_bytes(),
                self.frozen_note_root.as_bytes(),
                &self.retired_at_epoch.to_le_bytes(),
                self.unspent_archive_root.as_bytes(),
                &self.evicted_nullifier_count.to_le_bytes(),
                &self.retired_backup_root_384,
            ],
        )
    }
}

/// Full lossless snapshot of a cold-archived `Spending Account`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchivedAccountLeaf {
    pub address: Address,
    pub public_key: PublicKey,
    pub balance: Amount,
    pub nonce: u64,
    pub daily_limit: Amount,
    pub archived_at_epoch: EpochId,
    /// Monotonic sequence number ensuring same-epoch archive/revive/re-archive cycles produce
    /// distinct revival nullifiers.
    pub archive_seq: u64,
    /// The Account's spare commitment (`AccountState::aux_commitment`), so that it comes back
    /// with the Account. [`Hash32::ZERO`] while unset.
    pub aux_commitment: Hash32,
}

/// Encoded byte length of an archived Account leaf:
/// `32 (addr) + 1 (scheme) + 32 (pk root) + 16 (balance) + 8 (nonce) + 16 (daily_limit) +
///  8 (archived_at_epoch) + 8 (archive_seq) + 32 (aux_commitment) = 153`.
pub const ARCHIVED_ACCOUNT_LEAF_BYTES: usize = 153;

impl ArchivedAccountLeaf {
    /// Canonical domain-separated digest of this archived leaf (`u128` amounts + `archive_seq`).
    pub fn hash(&self) -> Hash32 {
        let epoch = self.archived_at_epoch.0.to_le_bytes();
        let seq = self.archive_seq.to_le_bytes();
        let balance = self.balance.bits().to_le_bytes();
        let nonce = self.nonce.to_le_bytes();
        let daily_limit = self.daily_limit.bits().to_le_bytes();
        let scheme = [self.public_key.scheme as u8];
        let mut parts: Vec<&[u8]> = vec![
            self.address.as_bytes(),
            &scheme,
            self.public_key.merkle_root.as_bytes(),
            &balance,
            &nonce,
            &daily_limit,
            &epoch,
            &seq,
        ];
        if self.aux_commitment == Hash32::ZERO {
            return domain_hash("XCR.ARCHIVE.POCKET_LEAF.V1", &parts);
        }
        parts.push(self.aux_commitment.as_bytes());
        domain_hash("XCR.ARCHIVE.POCKET_LEAF.V2", &parts)
    }

    /// The one-time mark that this exact archived account was revived from `archive_root`. It is
    /// keyed by the archive root, epoch, `archive_seq`, and whole leaf, so same-epoch
    /// archive/revive/re-archive cycles never collide.
    pub fn revival_nullifier(&self, archive_root: &Hash32) -> Hash32 {
        domain_hash(
            "XCR.ARCHIVE.REVIVE_NULLIFIER.V3",
            &[
                archive_root.as_bytes(),
                &self.archived_at_epoch.0.to_le_bytes(),
                &self.archive_seq.to_le_bytes(),
                self.hash().as_bytes(),
            ],
        )
    }

    /// The leaf in [`ARCHIVED_ACCOUNT_LEAF_BYTES`] bytes.
    pub fn to_bytes(&self) -> [u8; ARCHIVED_ACCOUNT_LEAF_BYTES] {
        let mut out = [0u8; ARCHIVED_ACCOUNT_LEAF_BYTES];
        out[0..32].copy_from_slice(self.address.as_bytes());
        out[32] = self.public_key.scheme as u8;
        out[33..65].copy_from_slice(self.public_key.merkle_root.as_bytes());
        out[65..81].copy_from_slice(&self.balance.bits().to_le_bytes());
        out[81..89].copy_from_slice(&self.nonce.to_le_bytes());
        out[89..105].copy_from_slice(&self.daily_limit.bits().to_le_bytes());
        out[105..113].copy_from_slice(&self.archived_at_epoch.0.to_le_bytes());
        out[113..121].copy_from_slice(&self.archive_seq.to_le_bytes());
        out[121..153].copy_from_slice(self.aux_commitment.as_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != ARCHIVED_ACCOUNT_LEAF_BYTES {
            return None;
        }
        let scheme = SignatureScheme::from_u8(bytes[32])?;
        Some(Self {
            address: Address::from_bytes(bytes[0..32].try_into().ok()?),
            public_key: PublicKey {
                scheme,
                merkle_root: Hash32::from_bytes(bytes[33..65].try_into().ok()?),
            },
            balance: Amount::from_bits(u128::from_le_bytes(bytes[65..81].try_into().ok()?)),
            nonce: u64::from_le_bytes(bytes[81..89].try_into().ok()?),
            daily_limit: Amount::from_bits(u128::from_le_bytes(bytes[89..105].try_into().ok()?)),
            archived_at_epoch: EpochId(u64::from_le_bytes(bytes[105..113].try_into().ok()?)),
            archive_seq: u64::from_le_bytes(bytes[113..121].try_into().ok()?),
            aux_commitment: Hash32::from_bytes(bytes[121..153].try_into().ok()?),
        })
    }
}

/// Compact `O(log2 N)` Merkle inclusion proof inside a `DormantArchiveTree` (`u64` leaf index
/// matching [`MAX_ARCHIVE_PROOF_DEPTH`] = 60, `[H-01]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveInclusionProof {
    pub leaf_index: u64,
    pub siblings: Vec<Hash32>,
}

/// Maximum Merkle proof depth accepted by [`ArchiveInclusionProof`] and [`EpochNullifierArchive`].
pub const MAX_ARCHIVE_PROOF_DEPTH: usize = 60;

impl ArchiveInclusionProof {
    #[must_use]
    pub fn verify(&self, leaf: &ArchivedAccountLeaf, expected_archive_root: &Hash32) -> bool {
        if self.siblings.len() > MAX_ARCHIVE_PROOF_DEPTH
            || self.leaf_index >= (1u64 << self.siblings.len())
        {
            return false;
        }
        let mut cur = leaf.hash();
        let mut idx = self.leaf_index;
        for sibling in &self.siblings {
            cur = if idx & 1 == 0 {
                domain_hash(
                    "XCR.ARCHIVE.MERKLE_NODE.V1",
                    &[cur.as_bytes(), sibling.as_bytes()],
                )
            } else {
                domain_hash(
                    "XCR.ARCHIVE.MERKLE_NODE.V1",
                    &[sibling.as_bytes(), cur.as_bytes()],
                )
            };
            idx >>= 1;
        }
        &cur == expected_archive_root
    }

    pub fn byte_len(&self) -> usize {
        8 + self.siblings.len() * 32
    }
}

/// Immutable cold-archive Merkle tree built over a batch of dormant accounts.
#[derive(Clone, Debug)]
pub struct DormantArchiveTree {
    leaves: Vec<ArchivedAccountLeaf>,
    levels: Vec<Vec<Hash32>>,
}

impl DormantArchiveTree {
    pub fn build(mut leaves: Vec<ArchivedAccountLeaf>) -> Self {
        leaves.sort_by_key(|l| l.address);
        leaves.dedup_by(|a, b| a.address == b.address);

        let empty = domain_hash("XCR.ARCHIVE.EMPTY.V1", &[]);
        let padded = leaves.len().max(2).next_power_of_two();
        let mut lvl0 = Vec::with_capacity(padded);
        for l in &leaves {
            lvl0.push(l.hash());
        }
        lvl0.resize(padded, empty);

        let mut levels = vec![lvl0];
        while let Some(prev) = levels.last()
            && prev.len() > 1
        {
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.as_chunks::<2>().0 {
                next.push(domain_hash(
                    "XCR.ARCHIVE.MERKLE_NODE.V1",
                    &[pair[0].as_bytes(), pair[1].as_bytes()],
                ));
            }
            levels.push(next);
        }
        Self { leaves, levels }
    }

    #[inline]
    pub fn root(&self) -> Hash32 {
        self.levels
            .last()
            .and_then(|top| top.first().copied())
            .unwrap_or(Hash32::ZERO)
    }

    pub fn prove(&self, address: &Address) -> Option<(ArchivedAccountLeaf, ArchiveInclusionProof)> {
        let pos = self
            .leaves
            .binary_search_by(|l| l.address.cmp(address))
            .ok()?;
        let leaf = self.leaves[pos];
        let mut siblings = Vec::with_capacity(self.levels.len() - 1);
        let mut idx = pos;
        for lvl_nodes in self.levels.iter().take(self.levels.len() - 1) {
            siblings.push(lvl_nodes[idx ^ 1]);
            idx >>= 1;
        }
        Some((
            leaf,
            ArchiveInclusionProof {
                leaf_index: pos as u64,
                siblings,
            },
        ))
    }
}

/// Errors returned when attempting to wake a cold-archived account back into hot validator RAM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevivalError {
    UnknownArchiveRoot(Hash32),
    InvalidMerkleProof,
    InvalidKeyBundleCommitment,
    /// Revival authorization signature failed suite-agile verification or exceeded
    /// [`MAX_ARCHIVAL_REVIVAL_SIG_BYTES`] (`[E-04]`).
    InvalidRevivalSignature,
    AlreadyRevived(Hash32),
    /// The address has no archived account left to revive.
    NotArchived(Address),
    /// The archived balance added to what the address holds now doesn't fit an `Amount`.
    BalanceOverflow(Address),
    StorageIo(String),
}

/// What hot state keeps for an address while it has archived accounts not yet revived.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArchivedAccountStub {
    /// The lowest nonce the address may use next: the highest it had reached when archived.
    /// Any account created for the address while this stub exists starts here.
    pub nonce_floor: u64,
    /// Archived accounts of this address that haven't been revived.
    pub outstanding: u32,
    /// What those archived accounts hold in total, in bits.
    pub archived_bits: u128,
}

/// A logged change to the cold archive ([`WalRecord::Archive`], tag 47).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArchiveRecord {
    /// Moves the hot accounts of `addresses` into the archive tree with root `archive_root`,
    /// leaving a stub for each. With `evict_key_bundles` their key bundles leave hot state too.
    Archive {
        archive_root: Hash32,
        evict_key_bundles: bool,
        addresses: Vec<Address>,
    },
    /// Brings `leaf`, proven to be in `archive_root`, back into hot state.
    Revive {
        archive_root: Hash32,
        leaf: ArchivedAccountLeaf,
    },
    /// The whole archive state, as compaction and catch-up sync carry it: every archive root
    /// with the number of its accounts not yet revived, and every stub.
    Snapshot {
        roots: Vec<(Hash32, u32)>,
        stubs: Vec<(Address, ArchivedAccountStub)>,
    },
    /// Extended archival and shielded-pool era snapshot metadata (`WAL Audit C-4`, `S3-04`):
    /// preserves root-only archival waterlines, cumulative swept dust, monotonic archive
    /// sequence counter, compacted retired shielded-pool eras, permanent frozen era spend roots,
    /// pending era retirement epochs, and per-era frozen 384-bit backup roots across compaction
    /// and catch-up sync.
    StateSnapshot {
        root_only_min_post_archive_nonce: u64,
        root_only_archive_epoch_waterline: EpochId,
        dust_swept_bits: u128,
        next_archive_seq: u64,
        retired_era_archives: Vec<RetiredEraRecord>,
        pq_pool_frozen_era_roots: Vec<Hash32>,
        pq_pool_era_retired_at: Vec<(u32, u64)>,
        retired_era_backup_roots_384: Vec<(u32, [u8; 48])>,
    },
}

fn stub_leaf_hash(addr: &Address, stub: &ArchivedAccountStub) -> Hash32 {
    domain_hash(
        "XCR.STATE.ARCHIVE_STUB.V1",
        &[
            addr.as_bytes(),
            &stub.nonce_floor.to_le_bytes(),
            &stub.outstanding.to_le_bytes(),
            &stub.archived_bits.to_le_bytes(),
        ],
    )
}

fn archive_root_leaf_hash(root: &Hash32, outstanding: u32) -> Hash32 {
    domain_hash(
        "XCR.STATE.ARCHIVE_ROOT.V1",
        &[root.as_bytes(), &outstanding.to_le_bytes()],
    )
}

pub(crate) fn dust_swept_leaf_hash(bits: u128) -> Hash32 {
    domain_hash("XCR.STATE.DUST_SWEPT.V1", &[&bits.to_le_bytes()])
}

fn root_only_waterline_leaf_hash(min_post_archive_nonce: u64, epoch_waterline: EpochId) -> Hash32 {
    domain_hash(
        "XCR.STATE.ARCHIVE_ROOT_ONLY_WATERLINE.V1",
        &[
            &min_post_archive_nonce.to_le_bytes(),
            &epoch_waterline.0.to_le_bytes(),
        ],
    )
}

/// What [`LedgerState::archive_plan`] hands back: the tree whose proofs the owners
/// need to revive, and the key bundles that left hot state with their accounts.
#[derive(Clone, Debug)]
pub struct ArchivedBatch {
    pub tree: DormantArchiveTree,
    pub evicted_key_bundles: BTreeMap<Address, HybridKeyBundle>,
    /// Commitment of each key bundle listed for eviction. Empty when bundles stay in hot state.
    pub evicted_key_commitments: BTreeMap<Address, Hash32>,
}

/// Planned atomic `RootOnly` cold-archival payload: `(wal_record, optional_batch, dust_swept_bits)`.
pub type RootOnlyArchivePlan = (WalRecord, Option<ArchivedBatch>, u128);

/// Applied `RootOnly` cold-archival result: `(wal_records, optional_batch_with_root, dust_swept_bits)`.
pub type RootOnlyArchiveResult = (
    Vec<WalRecord>,
    Option<(ArchivedBatchRoot, ArchivedBatch)>,
    u128,
);

impl LedgerState {
    /// The stub kept for `address` while it has archived accounts not yet revived.
    #[inline]
    pub fn archived_stub(&self, address: &Address) -> Option<&ArchivedAccountStub> {
        self.archived_stubs.get(address)
    }

    /// `true` while `address` has an archived account that hasn't been revived.
    #[inline]
    pub fn is_archived(&self, address: &Address) -> bool {
        self.archived_stubs.contains_key(address)
    }

    /// The lowest nonce an account for `address` may use next, derived strictly from per-account
    /// archival/revival records (`archived_stubs` and `revived_account_nonces`, `[C-02]`).
    ///
    /// Never applies a global nonce waterline, so archiving a high-nonce dust account can never
    /// shift or brick any unrelated account's nonce.
    #[inline]
    pub fn archived_nonce_floor(&self, address: &Address) -> u64 {
        let stub_floor = self
            .archived_stubs
            .get(address)
            .map_or(0, |s| s.nonce_floor);
        let revived_floor = self
            .revived_account_nonces
            .get(address)
            .map_or(0, |&(_, n)| n);
        stub_floor.max(revived_floor)
    }

    /// Returns the per-account `(revival_epoch, nonce_floor)` recorded when `address` was revived
    /// from a `RootOnly` cold-archive batch (`[C-02]`), if any.
    #[inline]
    pub fn revived_account_nonce_floor(&self, address: &Address) -> Option<(EpochId, u64)> {
        self.revived_account_nonces.get(address).copied()
    }

    /// Highest epoch recorded by `RootOnly` cold-archival batches.
    #[inline]
    pub const fn root_only_archive_epoch_waterline(&self) -> EpochId {
        self.root_only_archive_epoch_waterline
    }

    /// Every archive root that still has accounts to revive, with how many.
    pub fn archive_roots(&self) -> impl Iterator<Item = (&Hash32, u32)> {
        self.archive_roots.iter().map(|(r, &n)| (r, n))
    }

    /// Stubs currently kept in hot state.
    #[inline]
    pub fn archived_stub_count(&self) -> usize {
        self.archived_stubs.len()
    }

    /// The record that compacts the hot accounts of `addresses` into one [`DormantArchiveTree`],
    /// leaving each address a stub carrying its nonce floor, with the tree whose proofs the
    /// owners need. With `evict_key_bundles` their hybrid key bundles leave hot state too and
    /// are returned for cold storage. Addresses with no hot account are skipped; `None` if none
    /// had one. Refused when there are more accounts than one batch may hold.
    pub fn archive_plan(
        &self,
        addresses: &[Address],
        current_epoch: EpochId,
        evict_key_bundles: bool,
    ) -> Result<Option<(WalRecord, ArchivedBatch)>, &'static str> {
        let distinct: BTreeSet<Address> = addresses.iter().copied().collect();
        let mut leaves = Vec::with_capacity(distinct.len());
        let mut evicted_key_bundles = BTreeMap::new();
        let mut evicted_key_commitments = BTreeMap::new();
        for addr in &distinct {
            let Some(StoredAccount { public_key, state }) = self.accounts.get(addr) else {
                continue;
            };
            leaves.push(ArchivedAccountLeaf {
                address: *addr,
                public_key: *public_key,
                balance: state.balance,
                nonce: state.nonce,
                daily_limit: state.daily_limit,
                archived_at_epoch: current_epoch,
                archive_seq: self.next_archive_seq.saturating_add(leaves.len() as u64),
                aux_commitment: state.aux_commitment,
            });
            if evict_key_bundles && let Some(bundle) = self.key_bundles.get(addr) {
                evicted_key_commitments.insert(*addr, bundle.commitment());
                evicted_key_bundles.insert(*addr, bundle.clone());
            }
        }
        if leaves.is_empty() {
            return Ok(None);
        }
        if leaves.len() > MAX_ARCHIVE_BATCH {
            return Err("too many pockets for one archive batch");
        }
        let archived: Vec<Address> = leaves.iter().map(|l| l.address).collect();
        let tree = DormantArchiveTree::build(leaves);
        let record = WalRecord::Archive(ArchiveRecord::Archive {
            archive_root: tree.root(),
            evict_key_bundles,
            addresses: archived,
        });
        Ok(Some((
            record,
            ArchivedBatch {
                tree,
                evicted_key_bundles,
                evicted_key_commitments,
            },
        )))
    }

    /// Puts an evicted key bundle back onto a revived account.
    ///
    /// The account must already be hot, and `bundle` must commit to that account's key.
    /// Planning and this restore do not run on the live genesis path.
    pub fn restore_evicted_key_bundle(
        &mut self,
        address: Address,
        bundle: HybridKeyBundle,
    ) -> Result<(), RevivalError> {
        let Some(hot) = self.accounts.get(&address) else {
            return Err(RevivalError::NotArchived(address));
        };
        if hot.public_key.scheme != SignatureScheme::HybridSchnorr25519MlDsa65
            || bundle.commitment() != hot.public_key.merkle_root
        {
            return Err(RevivalError::InvalidKeyBundleCommitment);
        }
        self.cache_key_bundle(address, bundle);
        Ok(())
    }

    /// The record that wakes an archived account, after checking its `<1 KB` inclusion proof and
    /// that it was not revived before. Applied, it **adds** the account's balance to whatever the
    /// address holds by then, and the address keeps the higher of its current nonce and its
    /// archived nonce floor, so payments it received while archived are neither lost nor
    /// spendable with an old nonce. `key_bundle`, if given, must be the one the account's key
    /// commits to.
    ///
    /// An address with a key record (it changed its key) comes back under the record's active
    /// key, whatever key the archived leaf names: the leaf is proven by the archive root, and the
    /// record outlives the Account (`key_records`). Without a record the leaf's key must hash to
    /// the address, as before.
    pub fn revival_record(
        &self,
        archive_root: Hash32,
        leaf: &ArchivedAccountLeaf,
        proof: &ArchiveInclusionProof,
        key_bundle: Option<&HybridKeyBundle>,
    ) -> Result<WalRecord, RevivalError> {
        let record = self.key_records.get(&leaf.address);
        let revived_key = record.map_or(leaf.public_key, |r| r.active_pubkey);
        if let Some(b) = key_bundle
            && (revived_key.scheme != SignatureScheme::HybridSchnorr25519MlDsa65
                || b.commitment() != revived_key.merkle_root)
        {
            return Err(RevivalError::InvalidKeyBundleCommitment);
        }
        if record.is_none() && leaf.public_key.to_address() != leaf.address {
            return Err(RevivalError::InvalidMerkleProof);
        }
        let nullifier = leaf.revival_nullifier(&archive_root);
        if self.spent_nullifiers.contains(&nullifier) {
            return Err(RevivalError::AlreadyRevived(nullifier));
        }
        if !self.archive_roots.contains_key(&archive_root) {
            return Err(RevivalError::UnknownArchiveRoot(archive_root));
        }
        if !proof.verify(leaf, &archive_root) {
            return Err(RevivalError::InvalidMerkleProof);
        }
        let Some(stub) = self.archived_stubs.get(&leaf.address) else {
            return Err(RevivalError::NotArchived(leaf.address));
        };
        if stub.archived_bits < leaf.balance.bits() {
            return Err(RevivalError::NotArchived(leaf.address));
        }
        if let Some(hot) = self.accounts.get(&leaf.address)
            && hot.state.balance.checked_add(leaf.balance).is_none()
        {
            return Err(RevivalError::BalanceOverflow(leaf.address));
        }
        Ok(WalRecord::Archive(ArchiveRecord::Revive {
            archive_root,
            leaf: *leaf,
        }))
    }

    /// The atomic batch of WAL records that wakes an archived account, decrements
    /// [`Self::unreplenished_archived_bits`] via [`WalRecord::SetTrailingFeeEms`] when non-zero,
    /// and publishes `key_bundle` via [`WalRecord::PublishKeyBundle`] when it fits the revived
    /// account's key and is not already cached.
    pub fn revival_records(
        &self,
        archive_root: Hash32,
        leaf: &ArchivedAccountLeaf,
        proof: &ArchiveInclusionProof,
        key_bundle: Option<HybridKeyBundle>,
    ) -> Result<Vec<WalRecord>, RevivalError> {
        let revive = self.revival_record(archive_root, leaf, proof, key_bundle.as_ref())?;
        let mut out = Vec::with_capacity(3);
        out.push(revive);
        if self.unreplenished_archived_bits > 0 && !leaf.balance.is_zero() {
            let next_unrepl = self
                .unreplenished_archived_bits
                .saturating_sub(leaf.balance.bits());
            out.push(WalRecord::SetTrailingFeeEms {
                trailing_fee_ems_bits: self.trailing_fee_ems_bits,
                unreplenished_archived_bits: next_unrepl,
            });
        }
        if let Some(bundle) = key_bundle {
            let revived_key = self
                .accounts
                .get(&leaf.address)
                .map(|sp| sp.public_key)
                .unwrap_or_else(|| {
                    self.key_records
                        .get(&leaf.address)
                        .map_or(leaf.public_key, |r| r.active_pubkey)
                });
            if !self.key_bundles.contains_key(&leaf.address)
                && crate::ledger_queries::key_bundle_matches(&revived_key, &bundle)
            {
                out.push(WalRecord::PublishKeyBundle {
                    address: leaf.address,
                    bundle,
                });
            }
        }
        Ok(out)
    }

    fn set_stub_mem(
        &mut self,
        address: Address,
        new: Option<ArchivedAccountStub>,
        update_tree: bool,
    ) {
        let old = match new {
            Some(stub) => self.archived_stubs.insert(address, stub),
            None => self.archived_stubs.remove(&address),
        };
        self.archived_total_bits = self
            .archived_total_bits
            .saturating_sub(old.map_or(0, |s| s.archived_bits))
            .saturating_add(new.map_or(0, |s| s.archived_bits));
        if update_tree {
            let old_leaf = old.as_ref().map(|s| stub_leaf_hash(&address, s));
            let new_leaf = new.as_ref().map(|s| stub_leaf_hash(&address, s));
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    fn set_archive_root_mem(&mut self, root: Hash32, new: Option<u32>, update_tree: bool) {
        let old = match new {
            Some(n) => self.archive_roots.insert(root, n),
            None => self.archive_roots.remove(&root),
        };
        if update_tree {
            let old_leaf = old.map(|n| archive_root_leaf_hash(&root, n));
            let new_leaf = new.map(|n| archive_root_leaf_hash(&root, n));
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Applies a logged [`ArchivedBatchRoot`] (root-only archival, `T-02`).
    pub(crate) fn apply_archived_batch_root_mem(
        &mut self,
        batch: ArchivedBatchRoot,
        update_tree: bool,
    ) {
        let new_opt = (batch.leaf_count > 0).then_some(batch);
        let old = match new_opt {
            Some(b) => self.archived_batch_roots.insert(b.root, b),
            None => self.archived_batch_roots.remove(&batch.root),
        };
        self.archived_total_bits = self
            .archived_total_bits
            .saturating_sub(old.map_or(0, |b| b.total_archived_bits))
            .saturating_add(new_opt.map_or(0, |b| b.total_archived_bits));
        if update_tree {
            let old_leaf = old.as_ref().map(ArchivedBatchRoot::leaf_hash);
            let new_leaf = new_opt.as_ref().map(ArchivedBatchRoot::leaf_hash);
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Atomically increments [`Self::unreplenished_archived_bits`] by `archived_bits` when
    /// dormant funds move out of active circulation into cold archival (`SR-07`), keeping
    /// `fee_year_leaf` in `state_tree` consistent.
    fn increment_unreplenished_archived_bits(&mut self, archived_bits: u128, update_tree: bool) {
        if archived_bits == 0 {
            return;
        }
        let old_leaf = update_tree.then(|| self.fee_year_leaf()).flatten();
        self.unreplenished_archived_bits = self
            .unreplenished_archived_bits
            .saturating_add(archived_bits);
        if update_tree {
            let new_leaf = self.fee_year_leaf();
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Atomically decrements [`Self::unreplenished_archived_bits`] by `revived_bits` when
    /// archived funds return to active circulation (`[H-04]`), keeping `fee_year_leaf` in
    /// `state_tree` consistent.
    fn decrement_unreplenished_archived_bits(&mut self, revived_bits: u128, update_tree: bool) {
        if self.unreplenished_archived_bits == 0 || revived_bits == 0 {
            return;
        }
        let old_leaf = update_tree.then(|| self.fee_year_leaf()).flatten();
        self.unreplenished_archived_bits = self
            .unreplenished_archived_bits
            .saturating_sub(revived_bits);
        if update_tree {
            let new_leaf = self.fee_year_leaf();
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Sets or removes a per-account `(revival_epoch, nonce_floor)` entry in
    /// [`Self::revived_account_nonces`], keeping `state_tree` strictly synchronized.
    pub(crate) fn set_revived_account_nonce_mem(
        &mut self,
        address: Address,
        entry: Option<(EpochId, u64)>,
        update_tree: bool,
    ) {
        let old = match entry {
            Some(v) => self.revived_account_nonces.insert(address, v),
            None => self.revived_account_nonces.remove(&address),
        };
        if update_tree && old != entry {
            let old_leaf = old.map(|(ep, floor)| {
                crate::state_leaves::revived_account_nonce_leaf_hash(&address, ep, floor)
            });
            let new_leaf = entry.map(|(ep, floor)| {
                crate::state_leaves::revived_account_nonce_leaf_hash(&address, ep, floor)
            });
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Applies [`WalRecord::SetRevivedAccountNonces`], restoring per-account `RootOnly` revival
    /// nonce floors into [`Self::revived_account_nonces`] and `state_tree`.
    pub(crate) fn apply_set_revived_account_nonces_mem(
        &mut self,
        entries: Vec<(Address, EpochId, u64)>,
        update_tree: bool,
    ) {
        for (addr, epoch, nonce_floor) in entries {
            self.set_revived_account_nonce_mem(addr, Some((epoch, nonce_floor)), update_tree);
        }
    }

    #[inline]
    fn update_root_only_waterline_mem(
        &mut self,
        next_nonce: u64,
        next_epoch: EpochId,
        update_tree: bool,
    ) {
        let prev = (
            self.root_only_min_post_archive_nonce,
            self.root_only_archive_epoch_waterline,
        );
        self.root_only_min_post_archive_nonce = next_nonce;
        self.root_only_archive_epoch_waterline = next_epoch;
        if update_tree && (next_nonce, next_epoch) != prev {
            let old_leaf =
                (prev.0 > 0 || prev.1.0 > 0).then(|| root_only_waterline_leaf_hash(prev.0, prev.1));
            let new_leaf = (next_nonce > 0 || next_epoch.0 > 0)
                .then(|| root_only_waterline_leaf_hash(next_nonce, next_epoch));
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Drains up to `amount_bits` from [`Self::dust_swept_bits`] (for transferring swept dust into
    /// the Security Endurance Pool, `[M-01]`), clamping [`Self::dust_swept_dripped_bits`] to
    /// `<= self.dust_swept_bits` (`RA2-MED-03`), updating `state_tree`, and returning the exact
    /// bits drained.
    pub fn drain_dust_swept_bits(&mut self, amount_bits: u128, update_tree: bool) -> u128 {
        let drained = self.dust_swept_bits.min(amount_bits);
        if drained == 0 {
            return 0;
        }
        let prev = self.dust_swept_bits;
        self.dust_swept_bits -= drained;
        if update_tree {
            let old_leaf = Some(dust_swept_leaf_hash(prev));
            let new_leaf =
                (self.dust_swept_bits > 0).then(|| dust_swept_leaf_hash(self.dust_swept_bits));
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
        if self.dust_swept_dripped_bits > self.dust_swept_bits {
            self.set_dust_swept_dripped_mem(self.dust_swept_bits, update_tree);
        }
        drained
    }

    /// Root-only cold archival with `T-02` dust sweep (`0 B` hot stub per evicted account).
    ///
    /// Accounts whose balance is strictly below `min_resurrection_fee` are removed and their
    /// balance is added to [`Self::dust_swept_bits`] (destined for the Security Endurance Pool).
    /// Accounts at or above `min_resurrection_fee` are removed into a [`DormantArchiveTree`] whose
    /// [`ArchivedBatchRoot`] is recorded in [`Self::archived_batch_roots`].
    ///
    /// Each archived account's exact `nonce` is committed per-account inside its
    /// [`ArchivedAccountLeaf`] (`[C-02]`), never poisoning any global nonce waterline, and its
    /// dormant `lane_nonces` are pruned from hot RAM (`[C-06]`).
    pub fn archive_accounts_root_only(
        &mut self,
        addresses: &[Address],
        current_epoch: EpochId,
        min_resurrection_fee: Amount,
        evict_key_bundles: bool,
        update_tree: bool,
    ) -> Result<Option<(ArchivedBatchRoot, ArchivedBatch)>, &'static str> {
        let distinct: BTreeSet<Address> = addresses.iter().copied().collect();
        if distinct.len() > MAX_ARCHIVE_BATCH {
            return Err("too many pockets for one archive batch");
        }
        let mut leaves = Vec::new();
        let mut evicted_key_bundles = BTreeMap::new();
        let mut evicted_key_commitments = BTreeMap::new();
        let mut total_archived_bits = 0u128;
        let prev_dust = self.dust_swept_bits;
        let prev_archive_seq = self.next_archive_seq;
        let mut next_epoch_waterline = self.root_only_archive_epoch_waterline;

        for addr in distinct {
            let per_account_floor = self.archived_nonce_floor(&addr);
            let Some(old) = self.remove_account_mem(&addr, update_tree) else {
                continue;
            };
            self.set_revived_account_nonce_mem(addr, None, update_tree);
            self.prune_account_lane_nonces(&addr, update_tree);
            if evict_key_bundles && let Some(bundle) = self.remove_cached_key_bundle(&addr) {
                evicted_key_commitments.insert(addr, bundle.commitment());
                evicted_key_bundles.insert(addr, bundle);
            }
            // Commit this account's exact monotonic nonce floor inside its own cold archival leaf
            // (`[C-02]`) without mutating any global nonce waterline.
            let effective_nonce_floor = old.state.nonce.max(per_account_floor);
            next_epoch_waterline = EpochId(next_epoch_waterline.0.max(current_epoch.0));
            if old.state.balance < min_resurrection_fee {
                self.dust_swept_bits = self
                    .dust_swept_bits
                    .saturating_add(old.state.balance.bits());
                continue;
            }
            let seq = self.next_archive_seq;
            let Some(next_seq) = self.next_archive_seq.checked_add(1) else {
                return Err("archive sequence counter overflow");
            };
            self.next_archive_seq = next_seq;
            total_archived_bits = total_archived_bits.saturating_add(old.state.balance.bits());
            leaves.push(ArchivedAccountLeaf {
                address: addr,
                public_key: old.public_key,
                balance: old.state.balance,
                nonce: effective_nonce_floor,
                daily_limit: old.state.daily_limit,
                archived_at_epoch: current_epoch,
                archive_seq: seq,
                aux_commitment: old.state.aux_commitment,
            });
        }
        self.update_root_only_waterline_mem(
            self.root_only_min_post_archive_nonce,
            next_epoch_waterline,
            update_tree,
        );
        if update_tree && self.dust_swept_bits != prev_dust {
            let old_leaf = (prev_dust > 0).then(|| dust_swept_leaf_hash(prev_dust));
            let new_leaf =
                (self.dust_swept_bits > 0).then(|| dust_swept_leaf_hash(self.dust_swept_bits));
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
        if update_tree && self.next_archive_seq != prev_archive_seq {
            let old_leaf = (prev_archive_seq > 0)
                .then(|| crate::state_leaves::archive_seq_leaf_hash(prev_archive_seq));
            let new_leaf = (self.next_archive_seq > 0)
                .then(|| crate::state_leaves::archive_seq_leaf_hash(self.next_archive_seq));
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
        if leaves.is_empty() {
            return Ok(None);
        }
        let leaf_count = leaves.len() as u64;
        let tree = DormantArchiveTree::build(leaves);
        let batch_root = ArchivedBatchRoot {
            epoch: current_epoch,
            root: tree.root(),
            leaf_count,
            total_archived_bits,
        };
        self.apply_archived_batch_root_mem(batch_root, update_tree);
        self.increment_unreplenished_archived_bits(total_archived_bits, update_tree);
        Ok(Some((
            batch_root,
            ArchivedBatch {
                tree,
                evicted_key_bundles,
                evicted_key_commitments,
            },
        )))
    }

    /// Plans an atomic [`WalRecord::ArchiveRootOnly`] without mutating `&self`, returning
    /// `(wal_record, optional_archived_batch, dust_swept_delta_bits)` (or `Ok(None)` when none of
    /// `addresses` exist in hot `accounts`).
    pub fn archive_root_only_plan(
        &self,
        addresses: &[Address],
        current_epoch: EpochId,
        min_resurrection_fee: Amount,
        evict_key_bundles: bool,
    ) -> Result<Option<RootOnlyArchivePlan>, &'static str> {
        let distinct: BTreeSet<Address> = addresses.iter().copied().collect();
        if distinct.len() > MAX_ARCHIVE_BATCH {
            return Err("too many pockets for one archive batch");
        }
        let mut present = Vec::new();
        let mut leaves = Vec::new();
        let mut evicted_key_bundles = BTreeMap::new();
        let mut evicted_key_commitments = BTreeMap::new();
        let mut dust_swept_delta = 0u128;
        let mut next_seq = self.next_archive_seq;

        for addr in distinct {
            let Some(StoredAccount { public_key, state }) = self.accounts.get(&addr) else {
                continue;
            };
            present.push(addr);
            if evict_key_bundles && let Some(bundle) = self.key_bundles.get(&addr) {
                evicted_key_commitments.insert(addr, bundle.commitment());
                evicted_key_bundles.insert(addr, bundle.clone());
            }
            if state.balance < min_resurrection_fee {
                dust_swept_delta = dust_swept_delta.saturating_add(state.balance.bits());
                continue;
            }
            let effective_nonce_floor = state.nonce.max(self.archived_nonce_floor(&addr));
            let seq = next_seq;
            let Some(incremented_seq) = next_seq.checked_add(1) else {
                return Err("archive sequence counter overflow");
            };
            next_seq = incremented_seq;
            leaves.push(ArchivedAccountLeaf {
                address: addr,
                public_key: *public_key,
                balance: state.balance,
                nonce: effective_nonce_floor,
                daily_limit: state.daily_limit,
                archived_at_epoch: current_epoch,
                archive_seq: seq,
                aux_commitment: state.aux_commitment,
            });
        }
        if present.is_empty() {
            return Ok(None);
        }
        let (archive_root, batch_opt) = if leaves.is_empty() {
            (Hash32::ZERO, None)
        } else {
            let tree = DormantArchiveTree::build(leaves);
            let root = tree.root();
            (
                root,
                Some(ArchivedBatch {
                    tree,
                    evicted_key_bundles,
                    evicted_key_commitments,
                }),
            )
        };
        let record = WalRecord::ArchiveRootOnly {
            archive_root,
            epoch: current_epoch,
            min_resurrection_fee,
            evict_key_bundles,
            addresses: present,
        };
        Ok(Some((record, batch_opt, dust_swept_delta)))
    }

    /// Executes `RootOnly` cold archival against `&mut self` and returns the atomic
    /// [`WalRecord::ArchiveRootOnly`] needed to persist the mutation durably to WAL.
    pub fn archive_accounts_root_only_records(
        &mut self,
        addresses: &[Address],
        current_epoch: EpochId,
        min_resurrection_fee: Amount,
        evict_key_bundles: bool,
        update_tree: bool,
    ) -> Result<RootOnlyArchiveResult, &'static str> {
        let Some((record, _, _)) = self.archive_root_only_plan(
            addresses,
            current_epoch,
            min_resurrection_fee,
            evict_key_bundles,
        )?
        else {
            return Ok((Vec::new(), None, 0));
        };
        let dust_before = self.dust_swept_bits;
        let batch = self.archive_accounts_root_only(
            addresses,
            current_epoch,
            min_resurrection_fee,
            evict_key_bundles,
            update_tree,
        )?;
        let dust_delta = self.dust_swept_bits.saturating_sub(dust_before);
        Ok((vec![record], batch, dust_delta))
    }

    /// Applies [`WalRecord::ArchiveRootOnly`] to memory deterministically, failing closed
    /// (`false`, zero state mutation) unless the recomputed [`DormantArchiveTree`] root matches
    /// `archive_root` (`RA2-LOW-06`).
    pub(crate) fn apply_archive_root_only_mem(
        &mut self,
        archive_root: Hash32,
        epoch: EpochId,
        min_resurrection_fee: Amount,
        evict_key_bundles: bool,
        addresses: Vec<Address>,
        update_tree: bool,
    ) -> bool {
        let Ok(Some((
            WalRecord::ArchiveRootOnly {
                archive_root: planned_root,
                ..
            },
            _,
            _,
        ))) =
            self.archive_root_only_plan(&addresses, epoch, min_resurrection_fee, evict_key_bundles)
        else {
            return false;
        };
        if planned_root != archive_root {
            return false;
        }
        self.archive_accounts_root_only(
            &addresses,
            epoch,
            min_resurrection_fee,
            evict_key_bundles,
            update_tree,
        )
        .is_ok()
    }

    /// Like [`Self::archive_accounts_root_only`], returning `(batch_root, dust_swept)` so callers
    /// observe swept dust even when every evicted account was sub-fee dust (`leaves.is_empty()`).
    pub fn archive_accounts_root_only_with_dust(
        &mut self,
        addresses: &[Address],
        current_epoch: EpochId,
        min_resurrection_fee: Amount,
        evict_key_bundles: bool,
        update_tree: bool,
    ) -> Result<(Option<ArchivedBatchRoot>, u128), &'static str> {
        let before = self.dust_swept_bits;
        let batch = self.archive_accounts_root_only(
            addresses,
            current_epoch,
            min_resurrection_fee,
            evict_key_bundles,
            update_tree,
        )?;
        let dust_swept = self.dust_swept_bits.saturating_sub(before);
        Ok((batch.map(|(root, _)| root), dust_swept))
    }

    /// Revives an account from a root-only [`ArchivedBatchRoot`] after verifying a suite-agile
    /// owner authorization signature up to [`MAX_ARCHIVAL_REVIVAL_SIG_BYTES`] (`36,864 B`,
    /// including `SLH-DSA-256s` `0x07`, `[E-04]`).
    #[allow(clippy::too_many_arguments)]
    pub fn revive_from_batch_root_with_signature(
        &mut self,
        chain: &ChainDomain,
        archive_root: Hash32,
        leaf: &ArchivedAccountLeaf,
        proof: &ArchiveInclusionProof,
        signature_bytes: &[u8],
        key_bundle: Option<&HybridKeyBundle>,
        update_tree: bool,
    ) -> Result<(), RevivalError> {
        let record = self.key_records.get(&leaf.address);
        let active_pubkey = record.map_or(leaf.public_key, |r| r.active_pubkey);
        verify_revival_authorization(chain, &archive_root, leaf, &active_pubkey, signature_bytes)?;
        self.revive_from_batch_root(archive_root, leaf, proof, key_bundle, update_tree)
    }

    /// Validates a `RootOnly` cold-archive revival without mutating `&self`, returning the atomic
    /// [`WalRecord::ReviveRootOnly`] record on success (for Wave A2 `xcr-state-transition`).
    pub fn revive_archived_account_root_only_record(
        &self,
        archive_root: Hash32,
        leaf: &ArchivedAccountLeaf,
        proof: &ArchiveInclusionProof,
        key_bundle: Option<&HybridKeyBundle>,
    ) -> Result<WalRecord, RevivalError> {
        let record = self.key_records.get(&leaf.address);
        let revived_key = record.map_or(leaf.public_key, |r| r.active_pubkey);
        if let Some(b) = key_bundle
            && (revived_key.scheme != SignatureScheme::HybridSchnorr25519MlDsa65
                || b.commitment() != revived_key.merkle_root)
        {
            return Err(RevivalError::InvalidKeyBundleCommitment);
        }
        if record.is_none() && leaf.public_key.to_address() != leaf.address {
            return Err(RevivalError::InvalidMerkleProof);
        }
        let nullifier = leaf.revival_nullifier(&archive_root);
        if self.spent_nullifiers.contains(&nullifier) {
            return Err(RevivalError::AlreadyRevived(nullifier));
        }
        let Some(batch) = self.archived_batch_roots.get(&archive_root).copied() else {
            return Err(RevivalError::UnknownArchiveRoot(archive_root));
        };
        if leaf.archived_at_epoch != batch.epoch {
            return Err(RevivalError::InvalidMerkleProof);
        }
        if let Some(clock) = self.seal_clock
            && clock.epoch < leaf.archived_at_epoch
        {
            return Err(RevivalError::InvalidMerkleProof);
        }
        if !proof.verify(leaf, &archive_root) {
            return Err(RevivalError::InvalidMerkleProof);
        }
        if batch.leaf_count == 0 || batch.total_archived_bits < leaf.balance.bits() {
            return Err(RevivalError::NotArchived(leaf.address));
        }
        if let Some(hot) = self.accounts.get(&leaf.address)
            && hot.state.balance.checked_add(leaf.balance).is_none()
        {
            return Err(RevivalError::BalanceOverflow(leaf.address));
        }
        Ok(WalRecord::ReviveRootOnly {
            archive_root,
            leaf: *leaf,
            proof: proof.clone(),
        })
    }

    /// Validates a `RootOnly` cold-archive revival and returns the complete atomic WAL record
    /// batch (`WalRecord::ReviveRootOnly` plus optional `WalRecord::PublishKeyBundle`).
    pub fn revive_archived_account_root_only_records(
        &self,
        archive_root: Hash32,
        leaf: &ArchivedAccountLeaf,
        proof: &ArchiveInclusionProof,
        key_bundle: Option<HybridKeyBundle>,
    ) -> Result<Vec<WalRecord>, RevivalError> {
        let revive = self.revive_archived_account_root_only_record(
            archive_root,
            leaf,
            proof,
            key_bundle.as_ref(),
        )?;
        let mut out = Vec::with_capacity(2);
        out.push(revive);
        if let Some(bundle) = key_bundle {
            let revived_key = self
                .accounts
                .get(&leaf.address)
                .map(|sp| sp.public_key)
                .unwrap_or_else(|| {
                    self.key_records
                        .get(&leaf.address)
                        .map_or(leaf.public_key, |r| r.active_pubkey)
                });
            if !self.key_bundles.contains_key(&leaf.address)
                && crate::ledger_queries::key_bundle_matches(&revived_key, &bundle)
            {
                out.push(WalRecord::PublishKeyBundle {
                    address: leaf.address,
                    bundle,
                });
            }
        }
        Ok(out)
    }

    /// Validates (including optional suite-agile owner authorization when `chain` and
    /// `signature_bytes` are supplied), applies a `RootOnly` cold-archive revival atomically, and
    /// returns the canonical [`WalRecord::ReviveRootOnly`] record.
    #[allow(clippy::too_many_arguments)]
    pub fn revive_archived_account_root_only(
        &mut self,
        chain: Option<&ChainDomain>,
        archive_root: Hash32,
        leaf: &ArchivedAccountLeaf,
        proof: &ArchiveInclusionProof,
        signature_bytes: Option<&[u8]>,
        key_bundle: Option<&HybridKeyBundle>,
        update_tree: bool,
    ) -> Result<WalRecord, RevivalError> {
        if let Some(domain) = chain {
            let sig = signature_bytes.ok_or(RevivalError::InvalidRevivalSignature)?;
            let record = self.key_records.get(&leaf.address);
            let active_pubkey = record.map_or(leaf.public_key, |r| r.active_pubkey);
            verify_revival_authorization(domain, &archive_root, leaf, &active_pubkey, sig)?;
        }
        let wal_rec =
            self.revive_archived_account_root_only_record(archive_root, leaf, proof, key_bundle)?;
        if !self.apply_revive_root_only_mem(archive_root, *leaf, proof, update_tree) {
            return Err(RevivalError::InvalidMerkleProof);
        }
        if let Some(b) = key_bundle {
            self.cache_key_bundle(leaf.address, b.clone());
        }
        Ok(wal_rec)
    }

    /// Applies a validated [`WalRecord::ReviveRootOnly`] mutation to memory deterministically,
    /// re-verifying the leaf address binding, batch epoch, and Merkle inclusion proof on replay
    /// (`B-12`) and returning `false` on any failure (`B-10`).
    #[must_use]
    pub(crate) fn apply_revive_root_only_mem(
        &mut self,
        archive_root: Hash32,
        leaf: ArchivedAccountLeaf,
        proof: &ArchiveInclusionProof,
        update_tree: bool,
    ) -> bool {
        if leaf.public_key.to_address() != leaf.address {
            return false;
        }
        let nullifier = leaf.revival_nullifier(&archive_root);
        if self.spent_nullifiers.contains(&nullifier) {
            return false;
        }
        let Some(mut batch) = self.archived_batch_roots.get(&archive_root).copied() else {
            return false;
        };
        if leaf.archived_at_epoch != batch.epoch || !proof.verify(&leaf, &archive_root) {
            return false;
        }
        if batch.leaf_count == 0 || batch.total_archived_bits < leaf.balance.bits() {
            return false;
        }
        let record = self.key_records.get(&leaf.address);
        let revived_key = record.map_or(leaf.public_key, |r| r.active_pubkey);
        let active_epoch = self.seal_clock.map_or(self.latest_epoch, |c| c.epoch);
        // `[C-02]`: strictly per-account nonce floor from the authenticated leaf and this
        // address's own prior archival/revival records (never a poisoned global waterline).
        let min_nonce = leaf.nonce.max(self.archived_nonce_floor(&leaf.address));
        let (public_key, state) = match self.accounts.get(&leaf.address) {
            Some(sp) => {
                let Some(balance) = sp.state.balance.checked_add(leaf.balance) else {
                    return false;
                };
                (
                    sp.public_key,
                    AccountState {
                        balance,
                        nonce: sp.state.nonce.max(min_nonce),
                        daily_spent: sp.state.daily_spent,
                        daily_limit: sp.state.daily_limit,
                        current_day: sp.state.current_day,
                        last_touched_epoch: active_epoch,
                        aux_commitment: if sp.state.aux_commitment == Hash32::ZERO {
                            leaf.aux_commitment
                        } else {
                            sp.state.aux_commitment
                        },
                    },
                )
            }
            None => (
                revived_key,
                AccountState {
                    balance: leaf.balance,
                    nonce: min_nonce,
                    daily_spent: Amount::ZERO,
                    daily_limit: leaf.daily_limit,
                    current_day: self.seal_clock.map_or(0, |c| c.day),
                    last_touched_epoch: active_epoch,
                    aux_commitment: leaf.aux_commitment,
                },
            ),
        };
        let restored_nonce = state.nonce;
        self.upsert_account_mem(
            leaf.address,
            StoredAccount { public_key, state },
            update_tree,
        );
        self.set_revived_account_nonce_mem(
            leaf.address,
            Some((active_epoch, restored_nonce)),
            update_tree,
        );
        batch.leaf_count -= 1;
        batch.total_archived_bits -= leaf.balance.bits();
        self.apply_archived_batch_root_mem(batch, update_tree);
        self.decrement_unreplenished_archived_bits(leaf.balance.bits(), update_tree);
        self.insert_nullifier_mem(nullifier, update_tree);
        true
    }

    /// Revives an account directly from a root-only [`ArchivedBatchRoot`] (no hot stub required),
    /// enforcing the per-account `leaf.nonce` floor (`[C-02]`), decrementing
    /// `unreplenished_archived_bits` (`[H-04]`), and recording `revival_nullifier` in
    /// `spent_nullifiers` so the leaf can only be revived once.
    pub fn revive_from_batch_root(
        &mut self,
        archive_root: Hash32,
        leaf: &ArchivedAccountLeaf,
        proof: &ArchiveInclusionProof,
        key_bundle: Option<&HybridKeyBundle>,
        update_tree: bool,
    ) -> Result<(), RevivalError> {
        let _ = self.revive_archived_account_root_only(
            None,
            archive_root,
            leaf,
            proof,
            None,
            key_bundle,
            update_tree,
        )?;
        Ok(())
    }

    /// Applies a logged archive change to memory. Everything it needs was checked before the
    /// record was written, so replay only repeats it.
    pub(crate) fn apply_archive_mem(&mut self, record: ArchiveRecord, update_tree: bool) {
        match record {
            ArchiveRecord::Archive {
                archive_root,
                evict_key_bundles,
                addresses,
            } => {
                let mut archived = 0u32;
                for addr in addresses {
                    let Some(old) = self.remove_account_mem(&addr, update_tree) else {
                        continue;
                    };
                    self.set_revived_account_nonce_mem(addr, None, update_tree);
                    self.prune_account_lane_nonces(&addr, update_tree);
                    if evict_key_bundles {
                        self.remove_cached_key_bundle(&addr);
                    }
                    let prev = self.archived_stubs.get(&addr).copied().unwrap_or_default();
                    let stub = ArchivedAccountStub {
                        nonce_floor: prev.nonce_floor.max(old.state.nonce),
                        outstanding: prev.outstanding.saturating_add(1),
                        archived_bits: prev.archived_bits.saturating_add(old.state.balance.bits()),
                    };
                    self.set_stub_mem(addr, Some(stub), update_tree);
                    archived += 1;
                }
                if archived > 0 {
                    let prev_seq = self.next_archive_seq;
                    let Some(next_seq) = self.next_archive_seq.checked_add(u64::from(archived))
                    else {
                        return;
                    };
                    self.next_archive_seq = next_seq;
                    if update_tree && self.next_archive_seq != prev_seq {
                        let old_leaf = (prev_seq > 0)
                            .then(|| crate::state_leaves::archive_seq_leaf_hash(prev_seq));
                        let new_leaf = (self.next_archive_seq > 0).then(|| {
                            crate::state_leaves::archive_seq_leaf_hash(self.next_archive_seq)
                        });
                        self.state_tree.replace(old_leaf.as_ref(), new_leaf);
                    }
                    let had = self.archive_roots.get(&archive_root).copied().unwrap_or(0);
                    self.set_archive_root_mem(
                        archive_root,
                        Some(had.saturating_add(archived)),
                        update_tree,
                    );
                }
            }
            ArchiveRecord::Revive { archive_root, leaf } => {
                let Some(stub) = self.archived_stubs.get(&leaf.address).copied() else {
                    return;
                };
                let left_outstanding = stub.outstanding.saturating_sub(1);
                let extra_bits = if left_outstanding == 0 {
                    stub.archived_bits.saturating_sub(leaf.balance.bits())
                } else {
                    0
                };
                let revive_credit = leaf.balance.saturating_add(Amount::from_bits(extra_bits));
                let active_epoch = self.seal_clock.map_or(self.latest_epoch, |c| c.epoch);
                let hot = self.accounts.get(&leaf.address);
                let state = match hot {
                    Some(sp) => AccountState {
                        balance: sp.state.balance.saturating_add(revive_credit),
                        nonce: sp.state.nonce.max(stub.nonce_floor),
                        daily_spent: sp.state.daily_spent,
                        daily_limit: sp.state.daily_limit,
                        current_day: sp.state.current_day,
                        last_touched_epoch: active_epoch,
                        // An Account opened again at this address since the archive starts
                        // with its slot unset, so the archived commitment is the one to keep
                        // unless the hot Account has set its own.
                        aux_commitment: if sp.state.aux_commitment == Hash32::ZERO {
                            leaf.aux_commitment
                        } else {
                            sp.state.aux_commitment
                        },
                    },
                    None => AccountState {
                        balance: revive_credit,
                        nonce: leaf.nonce.max(stub.nonce_floor),
                        daily_spent: Amount::ZERO,
                        daily_limit: leaf.daily_limit,
                        current_day: self.seal_clock.map_or(0, |clock| clock.day),
                        last_touched_epoch: active_epoch,
                        aux_commitment: leaf.aux_commitment,
                    },
                };
                let public_key = hot.map_or_else(
                    || {
                        self.key_records
                            .get(&leaf.address)
                            .map_or(leaf.public_key, |r| r.active_pubkey)
                    },
                    |sp| sp.public_key,
                );
                // The account goes in while the stub still stands, so it can't start below the
                // floor even if this leaf is not the address's most recent archive.
                self.upsert_account_mem(
                    leaf.address,
                    StoredAccount { public_key, state },
                    update_tree,
                );
                let left = ArchivedAccountStub {
                    nonce_floor: stub.nonce_floor,
                    outstanding: left_outstanding,
                    archived_bits: if left_outstanding == 0 {
                        0
                    } else {
                        stub.archived_bits.saturating_sub(leaf.balance.bits())
                    },
                };
                self.set_stub_mem(
                    leaf.address,
                    (left.outstanding > 0).then_some(left),
                    update_tree,
                );
                if let Some(&n) = self.archive_roots.get(&archive_root) {
                    self.set_archive_root_mem(archive_root, (n > 1).then(|| n - 1), update_tree);
                }
                self.decrement_unreplenished_archived_bits(revive_credit.bits(), update_tree);
                self.insert_nullifier_mem(leaf.revival_nullifier(&archive_root), update_tree);
            }
            ArchiveRecord::Snapshot { roots, stubs } => {
                for (root, outstanding) in roots {
                    self.set_archive_root_mem(
                        root,
                        (outstanding > 0).then_some(outstanding),
                        update_tree,
                    );
                }
                for (addr, stub) in stubs {
                    self.set_stub_mem(addr, (stub.outstanding > 0).then_some(stub), update_tree);
                }
            }
            ArchiveRecord::StateSnapshot {
                root_only_min_post_archive_nonce,
                root_only_archive_epoch_waterline,
                dust_swept_bits,
                next_archive_seq,
                retired_era_archives,
                pq_pool_frozen_era_roots,
                pq_pool_era_retired_at,
                retired_era_backup_roots_384,
            } => {
                let next_nonce = self
                    .root_only_min_post_archive_nonce
                    .max(root_only_min_post_archive_nonce);
                let next_epoch = EpochId(
                    self.root_only_archive_epoch_waterline
                        .0
                        .max(root_only_archive_epoch_waterline.0),
                );
                self.update_root_only_waterline_mem(next_nonce, next_epoch, update_tree);

                let prev_dust = self.dust_swept_bits;
                let next_dust = self.dust_swept_bits.max(dust_swept_bits);
                self.dust_swept_bits = next_dust;
                if update_tree && next_dust != prev_dust {
                    let old_leaf = (prev_dust > 0).then(|| dust_swept_leaf_hash(prev_dust));
                    let new_leaf = (next_dust > 0).then(|| dust_swept_leaf_hash(next_dust));
                    self.state_tree.replace(old_leaf.as_ref(), new_leaf);
                }

                let prev_seq = self.next_archive_seq;
                let next_seq = self.next_archive_seq.max(next_archive_seq);
                self.next_archive_seq = next_seq;
                if update_tree && next_seq != prev_seq {
                    let old_leaf = (prev_seq > 0)
                        .then(|| crate::state_leaves::archive_seq_leaf_hash(prev_seq));
                    let new_leaf = (next_seq > 0)
                        .then(|| crate::state_leaves::archive_seq_leaf_hash(next_seq));
                    self.state_tree.replace(old_leaf.as_ref(), new_leaf);
                }

                for rec in retired_era_archives {
                    let new_leaf = update_tree.then(|| rec.leaf_hash());
                    let old = self.retired_era_archives.insert(rec.era, rec);
                    if update_tree {
                        let old_leaf = old.as_ref().map(RetiredEraRecord::leaf_hash);
                        self.state_tree.replace(old_leaf.as_ref(), new_leaf);
                    }
                    let old_note_root = self
                        .retired_era_note_roots
                        .insert(rec.era, rec.frozen_note_root.0);
                    if update_tree {
                        let old_note_leaf = old_note_root.as_ref().map(|r| {
                            crate::state_leaves::retired_era_note_root_leaf_hash(rec.era, r)
                        });
                        let new_note_leaf = crate::state_leaves::retired_era_note_root_leaf_hash(
                            rec.era,
                            &rec.frozen_note_root.0,
                        );
                        self.state_tree
                            .replace(old_note_leaf.as_ref(), Some(new_note_leaf));
                    }
                    let old_nf_root = self
                        .retired_era_nullifier_roots
                        .insert(rec.era, rec.unspent_archive_root.0);
                    if update_tree {
                        let old_nf_leaf = old_nf_root.as_ref().map(|r| {
                            crate::state_leaves::retired_era_nullifier_root_leaf_hash(rec.era, r)
                        });
                        let new_nf_leaf = crate::state_leaves::retired_era_nullifier_root_leaf_hash(
                            rec.era,
                            &rec.unspent_archive_root.0,
                        );
                        self.state_tree
                            .replace(old_nf_leaf.as_ref(), Some(new_nf_leaf));
                    }
                    if rec.retired_backup_root_384 != [0u8; 48] {
                        self.record_retired_era_backup_root_384_mem(
                            rec.era,
                            rec.retired_backup_root_384,
                            update_tree,
                        );
                    }
                    if let Some(prev_retired_at) = self.pq_pool_era_retired_at.remove(&rec.era)
                        && update_tree
                    {
                        self.state_tree.remove(
                            &crate::state_leaves::pq_pool_era_retired_at_leaf_hash(
                                rec.era,
                                prev_retired_at,
                            ),
                        );
                    }
                }

                for (era, backup_root_384) in retired_era_backup_roots_384 {
                    self.record_retired_era_backup_root_384_mem(era, backup_root_384, update_tree);
                }

                for root in pq_pool_frozen_era_roots {
                    self.record_pq_pool_frozen_era_root(root, update_tree);
                }

                for (era, retired_at) in pq_pool_era_retired_at {
                    if !self.retired_era_archives.contains_key(&era) {
                        let old = self.pq_pool_era_retired_at.insert(era, retired_at);
                        if update_tree && old != Some(retired_at) {
                            let old_leaf = old.map(|ep| {
                                crate::state_leaves::pq_pool_era_retired_at_leaf_hash(era, ep)
                            });
                            let new_leaf = crate::state_leaves::pq_pool_era_retired_at_leaf_hash(
                                era, retired_at,
                            );
                            self.state_tree.replace(old_leaf.as_ref(), Some(new_leaf));
                        }
                    }
                }
            }
        }
    }

    /// Adds the archive's leaves to a state tree being rebuilt, and returns what the archived
    /// accounts hold in total.
    pub fn add_archive_leaves(&self, tree: &mut RadixMerkleSet) -> u128 {
        for (root, &outstanding) in &self.archive_roots {
            let _ = tree.try_insert(archive_root_leaf_hash(root, outstanding));
        }
        let mut bits = 0u128;
        for (addr, stub) in &self.archived_stubs {
            let _ = tree.try_insert(stub_leaf_hash(addr, stub));
            bits = bits.saturating_add(stub.archived_bits);
        }
        for batch in self.archived_batch_roots.values() {
            if batch.leaf_count > 0 {
                let _ = tree.try_insert(batch.leaf_hash());
                bits = bits.saturating_add(batch.total_archived_bits);
            }
        }
        if self.dust_swept_bits > 0 {
            let _ = tree.try_insert(dust_swept_leaf_hash(self.dust_swept_bits));
        }
        if self.dust_swept_dripped_bits > 0 {
            let _ = tree.try_insert(crate::state_leaves::dust_swept_dripped_leaf_hash(
                self.dust_swept_dripped_bits,
            ));
        }
        if self.next_archive_seq > 0 {
            let _ = tree.try_insert(crate::state_leaves::archive_seq_leaf_hash(
                self.next_archive_seq,
            ));
        }
        if self.root_only_min_post_archive_nonce > 0 || self.root_only_archive_epoch_waterline.0 > 0
        {
            let _ = tree.try_insert(root_only_waterline_leaf_hash(
                self.root_only_min_post_archive_nonce,
                self.root_only_archive_epoch_waterline,
            ));
        }
        for (addr, &(revival_epoch, nonce_floor)) in &self.revived_account_nonces {
            let _ = tree.try_insert(crate::state_leaves::revived_account_nonce_leaf_hash(
                addr,
                revival_epoch,
                nonce_floor,
            ));
        }
        for (&era, &retired_at) in &self.pq_pool_era_retired_at {
            let _ = tree.try_insert(crate::state_leaves::pq_pool_era_retired_at_leaf_hash(
                era, retired_at,
            ));
        }
        for rec in self.retired_era_archives.values() {
            let _ = tree.try_insert(rec.leaf_hash());
        }
        for (&era, backup_root) in &self.retired_era_backup_roots_384 {
            if *backup_root != [0u8; 48] {
                let _ = tree.try_insert(
                    crate::state_leaves::retired_era_backup_root_384_leaf_hash(era, backup_root),
                );
            }
        }
        bits
    }

    /// Counts candidate dormant accounts across all three activity buckets (`empty`, `dust`,
    /// `funded`) in bounded `O(cap)` time using [`Self::dormancy_index`] — NEVER executing an
    /// unbounded `O(1B)` `.count()` traversal (`S2-3.4`).
    ///
    /// Caps traversal at `MAX_EPOCH_ARCHIVAL_SWEEP * 20` (`327,680`), which is exact for every
    /// backlog below the 5% proportional saturation threshold (`MAX_EPOCH_ARCHIVAL_SWEEP`).
    pub fn dormant_archivable_count(
        &self,
        epoch: u64,
        dormancy_epochs: u64,
        empty_account_epochs: u64,
        dust_threshold_bits: u128,
        dust_archival_epochs: u64,
    ) -> usize {
        self.dormant_archivable_count_capped(
            epoch,
            dormancy_epochs,
            empty_account_epochs,
            dust_threshold_bits,
            dust_archival_epochs,
            MAX_EPOCH_ARCHIVAL_SWEEP.saturating_mul(20),
        )
    }

    /// Bounded `O(cap)` counter of candidate dormant accounts across all three activity buckets
    /// (`empty`, `dust`, `funded`) in [`Self::dormancy_index`] (`S2-3.4`). Stops as soon as `cap`
    /// candidates have been counted so 1B-account backlogs never stall a 60s seal.
    pub fn dormant_archivable_count_capped(
        &self,
        epoch: u64,
        dormancy_epochs: u64,
        empty_account_epochs: u64,
        dust_threshold_bits: u128,
        dust_archival_epochs: u64,
        cap: usize,
    ) -> usize {
        if self.dormancy_index.is_empty() || cap == 0 {
            return 0;
        }
        let effective_dust_epochs = if dust_threshold_bits > 0 && dust_archival_epochs > 0 {
            if dormancy_epochs > 0 {
                dust_archival_epochs.min(dormancy_epochs)
            } else {
                dust_archival_epochs
            }
        } else {
            0
        };
        let funded_ready = dormancy_epochs > 0 && epoch >= dormancy_epochs;
        let dust_ready = effective_dust_epochs > 0 && epoch >= effective_dust_epochs;
        let empty_ready = empty_account_epochs > 0 && epoch >= empty_account_epochs;
        if !funded_ready && !dust_ready && !empty_ready {
            return 0;
        }
        let min_addr = Address::from_bytes([0x00; 32]);
        let max_addr = Address::from_bytes([0xFF; 32]);
        let mut count = 0usize;

        let empty_cutoff = if empty_account_epochs > 0 {
            empty_ready.then(|| epoch - empty_account_epochs)
        } else {
            funded_ready.then(|| epoch - dormancy_epochs)
        };
        if let Some(cutoff) = empty_cutoff {
            let rem = cap.saturating_sub(count);
            if rem == 0 {
                return count;
            }
            count += self
                .dormancy_index
                .range((0u8, 0u64, min_addr)..=(0u8, cutoff, max_addr))
                .take(rem)
                .count();
        }

        let dust_cutoff = dust_ready.then(|| epoch - effective_dust_epochs);
        let funded_cutoff = funded_ready.then(|| epoch - dormancy_epochs);
        let max_opt = |a: Option<u64>, b: Option<u64>| match (a, b) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (Some(x), None) | (None, Some(x)) => Some(x),
            (None, None) => None,
        };

        if dust_threshold_bits == DUST_ACCOUNT_THRESHOLD_BITS {
            let t1_cutoff = if effective_dust_epochs > 0 {
                dust_cutoff
            } else {
                funded_cutoff
            };
            if let Some(cutoff) = t1_cutoff {
                let rem = cap.saturating_sub(count);
                if rem == 0 {
                    return count;
                }
                count += self
                    .dormancy_index
                    .range((1u8, 0u64, min_addr)..=(1u8, cutoff, max_addr))
                    .take(rem)
                    .count();
            }
            if let Some(cutoff) = funded_cutoff {
                let rem = cap.saturating_sub(count);
                if rem == 0 {
                    return count;
                }
                count += self
                    .dormancy_index
                    .range((2u8, 0u64, min_addr)..=(2u8, cutoff, max_addr))
                    .take(rem)
                    .count();
            }
        } else {
            let t1_cutoff = max_opt(dust_cutoff, funded_cutoff);
            if let Some(cutoff) = t1_cutoff {
                for &(_, _, addr) in self
                    .dormancy_index
                    .range((1u8, 0u64, min_addr)..=(1u8, cutoff, max_addr))
                    .take(cap.saturating_sub(count).saturating_mul(4).max(1_024))
                {
                    if count >= cap {
                        return count;
                    }
                    if let Some(sp) = self.accounts.get(&addr) {
                        let age = epoch.saturating_sub(sp.state.last_touched_epoch.0);
                        let bal_bits = sp.state.balance.bits();
                        let eligible = if bal_bits > 0
                            && bal_bits < dust_threshold_bits
                            && effective_dust_epochs > 0
                        {
                            dust_ready && age >= effective_dust_epochs
                        } else {
                            funded_ready && age >= dormancy_epochs
                        };
                        if eligible {
                            count += 1;
                        }
                    }
                }
            }
            let t2_cutoff = if dust_threshold_bits > DUST_ACCOUNT_THRESHOLD_BITS {
                max_opt(dust_cutoff, funded_cutoff)
            } else {
                funded_cutoff
            };
            if let Some(cutoff) = t2_cutoff {
                for &(_, _, addr) in self
                    .dormancy_index
                    .range((2u8, 0u64, min_addr)..=(2u8, cutoff, max_addr))
                    .take(cap.saturating_sub(count).saturating_mul(4).max(1_024))
                {
                    if count >= cap {
                        return count;
                    }
                    if let Some(sp) = self.accounts.get(&addr) {
                        let age = epoch.saturating_sub(sp.state.last_touched_epoch.0);
                        let bal_bits = sp.state.balance.bits();
                        let eligible = if bal_bits > 0
                            && bal_bits < dust_threshold_bits
                            && effective_dust_epochs > 0
                        {
                            dust_ready && age >= effective_dust_epochs
                        } else {
                            funded_ready && age >= dormancy_epochs
                        };
                        if eligible {
                            count += 1;
                        }
                    }
                }
            }
        }
        count
    }

    /// Selects up to `max_select` dormant archivable accounts in `O(k)` time strictly from expired
    /// buckets in [`Self::dormancy_index`] — NEVER scanning active accounts (`[S2-CRIT-1]`).
    ///
    /// Processes oldest-dormant empty (`tier 0`), then dust (`tier 1`), then funded (`tier 2`)
    /// accounts, filtering out excluded/protected accounts and accurately handling custom
    /// `dust_threshold_bits` values above or below [`DUST_ACCOUNT_THRESHOLD_BITS`].
    #[allow(clippy::too_many_arguments)]
    pub fn select_dormant_archivable_bucketed(
        &self,
        epoch: u64,
        dormancy_epochs: u64,
        empty_account_epochs: u64,
        dust_threshold_bits: u128,
        dust_archival_epochs: u64,
        max_select: usize,
        excluded: &BTreeSet<Address>,
    ) -> Vec<Address> {
        if self.accounts.is_empty() || max_select == 0 {
            return Vec::new();
        }
        let effective_dust_epochs = if dust_threshold_bits > 0 && dust_archival_epochs > 0 {
            if dormancy_epochs > 0 {
                dust_archival_epochs.min(dormancy_epochs)
            } else {
                dust_archival_epochs
            }
        } else {
            0
        };
        let funded_ready = dormancy_epochs > 0 && epoch >= dormancy_epochs;
        let dust_ready = effective_dust_epochs > 0 && epoch >= effective_dust_epochs;
        let empty_ready = empty_account_epochs > 0 && epoch >= empty_account_epochs;
        if !funded_ready && !dust_ready && !empty_ready {
            return Vec::new();
        }

        let dust_cutoff = dust_ready.then(|| epoch - effective_dust_epochs);
        let funded_cutoff = funded_ready.then(|| epoch - dormancy_epochs);
        let max_opt = |a: Option<u64>, b: Option<u64>| match (a, b) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (Some(x), None) | (None, Some(x)) => Some(x),
            (None, None) => None,
        };

        // Determine per-tier expiry cutoffs matching `dormant_archivable_accounts_with_dust_tier`,
        // widening Tier 1 / Tier 2 when a custom `dust_threshold_bits` differs from the index tier
        // boundary (`DUST_ACCOUNT_THRESHOLD_BITS`).
        let tier_cutoffs: [(u8, Option<u64>); 3] = [
            (
                0,
                if empty_account_epochs > 0 {
                    empty_ready.then(|| epoch - empty_account_epochs)
                } else {
                    funded_cutoff
                },
            ),
            (
                1,
                if effective_dust_epochs > 0 {
                    max_opt(dust_cutoff, funded_cutoff)
                } else {
                    funded_cutoff
                },
            ),
            (
                2,
                if dust_threshold_bits > DUST_ACCOUNT_THRESHOLD_BITS {
                    max_opt(dust_cutoff, funded_cutoff)
                } else {
                    funded_cutoff
                },
            ),
        ];

        let min_addr = Address::from_bytes([0x00; 32]);
        let max_addr = Address::from_bytes([0xFF; 32]);
        let bounded_select = max_select.min(MAX_EPOCH_ARCHIVAL_SWEEP);
        let max_inspect = bounded_select.saturating_mul(8).max(4_096);
        let mut inspected = 0usize;
        let mut out = Vec::with_capacity(bounded_select.min(MAX_ARCHIVE_BATCH));
        let fast_protection = self.account_protection_index_in_sync();
        let mut protected_cache: Option<BTreeSet<Address>> = None;

        for (tier, cutoff_opt) in tier_cutoffs {
            let Some(cutoff) = cutoff_opt else {
                continue;
            };
            for &(_, _, addr) in self
                .dormancy_index
                .range((tier, 0u64, min_addr)..=(tier, cutoff, max_addr))
            {
                if out.len() >= bounded_select || inspected >= max_inspect {
                    return out;
                }
                inspected += 1;
                if excluded.contains(&addr)
                    || self.vaults.contains_key(&addr)
                    || self.legacy_states.contains_key(&addr)
                    || self.estate_escrows.contains_key(&addr)
                {
                    continue;
                }
                let Some(sp) = self.accounts.get(&addr) else {
                    continue;
                };
                let age = epoch.saturating_sub(sp.state.last_touched_epoch.0);
                let bal_bits = sp.state.balance.bits();
                let inactive_enough = if bal_bits == 0 && empty_account_epochs > 0 {
                    empty_ready && age >= empty_account_epochs
                } else if bal_bits > 0
                    && bal_bits < dust_threshold_bits
                    && effective_dust_epochs > 0
                {
                    dust_ready && age >= effective_dust_epochs
                } else {
                    funded_ready && age >= dormancy_epochs
                };
                if !inactive_enough {
                    continue;
                }
                if fast_protection {
                    if self.is_account_protected_fast(&addr) {
                        continue;
                    }
                } else {
                    let protected =
                        protected_cache.get_or_insert_with(|| self.collect_protected_accounts());
                    if protected.contains(&addr) {
                        continue;
                    }
                }
                out.push(addr);
            }
        }
        out
    }

    /// Runs a full proportional `ArchiveMode::RootOnly` sweep across expired dormancy buckets in
    /// `O(k)` time (`[S2-CRIT-1]`, `[C-02]`), batching evictions into `MAX_ARCHIVE_BATCH` chunks
    /// and returning `(archived_batch_roots, dust_swept_delta_bits, total_accounts_evicted)`.
    #[allow(clippy::too_many_arguments)]
    pub fn archive_dormant_root_only_batches(
        &mut self,
        epoch: u64,
        dormancy_epochs: u64,
        empty_account_epochs: u64,
        dust_threshold_bits: u128,
        dust_archival_epochs: u64,
        min_resurrection_fee: Amount,
        evict_key_bundles: bool,
        excluded: &BTreeSet<Address>,
        update_tree: bool,
    ) -> Result<(Vec<ArchivedBatchRoot>, u128, usize), &'static str> {
        let dormant_count = self.dormant_archivable_count(
            epoch,
            dormancy_epochs,
            empty_account_epochs,
            dust_threshold_bits,
            dust_archival_epochs,
        );
        let budget = proportional_archival_sweep_limit(dormant_count);
        if budget == 0 {
            return Ok((Vec::new(), 0, 0));
        }
        let victims = self.select_dormant_archivable_bucketed(
            epoch,
            dormancy_epochs,
            empty_account_epochs,
            dust_threshold_bits,
            dust_archival_epochs,
            budget,
            excluded,
        );
        if victims.is_empty() {
            return Ok((Vec::new(), 0, 0));
        }
        let dust_before = self.dust_swept_bits;
        let mut roots = Vec::new();
        let mut evicted = 0usize;
        for chunk in victims.chunks(MAX_ARCHIVE_BATCH) {
            let before_accounts = self.accounts.len();
            if let Some((batch_root, _)) = self.archive_accounts_root_only(
                chunk,
                EpochId(epoch),
                min_resurrection_fee,
                evict_key_bundles,
                update_tree,
            )? {
                roots.push(batch_root);
            }
            evicted += before_accounts.saturating_sub(self.accounts.len());
        }
        let dust_delta = self.dust_swept_bits.saturating_sub(dust_before);
        Ok((roots, dust_delta, evicted))
    }

    /// Deterministically selects up to `max_batch` (`<= MAX_ARCHIVE_BATCH`) hot Accounts that have
    /// had zero signed activity for `>= dormancy_epochs` (`25 years` on Mainnet) and hold no
    /// active Vault, Legacy Split plan, estate escrow, open DEX order, or `@name.xcr` handle
    /// (`docs/SELF_REGULATION.md` §3.2 `SR-09`).
    pub fn dormant_archivable_accounts(
        &self,
        epoch: u64,
        seal_time_unix: u64,
        dormancy_epochs: u64,
        max_batch: usize,
        excluded: &BTreeSet<Address>,
    ) -> Vec<Address> {
        self.dormant_archivable_accounts_with_empty_window(
            epoch,
            seal_time_unix,
            dormancy_epochs,
            0,
            max_batch,
            excluded,
        )
    }

    /// Like [`Self::dormant_archivable_accounts`], with:
    /// - an empty-account archival window (`empty_account_epochs`, `30 days = 43,200` on Mainnet)
    ///   for zero-balance Accounts (`docs/SELF_REGULATION.md` `SR-14`),
    /// - a dust-tier archival window ([`DUST_ACCOUNT_ARCHIVAL_EPOCHS`] = `90 days` for non-zero
    ///   balances `<` [`DUST_ACCOUNT_THRESHOLD_BITS`] = `0.001 XCR`) when `empty_account_epochs > 0`
    ///   so 1B 1-bit dust accounts cannot pin hot RAM for 25 years, and
    /// - `dormancy_epochs` (`25 years` on Mainnet) for Accounts holding `>= 0.001 XCR`.
    pub fn dormant_archivable_accounts_with_empty_window(
        &self,
        epoch: u64,
        _seal_time_unix: u64,
        dormancy_epochs: u64,
        empty_account_epochs: u64,
        max_batch: usize,
        excluded: &BTreeSet<Address>,
    ) -> Vec<Address> {
        let (out, _) = self.dormant_archivable_accounts_indexed(
            epoch,
            dormancy_epochs,
            empty_account_epochs,
            max_batch,
            usize::MAX,
            None,
            excluded,
        );
        out
    }

    /// Bounded-scan selector for dormant archivable accounts using
    /// `AccountState::last_touched_epoch` (eliminating the `current_day == 0` permanent exemption).
    ///
    /// When `empty_account_epochs > 0`, also applies the dust archival tier
    /// (`0 < balance < DUST_ACCOUNT_THRESHOLD_BITS` after `DUST_ACCOUNT_ARCHIVAL_EPOCHS`).
    /// Scans at most `max_scan` accounts starting strictly after `cursor`, returning
    /// `(selected_addresses, next_cursor)`. At most `max_batch.clamp(1, MAX_ARCHIVE_BATCH)`
    /// addresses are returned per call.
    #[allow(clippy::too_many_arguments)]
    pub fn dormant_archivable_accounts_indexed(
        &self,
        epoch: u64,
        dormancy_epochs: u64,
        empty_account_epochs: u64,
        max_batch: usize,
        max_scan: usize,
        cursor: Option<Address>,
        excluded: &BTreeSet<Address>,
    ) -> (Vec<Address>, Option<Address>) {
        let dust_epochs = if empty_account_epochs > 0 {
            DUST_ACCOUNT_ARCHIVAL_EPOCHS
        } else {
            0
        };
        self.dormant_archivable_accounts_with_dust_tier(
            epoch,
            dormancy_epochs,
            empty_account_epochs,
            DUST_ACCOUNT_THRESHOLD_BITS,
            dust_epochs,
            max_batch,
            max_scan,
            cursor,
            excluded,
        )
    }

    /// Bounded-scan selector with explicit empty-account, dust-tier, and full-balance dormancy
    /// horizons.
    #[allow(clippy::too_many_arguments)]
    pub fn dormant_archivable_accounts_with_dust_tier(
        &self,
        epoch: u64,
        dormancy_epochs: u64,
        empty_account_epochs: u64,
        dust_threshold_bits: u128,
        dust_archival_epochs: u64,
        max_batch: usize,
        max_scan: usize,
        cursor: Option<Address>,
        excluded: &BTreeSet<Address>,
    ) -> (Vec<Address>, Option<Address>) {
        if self.accounts.is_empty() || max_scan == 0 {
            return (Vec::new(), None);
        }
        let effective_dust_epochs = if dust_threshold_bits > 0 && dust_archival_epochs > 0 {
            if dormancy_epochs > 0 {
                dust_archival_epochs.min(dormancy_epochs)
            } else {
                dust_archival_epochs
            }
        } else {
            0
        };
        let funded_ready = dormancy_epochs > 0 && epoch >= dormancy_epochs;
        let dust_ready = effective_dust_epochs > 0 && epoch >= effective_dust_epochs;
        let empty_ready = empty_account_epochs > 0 && epoch >= empty_account_epochs;
        if !funded_ready && !dust_ready && !empty_ready {
            return (Vec::new(), None);
        }
        let cap = max_batch.clamp(1, MAX_ARCHIVE_BATCH);
        let range = match cursor {
            Some(c) => self
                .accounts
                .range((core::ops::Bound::Excluded(c), core::ops::Bound::Unbounded)),
            None => self.accounts.range(..),
        };
        let mut out = Vec::new();
        let mut last_seen = None;
        let mut scanned = 0usize;
        let fast_protection = self.account_protection_index_in_sync();
        let mut protected_cache: Option<BTreeSet<Address>> = None;

        for (&addr, sp) in range {
            if out.len() >= cap || scanned >= max_scan {
                break;
            }
            scanned += 1;
            last_seen = Some(addr);
            if excluded.contains(&addr)
                || self.vaults.contains_key(&addr)
                || self.legacy_states.contains_key(&addr)
                || self.estate_escrows.contains_key(&addr)
            {
                continue;
            }
            let age = epoch.saturating_sub(sp.state.last_touched_epoch.0);
            let bal_bits = sp.state.balance.bits();
            let inactive_enough = if bal_bits == 0 && empty_account_epochs > 0 {
                empty_ready && age >= empty_account_epochs
            } else if bal_bits > 0 && bal_bits < dust_threshold_bits && effective_dust_epochs > 0 {
                dust_ready && age >= effective_dust_epochs
            } else {
                funded_ready && age >= dormancy_epochs
            };
            if !inactive_enough {
                continue;
            }
            if fast_protection {
                if self.is_account_protected_fast(&addr) {
                    continue;
                }
            } else {
                let protected =
                    protected_cache.get_or_insert_with(|| self.collect_protected_accounts());
                if protected.contains(&addr) {
                    continue;
                }
            }
            out.push(addr);
        }
        let next_cursor = if scanned >= max_scan || out.len() >= cap {
            last_seen
        } else {
            None
        };
        (out, next_cursor)
    }

    fn collect_protected_accounts(&self) -> BTreeSet<Address> {
        let mut protected: BTreeSet<Address> = BTreeSet::new();
        for h in self.handles.values() {
            protected.insert(h.owner);
        }
        for o in self.book_orders.values() {
            if !o.closed && o.remaining_units > 0 {
                protected.insert(o.maker);
            }
        }
        for a in self.offline_allowances.values() {
            if !a.closed {
                protected.insert(a.owner);
                for c in &a.claims {
                    protected.insert(c.recipient);
                }
            }
        }
        for h in self.htlcs.values() {
            if h.status == 0 {
                protected.insert(h.sender);
                protected.insert(h.recipient);
            }
        }
        for ch in self.pay_channels.values() {
            if !ch.closed {
                protected.insert(ch.payer);
                protected.insert(ch.payee);
            }
        }
        for m in self.recurring_mandates.values() {
            if !m.closed {
                protected.insert(m.payer);
                protected.insert(m.payee);
            }
        }
        for s in self.cancellable_sends.values() {
            if s.is_pending() {
                protected.insert(s.sender);
                protected.insert(s.recipient);
            }
        }
        for hp in self.held_payments.values() {
            if !hp.closed {
                protected.insert(hp.sender);
                protected.insert(hp.recipient);
            }
        }
        for d in self.drops.values() {
            if d.remaining_claims > 0 {
                protected.insert(d.creator);
            }
        }
        for gp in self.group_pledges.values() {
            if gp.status == 0 {
                protected.insert(gp.creator);
                protected.insert(gp.beneficiary);
                for (backer, _) in &gp.pledges {
                    protected.insert(*backer);
                }
            }
        }
        for mp in self.milestone_pledges.values() {
            if mp.held_bits() > 0 || mp.status == 0 {
                protected.insert(mp.creator);
                protected.insert(mp.beneficiary);
                for (backer, _) in &mp.pledges {
                    protected.insert(*backer);
                }
                for (backer, _) in &mp.owed {
                    protected.insert(*backer);
                }
            }
        }
        for (&(owner, _), &units) in &self.asset_balances {
            if units > 0 {
                protected.insert(owner);
            }
        }
        for (&(provider, _), &shares) in &self.amm_lp_shares {
            if shares > 0 {
                protected.insert(provider);
            }
        }
        for sv in self.script_vaults.values() {
            if !sv.spent {
                protected.insert(sv.depositor);
            }
        }
        for d in self.deeds.values() {
            protected.insert(d.owner);
        }
        for o in self.swap_offers.values() {
            protected.insert(o.maker_address);
        }
        for e in self.extensions.values() {
            protected.insert(e.owner);
        }
        for t in self.tokens.values() {
            protected.insert(t.issuer);
        }
        for (&owner, gk) in &self.guardian_keys {
            protected.insert(owner);
            protected.insert(gk.owner);
        }
        for (&owner, cop) in &self.cancel_copilots {
            if !cop.is_empty() {
                protected.insert(owner);
                protected.insert(cop.owner);
            }
        }
        for (&owner, df) in &self.deposit_filters {
            protected.insert(owner);
            protected.insert(df.owner);
        }
        for (&obj_id, &owner) in &self.state_bond_lock_owners {
            if self.state_bond_locks.get(&obj_id).copied().unwrap_or(0) > 0 {
                protected.insert(owner);
            }
        }
        for (&(owner, _), policy) in &self.agent_quota_policies {
            if !policy.revoked_by_owner {
                protected.insert(owner);
            }
        }
        protected
    }

    /// Computes the exact `(ordered_victims, fallback_victims)` that
    /// [`Self::prune_superseded_fast_tx_ids`] would remove for `max_recent`, without mutating
    /// `self` (used by both [`Self::prune_superseded_fast_tx_ids`] and [`crate::undo::LedgerUndoLog`]).
    pub(crate) fn preview_prune_superseded_fast_tx_ids(
        &self,
        max_recent: usize,
    ) -> (Vec<(EpochId, Hash32)>, Vec<Hash32>) {
        if self.finalized_txs.len() <= max_recent {
            return (Vec::new(), Vec::new());
        }
        let non_nullifier_count = self
            .finalized_txs
            .iter()
            .filter(|tx_id| !self.spent_nullifiers.contains(*tx_id))
            .count();
        if non_nullifier_count <= max_recent {
            return (Vec::new(), Vec::new());
        }
        let remaining_to_evict = non_nullifier_count - max_recent;
        let ordered_victims: Vec<(EpochId, Hash32)> = self
            .finalized_tx_order
            .iter()
            .filter(|(_, tx_id)| {
                !self.spent_nullifiers.contains(tx_id) && self.finalized_txs.contains(tx_id)
            })
            .take(remaining_to_evict)
            .copied()
            .collect();
        let left = remaining_to_evict.saturating_sub(ordered_victims.len());
        let fallback = if left > 0 {
            let ordered_set: BTreeSet<Hash32> = ordered_victims.iter().map(|(_, tx)| *tx).collect();
            self.finalized_txs
                .iter()
                .filter(|tx_id| {
                    !self.spent_nullifiers.contains(*tx_id) && !ordered_set.contains(*tx_id)
                })
                .take(left)
                .copied()
                .collect()
        } else {
            Vec::new()
        };
        (ordered_victims, fallback)
    }

    /// Evicts the **oldest** superseded non-nullifier transaction IDs from `finalized_txs` until at
    /// most `max_recent` non-nullifier entries remain, while retaining every `tx_id` present in
    /// `spent_nullifiers` so checkpoint compaction never loses its `anchor_tx` (`SR-15`).
    ///
    /// Uses `finalized_tx_order` (`(EpochId, Hash32)`) so eviction drops oldest-epoch entries first
    /// rather than lexicographically lowest hashes. Any entries inserted directly into
    /// `finalized_txs` without updating `finalized_tx_order` are evicted last as a fallback.
    pub fn prune_superseded_fast_tx_ids(&mut self, max_recent: usize) -> usize {
        self.prune_superseded_fast_tx_ids_mem(max_recent, true)
    }

    /// Like [`Self::prune_superseded_fast_tx_ids`], optionally updating `state_tree` for removed
    /// `(epoch, tx_id)` entries in `finalized_tx_order` (`S-01`).
    pub(crate) fn prune_superseded_fast_tx_ids_mem(
        &mut self,
        max_recent: usize,
        update_acc: bool,
    ) -> usize {
        let (ordered_victims, fallback) = self.preview_prune_superseded_fast_tx_ids(max_recent);
        let mut evicted_count = 0usize;
        for (ep, tx_id) in ordered_victims {
            if self.finalized_tx_order.remove(&(ep, tx_id)) && update_acc {
                self.state_tree
                    .remove(&crate::state_leaves::finalized_tx_order_leaf_hash(
                        ep, &tx_id,
                    ));
            }
            if self.finalized_txs.remove(&tx_id) {
                evicted_count += 1;
            }
        }
        for tx_id in fallback {
            if self.finalized_txs.remove(&tx_id) {
                evicted_count += 1;
            }
        }
        evicted_count
    }

    /// The archive and shielded-pool era state as one or more canonical records, for compaction
    /// and catch-up sync (`WAL Audit C-4`).
    pub fn push_archive_snapshot(&self, out: &mut Vec<WalRecord>) {
        if !self.archive_roots.is_empty() || !self.archived_stubs.is_empty() {
            let roots: Vec<(Hash32, u32)> =
                self.archive_roots.iter().map(|(r, &n)| (*r, n)).collect();
            let stubs: Vec<(Address, ArchivedAccountStub)> =
                self.archived_stubs.iter().map(|(a, s)| (*a, *s)).collect();
            let mut root_chunks = roots.chunks(EMIT_SNAPSHOT_CHUNK);
            let mut stub_chunks = stubs.chunks(EMIT_SNAPSHOT_CHUNK);
            loop {
                let (r, s) = (root_chunks.next(), stub_chunks.next());
                if r.is_none() && s.is_none() {
                    break;
                }
                out.push(WalRecord::Archive(ArchiveRecord::Snapshot {
                    roots: r.unwrap_or_default().to_vec(),
                    stubs: s.unwrap_or_default().to_vec(),
                }));
            }
        }

        for batch in self.archived_batch_roots.values() {
            if batch.leaf_count > 0 {
                out.push(WalRecord::RecordArchivedBatchRoot { batch: *batch });
            }
        }

        if !self.revived_account_nonces.is_empty() {
            let entries: Vec<(Address, EpochId, u64)> = self
                .revived_account_nonces
                .iter()
                .map(|(&addr, &(ep, floor))| (addr, ep, floor))
                .collect();
            for chunk in entries.chunks(crate::wal_record::MAX_REVIVED_NONCES_PER_RECORD) {
                out.push(WalRecord::SetRevivedAccountNonces {
                    entries: chunk.to_vec(),
                });
            }
        }

        let has_extended = self.root_only_min_post_archive_nonce > 0
            || self.root_only_archive_epoch_waterline.0 > 0
            || self.dust_swept_bits > 0
            || self.next_archive_seq > 0
            || !self.retired_era_archives.is_empty()
            || !self.pq_pool_frozen_era_roots.is_empty()
            || !self.pq_pool_era_retired_at.is_empty()
            || !self.retired_era_backup_roots_384.is_empty();
        if !has_extended {
            return;
        }

        let retired_eras: Vec<RetiredEraRecord> =
            self.retired_era_archives.values().copied().collect();
        let frozen_roots: Vec<Hash32> = self.pq_pool_frozen_era_roots.iter().copied().collect();
        let era_retired_at: Vec<(u32, u64)> = self
            .pq_pool_era_retired_at
            .iter()
            .map(|(&era, &ep)| (era, ep))
            .collect();
        let retired_backup_roots: Vec<(u32, [u8; 48])> = self
            .retired_era_backup_roots_384
            .iter()
            .filter(|(_, r)| **r != [0u8; 48])
            .map(|(&era, &root)| (era, root))
            .collect();

        let retired_chunks: Vec<&[RetiredEraRecord]> =
            retired_eras.chunks(EMIT_EXTENDED_SNAPSHOT_CHUNK).collect();
        let frozen_chunks: Vec<&[Hash32]> =
            frozen_roots.chunks(EMIT_EXTENDED_SNAPSHOT_CHUNK).collect();
        let era_chunks: Vec<&[(u32, u64)]> = era_retired_at
            .chunks(EMIT_EXTENDED_SNAPSHOT_CHUNK)
            .collect();
        let backup_chunks: Vec<&[(u32, [u8; 48])]> = retired_backup_roots
            .chunks(EMIT_EXTENDED_SNAPSHOT_CHUNK)
            .collect();
        let records = retired_chunks
            .len()
            .max(frozen_chunks.len())
            .max(era_chunks.len())
            .max(backup_chunks.len())
            .max(1);

        for i in 0..records {
            out.push(WalRecord::Archive(ArchiveRecord::StateSnapshot {
                root_only_min_post_archive_nonce: self.root_only_min_post_archive_nonce,
                root_only_archive_epoch_waterline: self.root_only_archive_epoch_waterline,
                dust_swept_bits: self.dust_swept_bits,
                next_archive_seq: self.next_archive_seq,
                retired_era_archives: retired_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                pq_pool_frozen_era_roots: frozen_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                pq_pool_era_retired_at: era_chunks.get(i).map_or(Vec::new(), |c| c.to_vec()),
                retired_era_backup_roots_384: backup_chunks
                    .get(i)
                    .map_or(Vec::new(), |c| c.to_vec()),
            }));
        }
    }
}

/// Epoch-windowed spent-nullifier cold accumulator (`docs/LONG_TERM_SUSTAINABILITY.md` #2,
/// `S3-14`): compacts historical non-pool nullifier batches out of hot `BTreeSet<Hash32>` RAM into
/// immutable 32-byte sorted Merkle roots (`O(log2 N)` membership proofs).
#[derive(Clone, Debug)]
pub struct EpochNullifierArchive {
    sorted_nullifiers: Vec<Hash32>,
    levels: Vec<Vec<Hash32>>,
}

impl EpochNullifierArchive {
    pub fn build(mut nullifiers: Vec<Hash32>) -> Option<Self> {
        if nullifiers.is_empty() {
            return None;
        }
        nullifiers.sort_unstable();
        nullifiers.dedup();
        let empty = domain_hash("XCR.NULLIFIER_ARCHIVE.EMPTY.V1", &[]);
        let padded = nullifiers.len().max(2).next_power_of_two();
        let mut lvl0 = Vec::with_capacity(padded);
        for nf in &nullifiers {
            lvl0.push(domain_hash(
                "XCR.NULLIFIER_ARCHIVE.LEAF.V1",
                &[nf.as_bytes()],
            ));
        }
        lvl0.resize(padded, empty);
        let mut levels = vec![lvl0];
        while let Some(prev) = levels.last() {
            if prev.len() <= 1 {
                break;
            }
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.as_chunks::<2>().0 {
                next.push(domain_hash(
                    "XCR.NULLIFIER_ARCHIVE.NODE.V1",
                    &[pair[0].as_bytes(), pair[1].as_bytes()],
                ));
            }
            levels.push(next);
        }
        Some(Self {
            sorted_nullifiers: nullifiers,
            levels,
        })
    }

    /// Number of unique nullifiers committed in this archive batch.
    #[inline]
    pub fn len(&self) -> usize {
        self.sorted_nullifiers.len()
    }

    /// Returns `true` if this archive contains zero nullifiers.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.sorted_nullifiers.is_empty()
    }

    #[inline]
    pub fn root(&self) -> Hash32 {
        self.levels
            .last()
            .and_then(|top| top.first())
            .copied()
            .unwrap_or(Hash32::ZERO)
    }

    pub fn prove_membership(&self, nullifier: &Hash32) -> Option<(u64, Vec<Hash32>)> {
        let pos = self.sorted_nullifiers.binary_search(nullifier).ok()?;
        let depth = self.levels.len().saturating_sub(1);
        let mut siblings = Vec::with_capacity(depth);
        let mut idx = pos;
        for lvl in self.levels.iter().take(depth) {
            siblings.push(*lvl.get(idx ^ 1)?);
            idx >>= 1;
        }
        Some((pos as u64, siblings))
    }

    #[must_use]
    pub fn verify_membership(
        nullifier: &Hash32,
        leaf_index: u64,
        siblings: &[Hash32],
        expected_root: &Hash32,
    ) -> bool {
        if *expected_root == Hash32::ZERO
            || siblings.is_empty()
            || siblings.len() > MAX_ARCHIVE_PROOF_DEPTH
            || leaf_index >= (1u64 << siblings.len())
        {
            return false;
        }
        let mut cur = domain_hash("XCR.NULLIFIER_ARCHIVE.LEAF.V1", &[nullifier.as_bytes()]);
        let mut idx = leaf_index;
        for sib in siblings {
            cur = if (idx & 1) == 0 {
                domain_hash(
                    "XCR.NULLIFIER_ARCHIVE.NODE.V1",
                    &[cur.as_bytes(), sib.as_bytes()],
                )
            } else {
                domain_hash(
                    "XCR.NULLIFIER_ARCHIVE.NODE.V1",
                    &[sib.as_bytes(), cur.as_bytes()],
                )
            };
            idx >>= 1;
        }
        &cur == expected_root
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_primitives::VaultState;

    fn test_pubkey(tag: u8) -> (Address, PublicKey) {
        let pk = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32::from_bytes([tag; 32]),
        };
        (pk.to_address(), pk)
    }

    #[test]
    fn empty_account_archival_selects_30d_empty_and_spares_funded_until_25y() {
        let mut state = LedgerState::new();
        let limit = Amount::from_bits(1_000_000);

        let (empty_idle, pk1) = test_pubkey(1);
        let mut empty_idle_state = AccountState::new(Amount::ZERO, limit);
        empty_idle_state.last_touched_epoch = EpochId(1_440);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: empty_idle,
                public_key: pk1,
                state: empty_idle_state,
            },
            true,
        );

        let (empty_recent, pk2) = test_pubkey(2);
        let mut recent_pstate = AccountState::new(Amount::ZERO, limit);
        recent_pstate.last_touched_epoch = EpochId(10 * 1_440);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: empty_recent,
                public_key: pk2,
                state: recent_pstate,
            },
            true,
        );

        let (empty_with_vault, pk3) = test_pubkey(3);
        let mut empty_vault_state = AccountState::new(Amount::ZERO, limit);
        empty_vault_state.last_touched_epoch = EpochId(1_440);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: empty_with_vault,
                public_key: pk3,
                state: empty_vault_state,
            },
            true,
        );
        state.vaults.insert(
            empty_with_vault,
            VaultState::new(Amount::from_bits(5_000), 0, 0, Hash32::ZERO),
        );

        let (funded_idle, pk4) = test_pubkey(4);
        let mut funded_idle_state = AccountState::new(Amount::from_bits(1), limit);
        funded_idle_state.last_touched_epoch = EpochId(1_440);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: funded_idle,
                public_key: pk4,
                state: funded_idle_state,
            },
            true,
        );

        let dormancy_25y = 13_140_000u64;
        let empty_30d = 43_200u64;
        let excluded = BTreeSet::new();

        // At 32 days (past day 2 + 30 days): empty_idle is eligible, while empty_recent (active on day 10),
        // empty_with_vault, and funded_idle are spared.
        let epoch_32d = 46_080u64;
        let at_32d = state.dormant_archivable_accounts_with_empty_window(
            epoch_32d,
            epoch_32d * 60,
            dormancy_25y,
            empty_30d,
            MAX_ARCHIVE_BATCH,
            &excluded,
        );
        assert_eq!(at_32d, vec![empty_idle]);
        assert!(
            state
                .dormant_archivable_accounts(
                    epoch_32d,
                    epoch_32d * 60,
                    dormancy_25y,
                    MAX_ARCHIVE_BATCH,
                    &excluded
                )
                .is_empty()
        );

        // At 42 days (past day 11 + 30 days): both empty Accounts without contracts are selected,
        // while funded_idle remains hot.
        let epoch_42d = 60_480u64;
        let mut expected_42d = vec![empty_idle, empty_recent];
        expected_42d.sort();
        let at_42d = state.dormant_archivable_accounts_with_empty_window(
            epoch_42d,
            epoch_42d * 60,
            dormancy_25y,
            empty_30d,
            MAX_ARCHIVE_BATCH,
            &excluded,
        );
        assert_eq!(at_42d, expected_42d);

        // At 25 years + 2 days: funded_idle becomes eligible alongside the empty Accounts; Vault owner stays hot.
        let epoch_25y = dormancy_25y + 2_880;
        let mut expected_25y = vec![empty_idle, empty_recent, funded_idle];
        expected_25y.sort();
        let at_25y = state.dormant_archivable_accounts_with_empty_window(
            epoch_25y,
            epoch_25y * 60,
            dormancy_25y,
            empty_30d,
            MAX_ARCHIVE_BATCH,
            &excluded,
        );
        assert_eq!(at_25y, expected_25y);
    }

    #[test]
    fn prune_superseded_fast_tx_ids_preserves_state_root_and_nullifier_anchors() {
        let mut state = LedgerState::new();
        let (addr, pk) = test_pubkey(9);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: addr,
                public_key: pk,
                state: AccountState::new(Amount::from_bits(50_000), Amount::from_bits(50_000)),
            },
            true,
        );

        let anchors = [
            Hash32::from_bytes([0x10; 32]),
            Hash32::from_bytes([0x50; 32]),
            Hash32::from_bytes([0x90; 32]),
        ];
        for anchor in anchors {
            state.insert_nullifier_mem(anchor, true);
            state.finalized_txs.insert(anchor);
        }
        for i in 0..10u8 {
            state
                .finalized_txs
                .insert(Hash32::from_bytes([0xA0 + i; 32]));
        }

        let root_before = state.state_merkle_root();
        assert_eq!(state.finalized_txs.len(), 13);
        assert_eq!(state.prune_superseded_fast_tx_ids(20), 0);

        let evicted = state.prune_superseded_fast_tx_ids(4);
        assert_eq!(evicted, 6);
        assert_eq!(state.finalized_txs.len(), 7);
        for anchor in anchors {
            assert!(
                state.finalized_txs.contains(&anchor),
                "nullifier anchor tx must be retained"
            );
        }
        let remaining_fast = state
            .finalized_txs
            .iter()
            .filter(|tx| !state.spent_nullifiers.contains(*tx))
            .count();
        assert_eq!(remaining_fast, 4);
        assert_eq!(state.state_merkle_root(), root_before);
        assert_eq!(state.prune_superseded_fast_tx_ids(4), 0);
    }

    #[test]
    fn a_dormant_account_is_planned_a_recent_payment_is_not_and_balances_stay() {
        use xcr_crypto::Keypair;

        let mut state = LedgerState::new();
        let limit = Amount::from_bits(1_000_000);
        let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x5a; 32]);
        let dormant_pk = kp.public_key();
        let dormant = dormant_pk.to_address();
        let bundle = kp.hybrid_key_bundle().expect("hybrid bundle").clone();
        let dormant_balance = Amount::from_bits(42_000);
        let mut dormant_state = AccountState::new(dormant_balance, limit);
        dormant_state.last_touched_epoch = EpochId(0);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: dormant,
                public_key: dormant_pk,
                state: dormant_state,
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::PublishKeyBundle {
                address: dormant,
                bundle: bundle.clone(),
            },
            true,
        );

        let (recent, recent_pk) = test_pubkey(2);
        let mut recent_state = AccountState::new(Amount::from_bits(7_000), limit);
        recent_state.last_touched_epoch = EpochId(500);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: recent,
                public_key: recent_pk,
                state: recent_state,
            },
            true,
        );

        let dormancy = 1_000u64;
        let excluded = BTreeSet::new();
        // Seal is at day 2 + 1_000 epochs (= 232_800s): past dormant's day 1 end (172_800s) + 60_000s,
        // before recent's day 3 end (345_600s).
        let planned = state.dormant_archivable_accounts(
            dormancy,
            2 * 86_400 + dormancy * 60,
            dormancy,
            MAX_ARCHIVE_BATCH,
            &excluded,
        );
        assert_eq!(planned, vec![dormant]);
        assert!(!planned.contains(&recent));

        let dormant_before = state.accounts[&dormant].state.balance;
        let recent_before = state.accounts[&recent].state.balance;
        let (record, batch) = state
            .archive_plan(&planned, EpochId(dormancy), true)
            .unwrap()
            .unwrap();
        assert_eq!(state.accounts[&dormant].state.balance, dormant_before);
        assert_eq!(state.accounts[&recent].state.balance, recent_before);
        assert_eq!(
            batch.evicted_key_commitments.get(&dormant),
            Some(&bundle.commitment())
        );
        assert!(state.key_bundles.contains_key(&dormant));

        state.apply_in_memory(record, true);
        assert!(!state.accounts.contains_key(&dormant));
        assert!(!state.key_bundles.contains_key(&dormant));
        assert_eq!(state.accounts[&recent].state.balance, recent_before);
        assert_eq!(
            state.archived_stub(&dormant).unwrap().archived_bits,
            dormant_balance.bits()
        );

        let (leaf, proof) = batch.tree.prove(&dormant).unwrap();
        let revive = state
            .revival_record(batch.tree.root(), &leaf, &proof, Some(&bundle))
            .unwrap();
        state.apply_in_memory(revive, true);
        state
            .restore_evicted_key_bundle(dormant, bundle.clone())
            .unwrap();
        assert_eq!(state.accounts[&dormant].state.balance, dormant_balance);
        assert_eq!(
            state.key_bundles[&dormant].commitment(),
            bundle.commitment()
        );
        assert_eq!(state.accounts[&recent].state.balance, recent_before);
    }

    #[test]
    fn current_day_zero_and_active_contract_accounts_are_never_archived_h2() {
        let mut state = LedgerState::new();
        let limit = Amount::from_bits(1_000_000);
        let seal_unix = 1_900_000_000u64;
        let epoch = 100_000u64;
        let empty_30d = 43_200u64;
        let dormancy_25y = 13_140_000u64;
        let excluded = BTreeSet::new();

        // 1. Freshly touched account (`last_touched_epoch == epoch`) is NOT archived even with
        //    `current_day == 0`, while an untouched account from epoch 0 IS archivable once aged.
        let (uninit, uninit_pk) = test_pubkey(50);
        let mut fresh_state = AccountState::new(Amount::ZERO, limit);
        fresh_state.last_touched_epoch = EpochId(epoch);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: uninit,
                public_key: uninit_pk,
                state: fresh_state,
            },
            true,
        );
        assert!(
            state
                .dormant_archivable_accounts_with_empty_window(
                    epoch,
                    seal_unix,
                    dormancy_25y,
                    empty_30d,
                    MAX_ARCHIVE_BATCH,
                    &excluded,
                )
                .is_empty(),
            "recently touched account must not be archived"
        );

        // 2. Old empty accounts (current_day = 1) that participate in any active contract or
        //    hold tokens/LP shares must all be spared from archival.
        fn add_old_empty(state: &mut LedgerState, limit: Amount, tag: u8) -> (Address, PublicKey) {
            let (addr, pk) = test_pubkey(tag);
            let mut st = AccountState::new(Amount::ZERO, limit);
            st.current_day = 1;
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: addr,
                    public_key: pk,
                    state: st,
                },
                true,
            );
            (addr, pk)
        }

        let (oa_owner, oa_pk) = add_old_empty(&mut state, limit, 60);
        let (oa_recip, _) = add_old_empty(&mut state, limit, 61);
        state.offline_allowances.insert(
            Hash32([60; 32]),
            crate::offline_allowances::StoredOfflineAllowance {
                allowance_id: Hash32([60; 32]),
                owner: oa_owner,
                owner_pubkey: oa_pk,
                amount: Amount::from_bits(1_000),
                pay_until_unix: seal_unix,
                claims_until_unix: seal_unix,
                paid_out: Amount::ZERO,
                double_spent: true,
                closed: false,
                claims: vec![crate::offline_allowances::StoredOfflineClaim {
                    payment_id: Hash32([61; 32]),
                    recipient: oa_recip,
                    counter: 1,
                    slice_start: Amount::ZERO,
                    amount: Amount::from_bits(500),
                    status: crate::offline_allowances::CLAIM_HELD,
                    paid: Amount::ZERO,
                }],
            },
        );

        let (htlc_s, _) = add_old_empty(&mut state, limit, 62);
        let (htlc_r, _) = add_old_empty(&mut state, limit, 63);
        state.htlcs.insert(
            Hash32([62; 32]),
            crate::StoredHtlc {
                escrow_id: Hash32([62; 32]),
                sender: htlc_s,
                recipient: htlc_r,
                amount: Amount::from_bits(100),
                hashlock: Hash32([1; 32]),
                expiry_unix: seal_unix,
                status: 0,
                revealed_preimage: None,
            },
        );

        let (pc_payer, pc_pk) = add_old_empty(&mut state, limit, 64);
        let (pc_payee, _) = add_old_empty(&mut state, limit, 65);
        state.pay_channels.insert(
            Hash32([64; 32]),
            crate::StoredPayChannel {
                channel_id: Hash32([64; 32]),
                payer: pc_payer,
                payer_pubkey: pc_pk,
                payee: pc_payee,
                deposit: Amount::from_bits(100),
                expiry_unix: seal_unix,
                closed: false,
                settled_amount: Amount::ZERO,
            },
        );

        let (rm_payer, rm_pk) = add_old_empty(&mut state, limit, 66);
        let (rm_payee, _) = add_old_empty(&mut state, limit, 67);
        state.recurring_mandates.insert(
            Hash32([66; 32]),
            crate::StoredRecurringMandate {
                mandate_id: Hash32([66; 32]),
                payer: rm_payer,
                payer_pubkey: rm_pk,
                payee: rm_payee,
                max_amount_per_period: Amount::from_bits(100),
                period_secs: 60,
                created_unix: 1,
                expires_unix: seal_unix,
                undo_window_secs: 0,
                deposit_bond: Amount::from_bits(100),
                last_pulled_period: None,
                escrowed_pull: None,
                closed: false,
            },
        );

        let (cs_s, _) = add_old_empty(&mut state, limit, 68);
        let (cs_r, _) = add_old_empty(&mut state, limit, 69);
        state.cancellable_sends.insert(
            Hash32([68; 32]),
            crate::StoredCancellableSend {
                send_id: Hash32([68; 32]),
                sender: cs_s,
                recipient: cs_r,
                amount: Amount::from_bits(100),
                cancel_until_unix: seal_unix,
                status: crate::CANCELLABLE_PENDING,
                copilot_at_creation: None,
            },
        );

        let (hp_s, _) = add_old_empty(&mut state, limit, 70);
        let (hp_r, _) = add_old_empty(&mut state, limit, 71);
        state.held_payments.insert(
            Hash32([70; 32]),
            crate::StoredHeldPayment {
                claim_id: Hash32([70; 32]),
                sender: hp_s,
                recipient: hp_r,
                amount: Amount::from_bits(100),
                expiry_unix: seal_unix,
                closed: false,
            },
        );

        let (drop_creator, _) = add_old_empty(&mut state, limit, 72);
        state.drops.insert(
            Hash32([72; 32]),
            crate::StoredDrop {
                drop_id: Hash32([72; 32]),
                creator: drop_creator,
                each_amount: Amount::from_bits(100),
                remaining_claims: 1,
                claim_key_root: Hash32([2; 32]),
                expiry_unix: seal_unix,
                claimants: Vec::new(),
            },
        );

        let (gp_creator, _) = add_old_empty(&mut state, limit, 73);
        let (gp_ben, _) = add_old_empty(&mut state, limit, 74);
        let (gp_backer, _) = add_old_empty(&mut state, limit, 75);
        state.group_pledges.insert(
            Hash32([73; 32]),
            crate::StoredGroupPledge {
                group_pledge_id: Hash32([73; 32]),
                creator: gp_creator,
                beneficiary: gp_ben,
                title: "gp".to_owned(),
                goal_amount: Amount::from_bits(1_000),
                deadline_unix: seal_unix,
                status: 0,
                pledges: vec![(gp_backer, Amount::from_bits(100))],
            },
        );

        let (mp_creator, _) = add_old_empty(&mut state, limit, 76);
        let (mp_ben, _) = add_old_empty(&mut state, limit, 77);
        let (mp_backer, _) = add_old_empty(&mut state, limit, 78);
        state.milestone_pledges.insert(
            Hash32([76; 32]),
            crate::StoredMilestonePledge {
                group_pledge_id: Hash32([76; 32]),
                creator: mp_creator,
                beneficiary: mp_ben,
                title: "mp".to_owned(),
                goal_amount: Amount::from_bits(1_000),
                deadline_unix: seal_unix,
                status: crate::MILESTONE_OPEN,
                tranches: Vec::new(),
                released_tranches: 0,
                pledges: vec![(mp_backer, Amount::from_bits(100))],
                vetoes: Vec::new(),
                owed: Vec::new(),
                closed_unix: 0,
            },
        );

        let (tok_holder, _) = add_old_empty(&mut state, limit, 79);
        state
            .asset_balances
            .insert((tok_holder, Hash32([79; 32])), 1);

        let (lp_holder, _) = add_old_empty(&mut state, limit, 80);
        state.amm_lp_shares.insert((lp_holder, Hash32([80; 32])), 1);

        let (truly_idle, _) = add_old_empty(&mut state, limit, 81);

        let candidates = state.dormant_archivable_accounts_with_empty_window(
            epoch,
            seal_unix,
            dormancy_25y,
            empty_30d,
            MAX_ARCHIVE_BATCH,
            &excluded,
        );
        assert_eq!(candidates, vec![truly_idle]);
    }

    #[test]
    fn root_only_archival_sweeps_dust_revives_and_separates_same_epoch_nullifiers() {
        let mut state = LedgerState::new();
        let (dust_addr, dust_pk) = test_pubkey(0xA1);
        let (funded_addr, funded_pk) = test_pubkey(0xA2);
        let limit = Amount::from_bits(1_000_000);
        state.upsert_account_mem(
            dust_addr,
            StoredAccount {
                public_key: dust_pk,
                state: AccountState::new(Amount::from_bits(50), limit),
            },
            true,
        );
        state.upsert_account_mem(
            funded_addr,
            StoredAccount {
                public_key: funded_pk,
                state: AccountState::new(Amount::from_bits(5_000), limit),
            },
            true,
        );

        let (batch_root, batch) = state
            .archive_accounts_root_only(
                &[dust_addr, funded_addr],
                EpochId(100),
                Amount::from_bits(1_000),
                true,
                true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(state.dust_swept_bits, 50);
        assert_eq!(batch_root.leaf_count, 1);
        assert_eq!(batch_root.total_archived_bits, 5_000);
        assert!(state.archived_stubs.is_empty());
        assert!(!state.accounts.contains_key(&funded_addr));

        let (leaf1, proof1) = batch.tree.prove(&funded_addr).unwrap();
        // Malleated leaf_index >= 2^siblings.len() must fail.
        let mut bad_proof = proof1.clone();
        bad_proof.leaf_index |= 1 << proof1.siblings.len();
        assert!(!bad_proof.verify(&leaf1, &batch_root.root));

        state
            .revive_from_batch_root(batch_root.root, &leaf1, &proof1, None, true)
            .unwrap();
        assert_eq!(
            state.accounts[&funded_addr].state.balance,
            Amount::from_bits(5_000)
        );
        assert!(state.archived_batch_roots.is_empty());

        // Re-archive in the exact same epoch: archive_seq increments so nullifier differs.
        let (batch_root2, batch2) = state
            .archive_accounts_root_only(
                &[funded_addr],
                EpochId(100),
                Amount::from_bits(1_000),
                true,
                true,
            )
            .unwrap()
            .unwrap();
        let (leaf2, proof2) = batch2.tree.prove(&funded_addr).unwrap();
        assert_ne!(leaf1.archive_seq, leaf2.archive_seq);
        assert_ne!(
            leaf1.revival_nullifier(&batch_root.root),
            leaf2.revival_nullifier(&batch_root2.root)
        );
        state
            .revive_from_batch_root(batch_root2.root, &leaf2, &proof2, None, true)
            .unwrap();
        assert_eq!(
            state.accounts[&funded_addr].state.balance,
            Amount::from_bits(5_000)
        );
    }

    #[test]
    fn prune_superseded_fast_tx_ids_evicts_oldest_epoch_first() {
        let mut state = LedgerState::new();
        // Deliberately give the OLDER tx a lexicographically HIGHER hash than the NEWER tx.
        let old_high = Hash32::from_bytes([0xFF; 32]);
        let mid = Hash32::from_bytes([0x80; 32]);
        let new_low = Hash32::from_bytes([0x01; 32]);
        state.record_finalized_tx_at(old_high, EpochId(1));
        state.record_finalized_tx_at(mid, EpochId(2));
        state.record_finalized_tx_at(new_low, EpochId(3));

        assert_eq!(state.prune_superseded_fast_tx_ids(2), 1);
        assert!(!state.finalized_txs.contains(&old_high));
        assert!(state.finalized_txs.contains(&mid));
        assert!(state.finalized_txs.contains(&new_low));
    }

    #[test]
    fn root_only_archival_prevents_nonce_zero_reopen_replay_and_checks_revival_epoch() {
        let mut state = LedgerState::new();
        let limit = Amount::from_bits(1_000_000);
        let (funded_addr, funded_pk) = test_pubkey(0xB1);
        let (dust_addr, dust_pk) = test_pubkey(0xB2);

        let mut funded_st = AccountState::new(Amount::from_bits(10_000), limit);
        funded_st.nonce = 77;
        state.upsert_account_mem(
            funded_addr,
            StoredAccount {
                public_key: funded_pk,
                state: funded_st,
            },
            true,
        );

        let mut dust_st = AccountState::new(Amount::from_bits(10), limit);
        // `[C-02]`: Adversarial high-nonce dust account MUST NOT poison global nonces or brick
        // unrelated accounts upon revival!
        dust_st.nonce = u64::MAX - 1;
        state.upsert_account_mem(
            dust_addr,
            StoredAccount {
                public_key: dust_pk,
                state: dust_st,
            },
            true,
        );

        let (batch_root, batch) = state
            .archive_accounts_root_only(
                &[funded_addr, dust_addr],
                EpochId(500),
                Amount::from_bits(1_000),
                true,
                true,
            )
            .unwrap()
            .unwrap();
        // Global nonce waterline stays 0 (`[C-02]`: per-account nonce floor only!).
        assert_eq!(state.root_only_min_post_archive_nonce, 0);
        assert_eq!(state.root_only_archive_epoch_waterline(), EpochId(500));
        let root_after_archive = state.state_merkle_root();
        state.recompute_state_tree();
        assert_eq!(state.state_merkle_root(), root_after_archive);

        // Cold archival leaf binds the account's own nonce floor; tampering breaks Merkle proof.
        let (leaf, proof) = batch.tree.prove(&funded_addr).unwrap();
        assert_eq!(leaf.nonce, 77);
        let mut tampered_leaf = leaf;
        tampered_leaf.nonce = 0;
        assert!(!proof.verify(&tampered_leaf, &batch_root.root));

        // Revival at an earlier seal epoch than `archived_at_epoch` must be rejected.
        state.seal_clock = Some(crate::account_spending::SealClock {
            epoch: EpochId(499),
            day: 0,
        });
        assert_eq!(
            state.revive_from_batch_root(batch_root.root, &leaf, &proof, None, true),
            Err(RevivalError::InvalidMerkleProof)
        );

        // Revival at `epoch >= archived_at_epoch` succeeds with `funded_addr`'s exact committed
        // nonce `77` (completely unpoisoned by the `u64::MAX - 1` dust attacker!).
        state.seal_clock = Some(crate::account_spending::SealClock {
            epoch: EpochId(500),
            day: 0,
        });
        state
            .revive_from_batch_root(batch_root.root, &leaf, &proof, None, true)
            .unwrap();
        assert_eq!(
            state.accounts[&funded_addr].state.balance,
            Amount::from_bits(10_000)
        );
        assert_eq!(state.accounts[&funded_addr].state.nonce, 77);
        assert_eq!(
            state.revived_account_nonce_floor(&funded_addr),
            Some((EpochId(500), 77))
        );
        assert_eq!(state.archived_nonce_floor(&funded_addr), 77);
        let root_after_revive = state.state_merkle_root();
        state.recompute_state_tree();
        assert_eq!(state.state_merkle_root(), root_after_revive);
    }

    #[test]
    fn dust_archival_tier_evicts_sub_threshold_dust_at_90d_while_sparing_funded_until_25y() {
        let mut state = LedgerState::new();
        let limit = Amount::from_bits(1_000_000);
        let excluded = BTreeSet::new();
        let dormancy_25y = 13_140_000u64;
        let empty_30d = 43_200u64;

        let (dust_1bit, pk1) = test_pubkey(0xC1);
        let mut s1 = AccountState::new(Amount::from_bits(1), limit);
        s1.last_touched_epoch = EpochId(100);
        state.upsert_account_mem(
            dust_1bit,
            StoredAccount {
                public_key: pk1,
                state: s1,
            },
            true,
        );

        let (dust_edge, pk2) = test_pubkey(0xC2);
        let mut s2 = AccountState::new(Amount::from_bits(DUST_ACCOUNT_THRESHOLD_BITS - 1), limit);
        s2.last_touched_epoch = EpochId(100);
        state.upsert_account_mem(
            dust_edge,
            StoredAccount {
                public_key: pk2,
                state: s2,
            },
            true,
        );

        let (funded_threshold, pk3) = test_pubkey(0xC3);
        let mut s3 = AccountState::new(Amount::from_bits(DUST_ACCOUNT_THRESHOLD_BITS), limit);
        s3.last_touched_epoch = EpochId(100);
        state.upsert_account_mem(
            funded_threshold,
            StoredAccount {
                public_key: pk3,
                state: s3,
            },
            true,
        );

        // Before 90 days (age = 129_599): none of the non-zero accounts are eligible.
        let before_90d = 100 + DUST_ACCOUNT_ARCHIVAL_EPOCHS - 1;
        assert!(
            state
                .dormant_archivable_accounts_with_empty_window(
                    before_90d,
                    before_90d * 60,
                    dormancy_25y,
                    empty_30d,
                    MAX_ARCHIVE_BATCH,
                    &excluded,
                )
                .is_empty()
        );

        // At 90 days (age = 129_600): both sub-0.001-XCR dust accounts are archivable, while
        // the `0.001 XCR` account stays hot until 25 years.
        let at_90d = 100 + DUST_ACCOUNT_ARCHIVAL_EPOCHS;
        let mut expected_90d = vec![dust_1bit, dust_edge];
        expected_90d.sort();
        let got_90d = state.dormant_archivable_accounts_with_empty_window(
            at_90d,
            at_90d * 60,
            dormancy_25y,
            empty_30d,
            MAX_ARCHIVE_BATCH,
            &excluded,
        );
        assert_eq!(got_90d, expected_90d);

        // At 25 years: `funded_threshold` becomes eligible too.
        let at_25y = 100 + dormancy_25y;
        let mut expected_25y = vec![dust_1bit, dust_edge, funded_threshold];
        expected_25y.sort();
        let got_25y = state.dormant_archivable_accounts_with_empty_window(
            at_25y,
            at_25y * 60,
            dormancy_25y,
            empty_30d,
            MAX_ARCHIVE_BATCH,
            &excluded,
        );
        assert_eq!(got_25y, expected_25y);
    }

    #[test]
    fn revival_records_atomically_emits_revive_supply_line_decrement_and_key_bundle() {
        let mut state = LedgerState::new();
        let kp = xcr_contracts::keys::account_keypair(&[0x55; 32]);
        let wrong_kp = xcr_contracts::keys::account_keypair(&[0x66; 32]);
        let addr = kp.address();
        let bundle = kp.hybrid_key_bundle().unwrap().clone();
        let wrong_bundle = wrong_kp.hybrid_key_bundle().unwrap().clone();

        let mut acct = AccountState::new(Amount::from_bits(5_000), Amount::from_bits(10_000));
        acct.nonce = 7;
        state.upsert_account_mem(
            addr,
            StoredAccount {
                public_key: kp.public_key(),
                state: acct,
            },
            true,
        );
        state.cache_key_bundle(addr, bundle.clone());
        state.apply_in_memory(
            WalRecord::SetTrailingFeeEms {
                trailing_fee_ems_bits: 123_456,
                unreplenished_archived_bits: 12_000,
            },
            true,
        );

        let (archive_rec, batch) = state
            .archive_plan(&[addr], EpochId(500), true)
            .unwrap()
            .unwrap();
        state.apply_in_memory(archive_rec, true);
        assert!(!state.accounts.contains_key(&addr));
        assert!(!state.key_bundles.contains_key(&addr));
        assert_eq!(state.archived_total_bits, 5_000);

        let archive_root = batch.tree.root();
        let (leaf, proof) = batch.tree.prove(&addr).unwrap();

        // Wrong key bundle must be rejected before emitting any records.
        assert_eq!(
            state.revival_records(archive_root, &leaf, &proof, Some(wrong_bundle)),
            Err(RevivalError::InvalidKeyBundleCommitment)
        );

        // Valid revival emits Revive + SetTrailingFeeEms decrement + PublishKeyBundle atomically.
        let recs = state
            .revival_records(archive_root, &leaf, &proof, Some(bundle.clone()))
            .unwrap();
        assert_eq!(recs.len(), 3);
        assert!(matches!(
            recs[0],
            WalRecord::Archive(ArchiveRecord::Revive { .. })
        ));
        assert_eq!(
            recs[1],
            WalRecord::SetTrailingFeeEms {
                trailing_fee_ems_bits: 123_456,
                unreplenished_archived_bits: 7_000,
            }
        );
        assert_eq!(
            recs[2],
            WalRecord::PublishKeyBundle {
                address: addr,
                bundle,
            }
        );

        for rec in recs {
            let wire = rec.to_tagged_bytes();
            let back = WalRecord::from_tagged_bytes(&wire).unwrap();
            assert_eq!(back, rec);
            state.apply_in_memory(back, true);
        }

        assert_eq!(
            state.accounts[&addr].state.balance,
            Amount::from_bits(5_000)
        );
        assert_eq!(state.accounts[&addr].state.nonce, 7);
        assert_eq!(state.unreplenished_archived_bits, 7_000);
        assert_eq!(state.trailing_fee_ems_bits, 123_456);
        assert!(state.key_bundles.contains_key(&addr));
        assert_eq!(state.archived_total_bits, 0);

        let inc_root = state.state_merkle_root();
        state.recompute_state_tree();
        assert_eq!(state.state_merkle_root(), inc_root);

        // Replay of the same revival leaf must be refused via revival nullifier.
        assert!(matches!(
            state.revival_records(archive_root, &leaf, &proof, None),
            Err(RevivalError::AlreadyRevived(_))
        ));
    }

    #[test]
    fn push_archive_snapshot_roundtrips_all_archival_and_era_fields_losslessly() {
        let mut src = LedgerState::new();
        let kp1 = xcr_contracts::keys::account_keypair(&[0xA1; 32]);
        let kp2 = xcr_contracts::keys::account_keypair(&[0xA2; 32]);
        let kp3 = xcr_contracts::keys::account_keypair(&[0xA3; 32]);

        // 1. Legacy stub-backed archive (`archive_roots` + `archived_stubs`).
        let mut st1 = AccountState::new(Amount::from_bits(9_000), Amount::from_bits(50_000));
        st1.nonce = 11;
        src.upsert_account_mem(
            kp1.address(),
            StoredAccount {
                public_key: kp1.public_key(),
                state: st1,
            },
            true,
        );
        let (arc_rec, _) = src
            .archive_plan(&[kp1.address()], EpochId(100), false)
            .unwrap()
            .unwrap();
        src.apply_in_memory(arc_rec, true);

        // 2. Root-only archive with both dust sweep and non-dust batch (`archived_batch_roots`,
        // `root_only_min_post_archive_nonce`, `root_only_archive_epoch_waterline`,
        // `dust_swept_bits`, `next_archive_seq`).
        let mut st2 = AccountState::new(Amount::from_bits(50), Amount::from_bits(50_000));
        st2.nonce = 23;
        src.upsert_account_mem(
            kp2.address(),
            StoredAccount {
                public_key: kp2.public_key(),
                state: st2,
            },
            true,
        );
        let mut st3 = AccountState::new(Amount::from_bits(50_000), Amount::from_bits(50_000));
        st3.nonce = 37;
        src.upsert_account_mem(
            kp3.address(),
            StoredAccount {
                public_key: kp3.public_key(),
                state: st3,
            },
            true,
        );
        src.archive_accounts_root_only(
            &[kp2.address(), kp3.address()],
            EpochId(250),
            Amount::from_bits(1_000),
            false,
            true,
        )
        .unwrap();

        // 3. Shielded-pool frozen era roots, retired era archive, and pending era retirement.
        let era0_root = Hash32([0xE0; 32]);
        let era1_root = Hash32([0xE1; 32]);
        let era2_root = Hash32([0xE2; 32]);
        src.record_pq_pool_frozen_era_root(era0_root, true);
        src.record_pq_pool_frozen_era_root(era1_root, true);
        src.record_pq_pool_frozen_era_root(era2_root, true);
        src.record_era_nullifier(0, Hash32([0x01; 32]));
        src.record_era_nullifier(0, Hash32([0x02; 32]));
        src.mark_era_retired(0, 200);
        src.compact_retired_era_nullifiers(0, 400, 100, era0_root, Hash32([0x99; 32]))
            .unwrap();
        src.mark_era_retired(1, 350);

        let mut recs = Vec::new();
        src.push_archive_snapshot(&mut recs);
        src.push_fee_year_snapshot(&mut recs);
        assert!(recs.len() >= 4);

        let mut dst = LedgerState::new();
        for rec in recs {
            let wire = rec.to_tagged_bytes();
            let back = WalRecord::from_tagged_bytes(&wire).unwrap();
            assert_eq!(back, rec);
            dst.apply_in_memory(back, true);
        }

        assert_eq!(dst.archive_roots, src.archive_roots);
        assert_eq!(dst.archived_stubs, src.archived_stubs);
        assert_eq!(dst.archived_batch_roots, src.archived_batch_roots);
        assert_eq!(
            dst.unreplenished_archived_bits,
            src.unreplenished_archived_bits
        );
        assert_eq!(dst.unreplenished_archived_bits, 50_000);
        assert_eq!(
            dst.root_only_min_post_archive_nonce,
            src.root_only_min_post_archive_nonce
        );
        assert_eq!(
            dst.root_only_archive_epoch_waterline,
            src.root_only_archive_epoch_waterline
        );
        assert_eq!(dst.dust_swept_bits, src.dust_swept_bits);
        assert_eq!(dst.next_archive_seq, src.next_archive_seq);
        assert_eq!(dst.archived_total_bits, src.archived_total_bits);
        assert_eq!(dst.retired_era_archives, src.retired_era_archives);
        assert_eq!(dst.pq_pool_frozen_era_roots, src.pq_pool_frozen_era_roots);
        assert_eq!(dst.pq_pool_roots, src.pq_pool_roots);
        assert_eq!(dst.pq_pool_era_retired_at, src.pq_pool_era_retired_at);
        assert_eq!(dst.state_merkle_root(), src.state_merkle_root());

        let expected = dst.state_merkle_root();
        dst.recompute_state_tree();
        assert_eq!(dst.state_merkle_root(), expected);
    }
}
