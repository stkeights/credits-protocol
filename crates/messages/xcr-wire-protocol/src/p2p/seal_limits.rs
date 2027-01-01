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

//! What one epoch seal may carry: its limits, and the reserves its contract operations spend from.

use super::*;
use alloc::vec::Vec;
use xcr_codec::wire::WireError;

/// Most contract operations one seal may put in order. Operations a seal has no room for wait
/// for the next one.
pub const MAX_SEAL_OPS: usize = 256;

/// Most Accounts one seal may reserve for its operations.
pub const MAX_SEAL_RESERVED_ACCOUNTS: usize = 192;
/// Most stealth outputs one seal may reserve for its operations.
pub const MAX_SEAL_RESERVED_STEALTH: usize = 64;
/// Most pool spends one seal may list ([`SealPoolSpendList`], `docs/CONSENSUS_PONC.md`
/// §4.3.1). Each committee member votes for at most this many divided by the committee's
/// largest size in an epoch, so the union of every member's votes always fits.
pub const MAX_SEAL_POOL_SPENDS: usize = 3_072;
/// Most frozen pool spends one seal may release with a certificate.
pub const MAX_SEAL_POOL_RELEASES: usize = 64;
/// Most pool spends one [`P2pMessage::RequestPoolSpends`] may ask for.
pub const MAX_REQUESTED_POOL_SPENDS: usize = 64;
/// The flag on the Account count of [`SealReserves`] that says a pool-spend list follows. A seal
/// with no list keeps exactly the bytes, and so the id, it had before lists existed.
const POOL_LIST_FLAG: u32 = 1 << 31;
/// The flag on the Account count of [`SealReserves`] that says a [`SealRelayRef`] follows
/// (`CLAIM-MINE-02`).
pub const RELAY_BUNDLE_FLAG: u32 = 1 << 30;
/// The flag on the Account count of [`SealReserves`] that says a [`SealDagOrderRef`] follows
/// (`CLAIM-CONS-01`).
pub const DAG_BATCH_FLAG: u32 = 1 << 29;
const RESERVES_FLAGS_MASK: u32 = POOL_LIST_FLAG | RELAY_BUNDLE_FLAG | DAG_BATCH_FLAG;

/// Most stealth outputs one [`P2pMessage::RequestStealthFunding`] may ask about.
pub const MAX_REQUESTED_STEALTH_FUNDING: usize = 64;

/// What a seal gives its contract operations to spend.
///
/// Instant payments are not ordered by seals: a payment is final when the committee certifies
/// it, and it reaches each node when it reaches it. So at the moment a seal's operations run,
/// two honest nodes may differ in which payments they have applied. An operation that took
/// money from an Account, or claimed a stealth output, would then find different amounts on
/// different nodes. A seal therefore says exactly what its operations start from:
///
/// - `account_nonce_pins`: each Account the operations may take money from, with the number of
///   payments the Account has made (its nonce, pinned as an optimistic-concurrency precondition).
///   A node runs the seal only when the Account stands at exactly that nonce on its own ledger,
///   and the operations may lower the balance of no other Account.
/// - `stealth`: each stealth output the operations may claim, with the amount claimed from
///   it. A node runs the seal only when it holds at least that much in the output, and a claim
///   takes exactly that much.
///
/// Both lists are in address order and name an address once, so the same reserves always have
/// the same bytes.
///
/// `pool` names the seal's pool-spend list by its digest and length
/// ([`SealPoolSpendList::digest`]), when the seal has one. The list itself travels in its own
/// message ([`P2pMessage::SealPoolSpends`]): it can hold thousands of ids, more than fit beside
/// the shares in one proposal.
///
/// `relay` optionally commits to the epoch's verified relay-forwarding receipt bundle and
/// observed confirmation latency (`CLAIM-MINE-02`, bit [`RELAY_BUNDLE_FLAG`]).
///
/// `dag_batches` optionally commits to the epoch's linearized BFT-DAG ordered operation waves
/// (`CLAIM-CONS-01`, bit [`DAG_BATCH_FLAG`]).
///
/// When `relay.is_none() && dag_batches.is_none()`, the encoded bytes are bit-for-bit identical
/// to the V1 layout.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealReserves {
    #[doc(alias = "pockets")]
    #[doc(alias = "accounts")]
    pub account_nonce_pins: Vec<(Address, u64)>,
    pub stealth: Vec<(Address, Amount)>,
    pub pool: Option<SealPoolListRef>,
    pub relay: Option<SealRelayRef>,
    pub dag_batches: Option<SealDagOrderRef>,
}

/// A seal's pool-spend list as its reserves name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealPoolListRef {
    pub digest: Hash32,
    pub spends: u32,
    pub releases: u32,
}

/// A seal's verified relay-forwarding receipt bundle commitment (`CLAIM-MINE-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealRelayRef {
    pub receipt_bundle_digest: Hash32,
    pub confirm_ms: u64,
    pub relay_count: u32,
}

/// Canonical wire validation shared by [`SealReserves::try_encode_into`] and
/// [`SealReserves::decode_from`]:
/// - Quiet epochs (`0` `EdgeRelay` shares) MUST use `receipt_bundle_digest == Hash32::ZERO` and
///   `confirm_ms > 0` (matching `xcr_epoch_kernel::relay_bundle::judge_seal_relay_commitments`).
/// - Active epochs (`1..=MAX_EPOCH_SEAL_SHARES`) MUST use a non-zero digest and `confirm_ms > 0`.
fn validate_relay_ref(relay: &SealRelayRef) -> Result<(), WireError> {
    if relay.confirm_ms == 0 {
        return Err(WireError::LengthUnderflow { len: 0, min: 1 });
    }
    if relay.relay_count as usize > MAX_EPOCH_SEAL_SHARES {
        return Err(WireError::LengthOverflow {
            len: relay.relay_count as usize,
            max: MAX_EPOCH_SEAL_SHARES,
        });
    }
    if relay.relay_count == 0 && relay.receipt_bundle_digest != Hash32::ZERO {
        return Err(WireError::InvalidDiscriminant(0));
    }
    if relay.relay_count > 0 && relay.receipt_bundle_digest == Hash32::ZERO {
        return Err(WireError::InvalidDiscriminant(1));
    }
    Ok(())
}

/// A seal's BFT-DAG ordered-batch commitment (`CLAIM-CONS-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealDagOrderRef {
    pub digest: Hash32,
    pub wave_count: u32,
    pub op_count: u32,
}

/// The pool spends a seal applies (`docs/CONSENSUS_PONC.md` §4.3.1): `spends`, the ids of every
/// pool spend the seal lists, in id order; `releases`, the ids of frozen spends it releases
/// with a certificate, in id order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealPoolSpendList {
    pub spends: Vec<Hash32>,
    pub releases: Vec<Hash32>,
}

impl SealPoolSpendList {
    pub fn is_empty(&self) -> bool {
        self.spends.is_empty() && self.releases.is_empty()
    }

    /// What the seal's reserves commit to.
    pub fn digest(&self) -> Hash32 {
        let mut spends = Vec::with_capacity(self.spends.len() * 32);
        for id in &self.spends {
            spends.extend_from_slice(id.as_bytes());
        }
        let mut releases = Vec::with_capacity(self.releases.len() * 32);
        for id in &self.releases {
            releases.extend_from_slice(id.as_bytes());
        }
        let spend_count = u32::try_from(self.spends.len()).unwrap_or(u32::MAX);
        let release_count = u32::try_from(self.releases.len()).unwrap_or(u32::MAX);
        xcr_crypto::domain_hash(
            "XCR.MESH.SEAL_POOL_SPENDS.V1",
            &[
                &spend_count.to_le_bytes(),
                &spends,
                &release_count.to_le_bytes(),
                &releases,
            ],
        )
    }

    /// How the seal's reserves name this list: `None` for an empty list.
    pub fn reference(&self) -> Option<SealPoolListRef> {
        if self.is_empty() {
            return None;
        }
        let spends = u32::try_from(self.spends.len()).ok()?;
        let releases = u32::try_from(self.releases.len()).ok()?;
        Some(SealPoolListRef {
            digest: self.digest(),
            spends,
            releases,
        })
    }

    /// Whether both lists are in strict id order and within their limits.
    pub fn is_well_formed(&self) -> bool {
        self.spends.len() <= MAX_SEAL_POOL_SPENDS
            && self.releases.len() <= MAX_SEAL_POOL_RELEASES
            && self.spends.windows(2).all(|w| w[0] < w[1])
            && self.releases.windows(2).all(|w| w[0] < w[1])
    }
}

impl SealReserves {
    pub fn is_empty(&self) -> bool {
        self.account_nonce_pins.is_empty()
            && self.stealth.is_empty()
            && self.pool.is_none()
            && self.relay.is_none()
            && self.dag_batches.is_none()
    }

    /// Attaches a relay-forwarding bundle reference.
    pub fn with_relay(mut self, relay: SealRelayRef) -> Self {
        self.relay = Some(relay);
        self
    }

    /// Attaches a BFT-DAG ordered-batch reference.
    pub fn with_dag_batches(mut self, dag_batches: SealDagOrderRef) -> Self {
        self.dag_batches = Some(dag_batches);
        self
    }

    pub fn encoded_len(&self) -> usize {
        4 + self.account_nonce_pins.len() * 40
            + 4
            + self.stealth.len() * 48
            + self.pool.map_or(0, |_| 40)
            + self.relay.map_or(0, |_| 44)
            + self.dag_batches.map_or(0, |_| 40)
    }

    /// Fallible, non-panicking wire encoder verifying list bounds, strict ascending address order,
    /// non-zero stealth amounts, and optional tail invariants (`A3-MED-01`). Leaves `out` unchanged
    /// on error.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        if self.account_nonce_pins.len() > MAX_SEAL_RESERVED_ACCOUNTS {
            return Err(WireError::LengthOverflow {
                len: self.account_nonce_pins.len(),
                max: MAX_SEAL_RESERVED_ACCOUNTS,
            });
        }
        if self.account_nonce_pins.windows(2).any(|w| w[0].0 >= w[1].0) {
            return Err(WireError::NotStrictlySorted);
        }
        if self.stealth.len() > MAX_SEAL_RESERVED_STEALTH {
            return Err(WireError::LengthOverflow {
                len: self.stealth.len(),
                max: MAX_SEAL_RESERVED_STEALTH,
            });
        }
        if self.stealth.iter().any(|(_, amt)| amt.is_zero()) {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        if self.stealth.windows(2).any(|w| w[0].0 >= w[1].0) {
            return Err(WireError::NotStrictlySorted);
        }
        if let Some(pool) = &self.pool {
            if pool.spends as usize > MAX_SEAL_POOL_SPENDS {
                return Err(WireError::LengthOverflow {
                    len: pool.spends as usize,
                    max: MAX_SEAL_POOL_SPENDS,
                });
            }
            if pool.releases as usize > MAX_SEAL_POOL_RELEASES {
                return Err(WireError::LengthOverflow {
                    len: pool.releases as usize,
                    max: MAX_SEAL_POOL_RELEASES,
                });
            }
            if pool.spends.saturating_add(pool.releases) == 0 {
                return Err(WireError::LengthUnderflow { len: 0, min: 1 });
            }
        }
        if let Some(relay) = &self.relay {
            validate_relay_ref(relay)?;
        }
        if let Some(dag) = &self.dag_batches {
            if dag.wave_count == 0 || dag.op_count == 0 {
                return Err(WireError::LengthUnderflow { len: 0, min: 1 });
            }
            if dag.op_count as usize > MAX_SEAL_OPS {
                return Err(WireError::LengthOverflow {
                    len: dag.op_count as usize,
                    max: MAX_SEAL_OPS,
                });
            }
        }
        let pin_count = u32::try_from(self.account_nonce_pins.len()).map_err(|_| {
            WireError::LengthOverflow {
                len: self.account_nonce_pins.len(),
                max: MAX_SEAL_RESERVED_ACCOUNTS,
            }
        })?;
        let stealth_count =
            u32::try_from(self.stealth.len()).map_err(|_| WireError::LengthOverflow {
                len: self.stealth.len(),
                max: MAX_SEAL_RESERVED_STEALTH,
            })?;
        let mut flags = 0u32;
        if self.pool.is_some() {
            flags |= POOL_LIST_FLAG;
        }
        if self.relay.is_some() {
            flags |= RELAY_BUNDLE_FLAG;
        }
        if self.dag_batches.is_some() {
            flags |= DAG_BATCH_FLAG;
        }
        out.extend_from_slice(&(pin_count | flags).to_le_bytes());
        for (address, payments_made) in &self.account_nonce_pins {
            out.extend_from_slice(address.as_bytes());
            out.extend_from_slice(&payments_made.to_le_bytes());
        }
        out.extend_from_slice(&stealth_count.to_le_bytes());
        for (address, amount) in &self.stealth {
            out.extend_from_slice(address.as_bytes());
            out.extend_from_slice(&amount.bits().to_le_bytes());
        }
        if let Some(pool) = &self.pool {
            out.extend_from_slice(pool.digest.as_bytes());
            out.extend_from_slice(&pool.spends.to_le_bytes());
            out.extend_from_slice(&pool.releases.to_le_bytes());
        }
        if let Some(relay) = &self.relay {
            out.extend_from_slice(relay.receipt_bundle_digest.as_bytes());
            out.extend_from_slice(&relay.confirm_ms.to_le_bytes());
            out.extend_from_slice(&relay.relay_count.to_le_bytes());
        }
        if let Some(dag) = &self.dag_batches {
            out.extend_from_slice(dag.digest.as_bytes());
            out.extend_from_slice(&dag.wave_count.to_le_bytes());
            out.extend_from_slice(&dag.op_count.to_le_bytes());
        }
        Ok(())
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let mut flags = 0u32;
        if self.pool.is_some() {
            flags |= POOL_LIST_FLAG;
        }
        if self.relay.is_some() {
            flags |= RELAY_BUNDLE_FLAG;
        }
        if self.dag_batches.is_some() {
            flags |= DAG_BATCH_FLAG;
        }
        let pin_count =
            u32::try_from(self.account_nonce_pins.len()).unwrap_or(!RESERVES_FLAGS_MASK);
        out.extend_from_slice(&(pin_count | flags).to_le_bytes());
        for (address, payments_made) in &self.account_nonce_pins {
            out.extend_from_slice(address.as_bytes());
            out.extend_from_slice(&payments_made.to_le_bytes());
        }
        let stealth_count = u32::try_from(self.stealth.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&stealth_count.to_le_bytes());
        for (address, amount) in &self.stealth {
            out.extend_from_slice(address.as_bytes());
            out.extend_from_slice(&amount.bits().to_le_bytes());
        }
        if let Some(pool) = &self.pool {
            out.extend_from_slice(pool.digest.as_bytes());
            out.extend_from_slice(&pool.spends.to_le_bytes());
            out.extend_from_slice(&pool.releases.to_le_bytes());
        }
        if let Some(relay) = &self.relay {
            out.extend_from_slice(relay.receipt_bundle_digest.as_bytes());
            out.extend_from_slice(&relay.confirm_ms.to_le_bytes());
            out.extend_from_slice(&relay.relay_count.to_le_bytes());
        }
        if let Some(dag) = &self.dag_batches {
            out.extend_from_slice(dag.digest.as_bytes());
            out.extend_from_slice(&dag.wave_count.to_le_bytes());
            out.extend_from_slice(&dag.op_count.to_le_bytes());
        }
    }

    /// Reads reserves, refusing lists that are too long, out of address order, or that name an
    /// address twice.
    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        fn list(
            bytes: &[u8],
            pos: &mut usize,
            max: usize,
            count: u32,
        ) -> Option<Vec<(Address, u64)>> {
            let count = count as usize;
            if count > max || count > bytes.get(*pos..)?.len() / 40 {
                return None;
            }
            let mut out: Vec<(Address, u64)> = Vec::with_capacity(count);
            for _ in 0..count {
                let address = Address::from_bytes(take32(bytes, pos)?);
                let value = take_u64(bytes, pos)?;
                if out.last().is_some_and(|(last, _)| *last >= address) {
                    return None;
                }
                out.push((address, value));
            }
            Some(out)
        }
        let first = take_u32(bytes, pos)?;
        let has_pool = first & POOL_LIST_FLAG != 0;
        let has_relay = first & RELAY_BUNDLE_FLAG != 0;
        let has_dag = first & DAG_BATCH_FLAG != 0;
        let accounts = list(
            bytes,
            pos,
            MAX_SEAL_RESERVED_ACCOUNTS,
            first & !RESERVES_FLAGS_MASK,
        )?;
        let stealth_count = take_u32(bytes, pos)? as usize;
        if stealth_count > MAX_SEAL_RESERVED_STEALTH
            || stealth_count > bytes.get(*pos..)?.len() / 48
        {
            return None;
        }
        let mut stealth: Vec<(Address, Amount)> = Vec::with_capacity(stealth_count);
        for _ in 0..stealth_count {
            let address = Address::from_bytes(take32(bytes, pos)?);
            let amount = Amount::from_bits(take_u128(bytes, pos)?);
            if amount.is_zero() || stealth.last().is_some_and(|(last, _)| *last >= address) {
                return None;
            }
            stealth.push((address, amount));
        }
        let pool = if has_pool {
            let digest = Hash32::from_bytes(take32(bytes, pos)?);
            let spends = take_u32(bytes, pos)?;
            let releases = take_u32(bytes, pos)?;
            if spends as usize > MAX_SEAL_POOL_SPENDS
                || releases as usize > MAX_SEAL_POOL_RELEASES
                || spends + releases == 0
            {
                return None;
            }
            Some(SealPoolListRef {
                digest,
                spends,
                releases,
            })
        } else {
            None
        };
        let relay = if has_relay {
            let receipt_bundle_digest = Hash32::from_bytes(take32(bytes, pos)?);
            let confirm_ms = take_u64(bytes, pos)?;
            let relay_count = take_u32(bytes, pos)?;
            let relay_ref = SealRelayRef {
                receipt_bundle_digest,
                confirm_ms,
                relay_count,
            };
            validate_relay_ref(&relay_ref).ok()?;
            Some(relay_ref)
        } else {
            None
        };
        let dag_batches = if has_dag {
            let digest = Hash32::from_bytes(take32(bytes, pos)?);
            let wave_count = take_u32(bytes, pos)?;
            let op_count = take_u32(bytes, pos)?;
            if wave_count == 0 || op_count == 0 || op_count as usize > MAX_SEAL_OPS {
                return None;
            }
            Some(SealDagOrderRef {
                digest,
                wave_count,
                op_count,
            })
        } else {
            None
        };
        Some(Self {
            account_nonce_pins: accounts,
            stealth,
            pool,
            relay,
            dag_batches,
        })
    }
}

/// What a seal's id commits to: the epoch it closes, where it sits in the chain of seals, its
/// contents, and what applying it leads to. Every field is either fixed before the vote or
/// computed by each validator from the seal itself, so a certificate on the seal's id proves
/// all of them (`xcr_epoch_kernel::seal::seal_header_id`, `docs/CONSENSUS_PONC.md` §4.2.3).
///
/// A node that catches up checks a chain of these, each certified by the committee the one
/// before it elected, instead of trusting a peer's word for the epoch, its seed or its
/// committee.
/// Current [`SealHeader`] wire version (`2`).
pub const SEAL_HEADER_VERSION_V2: u16 = 2;

/// Maximum trailing extension bytes allowed inside a [`SealHeader`].
pub const MAX_SEAL_HEADER_EXTENSIONS_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealHeader {
    /// Header schema version (default [`SEAL_HEADER_VERSION_V2`] = `2`).
    pub version: u16,
    /// Target shard identifier (`0` for the primary shard).
    pub shard_id: ShardId,
    /// The epoch the seal closes.
    pub epoch: EpochId,
    /// That epoch's seed.
    pub epoch_seed: Hash32,
    /// The id of the seal that closed the epoch before (zero for Epoch 0).
    pub prev_seal_id: Hash32,
    /// The time the seal carries.
    pub time_unix: u64,
    /// Commitment to the chain domain (`(chain_id, genesis_hash)`).
    pub chain_domain_hash: Hash32,
    /// Post-seal state root commitment.
    pub state_root: Hash32,
    /// Cumulative verified PoNC work through this seal.
    pub cumulative_ponc_work: u128,
    /// Merkle root of epoch miner/relay payouts.
    pub payout_root: Hash32,
    /// Digest of the epoch relay-forwarding context.
    pub relay_context_digest: Hash32,
    /// The seal's contents: its contract operations, their reserves, the fees it settles and
    /// the shares it pays (`xcr_epoch_kernel::seal::seal_body_digest`).
    pub body_digest: Hash32,
    /// The seed of the next epoch, derived from the seal.
    pub next_epoch_seed: Hash32,
    /// The committee the seal elects for the next epoch (`xcr_epoch_kernel::seal::committee_root`).
    pub next_committee_root: Hash32,
    /// The Security Endurance Pool's balance once the seal is applied.
    pub endurance_after: Amount,
    /// Optional trailing forward-compatible extension bytes (at most
    /// [`MAX_SEAL_HEADER_EXTENSIONS_BYTES`]).
    pub extensions: Vec<u8>,
}

impl Default for SealHeader {
    fn default() -> Self {
        Self {
            version: SEAL_HEADER_VERSION_V2,
            shard_id: 0,
            epoch: EpochId(0),
            epoch_seed: Hash32::ZERO,
            prev_seal_id: Hash32::ZERO,
            time_unix: 0,
            chain_domain_hash: Hash32::ZERO,
            state_root: Hash32::ZERO,
            cumulative_ponc_work: 0,
            payout_root: Hash32::ZERO,
            relay_context_digest: Hash32::ZERO,
            body_digest: Hash32::ZERO,
            next_epoch_seed: Hash32::ZERO,
            next_committee_root: Hash32::ZERO,
            endurance_after: Amount::ZERO,
            extensions: Vec::new(),
        }
    }
}

impl SealHeader {
    /// Fixed V2 encoded byte length (when `extensions` is empty, including its 4-byte length prefix).
    pub const ENCODED_LEN: usize =
        2 + 2 + 8 + 32 + 32 + 8 + 32 + 32 + 16 + 32 + 32 + 32 + 32 + 32 + 16 + 4;

    /// Exact encoded byte length including `extensions`.
    pub fn encoded_len(&self) -> usize {
        Self::ENCODED_LEN + self.extensions.len()
    }

    /// Fallible wire encoder returning [`WireError`] when `version != SEAL_HEADER_VERSION_V2`
    /// or `extensions` exceeds [`MAX_SEAL_HEADER_EXTENSIONS_BYTES`]. Leaves `out` unchanged on
    /// error.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        if self.version != SEAL_HEADER_VERSION_V2 {
            return Err(WireError::InvalidDiscriminant((self.version & 0xff) as u8));
        }
        let max = MAX_SEAL_HEADER_EXTENSIONS_BYTES.min(u32::MAX as usize);
        if self.extensions.len() > max {
            return Err(WireError::LengthOverflow {
                len: self.extensions.len(),
                max,
            });
        }
        let ext_len =
            u32::try_from(self.extensions.len()).map_err(|_| WireError::LengthOverflow {
                len: self.extensions.len(),
                max: u32::MAX as usize,
            })?;
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.shard_id.to_le_bytes());
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(self.epoch_seed.as_bytes());
        out.extend_from_slice(self.prev_seal_id.as_bytes());
        out.extend_from_slice(&self.time_unix.to_le_bytes());
        out.extend_from_slice(self.chain_domain_hash.as_bytes());
        out.extend_from_slice(self.state_root.as_bytes());
        out.extend_from_slice(&self.cumulative_ponc_work.to_le_bytes());
        out.extend_from_slice(self.payout_root.as_bytes());
        out.extend_from_slice(self.relay_context_digest.as_bytes());
        out.extend_from_slice(self.body_digest.as_bytes());
        out.extend_from_slice(self.next_epoch_seed.as_bytes());
        out.extend_from_slice(self.next_committee_root.as_bytes());
        out.extend_from_slice(&self.endurance_after.bits().to_le_bytes());
        out.extend_from_slice(&ext_len.to_le_bytes());
        out.extend_from_slice(&self.extensions);
        Ok(())
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.shard_id.to_le_bytes());
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(self.epoch_seed.as_bytes());
        out.extend_from_slice(self.prev_seal_id.as_bytes());
        out.extend_from_slice(&self.time_unix.to_le_bytes());
        out.extend_from_slice(self.chain_domain_hash.as_bytes());
        out.extend_from_slice(self.state_root.as_bytes());
        out.extend_from_slice(&self.cumulative_ponc_work.to_le_bytes());
        out.extend_from_slice(self.payout_root.as_bytes());
        out.extend_from_slice(self.relay_context_digest.as_bytes());
        out.extend_from_slice(self.body_digest.as_bytes());
        out.extend_from_slice(self.next_epoch_seed.as_bytes());
        out.extend_from_slice(self.next_committee_root.as_bytes());
        out.extend_from_slice(&self.endurance_after.bits().to_le_bytes());
        let ext_len = self.extensions.len().min(u32::MAX as usize);
        out.extend_from_slice(&(ext_len as u32).to_le_bytes());
        out.extend_from_slice(&self.extensions[..ext_len]);
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let mut cur = *pos;
        let version = take_u16(bytes, &mut cur)?;
        if version != SEAL_HEADER_VERSION_V2 {
            return None;
        }
        let shard_id = take_u16(bytes, &mut cur)?;
        let epoch = EpochId(take_u64(bytes, &mut cur)?);
        let epoch_seed = Hash32::from_bytes(take32(bytes, &mut cur)?);
        let prev_seal_id = Hash32::from_bytes(take32(bytes, &mut cur)?);
        let time_unix = take_u64(bytes, &mut cur)?;
        let chain_domain_hash = Hash32::from_bytes(take32(bytes, &mut cur)?);
        let state_root = Hash32::from_bytes(take32(bytes, &mut cur)?);
        let cumulative_ponc_work = take_u128(bytes, &mut cur)?;
        let payout_root = Hash32::from_bytes(take32(bytes, &mut cur)?);
        let relay_context_digest = Hash32::from_bytes(take32(bytes, &mut cur)?);
        let body_digest = Hash32::from_bytes(take32(bytes, &mut cur)?);
        let next_epoch_seed = Hash32::from_bytes(take32(bytes, &mut cur)?);
        let next_committee_root = Hash32::from_bytes(take32(bytes, &mut cur)?);
        let endurance_after = Amount::from_bits(take_u128(bytes, &mut cur)?);
        let ext_len = take_u32(bytes, &mut cur)? as usize;
        if ext_len > MAX_SEAL_HEADER_EXTENSIONS_BYTES {
            return None;
        }
        let ext_end = cur.checked_add(ext_len)?;
        let extensions = bytes.get(cur..ext_end)?.to_vec();
        *pos = ext_end;
        Some(Self {
            version,
            shard_id,
            epoch,
            epoch_seed,
            prev_seal_id,
            time_unix,
            chain_domain_hash,
            state_root,
            cumulative_ponc_work,
            payout_root,
            relay_context_digest,
            body_digest,
            next_epoch_seed,
            next_committee_root,
            endurance_after,
            extensions,
        })
    }
}

/// Most contract operation ids one [`P2pMessage::RequestContractOps`] may ask for.
pub const MAX_REQUESTED_CONTRACT_OPS: usize = MAX_SEAL_OPS;

/// Most bytes the shares of one seal may take on the wire (`256 KiB`), sized so 512 compact
/// shares always fit inside one transport packet alongside operation ids, header, and a
/// quantum-safe proposer signature.
pub const MAX_SEAL_SHARES_WIRE_BYTES: usize = 256 * 1024;
const _: () = assert!(
    MAX_SEAL_SHARES_WIRE_BYTES
        + 4
        + MAX_SEAL_OPS * 32
        + 8
        + MAX_SEAL_RESERVED_ACCOUNTS * 40
        + MAX_SEAL_RESERVED_STEALTH * 48
        + 40
        + 44
        + 40
        + 4 * 1024
        + xcr_consensus::MAX_SEAL_SIGNATURE_BYTES
        <= crate::MAX_FRAGMENTED_PACKET_BYTES
);

/// The wire size of a seal's `shares`, as counted against [`MAX_SEAL_SHARES_WIRE_BYTES`].
pub fn seal_shares_wire_bytes(shares: &[(ComputeShare, PublicKey, PublicKey)]) -> usize {
    shares
        .iter()
        .map(|(sh, _, _)| share_encoded_len(sh) + 66)
        .sum()
}

/// A seal's pool-spend list fits one transport packet.
const _: () = assert!(
    8 + (MAX_SEAL_POOL_SPENDS + MAX_SEAL_POOL_RELEASES) * 32 + 64
        <= crate::MAX_FRAGMENTED_PACKET_BYTES
);

/// A full `MAX_COMMITTEE_MEMBERS` (`64`) `SLH-DSA-256s` `SealLink` sync item (header + 64
/// precommits with wide state commitments + 64 next-committee seats) fits strictly inside
/// `MAX_FRAGMENTED_PACKET_BYTES` (`4 MiB`, `A2-HIGH-04`).
const _: () = assert!(
    SealHeader::ENCODED_LEN
        + MAX_SEAL_HEADER_EXTENSIONS_BYTES
        + (8 + 4
            + 32
            + 2
            + xcr_consensus::MAX_COMMITTEE_MEMBERS
                * (32 + 32 + 2 + xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES + 1 + 8 + 65))
        + (4 + xcr_consensus::MAX_COMMITTEE_MEMBERS * (32 + 33 + 8))
        + 64
        <= crate::MAX_FRAGMENTED_PACKET_BYTES
);

#[cfg(test)]
mod tail_extension_tests {
    use super::*;

    #[test]
    fn reserves_optional_tail_combinations_round_trip_and_preserve_v1_bytes() {
        let base_accounts = vec![(Address::from_bytes([1u8; 32]), 7)];
        let base_stealth = vec![(Address::from_bytes([2u8; 32]), Amount::from_bits(500))];

        let pool_ref = SealPoolListRef {
            digest: Hash32::from_bytes([0xaa; 32]),
            spends: 12,
            releases: 3,
        };
        let relay_ref = SealRelayRef {
            receipt_bundle_digest: Hash32::from_bytes([0xbb; 32]),
            confirm_ms: 420,
            relay_count: 9,
        };
        let dag_ref = SealDagOrderRef {
            digest: Hash32::from_bytes([0xcc; 32]),
            wave_count: 4,
            op_count: 64,
        };

        // V1 bytes with no relay/dag tails stay exact.
        let v1_plain = SealReserves {
            account_nonce_pins: base_accounts.clone(),
            stealth: base_stealth.clone(),
            pool: None,
            relay: None,
            dag_batches: None,
        };
        let mut v1_bytes = Vec::new();
        v1_plain.encode_into(&mut v1_bytes);
        assert_eq!(
            u32::from_le_bytes(v1_bytes[..4].try_into().unwrap()),
            1u32,
            "no high flags set when pool/relay/dag are all None"
        );
        assert_eq!(v1_bytes.len(), 4 + 40 + 4 + 48);

        // Exercise all 8 combinations of (pool, relay, dag_batches).
        for has_pool in [false, true] {
            for has_relay in [false, true] {
                for has_dag in [false, true] {
                    let mut reserves = SealReserves {
                        account_nonce_pins: base_accounts.clone(),
                        stealth: base_stealth.clone(),
                        pool: has_pool.then_some(pool_ref),
                        relay: None,
                        dag_batches: None,
                    };
                    if has_relay {
                        reserves = reserves.with_relay(relay_ref);
                    }
                    if has_dag {
                        reserves = reserves.with_dag_batches(dag_ref);
                    }

                    let mut bytes = Vec::new();
                    reserves.encode_into(&mut bytes);
                    assert_eq!(bytes.len(), reserves.encoded_len());

                    let first_word = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                    assert_eq!(first_word & POOL_LIST_FLAG != 0, has_pool);
                    assert_eq!(first_word & RELAY_BUNDLE_FLAG != 0, has_relay);
                    assert_eq!(first_word & DAG_BATCH_FLAG != 0, has_dag);
                    assert_eq!(first_word & !RESERVES_FLAGS_MASK, 1);

                    let mut pos = 0;
                    let decoded = SealReserves::decode_from(&bytes, &mut pos);
                    assert_eq!(decoded.as_ref(), Some(&reserves));
                    assert_eq!(pos, bytes.len());

                    // Truncated by 1 byte must be rejected.
                    assert_eq!(
                        SealReserves::decode_from(&bytes[..bytes.len() - 1], &mut 0),
                        None
                    );
                }
            }
        }

        // Empty reserves checks include relay & dag_batches.
        assert!(SealReserves::default().is_empty());
        assert!(!SealReserves::default().with_relay(relay_ref).is_empty());
        assert!(!SealReserves::default().with_dag_batches(dag_ref).is_empty());

        // Zero wave_count in dag_batches is refused.
        let mut bad_dag = Vec::new();
        SealReserves::default()
            .with_dag_batches(SealDagOrderRef {
                digest: Hash32::from_bytes([0xdd; 32]),
                wave_count: 0,
                op_count: 0,
            })
            .encode_into(&mut bad_dag);
        assert_eq!(SealReserves::decode_from(&bad_dag, &mut 0), None);

        // Unknown high flag bit (e.g. 1 << 28) is refused via account count bound.
        let mut unknown_flag = v1_bytes.clone();
        let word = u32::from_le_bytes(unknown_flag[..4].try_into().unwrap()) | (1 << 28);
        unknown_flag[..4].copy_from_slice(&word.to_le_bytes());
        assert_eq!(SealReserves::decode_from(&unknown_flag, &mut 0), None);
    }

    #[test]
    fn seal_header_try_encode_rejects_non_v2_version_and_leaves_out_unchanged() {
        let valid = SealHeader::default();
        let mut ok_buf = Vec::new();
        valid.try_encode_into(&mut ok_buf).expect("V2 encodes");
        let mut pos = 0;
        assert_eq!(
            SealHeader::decode_from(&ok_buf, &mut pos),
            Some(valid.clone())
        );
        assert_eq!(pos, ok_buf.len());

        for bad_ver in [0u16, 1, 3, u16::MAX] {
            let mut hdr = valid.clone();
            hdr.version = bad_ver;
            let mut out = vec![0xca, 0xfe];
            assert!(hdr.try_encode_into(&mut out).is_err());
            assert_eq!(out, vec![0xca, 0xfe]);
        }
    }
}
