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

//! Stage-2 **Authenticated Merkle State Tree** & **Succinct Epoch Light-Client Proofs**
//! (`< 1 KB` per account inclusion proof, `204 B` per epoch header -> `< 10 MB` mobile sync).
//!
//! Enables smartphones and browser wallets to verify:
//! 1. **Global Epoch State Progression (`EpochStateHeader` + `SuccinctEpochProof`):** Binds shard
//!    roots, PoNC minting, `30%` fee burn, and Curve25519 homomorphic supply conservation from
//!    `Genesis (0 XCR)` up to `Epoch k` without downloading historical transactions.
//! 2. **Trustless Account Balance Inclusion (`AuthenticatedStateTree` + `StateInclusionProof`):**
//!    Proves an account's exact `balance`, `nonce` and daily spending in `O(log2 N)` hashes against `new_state_root`
//!    so an untrusted RPC node can never spoof wallet balances.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use xcr_crypto::{
    EdwardsPoint, Keypair, MAX_AGILE_SIG_BYTES, PublicKey, Scalar, SignatureScheme, domain_hash,
    verify_agile_account_signature_bytes,
};
use xcr_primitives::{Address, Amount, EpochId, Hash32, ShardId};

use xcr_bulletproofs::PedersenCommitment;
use xcr_stark::{
    CommitteeMember, EPOCH_COMMITTEE_PROOF_VERSION, EpochCommitteeVote, StarkParams,
    VerifiedEpochCheckpoint, VerifiedEpochCheckpointStatement, bft_supermajority_quorum,
    compute_committee_root, prove_verified_epoch_checkpoint, verify_epoch_checkpoint_chain,
    verify_verified_epoch_checkpoint,
};

use crate::store::{BatchOp, batch_ops_hash};

/// Legacy V1 depth limit for `u32`-indexed [`StateInclusionProof`] wire payloads.
const LEGACY_STATE_TREE_DEPTH: usize = 32;
/// Maximum Merkle proof depth accepted by V2 `u64`-indexed [`StateInclusionProof`] (`2^60` leaves, `[H-01]`).
pub const MAX_STATE_TREE_DEPTH: usize = 60;
/// Magic header for V2 `u64`-indexed [`StateInclusionProof`] wire payloads (`[H-01]`).
pub const STATE_INCLUSION_PROOF_V2_MAGIC: [u8; 4] = *b"XSP2";
const STATE_INCLUSION_PROOF_V2_SENTINEL: u16 = 0xFFFE;
const STATE_INCLUSION_PROOF_V2_HEADER_LEN: usize = 4 + 2 + 2 + 8; // 16

/// Proof suite identifier for linear validator quorum signatures (`SuccinctEpochProof`).
pub const PROOF_SUITE_QUORUM_SIGS: u8 = 0x01;
/// Active proof suite identifier for hardened Layer-0 committee-quorum recursive STARK
/// light-client checkpoints (`EPOCH_COMMITTEE_PROOF_VERSION = 2`, `[E-02]`).
pub const PROOF_SUITE_RECURSIVE_STARK: u8 = 0x04;
/// Wire magic prefix for hardened v2 [`RecursiveLightClientCheckpoint`] encodings (`[E-02]`).
/// Legacy unverified keyless v1 encodings (starting directly with `0x04`) are rejected.
pub const RECURSIVE_LC_CHECKPOINT_MAGIC_V2: [u8; 4] = *b"XRC2";
/// Maximum quorum signers accepted in a [`SuccinctEpochProof`] (`<= 128`, bounding wire size).
pub const MAX_QUORUM_SIGNERS: usize = 128;

/// Returns `true` iff `suite_id` is an active light-client proof suite (`0x01` quorum signatures
/// or `0x04` recursive STARK aggregation).
#[inline]
pub const fn is_supported_light_client_suite(suite_id: u8) -> bool {
    matches!(
        suite_id,
        PROOF_SUITE_QUORUM_SIGS | PROOF_SUITE_RECURSIVE_STARK
    )
}

/// Canonical inner RPO-256 STARK parameters for suite-`0x04` [`RecursiveLightClientCheckpoint`]
/// verification (`blowup = 16`, `queries = 32`, `fri_arity = 2`, `grinding_bits = 0`, satisfying
/// `xcr_stark::MIN_VERIFIER_BLOWUP` and `xcr_stark::MIN_VERIFIER_QUERIES`).
pub const RECURSIVE_LC_INNER_PARAMS: StarkParams = StarkParams {
    blowup: 16,
    queries: 32,
    grinding_bits: 0,
    fri_arity: 2,
    remainder_degree: 64,
};

/// Canonical outer SHA-256 STARK parameters for suite-`0x04` [`RecursiveLightClientCheckpoint`]
/// verification (`blowup = 16`, `queries = 32`, `fri_arity = 8`, `grinding_bits = 16`, satisfying
/// `xcr_stark::MIN_VERIFIER_BLOWUP` and `xcr_stark::MIN_VERIFIER_QUERIES`).
pub const RECURSIVE_LC_OUTER_PARAMS: StarkParams = StarkParams {
    blowup: 16,
    queries: 32,
    grinding_bits: 16,
    fri_arity: 8,
    remainder_degree: 16,
};

#[inline]
const fn scalar_from_u128(v: u128) -> Scalar {
    let mut out = [0u8; 32];
    let b = v.to_le_bytes();
    let mut i = 0;
    while i < 16 {
        out[i] = b[i];
        i += 1;
    }
    Scalar(out)
}

#[inline]
fn state_empty_hashes() -> [Hash32; MAX_STATE_TREE_DEPTH + 1] {
    let mut out = [Hash32::ZERO; MAX_STATE_TREE_DEPTH + 1];
    out[0] = domain_hash("XCR.LIGHT.EMPTY_STATE_LEAF.V1", &[]);
    for lvl in 0..MAX_STATE_TREE_DEPTH {
        out[lvl + 1] = domain_hash(
            "XCR.LIGHT.STATE_NODE.V1",
            &[out[lvl].as_bytes(), out[lvl].as_bytes()],
        );
    }
    out
}

/// Post-quantum hash-based supply commitment (`XCR.LC.SUPPLY.V2`) replacing reliance on
/// Curve25519 Pedersen commitments for light-client supply verification.
#[inline]
pub fn supply_commitment_hash(circulating: Amount, burned: Amount, epoch: EpochId) -> Hash32 {
    domain_hash(
        "XCR.LC.SUPPLY.V2",
        &[
            &circulating.bits().to_le_bytes(),
            &burned.bits().to_le_bytes(),
            &epoch.0.to_le_bytes(),
        ],
    )
}

/// Computes a canonical domain-separated commitment over a validator committee directory,
/// independent of input slice order.
pub fn committee_directory_root(committee_directory: &[(Address, PublicKey, u64)]) -> Hash32 {
    let mut sorted: Vec<(Address, PublicKey, u64)> = committee_directory.to_vec();
    sorted.sort_by_key(|(addr, _, _)| *addr);
    let mut buf = Vec::with_capacity(4 + sorted.len() * (32 + 1 + 32 + 8));
    buf.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
    for (addr, pk, weight) in sorted {
        buf.extend_from_slice(addr.as_bytes());
        buf.push(pk.scheme as u8);
        buf.extend_from_slice(pk.merkle_root.as_bytes());
        buf.extend_from_slice(&weight.to_le_bytes());
    }
    domain_hash("XCR.LIGHT.COMMITTEE_ROOT.V1", &[&buf])
}

/// Canonical account state leaf committed inside `AuthenticatedStateTree`: an Account's balance
/// and nonce, its daily limit with what it has spent on its current day, and the key-record
/// commitment (`AccountState::aux_commitment` / [`xcr_contracts::key_rotation::key_record_commitment`]),
/// so a light client can prove who may spend after rotation without trusting RPC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateLeaf {
    pub address: Address,
    pub public_key: PublicKey,
    pub balance: Amount,
    pub nonce: u64,
    pub daily_limit: Amount,
    pub daily_spent: Amount,
    pub current_day: u64,
    pub last_touched_epoch: EpochId,
    /// [`Hash32::ZERO`] when the account has never rotated nor registered an escape root.
    pub key_record_commitment: Hash32,
}

impl StateLeaf {
    /// The leaf of `address`'s Account in `state`.
    pub const fn of_account(
        address: Address,
        public_key: PublicKey,
        state: &xcr_primitives::AccountState,
    ) -> Self {
        Self {
            address,
            public_key,
            balance: state.balance,
            nonce: state.nonce,
            daily_limit: state.daily_limit,
            daily_spent: state.daily_spent,
            current_day: state.current_day,
            last_touched_epoch: state.last_touched_epoch,
            key_record_commitment: state.aux_commitment,
        }
    }

    pub fn hash(&self) -> Hash32 {
        domain_hash(
            "XCR.LIGHT.ACCOUNT_LEAF.V4",
            &[
                self.address.as_bytes(),
                &[self.public_key.scheme as u8],
                self.public_key.merkle_root.as_bytes(),
                &self.balance.bits().to_le_bytes(),
                &self.nonce.to_le_bytes(),
                &self.daily_limit.bits().to_le_bytes(),
                &self.daily_spent.bits().to_le_bytes(),
                &self.current_day.to_le_bytes(),
                &self.last_touched_epoch.0.to_le_bytes(),
                self.key_record_commitment.as_bytes(),
            ],
        )
    }
}

/// Compact `O(log2 N)` binary Merkle inclusion proof supporting `u64` leaf indices up to depth
/// [`MAX_STATE_TREE_DEPTH`] (`60`, `[H-01]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateInclusionProof {
    pub leaf_index: u64,
    pub siblings: Vec<Hash32>,
}

impl StateInclusionProof {
    /// Encodes canonically: uses legacy V1 (`8 + 32 * depth` bytes) when `leaf_index <= u32::MAX`
    /// and `depth <= 32`, and V2 (`b"XSP2"` + `depth: u16` + `0xFFFE` + `leaf_index: u64` +
    /// siblings) whenever `leaf_index > u32::MAX` or `depth > 32` (`[H-01]`).
    pub fn to_bytes(&self) -> Vec<u8> {
        if self.leaf_index <= u64::from(u32::MAX) && self.siblings.len() <= LEGACY_STATE_TREE_DEPTH
        {
            let mut out = Vec::with_capacity(8 + self.siblings.len() * 32);
            out.extend_from_slice(&(self.leaf_index as u32).to_le_bytes());
            out.extend_from_slice(&(self.siblings.len() as u32).to_le_bytes());
            for s in &self.siblings {
                out.extend_from_slice(s.as_bytes());
            }
            out
        } else {
            let depth = u16::try_from(self.siblings.len()).unwrap_or(u16::MAX);
            let mut out =
                Vec::with_capacity(STATE_INCLUSION_PROOF_V2_HEADER_LEN + self.siblings.len() * 32);
            out.extend_from_slice(&STATE_INCLUSION_PROOF_V2_MAGIC);
            out.extend_from_slice(&depth.to_le_bytes());
            out.extend_from_slice(&STATE_INCLUSION_PROOF_V2_SENTINEL.to_le_bytes());
            out.extend_from_slice(&self.leaf_index.to_le_bytes());
            for s in &self.siblings {
                out.extend_from_slice(s.as_bytes());
            }
            out
        }
    }

    /// Decodes either a V2 (`u64` index, depth up to `60`) or legacy V1 (`u32` index, depth up to
    /// `32`) [`StateInclusionProof`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() >= STATE_INCLUSION_PROOF_V2_HEADER_LEN
            && bytes.get(0..4) == Some(STATE_INCLUSION_PROOF_V2_MAGIC.as_slice())
            && u16::from_le_bytes(bytes.get(6..8)?.try_into().ok()?)
                == STATE_INCLUSION_PROOF_V2_SENTINEL
        {
            let depth = usize::from(u16::from_le_bytes(bytes.get(4..6)?.try_into().ok()?));
            let expected_len = depth
                .checked_mul(32)
                .and_then(|n| STATE_INCLUSION_PROOF_V2_HEADER_LEN.checked_add(n))?;
            if depth > MAX_STATE_TREE_DEPTH || bytes.len() != expected_len {
                return None;
            }
            let leaf_index = u64::from_le_bytes(bytes.get(8..16)?.try_into().ok()?);
            let mut siblings = Vec::with_capacity(depth);
            let mut off = STATE_INCLUSION_PROOF_V2_HEADER_LEN;
            for _ in 0..depth {
                let end = off.checked_add(32)?;
                siblings.push(Hash32::from_bytes(bytes.get(off..end)?.try_into().ok()?));
                off = end;
            }
            return Some(Self {
                leaf_index,
                siblings,
            });
        }
        if bytes.len() < 8 {
            return None;
        }
        let leaf_index = u64::from(u32::from_le_bytes(bytes.get(0..4)?.try_into().ok()?));
        let depth = u32::from_le_bytes(bytes.get(4..8)?.try_into().ok()?) as usize;
        let expected_len = depth.checked_mul(32).and_then(|n| 8usize.checked_add(n))?;
        if depth > LEGACY_STATE_TREE_DEPTH || bytes.len() != expected_len {
            return None;
        }
        let mut siblings = Vec::with_capacity(depth);
        let mut off = 8usize;
        for _ in 0..depth {
            let end = off.checked_add(32)?;
            siblings.push(Hash32::from_bytes(bytes.get(off..end)?.try_into().ok()?));
            off = end;
        }
        Some(Self {
            leaf_index,
            siblings,
        })
    }

    /// Verifies `leaf` against a quorum-certified `expected_state_root` in microseconds.
    #[must_use]
    pub fn verify(&self, leaf: &StateLeaf, expected_state_root: &Hash32) -> bool {
        if self.siblings.len() > MAX_STATE_TREE_DEPTH
            || self
                .leaf_index
                .checked_shr(self.siblings.len() as u32)
                .unwrap_or(0)
                != 0
        {
            return false;
        }
        let mut cur = leaf.hash();
        let mut idx = self.leaf_index;
        for sibling in &self.siblings {
            cur = if idx & 1 == 0 {
                domain_hash(
                    "XCR.LIGHT.STATE_NODE.V1",
                    &[cur.as_bytes(), sibling.as_bytes()],
                )
            } else {
                domain_hash(
                    "XCR.LIGHT.STATE_NODE.V1",
                    &[sibling.as_bytes(), cur.as_bytes()],
                )
            };
            idx >>= 1;
        }
        &cur == expected_state_root
    }
}

/// Magic header identifying a V3 [`RadixAccountProof`] bound directly to the consensus
/// [`crate::LedgerState::state_merkle_root`] (`XCR.STORAGE.STATE_ROOT.V3` over `RadixMerkleSet`).
///
/// The step count is encoded as `u16` LE at bytes `[4..6]` (supporting `0..=256` without
/// truncation) followed by sentinel `0xFFFF` at bytes `[6..8]`, so the 32-bit word at `[4..8]` is
/// always `>= 0xFFFF_0000 > MAX_STATE_TREE_DEPTH` (32), guaranteeing zero wire ambiguity with
/// legacy [`StateInclusionProof`] encodings.
pub const RADIX_ACCOUNT_PROOF_MAGIC: [u8; 4] = *b"XRP3";
const RADIX_ACCOUNT_PROOF_SENTINEL: u16 = 0xFFFF;
const RADIX_ACCOUNT_PROOF_HEADER_LEN: usize = 4 + 2 + 2 + 8 + 16 + 16; // 48
const MAX_RADIX_PROOF_STEPS: usize = 256;

/// Compact `O(log N)` inclusion proof binding a [`StateLeaf`] directly to a node's consensus
/// [`crate::LedgerState::state_merkle_root`] (`XCR.STORAGE.STATE_ROOT.V3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadixAccountProof {
    pub latest_epoch: u64,
    pub circulating_supply_bits: u128,
    pub total_burned_bits: u128,
    pub steps: Vec<(u8, Hash32)>,
}

impl RadixAccountProof {
    /// Encodes the proof into `48 + 33 * steps.len()` canonical bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let count = u16::try_from(self.steps.len()).unwrap_or(u16::MAX);
        let mut out = Vec::with_capacity(RADIX_ACCOUNT_PROOF_HEADER_LEN + self.steps.len() * 33);
        out.extend_from_slice(&RADIX_ACCOUNT_PROOF_MAGIC);
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&RADIX_ACCOUNT_PROOF_SENTINEL.to_le_bytes());
        out.extend_from_slice(&self.latest_epoch.to_le_bytes());
        out.extend_from_slice(&self.circulating_supply_bits.to_le_bytes());
        out.extend_from_slice(&self.total_burned_bits.to_le_bytes());
        for (bit_idx, sibling_hash) in &self.steps {
            out.push(*bit_idx);
            out.extend_from_slice(sibling_hash.as_bytes());
        }
        out
    }

    /// Decodes a canonical [`RadixAccountProof`], returning `None` on wrong magic, invalid length,
    /// `count > 256`, or trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < RADIX_ACCOUNT_PROOF_HEADER_LEN
            || bytes.get(0..4) != Some(RADIX_ACCOUNT_PROOF_MAGIC.as_slice())
        {
            return None;
        }
        let count = usize::from(u16::from_le_bytes(bytes.get(4..6)?.try_into().ok()?));
        let sentinel = u16::from_le_bytes(bytes.get(6..8)?.try_into().ok()?);
        let expected_len = count
            .checked_mul(33)
            .and_then(|n| RADIX_ACCOUNT_PROOF_HEADER_LEN.checked_add(n))?;
        if sentinel != RADIX_ACCOUNT_PROOF_SENTINEL
            || count > MAX_RADIX_PROOF_STEPS
            || bytes.len() != expected_len
        {
            return None;
        }
        let latest_epoch = u64::from_le_bytes(bytes.get(8..16)?.try_into().ok()?);
        let circulating_supply_bits = u128::from_le_bytes(bytes.get(16..32)?.try_into().ok()?);
        let total_burned_bits = u128::from_le_bytes(bytes.get(32..48)?.try_into().ok()?);
        let mut steps = Vec::with_capacity(count);
        let mut off = RADIX_ACCOUNT_PROOF_HEADER_LEN;
        for _ in 0..count {
            let bit_idx = *bytes.get(off)?;
            let hash_start = off.checked_add(1)?;
            let hash_end = hash_start.checked_add(32)?;
            let sibling_hash =
                Hash32::from_bytes(bytes.get(hash_start..hash_end)?.try_into().ok()?);
            steps.push((bit_idx, sibling_hash));
            off = hash_end;
        }
        Some(Self {
            latest_epoch,
            circulating_supply_bits,
            total_burned_bits,
            steps,
        })
    }

    /// Verifies that `leaf` is committed inside the consensus [`crate::LedgerState::state_merkle_root`]
    /// `expected_state_root`.
    #[must_use]
    pub fn verify(&self, leaf: &StateLeaf, expected_state_root: &Hash32) -> bool {
        if *expected_state_root == Hash32::ZERO || self.steps.len() > MAX_RADIX_PROOF_STEPS {
            return false;
        }
        let acct_state = xcr_primitives::AccountState {
            balance: leaf.balance,
            nonce: leaf.nonce,
            daily_limit: leaf.daily_limit,
            daily_spent: leaf.daily_spent,
            current_day: leaf.current_day,
            last_touched_epoch: leaf.last_touched_epoch,
            aux_commitment: leaf.key_record_commitment,
        };
        let leaf_key =
            crate::state_leaves::account_leaf_hash(&leaf.address, &leaf.public_key, &acct_state);
        let mut cur = crate::radix_merkle::smt_leaf_hash(&leaf_key);
        let mut prev_bit: Option<u8> = None;
        for &(bit_idx, sibling_hash) in &self.steps {
            if let Some(child_bit) = prev_bit
                && bit_idx >= child_bit
            {
                return false;
            }
            let key_goes_right = crate::radix_merkle::bit_at(&leaf_key, bit_idx);
            cur = if key_goes_right {
                crate::radix_merkle::smt_branch_hash(bit_idx, &sibling_hash, &cur)
            } else {
                crate::radix_merkle::smt_branch_hash(bit_idx, &cur, &sibling_hash)
            };
            prev_bit = Some(bit_idx);
        }
        let computed = domain_hash(
            "XCR.STORAGE.STATE_ROOT.V3",
            &[
                &self.latest_epoch.to_le_bytes(),
                &self.circulating_supply_bits.to_le_bytes(),
                &self.total_burned_bits.to_le_bytes(),
                cur.as_bytes(),
            ],
        );
        &computed == expected_state_root
    }
}

/// Verifies serialized account inclusion proof bytes — either a consensus-bound
/// [`RadixAccountProof`] (`XRP3`) against [`crate::LedgerState::state_merkle_root`] or a
/// V1/V2 (`XSP2`) [`StateInclusionProof`] against an [`AuthenticatedStateTree`] root (`S1-08`).
#[must_use]
pub fn verify_account_inclusion_proof(
    proof_bytes: &[u8],
    leaf: &StateLeaf,
    expected_root: &Hash32,
) -> bool {
    if *expected_root == Hash32::ZERO {
        return false;
    }
    if let Some(p) = RadixAccountProof::from_bytes(proof_bytes) {
        return p.verify(leaf, expected_root);
    }
    StateInclusionProof::from_bytes(proof_bytes).is_some_and(|b| b.verify(leaf, expected_root))
}

/// Canonical binary Merkle tree over all active `StateLeaf` records in an epoch.
///
/// Backed by a flat 1-indexed binary heap (`nodes[1]` = root) and precomputed empty subtree
/// hashes so sparse padding subtrees never recompute `domain_hash`.
///
/// # Examples
/// ```
/// use xcr_crypto::{PublicKey, SignatureScheme};
/// use xcr_primitives::{Address, Amount, EpochId, Hash32};
/// use xcr_state::light_client::{AuthenticatedStateTree, StateLeaf};
///
/// let alice = Address::from_bytes([0x11; 32]);
/// let leaf = StateLeaf {
///     address: alice,
///     public_key: PublicKey {
///         scheme: SignatureScheme::Ed25519,
///         merkle_root: Hash32([0x22; 32]),
///     },
///     balance: Amount::from_bits(1_000),
///     nonce: 1,
///     daily_limit: Amount::ZERO,
///     daily_spent: Amount::ZERO,
///     current_day: 0,
///     last_touched_epoch: EpochId(1),
///     key_record_commitment: Hash32::ZERO,
/// };
/// let tree = AuthenticatedStateTree::build(vec![leaf]);
/// let (proved_leaf, proof) = tree.prove(&alice).expect("leaf present");
/// assert!(proof.verify(&proved_leaf, &tree.root()));
/// ```
#[derive(Clone, Debug)]
pub struct AuthenticatedStateTree {
    sorted_leaves: Vec<StateLeaf>,
    depth: usize,
    nodes: Vec<Hash32>,
}

impl AuthenticatedStateTree {
    pub fn build(mut leaves: Vec<StateLeaf>) -> Self {
        leaves.sort_by_key(|a| a.address);
        leaves.dedup_by(|a, b| a.address == b.address);

        let empty = state_empty_hashes();
        let padded_len = leaves.len().max(2).next_power_of_two();
        let depth = padded_len.trailing_zeros() as usize;

        let mut nodes = vec![Hash32::ZERO; 2 * padded_len];
        for (i, leaf) in leaves.iter().enumerate() {
            nodes[padded_len + i] = leaf.hash();
        }
        nodes[padded_len + leaves.len()..2 * padded_len].fill(empty[0]);

        let mut active = leaves.len();
        for lvl in 0..depth {
            let child_base = padded_len >> lvl;
            let parent_base = child_base >> 1;
            let active_parents = active.div_ceil(2);
            for j in 0..active_parents {
                let left = nodes[child_base + 2 * j];
                let right = nodes[child_base + 2 * j + 1];
                nodes[parent_base + j] = domain_hash(
                    "XCR.LIGHT.STATE_NODE.V1",
                    &[left.as_bytes(), right.as_bytes()],
                );
            }
            nodes[parent_base + active_parents..2 * parent_base].fill(empty[lvl + 1]);
            active = active_parents;
        }

        Self {
            sorted_leaves: leaves,
            depth,
            nodes,
        }
    }

    #[inline]
    pub fn root(&self) -> Hash32 {
        self.nodes[1]
    }

    pub fn prove(&self, address: &Address) -> Option<(StateLeaf, StateInclusionProof)> {
        let leaf_idx = self
            .sorted_leaves
            .binary_search_by(|l| l.address.cmp(address))
            .ok()?;
        let leaf = self.sorted_leaves[leaf_idx];
        let leaf_base = 1usize << self.depth;
        let mut siblings = Vec::with_capacity(self.depth);
        let mut pos = leaf_base + leaf_idx;
        for _ in 0..self.depth {
            siblings.push(self.nodes[pos ^ 1]);
            pos >>= 1;
        }
        Some((
            leaf,
            StateInclusionProof {
                leaf_index: leaf_idx as u64,
                siblings,
            },
        ))
    }
}

/// Fixed `204-byte` Epoch State Header (`u128` supply/burned counters).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochStateHeader {
    pub epoch: EpochId,
    pub prev_header_hash: Hash32,
    pub prev_state_root: Hash32,
    pub new_state_root: Hash32,
    pub shard_roots_merkle: Hash32,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub verified_tx_count: u32,
    pub next_committee_root: Hash32,
}

impl EpochStateHeader {
    pub const WIRE_LEN: usize = 8 + 32 + 32 + 32 + 32 + 16 + 16 + 4 + 32; // 204

    /// Post-quantum hash-based supply commitment for this header.
    #[inline]
    pub fn supply_commitment_hash(&self) -> Hash32 {
        supply_commitment_hash(self.circulating_supply, self.total_burned, self.epoch)
    }

    pub fn header_hash(&self) -> Hash32 {
        domain_hash("XCR.LIGHT.EPOCH_HDR.V1", &[&self.to_bytes()])
    }

    pub fn to_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[0..8].copy_from_slice(&self.epoch.0.to_le_bytes());
        out[8..40].copy_from_slice(self.prev_header_hash.as_bytes());
        out[40..72].copy_from_slice(self.prev_state_root.as_bytes());
        out[72..104].copy_from_slice(self.new_state_root.as_bytes());
        out[104..136].copy_from_slice(self.shard_roots_merkle.as_bytes());
        out[136..152].copy_from_slice(&self.circulating_supply.bits().to_le_bytes());
        out[152..168].copy_from_slice(&self.total_burned.bits().to_le_bytes());
        out[168..172].copy_from_slice(&self.verified_tx_count.to_le_bytes());
        out[172..204].copy_from_slice(self.next_committee_root.as_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_LEN {
            return None;
        }
        Some(Self {
            epoch: EpochId(u64::from_le_bytes(bytes[0..8].try_into().ok()?)),
            prev_header_hash: Hash32::from_bytes(bytes[8..40].try_into().ok()?),
            prev_state_root: Hash32::from_bytes(bytes[40..72].try_into().ok()?),
            new_state_root: Hash32::from_bytes(bytes[72..104].try_into().ok()?),
            shard_roots_merkle: Hash32::from_bytes(bytes[104..136].try_into().ok()?),
            circulating_supply: Amount::from_bits(u128::from_le_bytes(
                bytes[136..152].try_into().ok()?,
            )),
            total_burned: Amount::from_bits(u128::from_le_bytes(bytes[152..168].try_into().ok()?)),
            verified_tx_count: u32::from_le_bytes(bytes[168..172].try_into().ok()?),
            next_committee_root: Hash32::from_bytes(bytes[172..204].try_into().ok()?),
        })
    }
}

/// Versioned succinct epoch rollup proof envelope (`suite_id`: `0x01` linear quorum signatures;
/// recursive STARK checkpoints on `0x04` use [`RecursiveLightClientCheckpoint`]) pairing an
/// inductive Genesis chain seal, a post-quantum hash-based supply commitment
/// ([`Self::supply_commitment_hash`]), optional legacy Curve25519 Pedersen supply commitment
/// fields (deprecated for Q-day soundness; verified when non-zero), and `>= 2f + 1` validator
/// quorum signatures (capped at [`MAX_QUORUM_SIGNERS`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuccinctEpochProof {
    pub suite_id: u8,
    pub inductive_chain_seal: Hash32,
    pub minted_delta: Amount,
    pub burned_delta: Amount,
    pub supply_commitment_hash: Hash32,
    /// Legacy Curve25519 Pedersen commitment to previous supply (deprecated: hash-based
    /// `supply_commitment_hash` is authoritative for post-quantum soundness).
    pub prev_supply_commit: [u8; 32],
    /// Legacy Curve25519 Pedersen commitment to new supply.
    pub new_supply_commit: [u8; 32],
    /// Legacy Curve25519 Schnorr nonce point.
    pub schnorr_nonce_pt: [u8; 32],
    /// Legacy Curve25519 Schnorr response scalar.
    pub schnorr_s: Scalar,
    pub quorum_signatures: Vec<(Address, Vec<u8>)>,
}

impl SuccinctEpochProof {
    /// Produced by a dedicated ZK Prover server at epoch close and co-signed by the active quorum.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_epoch_transition(
        prev_chain_seal: &Hash32,
        prev_supply: Amount,
        prev_supply_blind: Scalar,
        minted_delta: Amount,
        burned_delta: Amount,
        new_supply_blind: Scalar,
        header: &EpochStateHeader,
        quorum_signers: &mut [(Address, Keypair)],
    ) -> Option<Self> {
        let expected_new_supply = prev_supply
            .checked_add(minted_delta)?
            .checked_sub(burned_delta)?;
        if expected_new_supply != header.circulating_supply {
            return None;
        }

        let prev_commit = PedersenCommitment::commit(prev_supply, prev_supply_blind);
        let new_commit = PedersenCommitment::commit(header.circulating_supply, new_supply_blind);

        // Legacy homomorphic difference (optional; hash-based `supply_commitment_hash` is primary).
        let net_supply_scalar =
            scalar_from_u128(minted_delta.bits()) - scalar_from_u128(burned_delta.bits());
        let net_supply_pt = EdwardsPoint::mul_basepoint_ct(&net_supply_scalar);
        let delta_blind = new_supply_blind - prev_supply_blind;
        let excess_pt = new_commit.0 - prev_commit.0 - net_supply_pt;
        debug_assert_eq!(excess_pt, EdwardsPoint::mul_pedersen_h_ct(&delta_blind));

        let header_hash = header.header_hash();
        let k = Scalar::hash_from_parts(
            "XCR.LIGHT.SUPPLY_NONCE.V1",
            &[header_hash.as_bytes(), delta_blind.as_bytes()],
        );
        let r_pt = EdwardsPoint::mul_pedersen_h_ct(&k);

        let batch_enc =
            EdwardsPoint::batch_to_bytes(&[prev_commit.0, new_commit.0, excess_pt, r_pt]);
        let prev_supply_commit = batch_enc[0];
        let new_supply_commit = batch_enc[1];
        let excess_bytes = batch_enc[2];
        let schnorr_nonce_pt = batch_enc[3];

        let e = Scalar::hash_from_parts(
            "XCR.LIGHT.SUPPLY_CHAL.V1",
            &[
                header_hash.as_bytes(),
                &prev_supply_commit,
                &new_supply_commit,
                &excess_bytes,
                &schnorr_nonce_pt,
            ],
        );
        let schnorr_s = k + (e * delta_blind);

        let supply_commit_hash = header.supply_commitment_hash();
        let inductive_chain_seal = domain_hash(
            "XCR.LIGHT.CHAIN_SEAL.V3",
            &[
                &[PROOF_SUITE_QUORUM_SIGS],
                prev_chain_seal.as_bytes(),
                header_hash.as_bytes(),
                &prev_supply.bits().to_le_bytes(),
                &minted_delta.bits().to_le_bytes(),
                &burned_delta.bits().to_le_bytes(),
                supply_commit_hash.as_bytes(),
                &prev_supply_commit,
                &new_supply_commit,
                &schnorr_nonce_pt,
                schnorr_s.as_bytes(),
            ],
        );

        let mut quorum_signatures = Vec::with_capacity(quorum_signers.len());
        for (val_addr, val_kp) in quorum_signers.iter_mut() {
            let sig = match val_kp.public_key().scheme {
                SignatureScheme::Ed25519 => val_kp.sign(inductive_chain_seal.as_bytes()),
                SignatureScheme::HybridSchnorr25519MlDsa65 => {
                    val_kp.sign_publishing_key_bundle(inductive_chain_seal.as_bytes())?
                }
                _ => val_kp
                    .sign_publishing_key_bundle(inductive_chain_seal.as_bytes())
                    .unwrap_or_else(|| val_kp.sign(inductive_chain_seal.as_bytes())),
            };
            quorum_signatures.push((*val_addr, sig.to_bytes()));
        }

        Some(Self {
            suite_id: PROOF_SUITE_QUORUM_SIGS,
            inductive_chain_seal,
            minted_delta,
            burned_delta,
            supply_commitment_hash: supply_commit_hash,
            prev_supply_commit,
            new_supply_commit,
            schnorr_nonce_pt,
            schnorr_s,
            quorum_signatures,
        })
    }

    /// Verifies inductive hash-chain continuity, supply conservation, post-quantum
    /// `supply_commitment_hash`, optional legacy Pedersen commitment linkage, and
    /// `>= quorum_threshold` validator signatures using `BTreeSet`/`BTreeMap` with early exit.
    #[must_use]
    pub fn verify_transition(
        &self,
        prev_chain_seal: &Hash32,
        prev_supply: Amount,
        header: &EpochStateHeader,
        committee_directory: &[(Address, PublicKey, u64)],
        quorum_threshold: u64,
    ) -> bool {
        self.verify_transition_linked(
            prev_chain_seal,
            prev_supply,
            None,
            None,
            None,
            header,
            committee_directory,
            quorum_threshold,
        )
    }

    /// Full linkage-checked epoch transition verification enforcing `prev_header` linkage
    /// (`prev_header_hash`, `prev_state_root`, `epoch + 1`, `next_committee_root`),
    /// `prev_total_burned + burned_delta == header.total_burned`, and `prev_supply_commit`.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn verify_transition_linked(
        &self,
        prev_chain_seal: &Hash32,
        prev_supply: Amount,
        prev_total_burned: Option<Amount>,
        prev_supply_commit: Option<&[u8; 32]>,
        prev_header: Option<&EpochStateHeader>,
        header: &EpochStateHeader,
        committee_directory: &[(Address, PublicKey, u64)],
        quorum_threshold: u64,
    ) -> bool {
        if quorum_threshold == 0 || self.quorum_signatures.len() > MAX_QUORUM_SIGNERS {
            return false;
        }
        // `SuccinctEpochProof` verifies linear quorum signatures (`0x01`); recursive STARK
        // checkpoints (`0x04`) are verified via [`verify_recursive_light_client_transition`].
        if self.suite_id != PROOF_SUITE_QUORUM_SIGS {
            return false;
        }
        if let Some(prev) = prev_header {
            if prev.epoch.0.checked_add(1) != Some(header.epoch.0)
                || header.prev_header_hash != prev.header_hash()
                || header.prev_state_root != prev.new_state_root
                || prev.next_committee_root != committee_directory_root(committee_directory)
                || prev.circulating_supply != prev_supply
            {
                return false;
            }
            if prev.total_burned.checked_add(self.burned_delta) != Some(header.total_burned) {
                return false;
            }
        }
        if let Some(prev_burned) = prev_total_burned
            && prev_burned.checked_add(self.burned_delta) != Some(header.total_burned)
        {
            return false;
        }
        if let Some(expected_prev_commit) = prev_supply_commit
            && &self.prev_supply_commit != expected_prev_commit
        {
            return false;
        }
        let Some(schnorr_s) = Scalar::from_canonical_bytes(&self.schnorr_s.0) else {
            return false;
        };
        let Some(expected_supply) = prev_supply
            .checked_add(self.minted_delta)
            .and_then(|s| s.checked_sub(self.burned_delta))
        else {
            return false;
        };
        if expected_supply != header.circulating_supply {
            return false;
        }
        if self.supply_commitment_hash != header.supply_commitment_hash() {
            return false;
        }

        let header_hash = header.header_hash();
        let expected_seal = domain_hash(
            "XCR.LIGHT.CHAIN_SEAL.V3",
            &[
                &[self.suite_id],
                prev_chain_seal.as_bytes(),
                header_hash.as_bytes(),
                &prev_supply.bits().to_le_bytes(),
                &self.minted_delta.bits().to_le_bytes(),
                &self.burned_delta.bits().to_le_bytes(),
                self.supply_commitment_hash.as_bytes(),
                &self.prev_supply_commit,
                &self.new_supply_commit,
                &self.schnorr_nonce_pt,
                schnorr_s.as_bytes(),
            ],
        );
        if expected_seal != self.inductive_chain_seal {
            return false;
        }

        // Verify legacy Curve25519 Pedersen supply proof when populated (optional/deprecated).
        let has_legacy_pedersen = self.prev_supply_commit != [0u8; 32]
            || self.new_supply_commit != [0u8; 32]
            || self.schnorr_nonce_pt != [0u8; 32]
            || self.schnorr_s.0 != [0u8; 32];
        if has_legacy_pedersen {
            let (Some(prev_pt), Some(new_pt), Some(r_pt)) = (
                EdwardsPoint::from_bytes_torsion_free(&self.prev_supply_commit),
                EdwardsPoint::from_bytes_torsion_free(&self.new_supply_commit),
                EdwardsPoint::from_bytes_torsion_free(&self.schnorr_nonce_pt),
            ) else {
                return false;
            };
            let net_supply_scalar = scalar_from_u128(self.minted_delta.bits())
                - scalar_from_u128(self.burned_delta.bits());
            let net_supply_pt = EdwardsPoint::mul_basepoint_ct(&net_supply_scalar);
            let excess_pt = new_pt - prev_pt - net_supply_pt;
            let e = Scalar::hash_from_parts(
                "XCR.LIGHT.SUPPLY_CHAL.V1",
                &[
                    header_hash.as_bytes(),
                    &self.prev_supply_commit,
                    &self.new_supply_commit,
                    &excess_pt.to_bytes(),
                    &self.schnorr_nonce_pt,
                ],
            );
            #[cfg(feature = "std")]
            let h_tbl = EdwardsPoint::pedersen_h_table();
            #[cfg(not(feature = "std"))]
            let h_tbl_owned =
                xcr_crypto::PrecomputedPointTable::new(&EdwardsPoint::pedersen_generator_h());
            #[cfg(not(feature = "std"))]
            let h_tbl = &h_tbl_owned;
            if EdwardsPoint::vartime_multiscalar_mul_with_tables(
                &[(schnorr_s, h_tbl)],
                &[(-e, excess_pt)],
            ) != r_pt
            {
                return false;
            }
        }

        // Verify `>= 2f + 1` quorum signatures using `BTreeMap` + `BTreeSet` with early exit.
        let mut directory: BTreeMap<Address, (&PublicKey, u64)> = BTreeMap::new();
        for (addr, pk, w) in committee_directory {
            if pk.to_address() != *addr || directory.insert(*addr, (pk, *w)).is_some() {
                return false;
            }
        }
        let mut seen: BTreeSet<Address> = BTreeSet::new();
        let mut weight = 0u64;
        for (addr, sig_bytes) in &self.quorum_signatures {
            if seen.contains(addr) {
                continue;
            }
            if let Some(&(pk, w)) = directory.get(addr) {
                let sig_ok = match pk.scheme {
                    SignatureScheme::Ed25519 => xcr_crypto::Signature::from_bytes(sig_bytes)
                        .is_some_and(|sig| pk.verify(self.inductive_chain_seal.as_bytes(), &sig)),
                    SignatureScheme::HybridSchnorr25519MlDsa65
                    | SignatureScheme::HybridMlDsa87
                    | SignatureScheme::SlhDsa
                    | SignatureScheme::SlhDsa256s => verify_agile_account_signature_bytes(
                        pk,
                        self.inductive_chain_seal.as_bytes(),
                        sig_bytes,
                        None,
                        None,
                    )
                    .is_ok(),
                    _ => false,
                };
                if sig_ok {
                    seen.insert(*addr);
                    weight = weight.saturating_add(w);
                    if weight >= quorum_threshold {
                        return true;
                    }
                }
            }
        }
        weight >= quorum_threshold
    }

    /// Fixed header length before variable-length quorum signatures:
    /// `1 (suite_id) + 32 (seal) + 16 (minted) + 16 (burned) + 32 (supply_hash) +
    ///  32*4 (legacy pedersen/schnorr) + 4 (count) = 229`.
    pub const FIXED_PREFIX_LEN: usize = 1 + 32 + 16 + 16 + 32 + 32 + 32 + 32 + 32 + 4;

    /// Serializes the versioned epoch rollup proof.
    pub fn to_bytes(&self) -> Vec<u8> {
        let sig_bytes_total: usize = self
            .quorum_signatures
            .iter()
            .map(|(_, s)| 36 + s.len())
            .sum();
        let mut out = Vec::with_capacity(Self::FIXED_PREFIX_LEN + sig_bytes_total);
        out.push(self.suite_id);
        out.extend_from_slice(self.inductive_chain_seal.as_bytes());
        out.extend_from_slice(&self.minted_delta.bits().to_le_bytes());
        out.extend_from_slice(&self.burned_delta.bits().to_le_bytes());
        out.extend_from_slice(self.supply_commitment_hash.as_bytes());
        out.extend_from_slice(&self.prev_supply_commit);
        out.extend_from_slice(&self.new_supply_commit);
        out.extend_from_slice(&self.schnorr_nonce_pt);
        out.extend_from_slice(self.schnorr_s.as_bytes());
        out.extend_from_slice(&(self.quorum_signatures.len() as u32).to_le_bytes());
        for (addr, sig) in &self.quorum_signatures {
            out.extend_from_slice(addr.as_bytes());
            out.extend_from_slice(&(sig.len() as u32).to_le_bytes());
            out.extend_from_slice(sig);
        }
        out
    }

    /// Deserializes a versioned epoch rollup proof from wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::FIXED_PREFIX_LEN {
            return None;
        }
        let suite_id = bytes[0];
        let inductive_chain_seal = Hash32::from_bytes(bytes[1..33].try_into().ok()?);
        let minted_delta = Amount::from_bits(u128::from_le_bytes(bytes[33..49].try_into().ok()?));
        let burned_delta = Amount::from_bits(u128::from_le_bytes(bytes[49..65].try_into().ok()?));
        let supply_commitment_hash = Hash32::from_bytes(bytes[65..97].try_into().ok()?);
        let prev_supply_commit: [u8; 32] = bytes[97..129].try_into().ok()?;
        let new_supply_commit: [u8; 32] = bytes[129..161].try_into().ok()?;
        let schnorr_nonce_pt: [u8; 32] = bytes[161..193].try_into().ok()?;
        let schnorr_s_raw: [u8; 32] = bytes[193..225].try_into().ok()?;
        let schnorr_s = Scalar::from_canonical_bytes(&schnorr_s_raw)?;
        let count = u32::from_le_bytes(bytes[225..229].try_into().ok()?) as usize;
        if count > MAX_QUORUM_SIGNERS {
            return None;
        }
        let mut pos = Self::FIXED_PREFIX_LEN;
        let mut quorum_signatures = Vec::with_capacity(count);
        for _ in 0..count {
            let addr_end = pos.checked_add(32)?;
            let addr_bytes: [u8; 32] = bytes.get(pos..addr_end)?.try_into().ok()?;
            pos = addr_end;
            let len_end = pos.checked_add(4)?;
            let sig_len = u32::from_le_bytes(bytes.get(pos..len_end)?.try_into().ok()?) as usize;
            pos = len_end;
            let max_sig = MAX_AGILE_SIG_BYTES.max(xcr_crypto::MAX_MULTISIG_SIGNATURE_BYTES);
            if sig_len > max_sig {
                return None;
            }
            let sig_end = pos.checked_add(sig_len)?;
            let sig = bytes.get(pos..sig_end)?.to_vec();
            pos = sig_end;
            quorum_signatures.push((Address::from_bytes(addr_bytes), sig));
        }
        (pos == bytes.len()).then_some(Self {
            suite_id,
            inductive_chain_seal,
            minted_delta,
            burned_delta,
            supply_commitment_hash,
            prev_supply_commit,
            new_supply_commit,
            schnorr_nonce_pt,
            schnorr_s,
            quorum_signatures,
        })
    }
}

/// Manifest describing a shard state snapshot for parallel chunked snap-sync (`U-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotManifest {
    pub epoch: EpochId,
    pub shard_id: ShardId,
    pub state_root: Hash32,
    pub total_items: u64,
    pub chunk_count: u64,
    pub chunk_boundaries: Vec<Hash32>,
    pub cert_suite_id: u8,
    pub cert_bytes: Vec<u8>,
}

impl SnapshotManifest {
    /// Domain-separated commitment over the manifest body (excluding `cert_bytes`).
    pub fn digest(&self) -> Hash32 {
        let mut bounds = Vec::with_capacity(self.chunk_boundaries.len() * 32);
        for b in &self.chunk_boundaries {
            bounds.extend_from_slice(b.as_bytes());
        }
        domain_hash(
            "XCR.SYNC.SNAPSHOT_MANIFEST.V1",
            &[
                &self.epoch.0.to_le_bytes(),
                &self.shard_id.to_le_bytes(),
                self.state_root.as_bytes(),
                &self.total_items.to_le_bytes(),
                &self.chunk_count.to_le_bytes(),
                &bounds,
                &[self.cert_suite_id],
            ],
        )
    }

    /// Encodes the manifest into canonical little-endian wire bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(67 + self.chunk_boundaries.len() * 32 + self.cert_bytes.len());
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.shard_id.to_le_bytes());
        out.extend_from_slice(self.state_root.as_bytes());
        out.extend_from_slice(&self.total_items.to_le_bytes());
        out.extend_from_slice(&self.chunk_count.to_le_bytes());
        out.extend_from_slice(&(self.chunk_boundaries.len() as u32).to_le_bytes());
        for b in &self.chunk_boundaries {
            out.extend_from_slice(b.as_bytes());
        }
        out.push(self.cert_suite_id);
        out.extend_from_slice(&(self.cert_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.cert_bytes);
        out
    }

    /// Decodes a canonical [`SnapshotManifest`], enforcing exact length and cap bounds.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        const MAX_CHUNKS: usize = 65_536;
        const MAX_CERT_BYTES: usize = 1024 * 1024;
        if bytes.len() < 67 {
            return None;
        }
        let epoch = EpochId(u64::from_le_bytes(bytes[0..8].try_into().ok()?));
        let shard_id = u16::from_le_bytes(bytes[8..10].try_into().ok()?);
        let state_root = Hash32::from_bytes(bytes[10..42].try_into().ok()?);
        let total_items = u64::from_le_bytes(bytes[42..50].try_into().ok()?);
        let chunk_count = u64::from_le_bytes(bytes[50..58].try_into().ok()?);
        let b_count = u32::from_le_bytes(bytes[58..62].try_into().ok()?) as usize;
        if chunk_count > MAX_CHUNKS as u64 {
            return None;
        }
        let expected_boundaries = (chunk_count as usize).saturating_sub(1);
        if b_count != expected_boundaries {
            return None;
        }
        let mut pos = 62usize;
        let needed = b_count.checked_mul(32)?.checked_add(5)?;
        if bytes.len().checked_sub(pos)? < needed {
            return None;
        }
        let mut chunk_boundaries = Vec::with_capacity(b_count.min(1024));
        for _ in 0..b_count {
            let end = pos.checked_add(32)?;
            let boundary = Hash32::from_bytes(bytes.get(pos..end)?.try_into().ok()?);
            if chunk_boundaries
                .last()
                .is_some_and(|prev: &Hash32| boundary.as_bytes() <= prev.as_bytes())
            {
                return None;
            }
            chunk_boundaries.push(boundary);
            pos = end;
        }
        let cert_suite_id = *bytes.get(pos)?;
        if !matches!(
            cert_suite_id,
            PROOF_SUITE_QUORUM_SIGS | PROOF_SUITE_RECURSIVE_STARK
        ) {
            return None;
        }
        pos = pos.checked_add(1)?;
        let len_end = pos.checked_add(4)?;
        let cert_len = u32::from_le_bytes(bytes.get(pos..len_end)?.try_into().ok()?) as usize;
        pos = len_end;
        let cert_end = pos.checked_add(cert_len)?;
        if cert_len > MAX_CERT_BYTES || bytes.len() != cert_end {
            return None;
        }
        let cert_bytes = bytes.get(pos..cert_end)?.to_vec();
        Some(Self {
            epoch,
            shard_id,
            state_root,
            total_items,
            chunk_count,
            chunk_boundaries,
            cert_suite_id,
            cert_bytes,
        })
    }
}

/// Net per-epoch state diff frame streamed to followers/indexers (`T-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockStreamDiff {
    pub epoch: EpochId,
    pub shard_id: ShardId,
    pub prev_diff_hash: Hash32,
    pub state_root: Hash32,
    pub ops_hash: Hash32,
    pub net_deltas: Vec<BatchOp>,
}

impl BlockStreamDiff {
    /// Builds a [`BlockStreamDiff`], computing `ops_hash` from `net_deltas`.
    pub fn new(
        epoch: EpochId,
        shard_id: ShardId,
        prev_diff_hash: Hash32,
        state_root: Hash32,
        net_deltas: Vec<BatchOp>,
    ) -> Self {
        let ops_hash = batch_ops_hash(&net_deltas);
        Self {
            epoch,
            shard_id,
            prev_diff_hash,
            state_root,
            ops_hash,
            net_deltas,
        }
    }

    /// Computes the chained diff hash binding header fields and `ops_hash`.
    pub fn diff_hash(&self) -> Hash32 {
        domain_hash(
            "XCR.SYNC.BLOCK_STREAM_DIFF.V1",
            &[
                &self.epoch.0.to_le_bytes(),
                &self.shard_id.to_le_bytes(),
                self.prev_diff_hash.as_bytes(),
                self.state_root.as_bytes(),
                self.ops_hash.as_bytes(),
            ],
        )
    }

    /// Returns `true` iff `self.ops_hash` matches the deterministic hash of `self.net_deltas`.
    pub fn ops_hash_valid(&self) -> bool {
        self.ops_hash == batch_ops_hash(&self.net_deltas)
    }
}

/// Hardened suite-`0x04` (`PROOF_SUITE_RECURSIVE_STARK`) light-client epoch transition checkpoint
/// (`[E-02]`, `EPOCH_COMMITTEE_PROOF_VERSION = 2`).
///
/// Backed by a real in-circuit Layer-0 committee-quorum STARK ([`VerifiedEpochCheckpoint`]) that
/// proves `>= quorum_threshold` distinct validators committed inside `prev_committee_root` signed
/// `(prev_epoch, next_epoch, prev_state_root, next_state_root, next_committee_root, seal_id)`
/// using their `RpoXmss` keys. Zero-key forgery is cryptographically impossible.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecursiveLightClientCheckpoint {
    pub suite_id: u8,
    pub prev_epoch: EpochId,
    pub next_epoch: EpochId,
    pub prev_state_root: Hash32,
    pub next_state_root: Hash32,
    /// RPO committee root of the validator set signing this transition (`compute_committee_root`).
    pub prev_committee_root: Hash32,
    /// Next epoch's validator committee root bound inside every committee signature.
    pub next_committee_root: Hash32,
    /// Canonical seal / header digest bound inside every committee signature.
    pub seal_id: Hash32,
    /// Total weight of every validator committed inside `prev_committee_root` (`> 2/3` BFT
    /// supermajority quorum enforced in-circuit via `bft_supermajority_quorum`).
    pub total_committee_weight: u128,
    pub signed_weight: u128,
    pub quorum_threshold: u128,
    pub voter_count: u16,
    /// Layer-0-verified recursive committee-quorum STARK (`xcr_stark`, v2).
    pub verified_checkpoint: VerifiedEpochCheckpoint,
}

impl RecursiveLightClientCheckpoint {
    /// Fixed wire prefix length before the canonical [`VerifiedEpochCheckpoint`] bytes:
    /// `4 (b"XRC2") + 1 (suite_id = 0x04) + 1 (proof_version = 2) = 6`.
    pub const WIRE_PREFIX_LEN: usize = 6;

    /// Returns the canonical [`VerifiedEpochCheckpointStatement`] matching this checkpoint's
    /// public fields.
    #[inline]
    pub const fn expected_statement(&self) -> VerifiedEpochCheckpointStatement {
        VerifiedEpochCheckpointStatement {
            prev_epoch: self.prev_epoch.0,
            next_epoch: self.next_epoch.0,
            prev_state_root: self.prev_state_root.0,
            next_state_root: self.next_state_root.0,
            prev_committee_root: self.prev_committee_root.0,
            next_committee_root: self.next_committee_root.0,
            seal_id: self.seal_id.0,
            total_committee_weight: self.total_committee_weight,
            signed_weight: self.signed_weight,
            quorum_threshold: self.quorum_threshold,
            voter_count: self.voter_count,
        }
    }

    /// Computes the canonical 32-byte vote message validators in `prev_committee` must sign with
    /// their `RpoXmss` keys to attest `(prev_epoch -> next_epoch, next_state_root,
    /// next_committee_root, seal_id, total_committee_weight)`.
    #[allow(clippy::too_many_arguments)]
    pub fn vote_message(
        prev_epoch: EpochId,
        next_epoch: EpochId,
        prev_state_root: Hash32,
        next_state_root: Hash32,
        prev_committee_root: Hash32,
        next_committee_root: Hash32,
        seal_id: Hash32,
        total_committee_weight: u128,
        signed_weight: u128,
        quorum_threshold: u128,
        voter_count: u16,
    ) -> [u8; 32] {
        VerifiedEpochCheckpointStatement {
            prev_epoch: prev_epoch.0,
            next_epoch: next_epoch.0,
            prev_state_root: prev_state_root.0,
            next_state_root: next_state_root.0,
            prev_committee_root: prev_committee_root.0,
            next_committee_root: next_committee_root.0,
            seal_id: seal_id.0,
            total_committee_weight,
            signed_weight,
            quorum_threshold,
            voter_count,
        }
        .vote_message()
    }

    /// Generates a hardened suite-`0x04` [`RecursiveLightClientCheckpoint`] from real validator
    /// `RpoXmss` quorum votes using [`RECURSIVE_LC_INNER_PARAMS`] and
    /// [`RECURSIVE_LC_OUTER_PARAMS`].
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        prev_epoch: EpochId,
        next_epoch: EpochId,
        prev_state_root: Hash32,
        next_state_root: Hash32,
        next_committee_root: Hash32,
        seal_id: Hash32,
        quorum_threshold: u128,
        prev_committee: &[CommitteeMember],
        votes: &[EpochCommitteeVote],
        seed: [u8; 32],
    ) -> Option<Self> {
        Self::prove_with_params(
            prev_epoch,
            next_epoch,
            prev_state_root,
            next_state_root,
            next_committee_root,
            seal_id,
            quorum_threshold,
            prev_committee,
            votes,
            &RECURSIVE_LC_INNER_PARAMS,
            &RECURSIVE_LC_OUTER_PARAMS,
            seed,
        )
    }

    /// Generates a hardened suite-`0x04` [`RecursiveLightClientCheckpoint`] under explicit STARK
    /// parameter profiles from real `prev_committee` validator `RpoXmss` quorum votes (`[E-02]`).
    #[allow(clippy::too_many_arguments)]
    pub fn prove_with_params(
        prev_epoch: EpochId,
        next_epoch: EpochId,
        prev_state_root: Hash32,
        next_state_root: Hash32,
        next_committee_root: Hash32,
        seal_id: Hash32,
        quorum_threshold: u128,
        prev_committee: &[CommitteeMember],
        votes: &[EpochCommitteeVote],
        inner_params: &StarkParams,
        outer_params: &StarkParams,
        seed: [u8; 32],
    ) -> Option<Self> {
        if prev_committee.is_empty()
            || votes.is_empty()
            || next_epoch.0 <= prev_epoch.0
            || quorum_threshold == 0
            || next_state_root == Hash32::ZERO
            || next_committee_root == Hash32::ZERO
            || seal_id == Hash32::ZERO
        {
            return None;
        }
        let total_committee_weight = prev_committee
            .iter()
            .try_fold(0u128, |acc, m| acc.checked_add(m.weight))?;
        let min_quorum = bft_supermajority_quorum(total_committee_weight)?;
        if quorum_threshold < min_quorum {
            return None;
        }
        let voter_count = u16::try_from(votes.len()).ok()?;
        let mut seen = BTreeSet::new();
        let mut signed_weight = 0u128;
        for v in votes {
            if !seen.insert(v.member_index) {
                return None;
            }
            let member = prev_committee.get(usize::from(v.member_index))?;
            signed_weight = signed_weight.checked_add(member.weight)?;
        }
        if signed_weight < quorum_threshold || signed_weight > total_committee_weight {
            return None;
        }
        let prev_committee_root = Hash32(compute_committee_root(prev_committee));
        if prev_committee_root == Hash32::ZERO {
            return None;
        }
        let statement = VerifiedEpochCheckpointStatement {
            prev_epoch: prev_epoch.0,
            next_epoch: next_epoch.0,
            prev_state_root: prev_state_root.0,
            next_state_root: next_state_root.0,
            prev_committee_root: prev_committee_root.0,
            next_committee_root: next_committee_root.0,
            seal_id: seal_id.0,
            total_committee_weight,
            signed_weight,
            quorum_threshold,
            voter_count,
        };
        let verified_checkpoint = prove_verified_epoch_checkpoint(
            &statement,
            prev_committee,
            votes,
            inner_params,
            outer_params,
            seed,
        )
        .ok()?;
        Some(Self {
            suite_id: PROOF_SUITE_RECURSIVE_STARK,
            prev_epoch,
            next_epoch,
            prev_state_root,
            next_state_root,
            prev_committee_root,
            next_committee_root,
            seal_id,
            total_committee_weight,
            signed_weight,
            quorum_threshold,
            voter_count,
            verified_checkpoint,
        })
    }

    /// Wraps an already-proved [`VerifiedEpochCheckpoint`] as a suite-`0x04`
    /// [`RecursiveLightClientCheckpoint`].
    #[inline]
    pub const fn from_verified_checkpoint(verified_checkpoint: VerifiedEpochCheckpoint) -> Self {
        let s = verified_checkpoint.statement;
        Self {
            suite_id: PROOF_SUITE_RECURSIVE_STARK,
            prev_epoch: EpochId(s.prev_epoch),
            next_epoch: EpochId(s.next_epoch),
            prev_state_root: Hash32(s.prev_state_root),
            next_state_root: Hash32(s.next_state_root),
            prev_committee_root: Hash32(s.prev_committee_root),
            next_committee_root: Hash32(s.next_committee_root),
            seal_id: Hash32(s.seal_id),
            total_committee_weight: s.total_committee_weight,
            signed_weight: s.signed_weight,
            quorum_threshold: s.quorum_threshold,
            voter_count: s.voter_count,
            verified_checkpoint,
        }
    }

    /// Verifies this checkpoint under [`RECURSIVE_LC_INNER_PARAMS`] and
    /// [`RECURSIVE_LC_OUTER_PARAMS`].
    #[inline]
    #[must_use]
    pub fn verify(&self) -> bool {
        verify_recursive_light_client_transition(self)
    }

    /// Verifies this checkpoint under explicit STARK parameters (enforcing `xcr_stark` security
    /// floors on both parameter sets and Layer-0 committee-quorum STARK version 2).
    #[inline]
    #[must_use]
    pub fn verify_with_params(
        &self,
        inner_params: &StarkParams,
        outer_params: &StarkParams,
    ) -> bool {
        verify_recursive_light_client_transition_with_params(self, inner_params, outer_params)
    }

    /// Encodes the hardened v2 checkpoint into canonical wire bytes (`b"XRC2" || 0x04 || 0x02 || ...`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let inner = self.verified_checkpoint.to_bytes();
        let mut out = Vec::with_capacity(Self::WIRE_PREFIX_LEN + inner.len());
        out.extend_from_slice(&RECURSIVE_LC_CHECKPOINT_MAGIC_V2);
        out.push(self.suite_id);
        out.push(self.verified_checkpoint.transition_proof.version);
        out.extend_from_slice(&inner);
        out
    }

    /// Decodes a hardened v2 [`RecursiveLightClientCheckpoint`], unconditionally rejecting legacy
    /// unverified keyless v1 encodings, wrong suite/version tags, truncation, or trailing bytes
    /// (`[E-02]`).
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_PREFIX_LEN
            || bytes[0..4] != RECURSIVE_LC_CHECKPOINT_MAGIC_V2
            || bytes[4] != PROOF_SUITE_RECURSIVE_STARK
            || bytes[5] != EPOCH_COMMITTEE_PROOF_VERSION
        {
            return None;
        }
        let verified_checkpoint =
            VerifiedEpochCheckpoint::from_bytes(&bytes[Self::WIRE_PREFIX_LEN..])?;
        if verified_checkpoint.transition_proof.version != EPOCH_COMMITTEE_PROOF_VERSION {
            return None;
        }
        Some(Self::from_verified_checkpoint(verified_checkpoint))
    }
}

/// Verifies a hardened suite-`0x04` (`PROOF_SUITE_RECURSIVE_STARK`) light-client epoch transition
/// checkpoint under [`RECURSIVE_LC_INNER_PARAMS`] and [`RECURSIVE_LC_OUTER_PARAMS`].
#[must_use]
pub fn verify_recursive_light_client_transition(
    checkpoint: &RecursiveLightClientCheckpoint,
) -> bool {
    verify_recursive_light_client_transition_with_params(
        checkpoint,
        &RECURSIVE_LC_INNER_PARAMS,
        &RECURSIVE_LC_OUTER_PARAMS,
    )
}

/// Verifies a hardened suite-`0x04` (`PROOF_SUITE_RECURSIVE_STARK`) light-client epoch transition
/// checkpoint under explicit STARK parameters (`[E-02]`):
/// 1. Enforces `suite_id == 0x04`, `transition_proof.version == EPOCH_COMMITTEE_PROOF_VERSION (2)`,
///    strict epoch progression, non-zero roots/seal, and `signed_weight >= quorum_threshold > 0`.
/// 2. Enforces exact equality between every outer struct field and the inner
///    [`VerifiedEpochCheckpointStatement`].
/// 3. Verifies the Layer-0 committee-quorum STARK via [`verify_verified_epoch_checkpoint`],
///    confirming `>= quorum_threshold` distinct `RpoXmss` validator signatures against
///    `prev_committee_root` and enforcing `xcr_stark` security floors.
#[must_use]
pub fn verify_recursive_light_client_transition_with_params(
    checkpoint: &RecursiveLightClientCheckpoint,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
) -> bool {
    let Some(min_quorum) = bft_supermajority_quorum(checkpoint.total_committee_weight) else {
        return false;
    };
    if checkpoint.suite_id != PROOF_SUITE_RECURSIVE_STARK
        || checkpoint.verified_checkpoint.transition_proof.version != EPOCH_COMMITTEE_PROOF_VERSION
        || checkpoint.next_epoch.0 <= checkpoint.prev_epoch.0
        || checkpoint.total_committee_weight == 0
        || checkpoint.quorum_threshold < min_quorum
        || checkpoint.signed_weight < checkpoint.quorum_threshold
        || checkpoint.signed_weight > checkpoint.total_committee_weight
        || checkpoint.voter_count == 0
        || checkpoint.next_state_root == Hash32::ZERO
        || checkpoint.prev_committee_root == Hash32::ZERO
        || checkpoint.next_committee_root == Hash32::ZERO
        || checkpoint.seal_id == Hash32::ZERO
    {
        return false;
    }
    if checkpoint.verified_checkpoint.statement != checkpoint.expected_statement() {
        return false;
    }
    verify_verified_epoch_checkpoint(&checkpoint.verified_checkpoint, inner_params, outer_params)
        .is_ok()
}

/// Verifies a hardened suite-`0x04` [`RecursiveLightClientCheckpoint`] against two
/// [`EpochStateHeader`]s and the active `prev_committee` (`CommitteeMember` slice), binding
/// header epochs, state roots, committee root handoff, `seal_id = next_header.header_hash()`,
/// and `quorum_threshold` inside the verified committee-quorum STARK (`[E-02]`).
#[must_use]
pub fn verify_recursive_light_client_header_transition(
    prev_header: &EpochStateHeader,
    next_header: &EpochStateHeader,
    prev_committee: &[CommitteeMember],
    quorum_threshold: u128,
    checkpoint: &RecursiveLightClientCheckpoint,
) -> bool {
    verify_recursive_light_client_header_transition_with_params(
        prev_header,
        next_header,
        prev_committee,
        quorum_threshold,
        checkpoint,
        &RECURSIVE_LC_INNER_PARAMS,
        &RECURSIVE_LC_OUTER_PARAMS,
    )
}

/// Like [`verify_recursive_light_client_header_transition`] with explicit STARK parameters.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn verify_recursive_light_client_header_transition_with_params(
    prev_header: &EpochStateHeader,
    next_header: &EpochStateHeader,
    prev_committee: &[CommitteeMember],
    quorum_threshold: u128,
    checkpoint: &RecursiveLightClientCheckpoint,
    inner_params: &StarkParams,
    outer_params: &StarkParams,
) -> bool {
    if prev_committee.is_empty() {
        return false;
    }
    let Some(expected_total_weight) = prev_committee
        .iter()
        .try_fold(0u128, |acc, m| acc.checked_add(m.weight))
    else {
        return false;
    };
    let expected_prev_comm = Hash32(compute_committee_root(prev_committee));
    if next_header.epoch.0 <= prev_header.epoch.0
        || checkpoint.prev_epoch != prev_header.epoch
        || checkpoint.next_epoch != next_header.epoch
        || checkpoint.prev_state_root != prev_header.new_state_root
        || checkpoint.next_state_root != next_header.new_state_root
        || prev_header.next_committee_root != expected_prev_comm
        || checkpoint.prev_committee_root != expected_prev_comm
        || checkpoint.next_committee_root != next_header.next_committee_root
        || checkpoint.seal_id != next_header.header_hash()
        || checkpoint.total_committee_weight != expected_total_weight
        || checkpoint.quorum_threshold != quorum_threshold
    {
        return false;
    }
    verify_recursive_light_client_transition_with_params(checkpoint, inner_params, outer_params)
}

/// Errors returned by [`LightClientVerifier`] when rejecting a forged, unverified, legacy
/// keyless, or unlinked checkpoint transition (`[E-02]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LightClientCheckpointError {
    /// Wire payload uses an unsupported or legacy unverified keyless v1 checkpoint format.
    LegacyUnverifiedCheckpointRejected,
    /// Checkpoint encoding is truncated, malformed, or carries trailing bytes.
    MalformedCheckpointEncoding,
    /// `suite_id` is not `PROOF_SUITE_RECURSIVE_STARK` (`0x04`).
    UnsupportedSuite(u8),
    /// Checkpoint epoch does not strictly advance from the verifier's trusted epoch.
    EpochMismatch {
        trusted: EpochId,
        got_prev: EpochId,
        got_next: EpochId,
    },
    /// Checkpoint `prev_state_root` does not match the verifier's trusted state root.
    StateRootMismatch { expected: Hash32, got: Hash32 },
    /// Checkpoint `prev_committee_root` does not match the verifier's trusted committee root.
    CommitteeRootMismatch { expected: Hash32, got: Hash32 },
    /// Checkpoint `quorum_threshold` is zero or below the verifier's configured floor.
    QuorumThresholdBelowMinimum { minimum: u128, got: u128 },
    /// Checkpoint list passed to chain advance was empty.
    EmptyCheckpointChain,
    /// Layer-0 committee-quorum STARK proof or statement binding failed verification.
    InvalidStarkProof,
}

/// Stateful hardened light-client verifier anchored at a trusted genesis or checkpoint
/// `(trusted_epoch, trusted_state_root, trusted_committee_root)` (`[E-02]`).
///
/// Advances ONLY on Layer-0 committee-quorum [`RecursiveLightClientCheckpoint`] transitions
/// (`EPOCH_COMMITTEE_PROOF_VERSION = 2`) signed by `>= quorum_threshold` validators in
/// `trusted_committee_root`. Unconditionally rejects legacy keyless v1 checkpoints and zero-key
/// forgeries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LightClientVerifier {
    pub trusted_epoch: EpochId,
    pub trusted_state_root: Hash32,
    pub trusted_committee_root: Hash32,
    pub min_quorum_threshold: u128,
}

impl LightClientVerifier {
    /// Anchors a new light client at a trusted checkpoint `(epoch, state_root, committee_root)`.
    #[inline]
    pub const fn new(
        trusted_epoch: EpochId,
        trusted_state_root: Hash32,
        trusted_committee_root: Hash32,
        min_quorum_threshold: u128,
    ) -> Self {
        Self {
            trusted_epoch,
            trusted_state_root,
            trusted_committee_root,
            min_quorum_threshold,
        }
    }

    /// Verifies and applies a single hardened suite-`0x04` checkpoint under production STARK
    /// parameters ([`RECURSIVE_LC_INNER_PARAMS`], [`RECURSIVE_LC_OUTER_PARAMS`]).
    #[inline]
    pub fn advance_recursive(
        &mut self,
        checkpoint: &RecursiveLightClientCheckpoint,
    ) -> Result<(), LightClientCheckpointError> {
        self.advance_recursive_with_params(
            checkpoint,
            &RECURSIVE_LC_INNER_PARAMS,
            &RECURSIVE_LC_OUTER_PARAMS,
        )
    }

    /// Verifies and applies a single hardened suite-`0x04` checkpoint under explicit STARK
    /// parameters (enforcing `xcr_stark` security floors and Layer-0 committee-quorum v2).
    pub fn advance_recursive_with_params(
        &mut self,
        checkpoint: &RecursiveLightClientCheckpoint,
        inner_params: &StarkParams,
        outer_params: &StarkParams,
    ) -> Result<(), LightClientCheckpointError> {
        if checkpoint.suite_id != PROOF_SUITE_RECURSIVE_STARK {
            return Err(LightClientCheckpointError::UnsupportedSuite(
                checkpoint.suite_id,
            ));
        }
        if checkpoint.verified_checkpoint.transition_proof.version != EPOCH_COMMITTEE_PROOF_VERSION
        {
            return Err(LightClientCheckpointError::LegacyUnverifiedCheckpointRejected);
        }
        if checkpoint.prev_epoch != self.trusted_epoch
            || checkpoint.next_epoch.0 <= self.trusted_epoch.0
        {
            return Err(LightClientCheckpointError::EpochMismatch {
                trusted: self.trusted_epoch,
                got_prev: checkpoint.prev_epoch,
                got_next: checkpoint.next_epoch,
            });
        }
        if checkpoint.prev_state_root != self.trusted_state_root {
            return Err(LightClientCheckpointError::StateRootMismatch {
                expected: self.trusted_state_root,
                got: checkpoint.prev_state_root,
            });
        }
        if checkpoint.prev_committee_root != self.trusted_committee_root {
            return Err(LightClientCheckpointError::CommitteeRootMismatch {
                expected: self.trusted_committee_root,
                got: checkpoint.prev_committee_root,
            });
        }
        if checkpoint.quorum_threshold == 0
            || checkpoint.quorum_threshold < self.min_quorum_threshold
        {
            return Err(LightClientCheckpointError::QuorumThresholdBelowMinimum {
                minimum: self.min_quorum_threshold,
                got: checkpoint.quorum_threshold,
            });
        }
        if !verify_recursive_light_client_transition_with_params(
            checkpoint,
            inner_params,
            outer_params,
        ) {
            return Err(LightClientCheckpointError::InvalidStarkProof);
        }
        self.trusted_epoch = checkpoint.next_epoch;
        self.trusted_state_root = checkpoint.next_state_root;
        self.trusted_committee_root = checkpoint.next_committee_root;
        Ok(())
    }

    /// Decodes raw wire bytes and advances this light client under production STARK parameters,
    /// explicitly rejecting legacy keyless v1 payloads (`[E-02]`).
    #[inline]
    pub fn advance_recursive_bytes(
        &mut self,
        raw_bytes: &[u8],
    ) -> Result<(), LightClientCheckpointError> {
        self.advance_recursive_bytes_with_params(
            raw_bytes,
            &RECURSIVE_LC_INNER_PARAMS,
            &RECURSIVE_LC_OUTER_PARAMS,
        )
    }

    /// Decodes raw wire bytes and advances this light client under explicit STARK parameters.
    pub fn advance_recursive_bytes_with_params(
        &mut self,
        raw_bytes: &[u8],
        inner_params: &StarkParams,
        outer_params: &StarkParams,
    ) -> Result<(), LightClientCheckpointError> {
        if raw_bytes.first() == Some(&PROOF_SUITE_RECURSIVE_STARK)
            || (raw_bytes.len() >= 6
                && raw_bytes[0..4] == RECURSIVE_LC_CHECKPOINT_MAGIC_V2
                && raw_bytes[5] != EPOCH_COMMITTEE_PROOF_VERSION)
        {
            return Err(LightClientCheckpointError::LegacyUnverifiedCheckpointRejected);
        }
        let checkpoint = RecursiveLightClientCheckpoint::from_bytes(raw_bytes)
            .ok_or(LightClientCheckpointError::MalformedCheckpointEncoding)?;
        self.advance_recursive_with_params(&checkpoint, inner_params, outer_params)
    }

    /// Atomically verifies a contiguous chain of hardened suite-`0x04` checkpoints using
    /// [`verify_epoch_checkpoint_chain`] under production STARK parameters, updating the trusted
    /// tip ONLY if every transition in the chain verifies.
    #[inline]
    pub fn advance_recursive_chain(
        &mut self,
        checkpoints: &[RecursiveLightClientCheckpoint],
    ) -> Result<(), LightClientCheckpointError> {
        self.advance_recursive_chain_with_params(
            checkpoints,
            &RECURSIVE_LC_INNER_PARAMS,
            &RECURSIVE_LC_OUTER_PARAMS,
        )
    }

    /// Atomically verifies a contiguous chain of hardened suite-`0x04` checkpoints under explicit
    /// STARK parameters.
    pub fn advance_recursive_chain_with_params(
        &mut self,
        checkpoints: &[RecursiveLightClientCheckpoint],
        inner_params: &StarkParams,
        outer_params: &StarkParams,
    ) -> Result<(), LightClientCheckpointError> {
        if checkpoints.is_empty() {
            return Err(LightClientCheckpointError::EmptyCheckpointChain);
        }
        let mut raw_chain = Vec::with_capacity(checkpoints.len());
        for ckpt in checkpoints {
            if ckpt.suite_id != PROOF_SUITE_RECURSIVE_STARK {
                return Err(LightClientCheckpointError::UnsupportedSuite(ckpt.suite_id));
            }
            if ckpt.verified_checkpoint.transition_proof.version != EPOCH_COMMITTEE_PROOF_VERSION {
                return Err(LightClientCheckpointError::LegacyUnverifiedCheckpointRejected);
            }
            if ckpt.quorum_threshold == 0 || ckpt.quorum_threshold < self.min_quorum_threshold {
                return Err(LightClientCheckpointError::QuorumThresholdBelowMinimum {
                    minimum: self.min_quorum_threshold,
                    got: ckpt.quorum_threshold,
                });
            }
            if ckpt.verified_checkpoint.statement != ckpt.expected_statement() {
                return Err(LightClientCheckpointError::InvalidStarkProof);
            }
            raw_chain.push(ckpt.verified_checkpoint.clone());
        }
        let (tip_epoch, tip_state, tip_comm) = verify_epoch_checkpoint_chain(
            self.trusted_epoch.0,
            self.trusted_state_root.0,
            self.trusted_committee_root.0,
            &raw_chain,
            inner_params,
            outer_params,
        )
        .map_err(|_| LightClientCheckpointError::InvalidStarkProof)?;
        self.trusted_epoch = EpochId(tip_epoch);
        self.trusted_state_root = Hash32(tip_state);
        self.trusted_committee_root = Hash32(tip_comm);
        Ok(())
    }

    /// Verifies an account inclusion proof (`RadixAccountProof` or `StateInclusionProof`) against
    /// this light client's currently trusted `trusted_state_root`.
    #[inline]
    #[must_use]
    pub fn verify_account_inclusion(&self, proof_bytes: &[u8], leaf: &StateLeaf) -> bool {
        verify_account_inclusion_proof(proof_bytes, leaf, &self.trusted_state_root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::SignatureScheme;

    #[test]
    fn succinct_epoch_proof_and_sub_kilobyte_merkle_account_verification() {
        // Verify sparse AuthenticatedStateTree matches naive full-padding tree across 0, 1, 3, and 5 leaves:
        let empty_tree = AuthenticatedStateTree::build(vec![]);
        let empty0 = domain_hash("XCR.LIGHT.EMPTY_STATE_LEAF.V1", &[]);
        assert_eq!(
            empty_tree.root(),
            domain_hash(
                "XCR.LIGHT.STATE_NODE.V1",
                &[empty0.as_bytes(), empty0.as_bytes()]
            )
        );

        let alice = Address::from_bytes([0x10; 32]);
        let bob = Address::from_bytes([0x20; 32]);
        let carol = Address::from_bytes([0x30; 32]);

        let test_pk = |b: u8| PublicKey {
            scheme: SignatureScheme::Ed25519,
            merkle_root: Hash32([b; 32]),
        };
        let tree = AuthenticatedStateTree::build(vec![
            StateLeaf {
                address: alice,
                public_key: test_pk(0x10),
                balance: Amount::from_credits(42).unwrap(),
                nonce: 3,
                daily_limit: Amount::from_credits(25).unwrap(),
                daily_spent: Amount::ZERO,
                current_day: 20_000,
                last_touched_epoch: EpochId(1),
                key_record_commitment: Hash32::ZERO,
            },
            StateLeaf {
                address: bob,
                public_key: test_pk(0x20),
                balance: Amount::from_credits(58).unwrap(),
                nonce: 1,
                daily_limit: Amount::from_credits(25).unwrap(),
                daily_spent: Amount::ZERO,
                current_day: 20_000,
                last_touched_epoch: EpochId(1),
                key_record_commitment: Hash32::ZERO,
            },
            StateLeaf {
                address: carol,
                public_key: test_pk(0x30),
                balance: Amount::ZERO,
                nonce: 0,
                daily_limit: Amount::from_credits(25).unwrap(),
                daily_spent: Amount::ZERO,
                current_day: 20_000,
                last_touched_epoch: EpochId(1),
                key_record_commitment: Hash32::ZERO,
            },
        ]);
        let state_root = tree.root();
        let (alice_leaf, alice_proof) = tree.prove(&alice).unwrap();
        let wire_proof = alice_proof.to_bytes();
        assert!(wire_proof.len() < 256); // Tiny sub-kilobyte mobile proof!
        assert!(
            StateInclusionProof::from_bytes(&wire_proof)
                .unwrap()
                .verify(&alice_leaf, &state_root)
        );

        // Tampered balance rejected immediately by light verifier:
        let fake_leaf = StateLeaf {
            balance: Amount::from_credits(999_999).unwrap(),
            ..alice_leaf
        };
        assert!(!alice_proof.verify(&fake_leaf, &state_root));
        // A node cannot claim the Account may spend more today than it may.
        let fresh_day = StateLeaf {
            daily_limit: Amount::from_credits(1_000).unwrap(),
            ..alice_leaf
        };
        assert!(!alice_proof.verify(&fresh_day, &state_root));
        let unspent = StateLeaf {
            current_day: alice_leaf.current_day + 1,
            ..alice_leaf
        };
        assert!(!alice_proof.verify(&unspent, &state_root));

        // Prove succinct Epoch 0 -> Epoch 1 transition from Genesis (`0 XCR` -> `99.999850 XCR`):
        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [1; 32]);
        let v2 = Keypair::from_seed(SignatureScheme::Ed25519, [2; 32]);
        let v3 = Keypair::from_seed(SignatureScheme::Ed25519, [3; 32]);
        let dir = vec![
            (v1.address(), v1.public_key(), 100u64),
            (v2.address(), v2.public_key(), 100u64),
            (v3.address(), v3.public_key(), 100u64),
        ];
        let mut signers = vec![(v1.address(), v1), (v2.address(), v2), (v3.address(), v3)];

        let hdr = EpochStateHeader {
            epoch: EpochId(1),
            prev_header_hash: Hash32::ZERO,
            prev_state_root: Hash32::ZERO,
            new_state_root: state_root,
            shard_roots_merkle: Hash32::from_bytes([0x55; 32]),
            circulating_supply: Amount::from_bits(Amount::from_credits(100).unwrap().bits() - 150),
            total_burned: Amount::from_bits(150),
            verified_tx_count: 4,
            next_committee_root: Hash32::from_bytes([0x77; 32]),
        };

        let genesis_seal = domain_hash("XCR.LIGHT.GENESIS_SEAL.V1", &[]);
        let b0 = Scalar::ZERO;
        let b1 = Scalar::hash_from_parts("TEST", &[b"epoch1-supply-blind"]);
        let proof = SuccinctEpochProof::prove_epoch_transition(
            &genesis_seal,
            Amount::ZERO,
            b0,
            Amount::from_credits(100).unwrap(),
            Amount::from_bits(150),
            b1,
            &hdr,
            &mut signers,
        )
        .unwrap();

        assert!(proof.verify_transition(&genesis_seal, Amount::ZERO, &hdr, &dir, 201));
        let roundtrip = SuccinctEpochProof::from_bytes(&proof.to_bytes()).unwrap();
        assert_eq!(roundtrip, proof);
    }

    #[test]
    fn quantum_safe_hybrid_and_mixed_validator_committees_verify_soundly() {
        let h1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let h2 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
        let h3 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x33; 32]);
        let e4 = Keypair::from_seed(SignatureScheme::Ed25519, [0x44; 32]);

        let pq_dir = vec![
            (h1.address(), h1.public_key(), 100u64),
            (h2.address(), h2.public_key(), 100u64),
            (h3.address(), h3.public_key(), 100u64),
        ];
        let mut pq_signers = vec![(h1.address(), h1), (h2.address(), h2)];

        let hdr = EpochStateHeader {
            epoch: EpochId(2),
            prev_header_hash: Hash32::from_bytes([0xaa; 32]),
            prev_state_root: Hash32::from_bytes([0xbb; 32]),
            new_state_root: Hash32::from_bytes([0xcc; 32]),
            shard_roots_merkle: Hash32::from_bytes([0xdd; 32]),
            circulating_supply: Amount::from_bits(Amount::from_credits(200).unwrap().bits() - 300),
            total_burned: Amount::from_bits(300),
            verified_tx_count: 12,
            next_committee_root: Hash32::from_bytes([0xee; 32]),
        };

        let prev_seal = domain_hash("XCR.LIGHT.GENESIS_SEAL.V1", &[b"epoch-1"]);
        let b_prev = Scalar::hash_from_parts("TEST.PQ", &[b"b1"]);
        let b_next = Scalar::hash_from_parts("TEST.PQ", &[b"b2"]);
        let prev_supply = Amount::from_bits(Amount::from_credits(100).unwrap().bits() - 150);

        let pq_proof = SuccinctEpochProof::prove_epoch_transition(
            &prev_seal,
            prev_supply,
            b_prev,
            Amount::from_credits(100).unwrap(),
            Amount::from_bits(150),
            b_next,
            &hdr,
            &mut pq_signers,
        )
        .expect("hybrid PQ epoch transition proof");

        let decoded_pq = SuccinctEpochProof::from_bytes(&pq_proof.to_bytes()).unwrap();
        assert_eq!(decoded_pq, pq_proof);
        assert!(decoded_pq.verify_transition(&prev_seal, prev_supply, &hdr, &pq_dir, 200));
        assert!(!decoded_pq.verify_transition(&prev_seal, prev_supply, &hdr, &pq_dir, 201));

        // Duplicate voter replay of `h1` must not double-count quorum weight:
        let mut replay = decoded_pq.clone();
        replay.quorum_signatures = vec![
            decoded_pq.quorum_signatures[0].clone(),
            decoded_pq.quorum_signatures[0].clone(),
        ];
        assert!(!replay.verify_transition(&prev_seal, prev_supply, &hdr, &pq_dir, 200));

        // Tampering with ML-DSA-65 / Schnorr hybrid signature bytes must fail verification:
        let mut corrupted = decoded_pq.clone();
        let last_idx = corrupted.quorum_signatures[0].1.len() - 1;
        corrupted.quorum_signatures[0].1[last_idx] ^= 0x01;
        assert!(!corrupted.verify_transition(&prev_seal, prev_supply, &hdr, &pq_dir, 200));

        // Mixed committee (`HybridSchnorr25519MlDsa65` + `Ed25519` during epoch migration):
        let h3_pub = h3.public_key();
        let h3_addr = h3.address();
        let e4_pub = e4.public_key();
        let e4_addr = e4.address();
        let mixed_dir = vec![(h3_addr, h3_pub, 150u64), (e4_addr, e4_pub, 150u64)];
        let mut mixed_signers = vec![(h3_addr, h3), (e4_addr, e4)];
        let mixed_proof = SuccinctEpochProof::prove_epoch_transition(
            &prev_seal,
            prev_supply,
            b_prev,
            Amount::from_credits(100).unwrap(),
            Amount::from_bits(150),
            b_next,
            &hdr,
            &mut mixed_signers,
        )
        .expect("mixed Ed25519 + HybridSchnorr25519MlDsa65 epoch proof");
        assert!(mixed_proof.verify_transition(&prev_seal, prev_supply, &hdr, &mixed_dir, 300));
    }

    /// XCR-20: the supply commitments and the Schnorr nonce refuse small-order, mixed and
    /// non-canonical encodings. Adding the order-2 point to BOTH supply commitments leaves the
    /// excess `new - prev - net` (and so the challenge) unchanged, and the quorum signs only the
    /// chain seal, so a cofactor-blind verifier accepted a second encoding of the same proof.
    #[test]
    fn supply_proof_refuses_torsion_and_non_canonical_points() {
        use crate::torsion_vectors::{ORDER2, malleated};

        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x51; 32]);
        let dir = vec![(v1.address(), v1.public_key(), 100u64)];
        let mut signers = vec![(v1.address(), v1)];
        let hdr = EpochStateHeader {
            epoch: EpochId(1),
            prev_header_hash: Hash32::ZERO,
            prev_state_root: Hash32::ZERO,
            new_state_root: Hash32::from_bytes([0x11; 32]),
            shard_roots_merkle: Hash32::from_bytes([0x22; 32]),
            circulating_supply: Amount::from_bits(1_000),
            total_burned: Amount::ZERO,
            verified_tx_count: 1,
            next_committee_root: Hash32::from_bytes([0x33; 32]),
        };
        let seal = domain_hash("XCR.LIGHT.GENESIS_SEAL.V1", &[]);
        let proof = SuccinctEpochProof::prove_epoch_transition(
            &seal,
            Amount::ZERO,
            Scalar::hash_from_parts("TEST.XCR20", &[b"b0"]),
            Amount::from_bits(1_000),
            Amount::ZERO,
            Scalar::hash_from_parts("TEST.XCR20", &[b"b1"]),
            &hdr,
            &mut signers,
        )
        .unwrap();
        assert!(proof.verify_transition(&seal, Amount::ZERO, &hdr, &dir, 100));

        let t2 = EdwardsPoint::from_bytes(&ORDER2).unwrap();
        let shift = |b: &[u8; 32]| (EdwardsPoint::from_bytes(b).unwrap() + t2).to_bytes();
        let mut pair = proof.clone();
        pair.prev_supply_commit = shift(&proof.prev_supply_commit);
        pair.new_supply_commit = shift(&proof.new_supply_commit);
        assert_ne!(pair.to_bytes(), proof.to_bytes());
        assert!(!pair.verify_transition(&seal, Amount::ZERO, &hdr, &dir, 100));

        for bad in malleated(&proof.prev_supply_commit) {
            let mut forged = proof.clone();
            forged.prev_supply_commit = bad;
            assert!(!forged.verify_transition(&seal, Amount::ZERO, &hdr, &dir, 100));
        }
        for bad in malleated(&proof.new_supply_commit) {
            let mut forged = proof.clone();
            forged.new_supply_commit = bad;
            assert!(!forged.verify_transition(&seal, Amount::ZERO, &hdr, &dir, 100));
        }
        for bad in malleated(&proof.schnorr_nonce_pt) {
            let mut forged = proof.clone();
            forged.schnorr_nonce_pt = bad;
            assert!(!forged.verify_transition(&seal, Amount::ZERO, &hdr, &dir, 100));
        }
    }

    #[test]
    fn epoch_proof_binds_supply_commitments_rejects_zero_threshold_and_bounds_leaf_index() {
        assert_eq!(EpochStateHeader::WIRE_LEN, 204);
        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x61; 32]);
        let dir = vec![(v1.address(), v1.public_key(), 100u64)];
        let mut signers = vec![(v1.address(), v1)];
        let hdr = EpochStateHeader {
            epoch: EpochId(1),
            prev_header_hash: Hash32::ZERO,
            prev_state_root: Hash32::ZERO,
            new_state_root: Hash32::from_bytes([0x11; 32]),
            shard_roots_merkle: Hash32::from_bytes([0x22; 32]),
            circulating_supply: Amount::from_bits(900),
            total_burned: Amount::from_bits(100),
            verified_tx_count: 1,
            next_committee_root: Hash32::from_bytes([0x33; 32]),
        };
        let seal = domain_hash("XCR.LIGHT.GENESIS_SEAL.V1", &[]);
        let proof = SuccinctEpochProof::prove_epoch_transition(
            &seal,
            Amount::from_bits(500),
            Scalar::from_u64(11),
            Amount::from_bits(500),
            Amount::from_bits(100),
            Scalar::from_u64(29),
            &hdr,
            &mut signers,
        )
        .unwrap();
        assert!(proof.verify_transition(&seal, Amount::from_bits(500), &hdr, &dir, 100));

        // Zero quorum threshold MUST be rejected even with valid signatures or empty signatures:
        assert!(!proof.verify_transition(&seal, Amount::from_bits(500), &hdr, &dir, 0));
        let mut unsigned = proof.clone();
        unsigned.quorum_signatures.clear();
        assert!(!unsigned.verify_transition(&seal, Amount::from_bits(500), &hdr, &dir, 0));

        // Relay attempting to re-blind supply commitments with fresh prime-order commitments
        // (preserving delta_blind and recomputing Schnorr proof, without quorum keys) MUST fail:
        let mut reblinded = proof.clone();
        reblinded.prev_supply_commit =
            PedersenCommitment::commit(Amount::from_bits(500), Scalar::from_u64(999)).to_bytes();
        reblinded.new_supply_commit =
            PedersenCommitment::commit(Amount::from_bits(900), Scalar::from_u64(1017)).to_bytes();
        assert!(!reblinded.verify_transition(&seal, Amount::from_bits(500), &hdr, &dir, 100));

        // Wrong prev_supply (even if minted/burned adjusted) MUST fail:
        assert!(!proof.verify_transition(&seal, Amount::from_bits(400), &hdr, &dir, 100));

        // StateInclusionProof trailing high index bits (`leaf_index >= 2^depth`) MUST fail:
        let alice = Address::from_bytes([0x10; 32]);
        let bob = Address::from_bytes([0x20; 32]);
        let test_pk = |b: u8| PublicKey {
            scheme: SignatureScheme::Ed25519,
            merkle_root: Hash32([b; 32]),
        };
        let tree = AuthenticatedStateTree::build(vec![
            StateLeaf {
                address: alice,
                public_key: test_pk(0x10),
                balance: Amount::from_bits(50),
                nonce: 0,
                daily_limit: Amount::ZERO,
                daily_spent: Amount::ZERO,
                current_day: 0,
                last_touched_epoch: EpochId(0),
                key_record_commitment: Hash32::ZERO,
            },
            StateLeaf {
                address: bob,
                public_key: test_pk(0x20),
                balance: Amount::from_bits(60),
                nonce: 0,
                daily_limit: Amount::ZERO,
                daily_spent: Amount::ZERO,
                current_day: 0,
                last_touched_epoch: EpochId(0),
                key_record_commitment: Hash32::ZERO,
            },
        ]);
        let (leaf, inc) = tree.prove(&alice).unwrap();
        assert_eq!(inc.siblings.len(), 1);
        assert!(inc.verify(&leaf, &tree.root()));

        let mut aliased = inc.clone();
        aliased.leaf_index |= 1 << inc.siblings.len();
        assert!(!aliased.verify(&leaf, &tree.root()));

        let mut overdeep = inc;
        overdeep.siblings.resize(65, Hash32::ZERO);
        assert!(!overdeep.verify(&leaf, &tree.root()));
    }

    #[test]
    fn radix_account_proof_binds_to_consensus_state_merkle_root() {
        use xcr_crypto::{Keypair, SignatureScheme};
        let mut ledger = crate::LedgerState::new();
        let kp1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let kp2 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
        let a1 = kp1.address();
        let a2 = kp2.address();
        ledger.apply_in_memory(
            crate::WalRecord::UpsertAccount {
                address: a1,
                public_key: kp1.public_key(),
                state: xcr_primitives::AccountState {
                    balance: Amount::from_credits(25).unwrap(),
                    nonce: 0,
                    daily_spent: Amount::ZERO,
                    daily_limit: Amount::from_credits(100).unwrap(),
                    current_day: 0,
                    last_touched_epoch: EpochId(0),
                    aux_commitment: Hash32::ZERO,
                },
            },
            true,
        );
        ledger.apply_in_memory(
            crate::WalRecord::UpsertAccount {
                address: a2,
                public_key: kp2.public_key(),
                state: xcr_primitives::AccountState {
                    balance: Amount::from_credits(40).unwrap(),
                    nonce: 0,
                    daily_spent: Amount::ZERO,
                    daily_limit: Amount::from_credits(200).unwrap(),
                    current_day: 0,
                    last_touched_epoch: EpochId(0),
                    aux_commitment: Hash32::ZERO,
                },
            },
            true,
        );
        let root = ledger.state_merkle_root();
        let (leaf, proof) = ledger.prove_account(&a1).expect("account exists");
        assert_eq!(leaf.address, a1);
        assert_eq!(leaf.balance, Amount::from_credits(25).unwrap());
        assert!(proof.verify(&leaf, &root));

        let wire = proof.to_bytes();
        assert!(StateInclusionProof::from_bytes(&wire).is_none());
        assert_eq!(RadixAccountProof::from_bytes(&wire).as_ref(), Some(&proof));
        assert!(verify_account_inclusion_proof(&wire, &leaf, &root));
        assert!(!verify_account_inclusion_proof(&wire, &leaf, &Hash32::ZERO));
        assert!(!verify_account_inclusion_proof(
            &wire,
            &leaf,
            &Hash32::from_bytes([0xee; 32])
        ));

        let mut forged_leaf = leaf;
        forged_leaf.balance = Amount::from_credits(999).unwrap();
        assert!(!verify_account_inclusion_proof(&wire, &forged_leaf, &root));

        // 256-step RadixAccountProof round-trips without truncating 256 -> 255.
        let deep = RadixAccountProof {
            latest_epoch: 10,
            circulating_supply_bits: u128::MAX - 1,
            total_burned_bits: 1,
            steps: (0..=255u8).rev().map(|b| (b, Hash32([b; 32]))).collect(),
        };
        assert_eq!(deep.steps.len(), 256);
        let deep_wire = deep.to_bytes();
        assert_eq!(RadixAccountProof::from_bytes(&deep_wire), Some(deep));

        // SnapshotManifest & BlockStreamDiff round-trip and commit cleanly.
        let manifest = SnapshotManifest {
            epoch: EpochId(5),
            shard_id: 3,
            state_root: root,
            total_items: 1_000,
            chunk_count: 2,
            chunk_boundaries: vec![Hash32([0x55; 32])],
            cert_suite_id: PROOF_SUITE_QUORUM_SIGS,
            cert_bytes: vec![1, 2, 3, 4],
        };
        assert_eq!(
            SnapshotManifest::from_bytes(&manifest.to_bytes()),
            Some(manifest.clone())
        );
        assert_ne!(manifest.digest(), Hash32::ZERO);

        let diff = BlockStreamDiff::new(
            EpochId(6),
            3,
            Hash32::ZERO,
            root,
            vec![crate::store::BatchOp::Put(b"k".to_vec(), b"v".to_vec())],
        );
        assert!(diff.ops_hash_valid());
        assert_ne!(diff.diff_hash(), Hash32::ZERO);
    }

    #[test]
    fn recursive_stark_suite_04_verifies_real_committee_quorum_and_rejects_zero_key_forgeries() {
        use xcr_stark::RpoXmssKeypair;

        assert!(is_supported_light_client_suite(PROOF_SUITE_QUORUM_SIGS));
        assert!(is_supported_light_client_suite(PROOF_SUITE_RECURSIVE_STARK));
        assert!(!is_supported_light_client_suite(0x00));
        assert!(!is_supported_light_client_suite(0x03));

        // Security-floor-compliant test parameters (`blowup >= 16, queries >= 32`).
        let inner_params = StarkParams {
            blowup: 16,
            queries: 32,
            grinding_bits: 0,
            fri_arity: 2,
            remainder_degree: 64,
        };
        let outer_params = StarkParams {
            blowup: 16,
            queries: 32,
            grinding_bits: 0,
            fri_arity: 8,
            remainder_degree: 16,
        };

        // 3 honest validators with real RPO-XMSS keys.
        let mut honest_kps: Vec<RpoXmssKeypair> = (0..3u8)
            .map(|i| RpoXmssKeypair::from_seed([0x71 + i; 32]))
            .collect();
        let committee: Vec<CommitteeMember> = honest_kps
            .iter()
            .zip([101u128, 100u128, 99u128])
            .map(|(kp, weight)| CommitteeMember {
                public_key: kp.public_key(),
                weight,
            })
            .collect();
        let total_committee_weight = 300u128;
        let quorum_threshold = bft_supermajority_quorum(total_committee_weight).unwrap();
        assert_eq!(quorum_threshold, 201);
        let comm_root = Hash32(compute_committee_root(&committee));
        let next_comm_root = Hash32::from_bytes([0x05; 32]);
        let prev_root = Hash32::from_bytes([0x11; 32]);
        let next_root = Hash32::from_bytes([0x22; 32]);

        let prev_hdr = EpochStateHeader {
            epoch: EpochId(10),
            prev_header_hash: Hash32::from_bytes([0x01; 32]),
            prev_state_root: Hash32::from_bytes([0x02; 32]),
            new_state_root: prev_root,
            shard_roots_merkle: Hash32::from_bytes([0x03; 32]),
            circulating_supply: Amount::from_bits(1_000),
            total_burned: Amount::from_bits(10),
            verified_tx_count: 5,
            next_committee_root: comm_root,
        };
        let next_hdr = EpochStateHeader {
            epoch: EpochId(11),
            prev_header_hash: prev_hdr.header_hash(),
            prev_state_root: prev_root,
            new_state_root: next_root,
            shard_roots_merkle: Hash32::from_bytes([0x04; 32]),
            circulating_supply: Amount::from_bits(1_100),
            total_burned: Amount::from_bits(15),
            verified_tx_count: 8,
            next_committee_root: next_comm_root,
        };
        let seal_id = next_hdr.header_hash();

        // 2-of-3 strict >2/3 supermajority quorum (weight 201 >= threshold 201 of total 300).
        let vote_msg = RecursiveLightClientCheckpoint::vote_message(
            EpochId(10),
            EpochId(11),
            prev_root,
            next_root,
            comm_root,
            next_comm_root,
            seal_id,
            total_committee_weight,
            201,
            quorum_threshold,
            2,
        );
        let votes: Vec<EpochCommitteeVote> = (0..2)
            .map(|i| EpochCommitteeVote {
                member_index: i as u16,
                signature: honest_kps[i].sign_for_slot(0, 0, &vote_msg).unwrap(),
            })
            .collect();

        // Under-quorum, sub-supermajority (<201), empty votes, and non-advancing epochs cannot be proved.
        assert!(
            RecursiveLightClientCheckpoint::prove_with_params(
                EpochId(10),
                EpochId(11),
                prev_root,
                next_root,
                next_comm_root,
                seal_id,
                202,
                &committee,
                &votes,
                &inner_params,
                &outer_params,
                [0xAA; 32],
            )
            .is_none()
        );
        assert!(
            RecursiveLightClientCheckpoint::prove_with_params(
                EpochId(10),
                EpochId(11),
                prev_root,
                next_root,
                next_comm_root,
                seal_id,
                200, // strictly below bft_supermajority_quorum(300) = 201
                &committee,
                &votes,
                &inner_params,
                &outer_params,
                [0xAA; 32],
            )
            .is_none()
        );
        assert!(
            RecursiveLightClientCheckpoint::prove_with_params(
                EpochId(10),
                EpochId(11),
                prev_root,
                next_root,
                next_comm_root,
                seal_id,
                quorum_threshold,
                &committee,
                &[],
                &inner_params,
                &outer_params,
                [0xAA; 32],
            )
            .is_none()
        );
        assert!(
            RecursiveLightClientCheckpoint::prove_with_params(
                EpochId(10),
                EpochId(10),
                prev_root,
                next_root,
                next_comm_root,
                seal_id,
                quorum_threshold,
                &committee,
                &votes,
                &inner_params,
                &outer_params,
                [0xAA; 32],
            )
            .is_none()
        );

        let checkpoint = RecursiveLightClientCheckpoint::prove_with_params(
            EpochId(10),
            EpochId(11),
            prev_root,
            next_root,
            next_comm_root,
            seal_id,
            quorum_threshold,
            &committee,
            &votes,
            &inner_params,
            &outer_params,
            [0xBB; 32],
        )
        .expect("valid hardened suite 0x04 Layer-0 committee-quorum checkpoint");
        assert_eq!(checkpoint.suite_id, PROOF_SUITE_RECURSIVE_STARK);
        assert_eq!(checkpoint.total_committee_weight, total_committee_weight);
        assert_eq!(
            checkpoint.verified_checkpoint.transition_proof.version,
            EPOCH_COMMITTEE_PROOF_VERSION
        );
        assert!(checkpoint.verify_with_params(&inner_params, &outer_params));

        // Wire round-trip preserves exact bytes and verification.
        let wire = checkpoint.to_bytes();
        assert_eq!(&wire[0..4], &RECURSIVE_LC_CHECKPOINT_MAGIC_V2);
        let decoded = RecursiveLightClientCheckpoint::from_bytes(&wire).expect("decode v2");
        assert_eq!(decoded, checkpoint);
        assert!(decoded.verify_with_params(&inner_params, &outer_params));
        assert!(RecursiveLightClientCheckpoint::from_bytes(&wire[..wire.len() - 1]).is_none());

        // Header-linked verification succeeds for matching headers & committee and rejects mismatch.
        assert!(verify_recursive_light_client_header_transition_with_params(
            &prev_hdr,
            &next_hdr,
            &committee,
            quorum_threshold,
            &checkpoint,
            &inner_params,
            &outer_params,
        ));
        let mut wrong_next_hdr = next_hdr.clone();
        wrong_next_hdr.new_state_root = Hash32::from_bytes([0x99; 32]);
        assert!(
            !verify_recursive_light_client_header_transition_with_params(
                &prev_hdr,
                &wrong_next_hdr,
                &committee,
                quorum_threshold,
                &checkpoint,
                &inner_params,
                &outer_params,
            )
        );

        // `[E-02]` ADVERSARIAL ZERO-KEY FORGERY SUITE ON `LightClientVerifier`:
        let mut verifier =
            LightClientVerifier::new(EpochId(10), prev_root, comm_root, quorum_threshold);

        // Attack 1: Legacy keyless v1 checkpoint payload (starting with `0x04`) MUST be rejected!
        let mut legacy_v1_forged = vec![PROOF_SUITE_RECURSIVE_STARK];
        legacy_v1_forged.extend_from_slice(&[0x55u8; 200]);
        assert_eq!(
            verifier.advance_recursive_bytes_with_params(
                &legacy_v1_forged,
                &inner_params,
                &outer_params
            ),
            Err(LightClientCheckpointError::LegacyUnverifiedCheckpointRejected)
        );
        assert_eq!(verifier.trusted_epoch, EpochId(10));

        // Attack 2: Legacy v1 `transition_proof.version = 1` with empty Layer-0 proofs MUST fail!
        let mut downgraded = checkpoint.clone();
        downgraded.verified_checkpoint.transition_proof.version = 1;
        downgraded
            .verified_checkpoint
            .transition_proof
            .layer0_quorum_proofs
            .clear();
        assert_eq!(
            verifier.advance_recursive_with_params(&downgraded, &inner_params, &outer_params),
            Err(LightClientCheckpointError::LegacyUnverifiedCheckpointRejected)
        );
        assert_eq!(verifier.trusted_epoch, EpochId(10));

        // Attack 3: Zero-key attacker fabricates their OWN committee keys, signs a forged
        // `next_state_root = [0xEE; 32]`, and tries to advance `verifier` (or patches
        // `prev_committee_root` to match `comm_root`) -> MUST FAIL!
        let mut attacker_kp = RpoXmssKeypair::from_seed([0xE0; 32]);
        let attacker_comm = vec![CommitteeMember {
            public_key: attacker_kp.public_key(),
            weight: 201,
        }];
        let attacker_comm_root = Hash32(compute_committee_root(&attacker_comm));
        let forged_state = Hash32::from_bytes([0xEE; 32]);
        let attacker_msg = RecursiveLightClientCheckpoint::vote_message(
            EpochId(10),
            EpochId(11),
            prev_root,
            forged_state,
            attacker_comm_root,
            next_comm_root,
            seal_id,
            201,
            201,
            201,
            1,
        );
        let attacker_votes = vec![EpochCommitteeVote {
            member_index: 0,
            signature: attacker_kp.sign_for_slot(0, 0, &attacker_msg).unwrap(),
        }];
        let attacker_ckpt = RecursiveLightClientCheckpoint::prove_with_params(
            EpochId(10),
            EpochId(11),
            prev_root,
            forged_state,
            next_comm_root,
            seal_id,
            201,
            &attacker_comm,
            &attacker_votes,
            &inner_params,
            &outer_params,
            [0xCC; 32],
        )
        .expect("attacker proves for their own fake committee");

        // Unpatched attacker checkpoint fails committee_root check.
        assert_eq!(
            verifier.advance_recursive_with_params(&attacker_ckpt, &inner_params, &outer_params),
            Err(LightClientCheckpointError::CommitteeRootMismatch {
                expected: comm_root,
                got: attacker_comm_root,
            })
        );
        // Patched attacker checkpoint claiming `comm_root` fails Layer-0 STARK verification!
        let mut patched_attacker = attacker_ckpt.clone();
        patched_attacker.prev_committee_root = comm_root;
        patched_attacker
            .verified_checkpoint
            .statement
            .prev_committee_root = comm_root.0;
        patched_attacker
            .verified_checkpoint
            .transition_proof
            .statement
            .committee_root = comm_root.0;
        assert_eq!(
            verifier.advance_recursive_with_params(&patched_attacker, &inner_params, &outer_params),
            Err(LightClientCheckpointError::InvalidStarkProof)
        );
        assert_eq!(verifier.trusted_epoch, EpochId(10));
        assert_eq!(verifier.trusted_state_root, prev_root);

        // Attack 4: Swapping `next_state_root` on an honest checkpoint MUST fail!
        let mut tampered_root = checkpoint.clone();
        tampered_root.next_state_root = forged_state;
        assert_eq!(
            verifier.advance_recursive_with_params(&tampered_root, &inner_params, &outer_params),
            Err(LightClientCheckpointError::InvalidStarkProof)
        );

        // Attack 5: Toy under-floor STARK parameters MUST be rejected!
        let toy = StarkParams {
            blowup: 16,
            queries: 2,
            grinding_bits: 0,
            fri_arity: 2,
            remainder_degree: 64,
        };
        assert!(!checkpoint.verify_with_params(&toy, &outer_params));

        // Honest Layer-0 committee-quorum checkpoint advances `LightClientVerifier` cleanly!
        verifier
            .advance_recursive_bytes_with_params(&wire, &inner_params, &outer_params)
            .expect("honest v2 committee-quorum checkpoint advances verifier");
        assert_eq!(verifier.trusted_epoch, EpochId(11));
        assert_eq!(verifier.trusted_state_root, next_root);
        assert_eq!(verifier.trusted_committee_root, next_comm_root);

        // Replaying the same checkpoint now fails epoch progression check.
        assert_eq!(
            verifier.advance_recursive_with_params(&checkpoint, &inner_params, &outer_params),
            Err(LightClientCheckpointError::EpochMismatch {
                trusted: EpochId(11),
                got_prev: EpochId(10),
                got_next: EpochId(11),
            })
        );
    }

    #[test]
    fn s1_08_verify_account_inclusion_proof_accepts_v1_and_v2_xsp2_and_never_panics() {
        let leaf = StateLeaf {
            address: Address::from_bytes([0x44; 32]),
            public_key: PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32([0x55; 32]),
            },
            balance: Amount::from_bits(123_456),
            nonce: 7,
            daily_limit: Amount::from_bits(1_000_000),
            daily_spent: Amount::ZERO,
            current_day: 2,
            last_touched_epoch: EpochId(10),
            key_record_commitment: Hash32::ZERO,
        };

        // 1. V1 StateInclusionProof (leaf_index <= u32::MAX, depth <= 32).
        let tree = AuthenticatedStateTree::build(vec![leaf]);
        let (_, v1_proof) = tree.prove(&leaf.address).unwrap();
        let v1_bytes = v1_proof.to_bytes();
        assert!(verify_account_inclusion_proof(
            &v1_bytes,
            &leaf,
            &tree.root()
        ));
        let mut tampered_v1 = v1_bytes.clone();
        tampered_v1[8] ^= 0x01;
        assert!(!verify_account_inclusion_proof(
            &tampered_v1,
            &leaf,
            &tree.root()
        ));

        // 2. V2 `XSP2` StateInclusionProof (leaf_index > u32::MAX, depth = 36 > 32).
        let v2_index = (1u64 << 35) + 42;
        let siblings: Vec<Hash32> = (0..36u8).map(|i| Hash32([i + 1; 32])).collect();
        let mut expected_v2_root = leaf.hash();
        let mut idx = v2_index;
        for sib in &siblings {
            expected_v2_root = if idx & 1 == 0 {
                domain_hash(
                    "XCR.LIGHT.STATE_NODE.V1",
                    &[expected_v2_root.as_bytes(), sib.as_bytes()],
                )
            } else {
                domain_hash(
                    "XCR.LIGHT.STATE_NODE.V1",
                    &[sib.as_bytes(), expected_v2_root.as_bytes()],
                )
            };
            idx >>= 1;
        }
        let v2_proof = StateInclusionProof {
            leaf_index: v2_index,
            siblings,
        };
        let v2_bytes = v2_proof.to_bytes();
        assert_eq!(&v2_bytes[..4], &STATE_INCLUSION_PROOF_V2_MAGIC);
        assert!(verify_account_inclusion_proof(
            &v2_bytes,
            &leaf,
            &expected_v2_root
        ));

        // 3. Tampered V2 proof, truncated bytes, zero root, and garbage never panic and return false.
        let mut tampered_v2 = v2_bytes.clone();
        tampered_v2[20] ^= 0x80;
        assert!(!verify_account_inclusion_proof(
            &tampered_v2,
            &leaf,
            &expected_v2_root
        ));
        assert!(!verify_account_inclusion_proof(
            &v2_bytes[..12],
            &leaf,
            &expected_v2_root
        ));
        assert!(!verify_account_inclusion_proof(
            &[],
            &leaf,
            &expected_v2_root
        ));
        assert!(!verify_account_inclusion_proof(
            b"XSP2",
            &leaf,
            &expected_v2_root
        ));
        assert!(!verify_account_inclusion_proof(
            &v2_bytes,
            &leaf,
            &Hash32::ZERO
        ));
    }
}
