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

//! **Shielded pool transactions** (`docs/QUANTUM_READINESS.md` §6.7, stage 5): the wire format that
//! wallets build and nodes verify, for shielding (deposit), private transfers and unshielding
//! (withdrawal) alike.
//!
//! A transaction carries the spend proof's public statement (root, nullifiers, output
//! commitments), each output's encrypted note, a fee, and optionally a public deposit from a
//! Account and/or a public withdrawal to one:
//!
//! `value_balance = withdrawal + fee - deposit = sum(inputs) - sum(outputs)`.
//!
//! The proof's `binding` is a hash of the network ([`ChainDomain`]: chain id and genesis hash)
//! and everything else (fee, deposit and withdrawal details, and every ciphertext byte), so none
//! of it can be changed without a new proof, and a transaction proven for one network, or for an
//! earlier run of it, never verifies on another. A deposit is also signed by the depositing
//! Account's hybrid key over [`PoolTx::tx_id`], which commits to the network too.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use xcr_crypto::{PublicKey, Signature, SignatureScheme, chain_domain_hash};
use xcr_primitives::{Address, ChainDomain, Hash32, ShardId};

use crate::pool::{
    DIVERSIFIER_BYTES, EncryptedNote, MAX_NOTE_ERA, MAX_OUT_CIPHERTEXT_BYTES, NATIVE_ASSET_ID,
    NOTE_PLAINTEXT_BYTES, Note, compute_legacy_pool_commitment, digest_bytes, digest_from_bytes,
};
use crate::pool_air::{
    GlobalSpendInput, LegacySweepInput, LegacySweepStatement, SpendInput, SpendStatement,
    prove_legacy_sweep_in_era, prove_legacy_sweep_pq128_in_era, prove_spend_pq128_asset_in_era,
    verify_legacy_sweep, verify_legacy_sweep_pq128, verify_spend, verify_spend_envelope,
    verify_spend_pq128,
};
use xcr_stark::proof::{Opening, StarkProof, StarkProof384};
use xcr_stark::rpo::Digest;
use xcr_stark::{
    PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, PROOF_SUITE_GOLDILOCKS_SHA256_V1, ProofEnvelope,
    StarkError, VerifyError,
};

/// ML-KEM-768 ciphertext size.
pub const NOTE_KEM_CT_BYTES: usize = 1088;
/// Maximum spent note inputs (`nullifiers`) permitted in a [`PoolTx`].
pub const MAX_INPUTS: usize = 2;
/// Maximum output notes permitted in a [`PoolTx`].
pub const MAX_OUTPUTS: usize = 2;
/// High bit of the 16-bit note `payload_len` field indicating a 32-byte ephemeral X25519
/// public key precedes `payload` (V2/V3 view-tag note encoding).
pub const NOTE_FLAG_X25519_VIEW_TAG: u16 = 0x8000;
/// Second-highest bit of the 16-bit note `payload_len` field indicating a V3 extension trailer
/// (`flags (1) || scan_hint (4) || out_ct_len (2 LE) || out_ciphertext`) follows `mac`.
pub const NOTE_FLAG_EXTENDED_V3: u16 = 0x4000;
/// Mask for all flag bits carried in the 16-bit `payload_len` word.
const NOTE_FLAGS_MASK: u16 = NOTE_FLAG_X25519_VIEW_TAG | NOTE_FLAG_EXTENDED_V3;
/// Trailer marker distinguishing the extended V3 `PoolTx` footer (`era || 0x03 || shard || suite`).
const POOL_TX_TRAILER_V3: u8 = 0x03;
/// Trailer marker distinguishing the PQ-MASP V4 `PoolTx` footer
/// (`era || 0x04 || shard || suite || asset_id`).
const POOL_TX_TRAILER_V4_ASSET: u8 = 0x04;
/// Allowed uniform action counts for `P-01` [`PoolTxEnvelope`] (powers of two: `2, 4, 8, 16`).
pub const VALID_ACTION_COUNTS: [usize; 4] = [2, 4, 8, 16];
/// Largest encoded suite `0x01` (SHA-256) transaction a node accepts.
pub const MAX_POOL_TX_BYTES: usize = 100 * 1024;
/// Largest encoded suite `0x02` (`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`, `StarkParams::PQ_128`)
/// transaction a node accepts (48 queries and 48-byte SHA3-384 Merkle nodes).
pub const MAX_POOL_TX_BYTES_PQ128: usize = 256 * 1024;

/// Value entering the pool from a public Account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deposit {
    pub from: Address,
    pub amount: u64,
    pub public_key: PublicKey,
    /// The Account's signature over [`PoolTx::tx_id`] (empty until signed).
    pub signature: Vec<u8>,
}

/// Value leaving the pool to a public Account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    pub to: Address,
    pub amount: u64,
}

/// Branch-B Estate / Legacy Sweep withdrawal (`wire tag 2`): consensus verifies that `account` is
/// in `finalized_legacies` with matching `pool_owner_commitment = H(owner || lk)`, and distributes
/// `100%` of `amount` strictly across `account`'s `LegacySplitPolicy` basis-point recipients.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyPoolSweep {
    pub account: Address,
    pub owner: Digest,
    pub lk: Digest,
    pub amount: u64,
}

impl LegacyPoolSweep {
    pub fn pool_owner_commitment(&self) -> Hash32 {
        compute_legacy_pool_commitment(&self.owner, &self.lk)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolTx {
    pub root: Digest,
    /// The note-tree era of `root` (and so of every input). Era 0 is not encoded, so era-0
    /// transactions are byte-identical to those from before eras existed; a later era is a
    /// 4-byte trailer after the proof.
    pub era: u32,
    /// Execution shard identifier (`0` by default; `P-04` sharding hook).
    pub pool_shard_id: ShardId,
    /// Proof suite identifier (`PROOF_SUITE_GOLDILOCKS_SHA256_V1 = 0x01` or
    /// `PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 = 0x02` for 128-bit PQ soundness; `P-02`).
    pub proof_suite_id: u8,
    /// Native L1 asset identifier (`Hash32::ZERO` / `NATIVE_ASSET_ID` = native `XCR`). Non-zero
    /// values identify PQ-MASP shielded L1 token transactions.
    pub asset_id: Hash32,
    pub nullifiers: Vec<Digest>,
    pub outputs: Vec<EncryptedNote>,
    pub fee: u64,
    pub deposit: Option<Deposit>,
    pub withdrawal: Option<Withdrawal>,
    pub legacy_sweep: Option<LegacyPoolSweep>,
    /// Suite `0x01` (SHA-256, `StarkParams::DEFAULT`) STARK proof (empty placeholder for suite `0x02`).
    pub proof: StarkProof,
    /// Suite `0x02` (SHA3-384, `StarkParams::PQ_128`) STARK proof when `proof_suite_id == 0x02`.
    pub proof_384: Option<StarkProof384>,
}

/// Uniform shielded action (`P-01` Phase-2 hook pairing one spend + one output with `P-04`
/// `asset_id` and `script_root` fields so transaction arity/shape leaks are hidden behind
/// power-of-two action batches).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolAction {
    pub nullifier: Digest,
    pub commitment: Digest,
    pub encrypted_note: EncryptedNote,
    pub asset_id: [u8; 32],
    pub script_root: [u8; 32],
}

/// Uniform power-of-two action-count transaction envelope (`P-01` + `P-02` Phase-2 hook).
///
/// Coexists cleanly alongside [`PoolTx`] so existing `xcr-state-transition` flows keep working
/// until Phase-2 uniform-action verification activates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolTxEnvelope {
    pub version: u8,
    pub pool_shard_id: ShardId,
    pub anchor: Digest,
    pub era: u32,
    pub actions: Vec<PoolAction>,
    pub value_balance: i128,
    pub fee: u64,
    pub proof: ProofEnvelope,
}

impl PoolTxEnvelope {
    /// `true` iff `count` is an allowed power-of-two uniform action count (`2, 4, 8, 16`).
    #[inline]
    pub fn is_valid_action_count(count: usize) -> bool {
        VALID_ACTION_COUNTS.contains(&count)
    }

    /// `true` iff `suite_id` is an active shielded-pool proof suite (`0x01` or `0x02`).
    #[inline]
    pub const fn is_supported_proof_suite(suite_id: u8) -> bool {
        matches!(
            suite_id,
            PROOF_SUITE_GOLDILOCKS_SHA256_V1 | PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
        )
    }

    /// Structural shape check (action count in `{2, 4, 8, 16}`, supported proof suite, and
    /// `era <= MAX_NOTE_ERA`).
    #[must_use]
    pub fn validate_shape(&self) -> bool {
        Self::is_valid_action_count(self.actions.len())
            && Self::is_supported_proof_suite(self.proof.suite_id)
            && self.era <= MAX_NOTE_ERA
            && self
                .actions
                .iter()
                .all(|a| a.encrypted_note.payload.len() == NOTE_PLAINTEXT_BYTES)
    }

    /// Verifies this envelope's proof against `statement`, supporting suite `0x01`
    /// (`StarkParams::DEFAULT`, SHA-256) and suite `0x02` (`StarkParams::PQ_128`, SHA3-384).
    pub fn verify_spend_proof(&self, statement: &SpendStatement) -> Result<(), VerifyError> {
        verify_spend_envelope(statement, &self.proof)
    }
}

fn empty_stark_proof() -> StarkProof {
    StarkProof {
        trace_root: Hash32::ZERO,
        composition_root: Hash32::ZERO,
        ood_trace: Vec::new(),
        ood_trace_next: Vec::new(),
        ood_composition: Vec::new(),
        fri_roots: Vec::new(),
        fri_remainder: Vec::new(),
        pow_nonce: 0,
        trace: Opening::default(),
        composition: Opening::default(),
        fri: Vec::new(),
    }
}

/// Structural error returned by [`PoolTx::try_encode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolTxEncodeError {
    /// Note-tree era exceeds [`MAX_NOTE_ERA`].
    EraOutOfRange,
    /// Transaction carries both `withdrawal` and `legacy_sweep`, which are mutually exclusive.
    DualWithdrawalAndLegacySweep,
    /// `nullifiers.len()` exceeds [`MAX_INPUTS`].
    InvalidInputCount,
    /// `outputs.len()` is `0` or exceeds [`MAX_OUTPUTS`].
    InvalidOutputCount,
    /// `legacy_sweep` violates its invariants (`amount == 0`, deposit present, non-native asset,
    /// `outputs.len() != 1`, or `nullifiers.is_empty()`).
    InvalidLegacySweep,
    /// `proof_suite_id` is not an active shielded-pool proof suite (`0x01` or `0x02`).
    UnsupportedProofSuite,
    /// `proof_suite_id == 0x02` requires `proof_384.is_some()`.
    MissingProof384,
    /// An output encrypted note failed structural or canonical X25519 checks.
    MalformedNote,
    /// Deposit signature exceeds `MAX_MULTISIG_SIGNATURE_BYTES` or `u32::MAX`.
    OversizedDepositSignature,
    /// Proof byte length exceeds `u32::MAX`.
    OversizedProof,
    /// Final encoded transaction exceeds `MAX_POOL_TX_BYTES` (`0x01`) or
    /// `MAX_POOL_TX_BYTES_PQ128` (`0x02`).
    OversizedTransaction,
}

impl core::fmt::Display for PoolTxEncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::EraOutOfRange => "PoolTx era exceeds MAX_NOTE_ERA",
            Self::DualWithdrawalAndLegacySweep => {
                "PoolTx cannot encode both withdrawal and legacy_sweep simultaneously"
            }
            Self::InvalidInputCount => "PoolTx input count exceeds MAX_INPUTS",
            Self::InvalidOutputCount => "PoolTx output count must be in 1..=MAX_OUTPUTS",
            Self::InvalidLegacySweep => "PoolTx legacy_sweep violates structural invariants",
            Self::UnsupportedProofSuite => "PoolTx proof_suite_id is not supported",
            Self::MissingProof384 => "PoolTx suite 0x02 requires proof_384",
            Self::MalformedNote => "PoolTx contains a malformed encrypted output note",
            Self::OversizedDepositSignature => "PoolTx deposit signature exceeds size cap",
            Self::OversizedProof => "PoolTx proof exceeds u32 length cap",
            Self::OversizedTransaction => "PoolTx encoded size exceeds wire limit",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for PoolTxEncodeError {}

/// V1 (`ephemeral_x25519: None`):
/// `cm (32) ‖ view_tag (1) ‖ kem_ciphertext (1088) ‖ payload_len (2) ‖ payload ‖ mac (32)`.
///
/// V2 (`ephemeral_x25519: Some(eph_pub)`):
/// `cm (32) ‖ view_tag (1) ‖ kem_ciphertext (1088) ‖ (payload_len | 0x8000) (2) ‖ eph_pub (32) ‖ payload ‖ mac (32)`.
fn encode_note(n: &EncryptedNote, out: &mut Vec<u8>) {
    out.extend_from_slice(&digest_bytes(&n.cm));
    out.push(n.view_tag);
    out.extend_from_slice(&n.kem_ciphertext);
    let mut raw_len = u16::try_from(n.payload.len()).unwrap_or(u16::MAX);
    if n.ephemeral_x25519.is_some() {
        raw_len |= NOTE_FLAG_X25519_VIEW_TAG;
    }
    let has_v3 = n.has_v3_extensions();
    if has_v3 {
        raw_len |= NOTE_FLAG_EXTENDED_V3;
    }
    out.extend_from_slice(&raw_len.to_le_bytes());
    if let Some(eph_pub) = &n.ephemeral_x25519 {
        out.extend_from_slice(eph_pub);
    }
    out.extend_from_slice(&n.payload);
    out.extend_from_slice(&n.mac);
    if has_v3 {
        out.push(u8::from(n.pq_view_tag));
        out.extend_from_slice(&n.scan_hint);
        let out_len = u16::try_from(n.out_ciphertext.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&out_len.to_le_bytes());
        out.extend_from_slice(&n.out_ciphertext);
    }
}

/// Fallible encrypted-note wire encoder validating `kem_ciphertext.len() == NOTE_KEM_CT_BYTES`,
/// `payload.len() == NOTE_PLAINTEXT_BYTES`, `out_ciphertext.len() <= MAX_OUT_CIPHERTEXT_BYTES`,
/// and canonical high-order `ephemeral_x25519` (mirroring `note_from_bytes`) without silent `u16`
/// truncation or panicking.
pub fn try_encode_note(n: &EncryptedNote, out: &mut Vec<u8>) -> Option<()> {
    if n.kem_ciphertext.len() != NOTE_KEM_CT_BYTES
        || n.payload.len() != NOTE_PLAINTEXT_BYTES
        || n.out_ciphertext.len() > MAX_OUT_CIPHERTEXT_BYTES
    {
        return None;
    }
    if let Some(eph_pub) = &n.ephemeral_x25519
        && !xcr_crypto::is_canonical_high_order_x25519_point(eph_pub)
    {
        return None;
    }
    let payload_len = u16::try_from(n.payload.len()).ok()?;
    if (payload_len & NOTE_FLAGS_MASK) != 0 {
        return None;
    }
    let out_len = u16::try_from(n.out_ciphertext.len()).ok()?;
    out.extend_from_slice(&digest_bytes(&n.cm));
    out.push(n.view_tag);
    out.extend_from_slice(&n.kem_ciphertext);
    let mut raw_len = payload_len;
    if n.ephemeral_x25519.is_some() {
        raw_len |= NOTE_FLAG_X25519_VIEW_TAG;
    }
    let has_v3 = n.has_v3_extensions();
    if has_v3 {
        raw_len |= NOTE_FLAG_EXTENDED_V3;
    }
    out.extend_from_slice(&raw_len.to_le_bytes());
    if let Some(eph_pub) = &n.ephemeral_x25519 {
        out.extend_from_slice(eph_pub);
    }
    out.extend_from_slice(&n.payload);
    out.extend_from_slice(&n.mac);
    if has_v3 {
        out.push(u8::from(n.pq_view_tag));
        out.extend_from_slice(&n.scan_hint);
        out.extend_from_slice(&out_len.to_le_bytes());
        out.extend_from_slice(&n.out_ciphertext);
    }
    Some(())
}

/// Fallible single-note wire serializer returning `None` on malformed field lengths.
pub fn try_note_bytes(n: &EncryptedNote) -> Option<Vec<u8>> {
    let eph_len = if n.ephemeral_x25519.is_some() { 32 } else { 0 };
    let mut out =
        Vec::with_capacity(32 + 1 + NOTE_KEM_CT_BYTES + 2 + eph_len + n.payload.len() + 32);
    try_encode_note(n, &mut out)?;
    Some(out)
}

/// One encrypted note's bytes (as nodes store and serve them).
pub fn note_bytes(n: &EncryptedNote) -> Vec<u8> {
    let eph_len = if n.ephemeral_x25519.is_some() { 32 } else { 0 };
    let mut out =
        Vec::with_capacity(32 + 1 + NOTE_KEM_CT_BYTES + 2 + eph_len + n.payload.len() + 32);
    encode_note(n, &mut out);
    out
}

struct Reader<'a>(&'a [u8], usize);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.0.get(self.1..self.1.checked_add(n)?)?;
        self.1 += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16_raw(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<usize> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?) as usize)
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn digest(&mut self) -> Option<Digest> {
        digest_from_bytes(self.take(32)?)
    }
    fn address(&mut self) -> Option<Address> {
        Some(Address::from_bytes(self.take(32)?.try_into().ok()?))
    }
    fn note(&mut self) -> Option<EncryptedNote> {
        let cm = self.digest()?;
        let view_tag = self.u8()?;
        let kem_ciphertext = self.take(NOTE_KEM_CT_BYTES)?.to_vec();
        let raw_len = self.u16_raw()?;
        let has_eph = (raw_len & NOTE_FLAG_X25519_VIEW_TAG) != 0;
        let has_v3 = (raw_len & NOTE_FLAG_EXTENDED_V3) != 0;
        let len = (raw_len & !NOTE_FLAGS_MASK) as usize;
        if len != NOTE_PLAINTEXT_BYTES {
            return None;
        }
        let ephemeral_x25519 = if has_eph {
            let pk: [u8; 32] = self.take(32)?.try_into().ok()?;
            if !xcr_crypto::is_canonical_high_order_x25519_point(&pk) {
                return None;
            }
            Some(pk)
        } else {
            None
        };
        let payload = self.take(len)?.to_vec();
        let mac = self.take(32)?.try_into().ok()?;
        let (pq_view_tag, scan_hint, out_ciphertext) = if has_v3 {
            let flags = self.u8()?;
            if flags > 1 {
                return None;
            }
            let scan_hint: [u8; 4] = self.take(4)?.try_into().ok()?;
            let out_len = self.u16_raw()? as usize;
            if out_len > MAX_OUT_CIPHERTEXT_BYTES {
                return None;
            }
            let out_ct = self.take(out_len)?.to_vec();
            let pq = flags == 1;
            if !pq && scan_hint == [0u8; 4] && out_ct.is_empty() {
                return None;
            }
            (pq, scan_hint, out_ct)
        } else {
            (false, [0u8; 4], Vec::new())
        };
        Some(EncryptedNote {
            cm,
            view_tag,
            ephemeral_x25519,
            kem_ciphertext,
            payload,
            mac,
            pq_view_tag,
            scan_hint,
            out_ciphertext,
        })
    }
}

/// Parses one encrypted note (from a node's note listing).
pub fn note_from_bytes(bytes: &[u8]) -> Option<EncryptedNote> {
    let mut r = Reader(bytes, 0);
    let n = r.note()?;
    (r.1 == bytes.len()).then_some(n)
}

impl PoolTx {
    /// `withdrawal + legacy_sweep + fee - deposit`, if it fits.
    pub fn value_balance(&self) -> Option<i64> {
        if self.legacy_sweep.is_some() && (self.deposit.is_some() || self.withdrawal.is_some()) {
            return None;
        }
        let w = i128::from(
            self.withdrawal
                .map_or(0, |w| w.amount)
                .saturating_add(self.legacy_sweep.map_or(0, |ls| ls.amount)),
        );
        let d = i128::from(self.deposit.as_ref().map_or(0, |d| d.amount));
        i64::try_from(w + i128::from(self.fee) - d).ok()
    }

    /// The network and everything outside the proof's statement, hashed into the statement.
    pub fn binding(&self, chain: &ChainDomain) -> [u8; 32] {
        binding_of(
            chain,
            &self.outputs,
            self.fee,
            self.deposit.as_ref(),
            self.withdrawal.as_ref(),
            self.legacy_sweep.as_ref(),
            self.pool_shard_id,
            self.proof_suite_id,
            self.asset_id,
        )
    }

    pub fn statement(&self, chain: &ChainDomain) -> Option<SpendStatement> {
        if self.legacy_sweep.is_some() {
            return None;
        }
        Some(SpendStatement {
            root: self.root,
            era: self.era,
            asset_id: self.asset_id,
            nullifiers: self.nullifiers.clone(),
            commitments: self.outputs.iter().map(|o| o.cm).collect(),
            value_balance: self.value_balance()?,
            binding: self.binding(chain),
        })
    }

    pub fn legacy_statement(&self, chain: &ChainDomain) -> Option<LegacySweepStatement> {
        let ls = self.legacy_sweep?;
        if self.asset_id.0 != NATIVE_ASSET_ID
            || self.deposit.is_some()
            || self.withdrawal.is_some()
            || ls.amount == 0
            || self.outputs.len() != 1
        {
            return None;
        }
        Some(LegacySweepStatement {
            root: self.root,
            era: self.era,
            owner: ls.owner,
            lk: ls.lk,
            nullifiers: self.nullifiers.clone(),
            commitments: self.outputs.iter().map(|o| o.cm).collect(),
            value_balance: self.value_balance()?,
            binding: self.binding(chain),
        })
    }

    fn tx_id_transcript_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&digest_bytes(&self.root));
        let nf_len = u32::try_from(self.nullifiers.len()).unwrap_or(u32::MAX);
        b.extend_from_slice(&nf_len.to_le_bytes());
        for d in &self.nullifiers {
            b.extend_from_slice(&digest_bytes(d));
        }
        let out_len = u32::try_from(self.outputs.len()).unwrap_or(u32::MAX);
        b.extend_from_slice(&out_len.to_le_bytes());
        for o in &self.outputs {
            b.extend_from_slice(&digest_bytes(&o.cm));
        }
        if self.era != 0 {
            b.extend_from_slice(&self.era.to_le_bytes());
        }
        b
    }

    /// The transaction's identity on the network `chain`: its statement (including the binding).
    /// Deposits sign it.
    pub fn tx_id(&self, chain: &ChainDomain) -> Hash32 {
        let b = self.tx_id_transcript_bytes();
        let binding = self.binding(chain);
        if self.asset_id.0 != NATIVE_ASSET_ID {
            let shard_bytes = self.pool_shard_id.to_le_bytes();
            let suite_byte = [self.proof_suite_id];
            chain_domain_hash(
                "XCR.POOL.TX.ID.V2",
                chain,
                &[
                    &b,
                    &binding,
                    &shard_bytes,
                    &suite_byte,
                    self.asset_id.as_bytes(),
                ],
            )
        } else if self.pool_shard_id != 0 || self.proof_suite_id != PROOF_SUITE_GOLDILOCKS_SHA256_V1
        {
            let shard_bytes = self.pool_shard_id.to_le_bytes();
            let suite_byte = [self.proof_suite_id];
            chain_domain_hash(
                "XCR.POOL.TX.ID.V2",
                chain,
                &[&b, &binding, &shard_bytes, &suite_byte],
            )
        } else {
            chain_domain_hash("XCR.POOL.TX.ID.V2", chain, &[&b, &binding])
        }
    }

    /// Returns the transaction's proof wrapped in a versioned [`ProofEnvelope`] (`P-02`).
    pub fn proof_envelope(&self) -> ProofEnvelope {
        match (self.proof_suite_id, &self.proof_384) {
            (PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, Some(p384)) => {
                ProofEnvelope::from_stark_proof_384(p384)
            }
            _ => ProofEnvelope::new(self.proof_suite_id, self.proof.to_bytes()),
        }
    }

    /// Checks the proof against the statement on the network `chain` (not ledger state: roots,
    /// nullifiers, balances and the deposit signature are the node's job).
    ///
    /// Supports both suite `0x01` ([`PROOF_SUITE_GOLDILOCKS_SHA256_V1`], `StarkParams::DEFAULT`)
    /// and suite `0x02` ([`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`], `StarkParams::PQ_128`, 128-bit
    /// quantum BHT collision resistance). For Mainnet consensus enforcement use
    /// [`Self::verify_proof_for_suite_policy`] with `allow_legacy_suite_v1 = false` (`B-01`).
    pub fn verify_proof(&self, chain: &ChainDomain) -> Result<(), VerifyError> {
        self.verify_proof_for_suite_policy(chain, true)
    }

    /// Suite-pinned verifier requiring PQ-128 suite `0x02` ([`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`])
    /// and rejecting legacy SHA-256 suite `0x01` downgrades (`B-01`).
    pub fn verify_proof_pq128(&self, chain: &ChainDomain) -> Result<(), VerifyError> {
        self.verify_proof_for_suite_policy(chain, false)
    }

    /// Verifies the proof under an explicit suite policy (`allow_legacy_suite_v1 = false` on
    /// Mainnet rejects SHA-256 suite `0x01` and requires PQ-128 suite `0x02`, `B-01`).
    pub fn verify_proof_for_suite_policy(
        &self,
        chain: &ChainDomain,
        allow_legacy_suite_v1: bool,
    ) -> Result<(), VerifyError> {
        match self.proof_suite_id {
            PROOF_SUITE_GOLDILOCKS_SHA256_V1 => {
                if !allow_legacy_suite_v1 || self.proof_384.is_some() {
                    return Err(VerifyError::BadStatement);
                }
                if self.legacy_sweep.is_some() {
                    let st = self
                        .legacy_statement(chain)
                        .ok_or(VerifyError::BadStatement)?;
                    verify_legacy_sweep(&st, &self.proof)
                } else {
                    let st = self.statement(chain).ok_or(VerifyError::BadStatement)?;
                    verify_spend(&st, &self.proof)
                }
            }
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 => {
                let proof = self.proof_384.as_ref().ok_or(VerifyError::BadStatement)?;
                if self.legacy_sweep.is_some() {
                    let st = self
                        .legacy_statement(chain)
                        .ok_or(VerifyError::BadStatement)?;
                    verify_legacy_sweep_pq128(&st, proof)
                } else {
                    let st = self.statement(chain).ok_or(VerifyError::BadStatement)?;
                    verify_spend_pq128(&st, proof)
                }
            }
            _ => Err(VerifyError::BadStatement),
        }
    }

    /// Fallible canonical wire encoder mirroring [`PoolTx::from_bytes`] structural guards:
    /// validates `era <= MAX_NOTE_ERA`, mutual exclusion of `withdrawal` and `legacy_sweep`,
    /// `proof_suite_id` in `{0x01, 0x02}` (with `proof_384.is_some()` for `0x02`),
    /// `nullifiers.len() <= MAX_INPUTS`, `1 <= outputs.len() <= MAX_OUTPUTS`, every output note's
    /// exact field lengths & canonical X25519 key, deposit signature length, `legacy_sweep`
    /// invariants, proof length, and final encoded byte cap (`MAX_POOL_TX_BYTES` for suite `0x01`
    /// / `MAX_POOL_TX_BYTES_PQ128` for suite `0x02`) without silent truncation or panics.
    pub fn try_encode(&self) -> Result<Vec<u8>, PoolTxEncodeError> {
        if self.era > MAX_NOTE_ERA {
            return Err(PoolTxEncodeError::EraOutOfRange);
        }
        if self.withdrawal.is_some() && self.legacy_sweep.is_some() {
            return Err(PoolTxEncodeError::DualWithdrawalAndLegacySweep);
        }
        if self.nullifiers.len() > MAX_INPUTS {
            return Err(PoolTxEncodeError::InvalidInputCount);
        }
        if self.outputs.is_empty() || self.outputs.len() > MAX_OUTPUTS {
            return Err(PoolTxEncodeError::InvalidOutputCount);
        }
        if let Some(ls) = &self.legacy_sweep
            && (ls.amount == 0
                || self.deposit.is_some()
                || self.outputs.len() != 1
                || self.nullifiers.is_empty()
                || self.asset_id.0 != NATIVE_ASSET_ID)
        {
            return Err(PoolTxEncodeError::InvalidLegacySweep);
        }
        let (proof, max_bytes) = match self.proof_suite_id {
            PROOF_SUITE_GOLDILOCKS_SHA256_V1 => (self.proof.to_bytes(), MAX_POOL_TX_BYTES),
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 => {
                let p384 = self
                    .proof_384
                    .as_ref()
                    .ok_or(PoolTxEncodeError::MissingProof384)?;
                (p384.to_bytes(), MAX_POOL_TX_BYTES_PQ128)
            }
            _ => return Err(PoolTxEncodeError::UnsupportedProofSuite),
        };
        let mut out = Vec::new();
        out.extend_from_slice(&digest_bytes(&self.root));
        let nf_len = u8::try_from(self.nullifiers.len())
            .map_err(|_| PoolTxEncodeError::InvalidInputCount)?;
        out.push(nf_len);
        for n in &self.nullifiers {
            out.extend_from_slice(&digest_bytes(n));
        }
        let out_len =
            u8::try_from(self.outputs.len()).map_err(|_| PoolTxEncodeError::InvalidOutputCount)?;
        out.push(out_len);
        for n in &self.outputs {
            try_encode_note(n, &mut out).ok_or(PoolTxEncodeError::MalformedNote)?;
        }
        out.extend_from_slice(&self.fee.to_le_bytes());
        match &self.deposit {
            Some(d) => {
                if d.signature.len() > xcr_crypto::MAX_MULTISIG_SIGNATURE_BYTES {
                    return Err(PoolTxEncodeError::OversizedDepositSignature);
                }
                let sig_len = u32::try_from(d.signature.len())
                    .map_err(|_| PoolTxEncodeError::OversizedDepositSignature)?;
                out.push(1);
                out.extend_from_slice(d.from.as_bytes());
                out.extend_from_slice(&d.amount.to_le_bytes());
                out.push(d.public_key.scheme as u8);
                out.extend_from_slice(d.public_key.merkle_root.as_bytes());
                out.extend_from_slice(&sig_len.to_le_bytes());
                out.extend_from_slice(&d.signature);
            }
            None => out.push(0),
        }
        match (&self.withdrawal, &self.legacy_sweep) {
            (None, None) => out.push(0),
            (Some(w), None) => {
                out.push(1);
                out.extend_from_slice(w.to.as_bytes());
                out.extend_from_slice(&w.amount.to_le_bytes());
            }
            (None, Some(ls)) => {
                out.push(2);
                out.extend_from_slice(ls.account.as_bytes());
                out.extend_from_slice(&digest_bytes(&ls.owner));
                out.extend_from_slice(&digest_bytes(&ls.lk));
                out.extend_from_slice(&ls.amount.to_le_bytes());
            }
            (Some(_), Some(_)) => return Err(PoolTxEncodeError::DualWithdrawalAndLegacySweep),
        }
        let proof_len =
            u32::try_from(proof.len()).map_err(|_| PoolTxEncodeError::OversizedProof)?;
        out.extend_from_slice(&proof_len.to_le_bytes());
        out.extend_from_slice(&proof);
        if self.asset_id.0 != NATIVE_ASSET_ID {
            out.extend_from_slice(&self.era.to_le_bytes());
            out.push(POOL_TX_TRAILER_V4_ASSET);
            out.extend_from_slice(&self.pool_shard_id.to_le_bytes());
            out.push(self.proof_suite_id);
            out.extend_from_slice(self.asset_id.as_bytes());
        } else if self.pool_shard_id != 0 || self.proof_suite_id != PROOF_SUITE_GOLDILOCKS_SHA256_V1
        {
            out.extend_from_slice(&self.era.to_le_bytes());
            out.push(POOL_TX_TRAILER_V3);
            out.extend_from_slice(&self.pool_shard_id.to_le_bytes());
            out.push(self.proof_suite_id);
        } else if self.era != 0 {
            out.extend_from_slice(&self.era.to_le_bytes());
        }
        if out.len() > max_bytes {
            return Err(PoolTxEncodeError::OversizedTransaction);
        }
        Ok(out)
    }

    /// Convenience wrapper over [`PoolTx::try_encode`] returning `Option<Vec<u8>>`.
    pub fn try_to_bytes(&self) -> Option<Vec<u8>> {
        self.try_encode().ok()
    }

    /// Encodes the transaction to wire bytes without panicking.
    ///
    /// Prefer [`PoolTx::try_encode`] / [`PoolTx::try_to_bytes`] on untrusted or unvalidated
    /// instances. If both `withdrawal` and `legacy_sweep` are set, this writes reserved tag
    /// `0xFF`, which [`PoolTx::from_bytes`] unconditionally rejects (never panicking and never
    /// silently dropping `legacy_sweep`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&digest_bytes(&self.root));
        out.push(u8::try_from(self.nullifiers.len()).unwrap_or(u8::MAX));
        self.nullifiers
            .iter()
            .for_each(|n| out.extend_from_slice(&digest_bytes(n)));
        out.push(u8::try_from(self.outputs.len()).unwrap_or(u8::MAX));
        self.outputs.iter().for_each(|n| encode_note(n, &mut out));
        out.extend_from_slice(&self.fee.to_le_bytes());
        match &self.deposit {
            Some(d) => {
                out.push(1);
                out.extend_from_slice(d.from.as_bytes());
                out.extend_from_slice(&d.amount.to_le_bytes());
                out.push(d.public_key.scheme as u8);
                out.extend_from_slice(d.public_key.merkle_root.as_bytes());
                let sig_len = u32::try_from(d.signature.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&sig_len.to_le_bytes());
                out.extend_from_slice(&d.signature);
            }
            None => out.push(0),
        }
        match (&self.withdrawal, &self.legacy_sweep) {
            (None, None) => out.push(0),
            (Some(w), None) => {
                out.push(1);
                out.extend_from_slice(w.to.as_bytes());
                out.extend_from_slice(&w.amount.to_le_bytes());
            }
            (None, Some(ls)) => {
                out.push(2);
                out.extend_from_slice(ls.account.as_bytes());
                out.extend_from_slice(&digest_bytes(&ls.owner));
                out.extend_from_slice(&digest_bytes(&ls.lk));
                out.extend_from_slice(&ls.amount.to_le_bytes());
            }
            (Some(_), Some(_)) => {
                // Reserved invalid discriminant rejected fail-closed by `PoolTx::from_bytes`.
                out.push(0xFF);
            }
        }
        let proof = match (self.proof_suite_id, &self.proof_384) {
            (PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, Some(p384)) => p384.to_bytes(),
            _ => self.proof.to_bytes(),
        };
        let proof_len = u32::try_from(proof.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&proof_len.to_le_bytes());
        out.extend_from_slice(&proof);
        if self.asset_id.0 != NATIVE_ASSET_ID {
            out.extend_from_slice(&self.era.to_le_bytes());
            out.push(POOL_TX_TRAILER_V4_ASSET);
            out.extend_from_slice(&self.pool_shard_id.to_le_bytes());
            out.push(self.proof_suite_id);
            out.extend_from_slice(self.asset_id.as_bytes());
        } else if self.pool_shard_id != 0 || self.proof_suite_id != PROOF_SUITE_GOLDILOCKS_SHA256_V1
        {
            out.extend_from_slice(&self.era.to_le_bytes());
            out.push(POOL_TX_TRAILER_V3);
            out.extend_from_slice(&self.pool_shard_id.to_le_bytes());
            out.push(self.proof_suite_id);
        } else if self.era != 0 {
            out.extend_from_slice(&self.era.to_le_bytes());
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_POOL_TX_BYTES_PQ128 {
            return None;
        }
        let mut r = Reader(bytes, 0);
        let root = r.digest()?;
        let nn = r.u8()?;
        if nn > 2 {
            return None;
        }
        let nullifiers = (0..nn).map(|_| r.digest()).collect::<Option<Vec<_>>>()?;
        let no = r.u8()?;
        if !(1..=2).contains(&no) {
            return None;
        }
        let outputs = (0..no).map(|_| r.note()).collect::<Option<Vec<_>>>()?;
        let fee = r.u64()?;
        let deposit = match r.u8()? {
            0 => None,
            1 => {
                let from = r.address()?;
                let amount = r.u64()?;
                let scheme = SignatureScheme::from_u8(r.u8()?)?;
                let root = Hash32(r.take(32)?.try_into().ok()?);
                let len = r.u32()?;
                if len > xcr_crypto::MAX_MULTISIG_SIGNATURE_BYTES {
                    return None;
                }
                Some(Deposit {
                    from,
                    amount,
                    public_key: PublicKey {
                        scheme,
                        merkle_root: root,
                    },
                    signature: r.take(len)?.to_vec(),
                })
            }
            _ => return None,
        };
        let (withdrawal, legacy_sweep) = match r.u8()? {
            0 => (None, None),
            1 => (
                Some(Withdrawal {
                    to: r.address()?,
                    amount: r.u64()?,
                }),
                None,
            ),
            2 => {
                let account = r.address()?;
                let owner = r.digest()?;
                let lk = r.digest()?;
                let amount = r.u64()?;
                if amount == 0 || deposit.is_some() || no != 1 || nn == 0 {
                    return None;
                }
                (
                    None,
                    Some(LegacyPoolSweep {
                        account,
                        owner,
                        lk,
                        amount,
                    }),
                )
            }
            _ => return None,
        };
        let plen = r.u32()?;
        let proof_slice = r.take(plen)?;
        // Trailer:
        // - 0 bytes: era = 0, shard = 0, suite = PROOF_SUITE_GOLDILOCKS_SHA256_V1, asset_id = ZERO
        // - 4 bytes: era (1..=MAX_NOTE_ERA), shard = 0, suite = 0x01, asset_id = ZERO
        // - 8 bytes: era (0..=MAX_NOTE_ERA) || 0x03 || pool_shard_id (u16 LE) || proof_suite_id (u8), asset_id = ZERO
        // - 40 bytes: era (0..=MAX_NOTE_ERA) || 0x04 || pool_shard_id (u16 LE) || proof_suite_id (u8) || asset_id (32 != ZERO)
        let rem = bytes.len() - r.1;
        let (era, pool_shard_id, proof_suite_id, asset_id) = match rem {
            0 => (0, 0, PROOF_SUITE_GOLDILOCKS_SHA256_V1, Hash32::ZERO),
            4 => {
                let e = u32::try_from(r.u32()?).ok()?;
                if e == 0 || e > MAX_NOTE_ERA {
                    return None;
                }
                (e, 0, PROOF_SUITE_GOLDILOCKS_SHA256_V1, Hash32::ZERO)
            }
            8 => {
                let e = u32::try_from(r.u32()?).ok()?;
                if e > MAX_NOTE_ERA || r.u8()? != POOL_TX_TRAILER_V3 {
                    return None;
                }
                let shard = r.u16_raw()?;
                let suite = r.u8()?;
                if shard == 0 && suite == PROOF_SUITE_GOLDILOCKS_SHA256_V1 {
                    return None;
                }
                (e, shard, suite, Hash32::ZERO)
            }
            40 => {
                let e = u32::try_from(r.u32()?).ok()?;
                if e > MAX_NOTE_ERA || r.u8()? != POOL_TX_TRAILER_V4_ASSET {
                    return None;
                }
                let shard = r.u16_raw()?;
                let suite = r.u8()?;
                let asset = Hash32(r.take(32)?.try_into().ok()?);
                if asset.0 == NATIVE_ASSET_ID {
                    return None;
                }
                (e, shard, suite, asset)
            }
            _ => return None,
        };
        if proof_suite_id != PROOF_SUITE_GOLDILOCKS_SHA256_V1
            && proof_suite_id != PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
        {
            return None;
        }
        if legacy_sweep.is_some() && asset_id.0 != NATIVE_ASSET_ID {
            return None;
        }
        if proof_suite_id != PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 && bytes.len() > MAX_POOL_TX_BYTES {
            return None;
        }
        let (proof, proof_384) = if proof_suite_id == PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 {
            (
                empty_stark_proof(),
                Some(StarkProof384::from_bytes(proof_slice)?),
            )
        } else {
            (StarkProof::from_bytes(proof_slice)?, None)
        };
        (r.1 == bytes.len()).then_some(Self {
            root,
            era,
            pool_shard_id,
            proof_suite_id,
            asset_id,
            nullifiers,
            outputs,
            fee,
            deposit,
            withdrawal,
            legacy_sweep,
            proof,
            proof_384,
        })
    }

    /// The deposit signature, parsed.
    pub fn deposit_signature(&self) -> Option<Signature> {
        Signature::from_bytes(&self.deposit.as_ref()?.signature)
    }
}

#[allow(clippy::too_many_arguments)]
fn binding_of(
    chain: &ChainDomain,
    outputs: &[EncryptedNote],
    fee: u64,
    deposit: Option<&Deposit>,
    withdrawal: Option<&Withdrawal>,
    legacy_sweep: Option<&LegacyPoolSweep>,
    pool_shard_id: ShardId,
    proof_suite_id: u8,
    asset_id: Hash32,
) -> [u8; 32] {
    let mut b = Vec::new();
    let out_len = u32::try_from(outputs.len()).unwrap_or(u32::MAX);
    b.extend_from_slice(&out_len.to_le_bytes());
    outputs.iter().for_each(|n| encode_note(n, &mut b));
    b.extend_from_slice(&fee.to_le_bytes());
    if let Some(d) = deposit {
        b.push(1);
        b.extend_from_slice(d.from.as_bytes());
        b.extend_from_slice(&d.amount.to_le_bytes());
        b.push(d.public_key.scheme as u8);
        b.extend_from_slice(d.public_key.merkle_root.as_bytes());
    } else {
        b.push(0);
    }
    match (withdrawal, legacy_sweep) {
        (None, None) => b.push(0),
        (Some(w), None) => {
            b.push(1);
            b.extend_from_slice(w.to.as_bytes());
            b.extend_from_slice(&w.amount.to_le_bytes());
        }
        (None, Some(ls)) => {
            b.push(2);
            b.extend_from_slice(ls.account.as_bytes());
            b.extend_from_slice(&digest_bytes(&ls.owner));
            b.extend_from_slice(&digest_bytes(&ls.lk));
            b.extend_from_slice(&ls.amount.to_le_bytes());
        }
        (Some(w), Some(ls)) => {
            b.push(3);
            b.extend_from_slice(w.to.as_bytes());
            b.extend_from_slice(&w.amount.to_le_bytes());
            b.extend_from_slice(ls.account.as_bytes());
            b.extend_from_slice(&digest_bytes(&ls.owner));
            b.extend_from_slice(&digest_bytes(&ls.lk));
            b.extend_from_slice(&ls.amount.to_le_bytes());
        }
    }
    if asset_id.0 != NATIVE_ASSET_ID {
        let shard_bytes = pool_shard_id.to_le_bytes();
        let suite_byte = [proof_suite_id];
        chain_domain_hash(
            "XCR.POOL.TX.BINDING.V2",
            chain,
            &[&b, &shard_bytes, &suite_byte, asset_id.as_bytes()],
        )
        .0
    } else if pool_shard_id != 0 || proof_suite_id != PROOF_SUITE_GOLDILOCKS_SHA256_V1 {
        let shard_bytes = pool_shard_id.to_le_bytes();
        let suite_byte = [proof_suite_id];
        chain_domain_hash(
            "XCR.POOL.TX.BINDING.V2",
            chain,
            &[&b, &shard_bytes, &suite_byte],
        )
        .0
    } else {
        chain_domain_hash("XCR.POOL.TX.BINDING.V2", chain, &[&b]).0
    }
}

/// Builds and proves a transaction for the network `chain`. For a deposit, sign
/// [`PoolTx::tx_id`] with the Account key and put the signature in `deposit.signature` afterwards.
#[allow(clippy::too_many_arguments)]
pub fn build_pool_tx(
    chain: &ChainDomain,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[(Note, EncryptedNote)],
    fee: u64,
    deposit: Option<Deposit>,
    withdrawal: Option<Withdrawal>,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    build_pool_tx_in_era(
        chain, 0, root, inputs, outputs, fee, deposit, withdrawal, seed,
    )
}

/// [`build_pool_tx`] spending notes of note-tree era `era` (`root` is a root of that era;
/// each input's `position` is its index within the era). Defaults to PQ-128 suite `0x02`
/// ([`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`], `StarkParams::PQ_128`, `B-01`).
#[allow(clippy::too_many_arguments)]
pub fn build_pool_tx_in_era(
    chain: &ChainDomain,
    era: u32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[(Note, EncryptedNote)],
    fee: u64,
    deposit: Option<Deposit>,
    withdrawal: Option<Withdrawal>,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    build_pool_tx_pq128_in_era(
        chain, era, root, inputs, outputs, fee, deposit, withdrawal, seed,
    )
}

/// Legacy Suite `0x01` (SHA-256, `StarkParams::DEFAULT`) shielded pool transaction builder
/// retained strictly for non-Mainnet / rejection regression tests (`B-01`).
#[cfg(any(test, feature = "release-suite"))]
#[allow(clippy::too_many_arguments)]
pub fn build_pool_tx_suite_v1_in_era_for_test(
    chain: &ChainDomain,
    era: u32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[(Note, EncryptedNote)],
    fee: u64,
    deposit: Option<Deposit>,
    withdrawal: Option<Withdrawal>,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    let enc: Vec<EncryptedNote> = outputs.iter().map(|(_, e)| e.clone()).collect();
    let notes: Vec<Note> = outputs.iter().map(|(n, _)| n.clone()).collect();
    let binding = binding_of(
        chain,
        &enc,
        fee,
        deposit.as_ref(),
        withdrawal.as_ref(),
        None,
        0,
        PROOF_SUITE_GOLDILOCKS_SHA256_V1,
        Hash32(NATIVE_ASSET_ID),
    );
    let (statement, proof) =
        crate::pool_air::prove_spend_in_era(era, root, inputs, &notes, binding, seed)?;
    let tx = PoolTx {
        root,
        era,
        pool_shard_id: 0,
        proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA256_V1,
        asset_id: Hash32(NATIVE_ASSET_ID),
        nullifiers: statement.nullifiers.clone(),
        outputs: enc,
        fee,
        deposit,
        withdrawal,
        legacy_sweep: None,
        proof,
        proof_384: None,
    };
    if tx.value_balance() != Some(statement.value_balance) {
        return Err(StarkError::InvalidTrace(
            "inputs - outputs must equal withdrawal + fee - deposit",
        ));
    }
    Ok(tx)
}

/// Builds and proves a **128-bit PQ-hardened** shielded pool transaction using suite `0x02`
/// ([`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`]) and [`xcr_stark::StarkParams::PQ_128`].
#[allow(clippy::too_many_arguments)]
pub fn build_pool_tx_pq128(
    chain: &ChainDomain,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[(Note, EncryptedNote)],
    fee: u64,
    deposit: Option<Deposit>,
    withdrawal: Option<Withdrawal>,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    build_pool_tx_pq128_in_era(
        chain, 0, root, inputs, outputs, fee, deposit, withdrawal, seed,
    )
}

/// [`build_pool_tx_pq128`] spending native `XCR` notes of note-tree era `era`.
#[allow(clippy::too_many_arguments)]
pub fn build_pool_tx_pq128_in_era(
    chain: &ChainDomain,
    era: u32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[(Note, EncryptedNote)],
    fee: u64,
    deposit: Option<Deposit>,
    withdrawal: Option<Withdrawal>,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    build_pool_tx_pq128_asset_in_era(
        chain,
        era,
        Hash32(NATIVE_ASSET_ID),
        root,
        inputs,
        outputs,
        fee,
        deposit,
        withdrawal,
        seed,
    )
}

/// Builds and proves a **128-bit PQ-hardened multi-asset (PQ-MASP)** shielded pool transaction
/// for `asset_id` (`Hash32::ZERO` = native `XCR`) using suite `0x02`
/// ([`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`]) and [`xcr_stark::StarkParams::PQ_128`].
#[allow(clippy::too_many_arguments)]
pub fn build_pool_tx_pq128_asset(
    chain: &ChainDomain,
    asset_id: Hash32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[(Note, EncryptedNote)],
    fee: u64,
    deposit: Option<Deposit>,
    withdrawal: Option<Withdrawal>,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    build_pool_tx_pq128_asset_in_era(
        chain, 0, asset_id, root, inputs, outputs, fee, deposit, withdrawal, seed,
    )
}

/// [`build_pool_tx_pq128_asset`] spending notes of note-tree era `era`.
#[allow(clippy::too_many_arguments)]
pub fn build_pool_tx_pq128_asset_in_era(
    chain: &ChainDomain,
    era: u32,
    asset_id: Hash32,
    root: Digest,
    inputs: &[SpendInput],
    outputs: &[(Note, EncryptedNote)],
    fee: u64,
    deposit: Option<Deposit>,
    withdrawal: Option<Withdrawal>,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    let enc: Vec<EncryptedNote> = outputs.iter().map(|(_, e)| e.clone()).collect();
    let notes: Vec<Note> = outputs.iter().map(|(n, _)| n.clone()).collect();
    let binding = binding_of(
        chain,
        &enc,
        fee,
        deposit.as_ref(),
        withdrawal.as_ref(),
        None,
        0,
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        asset_id,
    );
    let (statement, proof384) =
        prove_spend_pq128_asset_in_era(era, asset_id, root, inputs, &notes, binding, seed)?;
    let tx = PoolTx {
        root,
        era,
        pool_shard_id: 0,
        proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        asset_id,
        nullifiers: statement.nullifiers.clone(),
        outputs: enc,
        fee,
        deposit,
        withdrawal,
        legacy_sweep: None,
        proof: empty_stark_proof(),
        proof_384: Some(proof384),
    };
    if tx.value_balance() != Some(statement.value_balance) {
        return Err(StarkError::InvalidTrace(
            "inputs - outputs must equal withdrawal + fee - deposit",
        ));
    }
    Ok(tx)
}

/// Builds and proves a shielded pool transaction from inputs addressed by 64-bit
/// `global_position` (`u64`, supports Era 1+ note positions `> u32::MAX` with zero `u32` cap).
#[allow(clippy::too_many_arguments)]
pub fn build_pool_tx_global(
    chain: &ChainDomain,
    root: Digest,
    inputs: &[GlobalSpendInput],
    outputs: &[(Note, EncryptedNote)],
    fee: u64,
    deposit: Option<Deposit>,
    withdrawal: Option<Withdrawal>,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    let mut era: Option<u32> = None;
    let mut local_inputs = Vec::with_capacity(inputs.len());
    for inp in inputs {
        let (e, si) = inp.to_era_input().ok_or(StarkError::InvalidTrace(
            "global_position exceeds MAX_NOTE_ERA",
        ))?;
        if let Some(prev) = era {
            if prev != e {
                return Err(StarkError::InvalidTrace(
                    "all inputs in a single pool tx must belong to the same era",
                ));
            }
        } else {
            era = Some(e);
        }
        local_inputs.push(si);
    }
    build_pool_tx_in_era(
        chain,
        era.unwrap_or(0),
        root,
        &local_inputs,
        outputs,
        fee,
        deposit,
        withdrawal,
        seed,
    )
}

/// Builds and proves a 128-bit PQ-hardened (`0x02`) multi-asset pool transaction from inputs
/// addressed by 64-bit `global_position` (`u64`, supports Era 1+ positions `> u32::MAX`).
#[allow(clippy::too_many_arguments)]
pub fn build_pool_tx_pq128_global(
    chain: &ChainDomain,
    asset_id: Hash32,
    root: Digest,
    inputs: &[GlobalSpendInput],
    outputs: &[(Note, EncryptedNote)],
    fee: u64,
    deposit: Option<Deposit>,
    withdrawal: Option<Withdrawal>,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    let mut era: Option<u32> = None;
    let mut local_inputs = Vec::with_capacity(inputs.len());
    for inp in inputs {
        let (e, si) = inp.to_era_input().ok_or(StarkError::InvalidTrace(
            "global_position exceeds MAX_NOTE_ERA",
        ))?;
        if let Some(prev) = era {
            if prev != e {
                return Err(StarkError::InvalidTrace(
                    "all inputs in a single pool tx must belong to the same era",
                ));
            }
        } else {
            era = Some(e);
        }
        local_inputs.push(si);
    }
    build_pool_tx_pq128_asset_in_era(
        chain,
        era.unwrap_or(0),
        asset_id,
        root,
        &local_inputs,
        outputs,
        fee,
        deposit,
        withdrawal,
        seed,
    )
}

/// Builds and proves a **Branch-B Estate / Legacy Sweep** transaction (`legacy_sweep: Some(...)`)
/// using only a [`crate::pool::LegacySweepKey`] (without `ask`). `100%` of `sum(inputs) - fee` is
/// forced into `LegacyPoolSweep.amount`, with a zero-value dummy note to satisfy circuit arity.
pub fn build_legacy_sweep_pool_tx(
    chain: &ChainDomain,
    root: Digest,
    account: Address,
    inputs: &[LegacySweepInput],
    dummy_output: (Note, EncryptedNote),
    fee: u64,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    build_legacy_sweep_pool_tx_in_era(chain, 0, root, account, inputs, dummy_output, fee, seed)
}

/// [`build_legacy_sweep_pool_tx`] sweeping notes of note-tree era `era`.
#[allow(clippy::too_many_arguments)]
pub fn build_legacy_sweep_pool_tx_in_era(
    chain: &ChainDomain,
    era: u32,
    root: Digest,
    account: Address,
    inputs: &[LegacySweepInput],
    dummy_output: (Note, EncryptedNote),
    fee: u64,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    if inputs.is_empty() || dummy_output.0.value != 0 {
        return Err(StarkError::InvalidTrace(
            "legacy sweep requires 1-2 inputs and a 0-value dummy output",
        ));
    }
    let total_in: u64 = inputs
        .iter()
        .try_fold(0u64, |s, i| s.checked_add(i.note.value))
        .ok_or(StarkError::InvalidTrace("legacy sweep input sum overflow"))?;
    let amount = total_in
        .checked_sub(fee)
        .filter(|&a| a > 0)
        .ok_or(StarkError::InvalidTrace(
            "legacy sweep input total must exceed fee",
        ))?;
    let owner = crate::pool::owner_of(
        &inputs[0].ak,
        &crate::pool::nullifier_key_commitment(&inputs[0].nk),
    );
    let lk = crate::pool::legacy_auth_key(&inputs[0].lsk);
    let ls = LegacyPoolSweep {
        account,
        owner,
        lk,
        amount,
    };
    let enc = vec![dummy_output.1];
    let binding = binding_of(
        chain,
        &enc,
        fee,
        None,
        None,
        Some(&ls),
        0,
        PROOF_SUITE_GOLDILOCKS_SHA256_V1,
        Hash32(NATIVE_ASSET_ID),
    );
    let (statement, proof) =
        prove_legacy_sweep_in_era(era, root, inputs, &dummy_output.0, binding, seed)?;
    let tx = PoolTx {
        root,
        era,
        pool_shard_id: 0,
        proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA256_V1,
        asset_id: Hash32(NATIVE_ASSET_ID),
        nullifiers: statement.nullifiers.clone(),
        outputs: enc,
        fee,
        deposit: None,
        withdrawal: None,
        legacy_sweep: Some(ls),
        proof,
        proof_384: None,
    };
    if tx.value_balance() != Some(statement.value_balance) {
        return Err(StarkError::InvalidTrace("legacy sweep balance mismatch"));
    }
    Ok(tx)
}

/// Builds and proves a **128-bit PQ-hardened** Branch-B Estate / Legacy Sweep transaction using
/// suite `0x02` ([`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`]) and [`xcr_stark::StarkParams::PQ_128`].
pub fn build_legacy_sweep_pool_tx_pq128(
    chain: &ChainDomain,
    root: Digest,
    account: Address,
    inputs: &[LegacySweepInput],
    dummy_output: (Note, EncryptedNote),
    fee: u64,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    build_legacy_sweep_pool_tx_pq128_in_era(
        chain,
        0,
        root,
        account,
        inputs,
        dummy_output,
        fee,
        seed,
    )
}

/// [`build_legacy_sweep_pool_tx_pq128`] sweeping notes of note-tree era `era`.
#[allow(clippy::too_many_arguments)]
pub fn build_legacy_sweep_pool_tx_pq128_in_era(
    chain: &ChainDomain,
    era: u32,
    root: Digest,
    account: Address,
    inputs: &[LegacySweepInput],
    dummy_output: (Note, EncryptedNote),
    fee: u64,
    seed: [u8; 32],
) -> Result<PoolTx, StarkError> {
    if inputs.is_empty() || dummy_output.0.value != 0 {
        return Err(StarkError::InvalidTrace(
            "legacy sweep requires 1-2 inputs and a 0-value dummy output",
        ));
    }
    let total_in: u64 = inputs
        .iter()
        .try_fold(0u64, |s, i| s.checked_add(i.note.value))
        .ok_or(StarkError::InvalidTrace("legacy sweep input sum overflow"))?;
    let amount = total_in
        .checked_sub(fee)
        .filter(|&a| a > 0)
        .ok_or(StarkError::InvalidTrace(
            "legacy sweep input total must exceed fee",
        ))?;
    let owner = crate::pool::owner_of(
        &inputs[0].ak,
        &crate::pool::nullifier_key_commitment(&inputs[0].nk),
    );
    let lk = crate::pool::legacy_auth_key(&inputs[0].lsk);
    let ls = LegacyPoolSweep {
        account,
        owner,
        lk,
        amount,
    };
    let enc = vec![dummy_output.1];
    let binding = binding_of(
        chain,
        &enc,
        fee,
        None,
        None,
        Some(&ls),
        0,
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        Hash32(NATIVE_ASSET_ID),
    );
    let (statement, proof384) =
        prove_legacy_sweep_pq128_in_era(era, root, inputs, &dummy_output.0, binding, seed)?;
    let tx = PoolTx {
        root,
        era,
        pool_shard_id: 0,
        proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        asset_id: Hash32(NATIVE_ASSET_ID),
        nullifiers: statement.nullifiers.clone(),
        outputs: enc,
        fee,
        deposit: None,
        withdrawal: None,
        legacy_sweep: Some(ls),
        proof: empty_stark_proof(),
        proof_384: Some(proof384),
    };
    if tx.value_balance() != Some(statement.value_balance) {
        return Err(StarkError::InvalidTrace("legacy sweep balance mismatch"));
    }
    Ok(tx)
}

/// Printed prefix for a shielded receiving address (`address/shielded:`).
pub const SHIELDED_ADDRESS_PREFIX: &str = "address/shielded:";

/// Encodes a [`crate::pool::ShieldedAddress`] into its canonical `address/shielded:` URI.
///
/// # Examples
///
/// ```
/// use xcr_stark_circuits::pool::SpendingKey;
/// use xcr_stark_circuits::pool_tx::{address_from_uri, address_to_uri};
///
/// let sk = SpendingKey::from_seed(&[0x11; 32]);
/// let addr = sk.tagged_address();
/// let uri = address_to_uri(&addr);
/// assert_eq!(address_from_uri(&uri), Some(addr));
/// ```
pub fn address_to_uri(a: &crate::pool::ShieldedAddress) -> String {
    let owner_bytes = digest_bytes(&a.owner);
    let scan_len = if a.scan_pub.is_some() { 32 } else { 0 };
    let has_div = a.diversifier != [0u8; DIVERSIFIER_BYTES];
    let div_len = if has_div { DIVERSIFIER_BYTES } else { 0 };
    let mut raw = Vec::with_capacity(owner_bytes.len() + a.kem_ek.len() + scan_len + div_len);
    raw.extend_from_slice(&owner_bytes);
    raw.extend_from_slice(&a.kem_ek);
    if let Some(scan_pub) = &a.scan_pub {
        raw.extend_from_slice(scan_pub);
    }
    if has_div {
        raw.extend_from_slice(&a.diversifier);
    }
    xcr_crypto::format_shielded_address(&raw)
}

pub fn address_from_uri(uri: &str) -> Option<crate::pool::ShieldedAddress> {
    let raw = xcr_crypto::parse_address_text(xcr_crypto::WORD_SHIELDED, uri)?;
    let v1_len = 32 + xcr_crypto::ML_KEM_768.encapsulation_key_bytes;
    let v1_div_len = v1_len + DIVERSIFIER_BYTES;
    let v2_len = v1_len + 32;
    let v3_len = v2_len + DIVERSIFIER_BYTES;
    if ![v1_len, v1_div_len, v2_len, v3_len].contains(&raw.len()) {
        return None;
    }
    let owner = digest_from_bytes(&raw[..32])?;
    let kem_ek = raw[32..v1_len].to_vec();
    if !xcr_crypto::ML_KEM_768.check_encapsulation_key(&kem_ek) {
        return None;
    }
    let (scan_pub, diversifier) = match raw.len() {
        l if l == v1_len => (None, [0u8; DIVERSIFIER_BYTES]),
        l if l == v1_div_len => {
            let div: [u8; DIVERSIFIER_BYTES] = raw[v1_len..].try_into().ok()?;
            if div == [0u8; DIVERSIFIER_BYTES] {
                return None;
            }
            (None, div)
        }
        l if l == v2_len => {
            let pk: [u8; 32] = raw[v1_len..].try_into().ok()?;
            if !xcr_crypto::is_canonical_high_order_x25519_point(&pk) {
                return None;
            }
            (Some(pk), [0u8; DIVERSIFIER_BYTES])
        }
        _ => {
            let pk: [u8; 32] = raw[v1_len..v2_len].try_into().ok()?;
            let div: [u8; DIVERSIFIER_BYTES] = raw[v2_len..].try_into().ok()?;
            if !xcr_crypto::is_canonical_high_order_x25519_point(&pk)
                || div == [0u8; DIVERSIFIER_BYTES]
            {
                return None;
            }
            (Some(pk), div)
        }
    };
    Some(crate::pool::ShieldedAddress {
        owner,
        kem_ek,
        scan_pub,
        diversifier,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::{SpendingKey, create_note};
    use xcr_stark::field::Fp;

    fn sample_tx() -> PoolTx {
        let bob = SpendingKey::from_seed(&[0x21; 32]);
        let (_, enc) = create_note(&bob.address(), 10, b"", &[0x22; 32]).unwrap();
        PoolTx {
            root: [Fp::ZERO; 4],
            era: 0,
            pool_shard_id: 0,
            proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA256_V1,
            asset_id: Hash32::ZERO,
            nullifiers: Vec::new(),
            outputs: vec![enc],
            fee: 1,
            deposit: None,
            withdrawal: None,
            legacy_sweep: None,
            proof: empty_stark_proof(),
            proof_384: None,
        }
    }

    #[test]
    fn from_bytes_rejects_era_above_max_note_era() {
        let mut tx = sample_tx();
        tx.era = MAX_NOTE_ERA;
        let ok_bytes = tx.to_bytes();
        assert_eq!(PoolTx::from_bytes(&ok_bytes).unwrap().era, MAX_NOTE_ERA);

        tx.era = MAX_NOTE_ERA + 1;
        let bad_bytes = tx.to_bytes();
        assert!(PoolTx::from_bytes(&bad_bytes).is_none());
    }

    #[test]
    fn try_to_bytes_rejects_dual_withdrawal_and_legacy_sweep() {
        let mut tx = sample_tx();
        tx.withdrawal = Some(Withdrawal {
            to: Address::from_bytes([1; 32]),
            amount: 5,
        });
        tx.legacy_sweep = Some(LegacyPoolSweep {
            account: Address::from_bytes([2; 32]),
            owner: [Fp::ONE; 4],
            lk: [Fp::ONE; 4],
            amount: 5,
        });
        assert!(tx.try_to_bytes().is_none());
    }

    #[test]
    fn try_encode_and_to_bytes_reject_dual_withdrawal_and_legacy_sweep_without_panicking() {
        let mut tx = sample_tx();
        tx.withdrawal = Some(Withdrawal {
            to: Address::from_bytes([1; 32]),
            amount: 5,
        });
        tx.legacy_sweep = Some(LegacyPoolSweep {
            account: Address::from_bytes([2; 32]),
            owner: [Fp::ONE; 4],
            lk: [Fp::ONE; 4],
            amount: 5,
        });
        assert_eq!(
            tx.try_encode(),
            Err(PoolTxEncodeError::DualWithdrawalAndLegacySweep)
        );
        assert!(tx.try_to_bytes().is_none());
        // `to_bytes` must NOT panic and must fail closed on `from_bytes` (tag 0xFF rejected).
        let wire = tx.to_bytes();
        assert!(PoolTx::from_bytes(&wire).is_none());
    }

    #[test]
    fn tx_id_and_binding_transcript_framing_separates_1nf_2out_from_2nf_1out() {
        let chain = ChainDomain::new("xcr-pool-framing-test", Hash32([0x9a; 32]));
        let bob = SpendingKey::from_seed(&[0x23; 32]);
        let (_, mut o1) = create_note(&bob.address(), 10, b"a", &[0x24; 32]).unwrap();
        let (_, mut o2) = create_note(&bob.address(), 20, b"b", &[0x25; 32]).unwrap();

        let d0 = [Fp::new(101), Fp::new(102), Fp::new(103), Fp::new(104)];
        let d1 = [Fp::new(201), Fp::new(202), Fp::new(203), Fp::new(204)];
        let d2 = [Fp::new(301), Fp::new(302), Fp::new(303), Fp::new(304)];
        o1.cm = d1;
        o2.cm = d2;

        // Transaction A: 1 nullifier [d0], 2 outputs with commitments [d1, d2].
        let mut tx_1_2 = sample_tx();
        tx_1_2.nullifiers = vec![d0];
        tx_1_2.outputs = vec![o1.clone(), o2.clone()];

        // Transaction B: 2 nullifiers [d0, d1], 1 output with commitment [d2].
        // Concatenated digest list `[d0, d1, d2]` is IDENTICAL without length framing!
        let mut tx_2_1 = sample_tx();
        tx_2_1.nullifiers = vec![d0, d1];
        tx_2_1.outputs = vec![o2.clone()];

        let tr_a = tx_1_2.tx_id_transcript_bytes();
        let tr_b = tx_2_1.tx_id_transcript_bytes();
        assert_ne!(tr_a, tr_b);
        // Verify explicit u32 LE length prefixes immediately after the 32-byte root:
        assert_eq!(&tr_a[32..36], &1u32.to_le_bytes());
        assert_eq!(&tr_a[68..72], &2u32.to_le_bytes());
        assert_eq!(&tr_b[32..36], &2u32.to_le_bytes());
        assert_eq!(&tr_b[100..104], &1u32.to_le_bytes());

        assert_ne!(tx_1_2.tx_id(&chain), tx_2_1.tx_id(&chain));
        assert_ne!(tx_1_2.binding(&chain), tx_2_1.binding(&chain));

        // Even with identical output commitment lists, distinct `outputs.len()` in `binding_of`
        // produces distinct bindings.
        assert_ne!(
            binding_of(
                &chain,
                core::slice::from_ref(&o2),
                1,
                None,
                None,
                None,
                0,
                PROOF_SUITE_GOLDILOCKS_SHA256_V1,
                Hash32::ZERO,
            ),
            binding_of(
                &chain,
                &[o2.clone(), o2],
                1,
                None,
                None,
                None,
                0,
                PROOF_SUITE_GOLDILOCKS_SHA256_V1,
                Hash32::ZERO,
            ),
        );
    }

    #[test]
    fn v3_trailer_shard_and_suite_mutation_invalidates_tx_id_and_verify_proof() {
        let chain = ChainDomain::new("xcr-pool-tx-test", Hash32([0x44; 32]));
        let alice = SpendingKey::from_seed(&[0x31; 32]);
        let (note, enc) = create_note(&alice.address(), 100, b"", &[0x32; 32]).unwrap();
        let dep = Deposit {
            from: Address::from_bytes([0x55; 32]),
            amount: 101,
            public_key: PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32([0x66; 32]),
            },
            signature: Vec::new(),
        };
        let tx = build_pool_tx_suite_v1_in_era_for_test(
            &chain,
            0,
            crate::pool::NoteTree::new().root(),
            &[],
            &[(note, enc)],
            1,
            Some(dep),
            None,
            [0x77; 32],
        )
        .unwrap();
        assert_eq!(tx.verify_proof(&chain), Ok(()));
        let orig_id = tx.tx_id(&chain);
        let orig_binding = tx.binding(&chain);

        // Append a forged V3 trailer changing `pool_shard_id` from 0 to 7:
        let mut forged_bytes = tx.to_bytes();
        forged_bytes.extend_from_slice(&0u32.to_le_bytes()); // era
        forged_bytes.push(POOL_TX_TRAILER_V3);
        forged_bytes.extend_from_slice(&7u16.to_le_bytes()); // mutated shard
        forged_bytes.push(PROOF_SUITE_GOLDILOCKS_SHA256_V1);

        let mutated = PoolTx::from_bytes(&forged_bytes).expect("valid V3 framing");
        assert_eq!(mutated.pool_shard_id, 7);
        assert_ne!(mutated.binding(&chain), orig_binding);
        assert_ne!(mutated.tx_id(&chain), orig_id);
        assert!(mutated.verify_proof(&chain).is_err());

        // Mutating `proof_suite_id` to 0x02 on a 0x01 proof fails decoding (proof payload is
        // 32-byte SHA-256, not 48-byte SHA3-384), and an unknown suite (0x03) changes `tx_id`
        // and fails `verify_proof`:
        let mut cross_suite_bytes = tx.to_bytes();
        cross_suite_bytes.extend_from_slice(&0u32.to_le_bytes());
        cross_suite_bytes.push(POOL_TX_TRAILER_V3);
        cross_suite_bytes.extend_from_slice(&0u16.to_le_bytes());
        cross_suite_bytes.push(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1);
        assert!(PoolTx::from_bytes(&cross_suite_bytes).is_none());

        let mut bad_suite_bytes = tx.to_bytes();
        bad_suite_bytes.extend_from_slice(&0u32.to_le_bytes());
        bad_suite_bytes.push(POOL_TX_TRAILER_V3);
        bad_suite_bytes.extend_from_slice(&0u16.to_le_bytes());
        bad_suite_bytes.push(0x03);
        // STARK-L03: unknown proof suites are rejected immediately at wire decode time.
        assert!(PoolTx::from_bytes(&bad_suite_bytes).is_none());

        // Even for an in-memory mutated struct, unknown suite changes `tx_id` and fails `verify_proof`.
        let mut bad_suite = tx.clone();
        bad_suite.proof_suite_id = 0x03;
        assert_ne!(bad_suite.tx_id(&chain), orig_id);
        assert_eq!(
            bad_suite.verify_proof(&chain),
            Err(VerifyError::BadStatement)
        );
    }

    #[test]
    fn pq128_suite_0x02_pool_tx_and_envelope_verify_roundtrip_and_reject_tampering() {
        let chain = ChainDomain::new("xcr-pool-tx-pq128-test", Hash32([0x88; 32]));
        let alice = SpendingKey::from_seed(&[0x41; 32]);
        let (note, enc) = crate::pool::create_note_v3(
            &alice.tagged_address(),
            500,
            b"pq128-shielded",
            &[0x42; 32],
            [0x11, 0x22, 0x33, 0x44],
            vec![0xAA],
        )
        .unwrap();
        let dep = Deposit {
            from: Address::from_bytes([0x55; 32]),
            amount: 510,
            public_key: PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32([0x66; 32]),
            },
            signature: Vec::new(),
        };
        let tx = build_pool_tx_pq128(
            &chain,
            crate::pool::NoteTree::new().root(),
            &[],
            &[(note.clone(), enc)],
            10,
            Some(dep),
            None,
            [0x99; 32],
        )
        .unwrap();
        assert_eq!(tx.proof_suite_id, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1);
        assert!(tx.proof_384.is_some());
        assert_eq!(tx.verify_proof(&chain), Ok(()));

        // Wire round-trip via V3 trailer with suite 0x02:
        let wire = tx.to_bytes();
        let decoded = PoolTx::from_bytes(&wire).expect("suite 0x02 PoolTx decodes");
        assert_eq!(decoded, tx);
        assert_eq!(decoded.verify_proof(&chain), Ok(()));

        // ProofEnvelope + PoolTxEnvelope dispatch for suite 0x02:
        let env = decoded.proof_envelope();
        assert_eq!(env.suite_id, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1);
        let stmt = decoded.statement(&chain).unwrap();
        assert_eq!(verify_spend_envelope(&stmt, &env), Ok(()));

        let tx_env = PoolTxEnvelope {
            version: 2,
            pool_shard_id: 0,
            anchor: decoded.root,
            era: decoded.era,
            actions: vec![
                PoolAction {
                    nullifier: [Fp::ZERO; 4],
                    commitment: decoded.outputs[0].cm,
                    encrypted_note: decoded.outputs[0].clone(),
                    asset_id: crate::pool::NATIVE_ASSET_ID,
                    script_root: crate::pool::DEFAULT_SCRIPT_ROOT,
                },
                PoolAction {
                    nullifier: [Fp::ONE; 4],
                    commitment: decoded.outputs[0].cm,
                    encrypted_note: decoded.outputs[0].clone(),
                    asset_id: crate::pool::NATIVE_ASSET_ID,
                    script_root: crate::pool::DEFAULT_SCRIPT_ROOT,
                },
            ],
            value_balance: i128::from(decoded.value_balance().unwrap()),
            fee: decoded.fee,
            proof: env.clone(),
        };
        assert!(tx_env.validate_shape());
        assert_eq!(tx_env.verify_spend_proof(&stmt), Ok(()));

        // Tampering with fee, suite tag, or proof root fails verification:
        let mut tampered_fee = decoded.clone();
        tampered_fee.fee += 1;
        assert!(tampered_fee.verify_proof(&chain).is_err());

        let mut tampered_root = decoded.clone();
        tampered_root.proof_384.as_mut().unwrap().trace_root[47] ^= 1;
        assert!(tampered_root.verify_proof(&chain).is_err());

        let mut downgrade_suite = decoded;
        downgrade_suite.proof_suite_id = PROOF_SUITE_GOLDILOCKS_SHA256_V1;
        assert_eq!(
            downgrade_suite.verify_proof(&chain),
            Err(VerifyError::BadStatement)
        );
    }

    #[test]
    fn hi01_rejects_rfc7748_low_order_and_non_canonical_x25519_across_shielded_pool() {
        use crate::pool::{CompactNoteHeader, create_note_v3};

        let bob = SpendingKey::from_seed(&[0x51; 32]);
        let bob_addr = bob.tagged_address();
        let bob_ivk = bob.incoming_viewing_key();
        let (_, valid_v2) = create_note(&bob_addr, 42, b"v2", &[0x52; 32]).unwrap();
        let (_, valid_v3) =
            create_note_v3(&bob_addr, 42, b"v3", &[0x53; 32], [1, 2, 3, 4], Vec::new()).unwrap();
        assert!(valid_v2.ephemeral_x25519.is_some());
        assert!(valid_v3.ephemeral_x25519.is_some());

        // Collect all RFC 7748 low-order points (0, 1, order-8, p-1, etc.) + non-canonical
        // high-bit (`pk[31] |= 0x80`) + `>= 2^255 - 19` encodings.
        let mut bad_points: Vec<[u8; 32]> = xcr_crypto::X25519_LOW_ORDER_POINTS.to_vec();
        let mut one = [0u8; 32];
        one[0] = 1;
        bad_points.push(one);
        let mut p_minus_1 = [0xffu8; 32];
        p_minus_1[0] = 0xec;
        p_minus_1[31] = 0x7f;
        bad_points.push(p_minus_1);
        let mut p_exact = [0xffu8; 32];
        p_exact[0] = 0xed;
        p_exact[31] = 0x7f;
        bad_points.push(p_exact);
        let mut high_bit_set = valid_v2.ephemeral_x25519.unwrap();
        high_bit_set[31] |= 0x80;
        bad_points.push(high_bit_set);
        let mut over_p = [0xffu8; 32];
        over_p[31] = 0x7f;
        bad_points.push(over_p);

        for bad_pk in &bad_points {
            assert!(
                !xcr_crypto::is_canonical_high_order_x25519_point(bad_pk),
                "test point must be rejected by canonical check"
            );

            // 1. `PoolTx::from_bytes` & `note_from_bytes` reject low-order / non-canonical eph_pk.
            let mut bad_note = valid_v2.clone();
            bad_note.ephemeral_x25519 = Some(*bad_pk);
            let bad_note_wire = note_bytes(&bad_note);
            assert!(note_from_bytes(&bad_note_wire).is_none());

            let mut bad_tx = sample_tx();
            bad_tx.outputs = vec![bad_note.clone()];
            let bad_tx_wire = bad_tx.to_bytes();
            assert!(PoolTx::from_bytes(&bad_tx_wire).is_none());

            // 2. `CompactNoteHeader::from_bytes` & `EncryptedNote::compact_header` reject bad_pk.
            let hdr_wire = CompactNoteHeader {
                view_tag: bad_note.view_tag,
                eph_pk: *bad_pk,
                shard_hint: 7,
            }
            .to_bytes();
            assert!(CompactNoteHeader::from_bytes(&hdr_wire).is_none());
            assert!(bad_note.compact_header(7).is_none());

            // 3. `address_from_uri` rejects bad `scan_pub` in BOTH V2 and V3 diversified URIs.
            let mut bad_v2_addr = bob_addr.clone();
            bad_v2_addr.scan_pub = Some(*bad_pk);
            bad_v2_addr.diversifier = [0u8; DIVERSIFIER_BYTES];
            assert!(address_from_uri(&address_to_uri(&bad_v2_addr)).is_none());

            let mut bad_v3_addr = bad_v2_addr.clone();
            bad_v3_addr.diversifier = [0x99; DIVERSIFIER_BYTES];
            assert!(address_from_uri(&address_to_uri(&bad_v3_addr)).is_none());

            // 4. `create_note` / `create_note_v3` (`derive_x25519_ephemeral`) reject bad `scan_pub`.
            assert!(create_note(&bad_v2_addr, 10, b"hi", &[0x54; 32]).is_none());
            assert!(
                create_note_v3(&bad_v2_addr, 10, b"hi", &[0x55; 32], [0; 4], Vec::new()).is_none()
            );

            // 5. Viewing-key `matches_compact_header` & `decrypt_with_stats` (V2 + V3) reject bad_pk.
            let bad_hdr = CompactNoteHeader {
                view_tag: 0,
                eph_pk: *bad_pk,
                shard_hint: 0,
            };
            assert!(!bob_ivk.matches_compact_header(&bad_hdr));
            assert_eq!(bob_ivk.decrypt_with_stats(&bad_note), (None, false));

            let mut bad_v3_note = valid_v3.clone();
            bad_v3_note.ephemeral_x25519 = Some(*bad_pk);
            assert!(bob_ivk.decrypt_with_stats(&bad_v3_note).0.is_none());
        }
    }

    #[test]
    fn lo01_try_to_bytes_and_try_encode_note_validate_all_bounds_without_panicking() {
        let valid_tx = sample_tx();
        let bytes = valid_tx.try_to_bytes().expect("valid tx encodes");
        assert_eq!(bytes, valid_tx.to_bytes());
        assert_eq!(
            try_note_bytes(&valid_tx.outputs[0]).unwrap(),
            note_bytes(&valid_tx.outputs[0])
        );

        // 1. Wrong note payload length (too short or too long, including >= 0x4000 flag overlap).
        let mut short_payload = valid_tx.clone();
        short_payload.outputs[0].payload.pop();
        assert!(try_note_bytes(&short_payload.outputs[0]).is_none());
        assert!(short_payload.try_to_bytes().is_none());

        let mut huge_payload = valid_tx.clone();
        huge_payload.outputs[0].payload = vec![0u8; 0x4000 + 10];
        assert!(try_note_bytes(&huge_payload.outputs[0]).is_none());
        assert!(huge_payload.try_to_bytes().is_none());

        // 2. Oversized `out_ciphertext` (> MAX_OUT_CIPHERTEXT_BYTES).
        let mut huge_out_ct = valid_tx.clone();
        huge_out_ct.outputs[0].out_ciphertext = vec![0xaa; MAX_OUT_CIPHERTEXT_BYTES + 1];
        assert!(try_note_bytes(&huge_out_ct.outputs[0]).is_none());
        assert!(huge_out_ct.try_to_bytes().is_none());

        // 3. Invalid `kem_ciphertext` length.
        let mut bad_kem = valid_tx.clone();
        bad_kem.outputs[0].kem_ciphertext.pop();
        assert!(try_note_bytes(&bad_kem.outputs[0]).is_none());
        assert!(bad_kem.try_to_bytes().is_none());

        // 4. `nullifiers.len() > MAX_INPUTS` rejected without silent u8 truncation.
        let mut too_many_inputs = valid_tx.clone();
        too_many_inputs.nullifiers = vec![[Fp::ONE; 4]; MAX_INPUTS + 1];
        assert!(too_many_inputs.try_to_bytes().is_none());

        // 5. `outputs.is_empty()` or `outputs.len() > MAX_OUTPUTS` rejected cleanly.
        let mut zero_outputs = valid_tx.clone();
        zero_outputs.outputs.clear();
        assert!(zero_outputs.try_to_bytes().is_none());

        let mut too_many_outputs = valid_tx.clone();
        let n0 = valid_tx.outputs[0].clone();
        too_many_outputs.outputs = vec![n0.clone(), n0.clone(), n0];
        assert!(too_many_outputs.try_to_bytes().is_none());
    }

    #[test]
    fn ra1_l2_try_to_bytes_and_try_encode_note_mirror_from_bytes_guards() {
        let valid_tx = sample_tx();
        assert!(valid_tx.try_to_bytes().is_some());

        // 1. Low-order / non-canonical ephemeral_x25519 rejected by try_encode_note & try_to_bytes.
        let mut low_order_note = valid_tx.outputs[0].clone();
        low_order_note.ephemeral_x25519 = Some([0u8; 32]);
        assert!(try_note_bytes(&low_order_note).is_none());
        let mut bad_eph_tx = valid_tx.clone();
        bad_eph_tx.outputs[0] = low_order_note;
        assert!(bad_eph_tx.try_to_bytes().is_none());

        // 2. Era > MAX_NOTE_ERA rejected.
        let mut bad_era = valid_tx.clone();
        bad_era.era = MAX_NOTE_ERA + 1;
        assert!(bad_era.try_to_bytes().is_none());

        // 3. Unknown proof_suite_id rejected, and suite 0x02 without proof_384 rejected.
        let mut bad_suite = valid_tx.clone();
        bad_suite.proof_suite_id = 0x03;
        assert!(bad_suite.try_to_bytes().is_none());

        let mut missing_p384 = valid_tx.clone();
        missing_p384.proof_suite_id = PROOF_SUITE_GOLDILOCKS_SHA3_384_V1;
        missing_p384.proof_384 = None;
        assert!(missing_p384.try_to_bytes().is_none());

        // 4. `legacy_sweep` structural invariants (amount > 0, no deposit, 1 output, >=1 nullifier,
        //    native asset_id == ZERO).
        let valid_sweep = LegacyPoolSweep {
            account: Address::from_bytes([0x11; 32]),
            owner: [Fp::new(1); 4],
            lk: [Fp::new(2); 4],
            amount: 100,
        };
        let mut ok_sweep_tx = valid_tx.clone();
        ok_sweep_tx.deposit = None;
        ok_sweep_tx.withdrawal = None;
        ok_sweep_tx.nullifiers = vec![[Fp::new(7); 4]];
        ok_sweep_tx.outputs = vec![valid_tx.outputs[0].clone()];
        ok_sweep_tx.legacy_sweep = Some(valid_sweep);
        let sweep_wire = ok_sweep_tx
            .try_to_bytes()
            .expect("valid legacy_sweep encodes");
        assert_eq!(PoolTx::from_bytes(&sweep_wire), Some(ok_sweep_tx.clone()));

        // amount == 0 rejected
        let mut zero_amt = ok_sweep_tx.clone();
        zero_amt.legacy_sweep.as_mut().unwrap().amount = 0;
        assert!(zero_amt.try_to_bytes().is_none());

        // deposit.is_some() rejected
        let mut with_dep = ok_sweep_tx.clone();
        with_dep.deposit = Some(Deposit {
            from: Address::from_bytes([0x22; 32]),
            amount: 10,
            public_key: PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32([0x33; 32]),
            },
            signature: Vec::new(),
        });
        assert!(with_dep.try_to_bytes().is_none());

        // outputs.len() != 1 rejected
        let mut two_out = ok_sweep_tx.clone();
        two_out.outputs.push(valid_tx.outputs[0].clone());
        assert!(two_out.try_to_bytes().is_none());

        // nullifiers.is_empty() rejected
        let mut no_nf = ok_sweep_tx.clone();
        no_nf.nullifiers.clear();
        assert!(no_nf.try_to_bytes().is_none());

        // non-native asset_id rejected
        let mut non_native = ok_sweep_tx;
        non_native.asset_id = Hash32([0x99; 32]);
        assert!(non_native.try_to_bytes().is_none());

        // 5. Final encoded byte cap (`MAX_POOL_TX_BYTES` for suite 0x01) enforced.
        let mut oversized_01 = valid_tx;
        oversized_01.proof.fri_remainder = vec![xcr_stark::field::Fp3::default(); 5_000];
        assert!(oversized_01.to_bytes().len() > MAX_POOL_TX_BYTES);
        assert!(oversized_01.try_to_bytes().is_none());
    }

    #[test]
    fn da_p2_tg5_v3_note_size_budget_and_production_xomi_fit_within_4096_bytes() {
        use crate::pool::create_note_v3;
        use xcr_crypto::omr::{
            OMR_TAG_BYTES, OMR_TAG_EPHEMERAL_PK_BYTES, OMR_TAG_KEM_CT_BYTES, OmrClue, OmrParams,
        };

        let bob = SpendingKey::from_seed(&[0x71; 32]);
        let bob_addr = bob.tagged_address();
        let bob_ivk = bob.incoming_viewing_key();

        // 1. Exact V3 note size-budget pin at `MAX_OUT_CIPHERTEXT_BYTES == 2,352`:
        //    cm(32) + view_tag(1) + kem_ct(1088) + len_flags(2) + eph_x25519(32) + payload(546)
        //    + mac(32) + v3_flags(1) + scan_hint(4) + out_len(2) + out_ciphertext(2352) = 4,092 B!
        let max_out_ct = vec![0x5a; MAX_OUT_CIPHERTEXT_BYTES];
        let (max_note, max_enc) = create_note_v3(
            &bob_addr,
            12_345,
            b"max-v3-note",
            &[0x72; 32],
            [0x11, 0x22, 0x33, 0x44],
            max_out_ct.clone(),
        )
        .expect("V3 note at exact MAX_OUT_CIPHERTEXT_BYTES succeeds");
        let max_wire = try_note_bytes(&max_enc).expect("exact-budget V3 note encodes");
        assert_eq!(max_wire.len(), 4_092);
        assert!(max_wire.len() <= 4_096);
        let decoded_max = note_from_bytes(&max_wire).expect("exact-budget V3 note decodes");
        assert_eq!(decoded_max, max_enc);
        assert_eq!(bob_ivk.decrypt(&decoded_max), Some(max_note));

        // 1 byte past MAX_OUT_CIPHERTEXT_BYTES rejected by create_note_v3:
        assert!(
            create_note_v3(
                &bob_addr,
                12_345,
                b"too-big",
                &[0x73; 32],
                [0; 4],
                vec![0x5a; MAX_OUT_CIPHERTEXT_BYTES + 1],
            )
            .is_none()
        );

        // 2. End-to-end `b"XOMI"` envelope fit for BOTH `OmrParams::PRODUCTION` (7 limbs, ell=8)
        //    and `OmrParams::PRODUCTION_LOW_FP` (7 limbs, ell=12), for both 32-byte commitment
        //    payloads and 64-byte payloads!
        let eph_pk = xcr_crypto::x25519_basepoint(&[0x39; 32]);
        assert!(xcr_crypto::is_canonical_high_order_x25519_point(&eph_pk));
        let (kem_ek, _kem_dk) = xcr_crypto::ML_KEM_768.keygen_internal(&[0x3a; 32], &[0x3b; 32]);
        let (_kem_ss, kem_ct) = xcr_crypto::ML_KEM_768
            .encapsulate_internal(&kem_ek, &[0x3c; 32])
            .unwrap();
        assert_eq!(kem_ct.len(), OMR_TAG_KEM_CT_BYTES);

        for (label, prod) in [
            ("PRODUCTION", OmrParams::PRODUCTION),
            ("PRODUCTION_LOW_FP", OmrParams::PRODUCTION_LOW_FP),
        ] {
            prod.validate_production_security()
                .expect("production OMR profile passes security check");
            let clue = OmrClue {
                a: (0..prod.pvw_n)
                    .map(|i| ((i * 7 + 3) % prod.bfv.t as usize) as u16)
                    .collect(),
                b: (0..prod.pvw_ell)
                    .map(|j| ((j * 13 + 5) % prod.bfv.t as usize) as u16)
                    .collect(),
            };
            let clue_bytes = clue.to_bytes(&prod);
            // Round-trip through strict production `OmrClue::from_bytes`!
            let (rt_params, rt_clue) =
                OmrClue::from_bytes(&clue_bytes).expect("production clue round-trips");
            assert_eq!(rt_params, prod);
            assert_eq!(rt_clue, clue);

            for payload_len in [32usize, 64usize] {
                let payload = vec![0x42u8; payload_len];
                let mac = [0x99u8; OMR_TAG_BYTES];
                // Canonical `b"XOMI"` framing matching `encode_pool_note_omr_item`:
                let mut xomi = Vec::with_capacity(
                    4 + 4
                        + clue_bytes.len()
                        + 4
                        + payload.len()
                        + OMR_TAG_EPHEMERAL_PK_BYTES
                        + 4
                        + kem_ct.len()
                        + OMR_TAG_BYTES,
                );
                xomi.extend_from_slice(b"XOMI");
                xomi.extend_from_slice(&(clue_bytes.len() as u32).to_le_bytes());
                xomi.extend_from_slice(&clue_bytes);
                xomi.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                xomi.extend_from_slice(&payload);
                xomi.extend_from_slice(&eph_pk);
                xomi.extend_from_slice(&(kem_ct.len() as u32).to_le_bytes());
                xomi.extend_from_slice(&kem_ct);
                xomi.extend_from_slice(&mac);

                assert!(
                    xomi.len() <= MAX_OUT_CIPHERTEXT_BYTES,
                    "{label} {payload_len}B XOMI ({} B) exceeds MAX_OUT_CIPHERTEXT_BYTES ({MAX_OUT_CIPHERTEXT_BYTES})",
                    xomi.len()
                );

                let (note, enc) = create_note_v3(
                    &bob_addr,
                    99_000,
                    b"xomi-shielded",
                    &[0x74; 32],
                    [0xaa, 0xbb, 0xcc, 0xdd],
                    xomi.clone(),
                )
                .expect("V3 note embedding production XOMI succeeds");
                let wire = try_note_bytes(&enc).expect("V3 XOMI note encodes");
                assert!(
                    wire.len() <= 4_092,
                    "{label} {payload_len}B V3 note wire len {} > 4092",
                    wire.len()
                );
                let decoded = note_from_bytes(&wire).expect("V3 XOMI note decodes");
                assert_eq!(decoded.out_ciphertext, xomi);
                assert_eq!(bob_ivk.decrypt(&decoded), Some(note));
            }
        }
    }
}
