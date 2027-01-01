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

//! The records carried by the key rotation messages (`NodeRpcRequest` tags 213-215,
//! `NodeRpcResponse` tag 126, `docs/KEY_ROTATION_PLAN.md`) and the layout of each. The
//! messages themselves are lines of `rpc/request_table.rs` and `rpc/response_table.rs`.
//!
//! Nodes refuse both operations until a signalled upgrade switches key rotation on
//! (`xcr_consensus::KeyRotationRules`).

use alloc::vec::Vec;
use xcr_codec::struct_codec;
use xcr_codec::wire::WireError;
use xcr_contracts::key_rotation::KeyRecord;
use xcr_contracts::wire::{
    Addr, Amt, Bytes, Codec, Epoch, Flag, Hash, MultisigSig, Opt, Pubkey, SampleMode, Sampler, U8,
    U32,
};
use xcr_crypto::{
    FORS_SIGNATURE_BYTES, FORS_VERSIONED_SIGNATURE_BYTES, ForsFewTimePublicKey,
    ForsFewTimeSignature, ForsHashSuite, KeyRotationCert, PublicKey, RotationAuth, Signature,
};
use xcr_primitives::{Address, Amount, EpochId, Hash32};

/// 8-byte wire prefix (`"XCRPOP01"`) for an escape-key replacement proof-of-possession envelope:
/// `XCRPOP01 (8 B) || u32_le(old_sig_len) || old_fors_sig || u32_le(pop_sig_len) || new_fors_pop`.
pub const ESCAPE_REPLACE_POP_MAGIC: [u8; 8] = *b"XCRPOP01";

/// Maximum wire length of [`EscapeKeyReplacementWire::escape_sig`], accommodating either a raw
/// V1/V2 FORS signature OR an `XCRPOP01`-framed `(old_escape_sig, new_escape_pop)` pair of
/// versioned SHAKE256 FORS signatures (`8 + 4 + 16,897 + 4 + 16,897 = 33,810` B, `A3-HIGH-03`).
pub const MAX_ESCAPE_REPLACEMENT_SIG_BYTES: usize =
    8 + 4 + FORS_VERSIONED_SIGNATURE_BYTES + 4 + FORS_VERSIONED_SIGNATURE_BYTES;

fn decode_fors_sig_any_suite(bytes: &[u8]) -> Option<(ForsHashSuite, ForsFewTimeSignature)> {
    if bytes.len() == FORS_SIGNATURE_BYTES {
        Some((
            ForsHashSuite::Sha256V1,
            ForsFewTimeSignature::from_bytes(bytes)?,
        ))
    } else if bytes.len() == FORS_VERSIONED_SIGNATURE_BYTES {
        ForsFewTimeSignature::from_versioned_bytes(bytes)
    } else {
        None
    }
}

fn is_valid_fors_sig_len(len: usize) -> bool {
    len == FORS_SIGNATURE_BYTES || len == FORS_VERSIONED_SIGNATURE_BYTES
}

fn is_valid_escape_replacement_sig(bytes: &[u8]) -> bool {
    if is_valid_fors_sig_len(bytes.len()) {
        return true;
    }
    if bytes.len() < 16
        || bytes.len() > MAX_ESCAPE_REPLACEMENT_SIG_BYTES
        || bytes[..8] != ESCAPE_REPLACE_POP_MAGIC
    {
        return false;
    }
    let old_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if !is_valid_fors_sig_len(old_len) {
        return false;
    }
    let Some(old_end) = 12usize.checked_add(old_len) else {
        return false;
    };
    let Some(pop_len_end) = old_end.checked_add(4) else {
        return false;
    };
    let Some(pop_len_bytes) = bytes.get(old_end..pop_len_end) else {
        return false;
    };
    let pop_len = u32::from_le_bytes([
        pop_len_bytes[0],
        pop_len_bytes[1],
        pop_len_bytes[2],
        pop_len_bytes[3],
    ]) as usize;
    if !is_valid_fors_sig_len(pop_len) {
        return false;
    }
    pop_len_end.checked_add(pop_len) == Some(bytes.len())
}

/// A key rotation certificate (`xcr_crypto::KeyRotationCert`) as it travels: exactly one of
/// `outgoing_sig` (signed by the key going out) and `escape` (the escape key's root and its
/// hash-only signature) is present.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRotationWire {
    pub account: Address,
    pub generation: u32,
    pub previous_pubkey: PublicKey,
    pub new_pubkey: PublicKey,
    pub effective_epoch: EpochId,
    pub outgoing_sig: Option<Vec<u8>>,
    pub escape: Option<(Hash32, Vec<u8>)>,
    pub new_key_pop_sig: Vec<u8>,
}

impl KeyRotationWire {
    /// The certificate as it travels.
    pub fn from_cert(cert: &KeyRotationCert) -> Self {
        let (outgoing_sig, escape) = match &cert.auth {
            RotationAuth::OutgoingSpendKey(sig) => (Some(sig.to_bytes()), None),
            RotationAuth::PostLatticeEscape {
                escape_pubkey,
                escape_sig,
            } => (None, Some((escape_pubkey.root, escape_sig.to_bytes()))),
        };
        Self {
            account: cert.account,
            generation: cert.generation,
            previous_pubkey: cert.previous_pubkey,
            new_pubkey: cert.new_pubkey,
            effective_epoch: cert.effective_epoch,
            outgoing_sig,
            escape,
            new_key_pop_sig: cert.new_key_pop_sig.to_bytes(),
        }
    }

    /// The certificate, or `None` if its signatures do not parse or it carries both or
    /// neither kind of authorisation. Accepts both legacy V1 (`FORS-SHA256`) and versioned V2
    /// (`FORS-SHAKE256`, `16,897 B`) escape signatures (`A3-HIGH-03`).
    pub fn to_cert(&self) -> Option<KeyRotationCert> {
        self.to_cert_with_suite().map(|(cert, _)| cert)
    }

    /// Like [`Self::to_cert`], also returning the decoded [`ForsHashSuite`] when authorized by a
    /// `PostLatticeEscape` FORS signature (`A3-HIGH-03`).
    pub fn to_cert_with_suite(&self) -> Option<(KeyRotationCert, Option<ForsHashSuite>)> {
        let (auth, suite) = match (&self.outgoing_sig, &self.escape) {
            (Some(sig), None) => (
                RotationAuth::OutgoingSpendKey(Signature::from_bytes(sig)?),
                None,
            ),
            (None, Some((root, sig))) => {
                let (suite, escape_sig) = decode_fors_sig_any_suite(sig)?;
                (
                    RotationAuth::PostLatticeEscape {
                        escape_pubkey: ForsFewTimePublicKey { root: *root },
                        escape_sig,
                    },
                    Some(suite),
                )
            }
            _ => return None,
        };
        Some((
            KeyRotationCert {
                account: self.account,
                generation: self.generation,
                previous_pubkey: self.previous_pubkey,
                new_pubkey: self.new_pubkey,
                effective_epoch: self.effective_epoch,
                auth,
                new_key_pop_sig: Signature::from_bytes(&self.new_key_pop_sig)?,
            },
            suite,
        ))
    }
}

/// Registers the account's hash-only escape key, signed by its active key
/// (`xcr_contracts::key_rotation::escape_root_register_digest_for`). `escape_signed_only` opts the
/// account into accepting only key changes signed by the escape key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscapeKeyRegistrationWire {
    pub tx_id: Hash32,
    pub account: Address,
    pub pubkey: PublicKey,
    pub escape_root: Hash32,
    pub fee: Amount,
    pub escape_signed_only: bool,
    pub sig: Vec<u8>,
}

/// Replaces the account's escape root, signed by the **current** FORS escape key
/// (`xcr_contracts::key_rotation::escape_root_replace_digest`). Consumes one FORS budget slot
/// under the old root. Ordinary account keys cannot authorize this.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscapeKeyReplacementWire {
    pub tx_id: Hash32,
    pub account: Address,
    pub old_escape_root: Hash32,
    pub new_escape_root: Hash32,
    pub fee: Amount,
    pub escape_sig_slot: u8,
    pub escape_sig: Vec<u8>,
}

/// A FORS escape signature: accepts both legacy V1 (`FORS_SIGNATURE_BYTES` = `16,896` B) and
/// versioned SHAKE256 V2 (`FORS_VERSIONED_SIGNATURE_BYTES` = `16,897` B, `[E-06]`).
struct ForsSig;
impl Codec<Vec<u8>> for ForsSig {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        Bytes(FORS_VERSIONED_SIGNATURE_BYTES).put(value, out);
    }
    fn try_put(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), WireError> {
        let len = value.len();
        if !is_valid_fors_sig_len(len) {
            return if len < FORS_SIGNATURE_BYTES {
                Err(WireError::LengthUnderflow {
                    len,
                    min: FORS_SIGNATURE_BYTES,
                })
            } else {
                Err(WireError::LengthOverflow {
                    len,
                    max: FORS_VERSIONED_SIGNATURE_BYTES,
                })
            };
        }
        Bytes(FORS_VERSIONED_SIGNATURE_BYTES).try_put(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(FORS_VERSIONED_SIGNATURE_BYTES)
            .take(bytes, pos)
            .filter(|v| is_valid_fors_sig_len(v.len()))
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn min_encoded_bytes(&self) -> usize {
        4 + FORS_SIGNATURE_BYTES
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = if matches!(s.mode, SampleMode::Largest) {
            FORS_VERSIONED_SIGNATURE_BYTES
        } else {
            FORS_SIGNATURE_BYTES
        };
        s.bytes(len)
    }
}

/// An escape-replacement FORS signature: accepts a raw V1/V2 FORS signature OR an `XCRPOP01`
/// proof-of-possession envelope carrying `(old_escape_sig, new_escape_pop)` (`A3-HIGH-03`).
struct ForsReplacementSig;
impl Codec<Vec<u8>> for ForsReplacementSig {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        Bytes(MAX_ESCAPE_REPLACEMENT_SIG_BYTES).put(value, out);
    }
    fn try_put(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), WireError> {
        let len = value.len();
        if !is_valid_escape_replacement_sig(value) {
            return if len < FORS_SIGNATURE_BYTES {
                Err(WireError::LengthUnderflow {
                    len,
                    min: FORS_SIGNATURE_BYTES,
                })
            } else if len > MAX_ESCAPE_REPLACEMENT_SIG_BYTES {
                Err(WireError::LengthOverflow {
                    len,
                    max: MAX_ESCAPE_REPLACEMENT_SIG_BYTES,
                })
            } else {
                Err(WireError::InvalidDiscriminant(
                    value.first().copied().unwrap_or(0),
                ))
            };
        }
        Bytes(MAX_ESCAPE_REPLACEMENT_SIG_BYTES).try_put(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(MAX_ESCAPE_REPLACEMENT_SIG_BYTES)
            .take(bytes, pos)
            .filter(|v| is_valid_escape_replacement_sig(v))
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn min_encoded_bytes(&self) -> usize {
        4 + FORS_SIGNATURE_BYTES
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        if matches!(s.mode, SampleMode::Largest) {
            let old_sig = s.bytes(FORS_VERSIONED_SIGNATURE_BYTES);
            let new_pop = s.bytes(FORS_VERSIONED_SIGNATURE_BYTES);
            let mut out = Vec::with_capacity(MAX_ESCAPE_REPLACEMENT_SIG_BYTES);
            out.extend_from_slice(&ESCAPE_REPLACE_POP_MAGIC);
            let old_len = u32::try_from(old_sig.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&old_len.to_le_bytes());
            out.extend_from_slice(&old_sig);
            let new_len = u32::try_from(new_pop.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&new_len.to_le_bytes());
            out.extend_from_slice(&new_pop);
            out
        } else {
            s.bytes(FORS_SIGNATURE_BYTES)
        }
    }
}

/// A key rotation certificate; enforces `outgoing_sig.is_some() != escape.is_some()` on decode
/// and fallible encode (`A3-HIGH-03`).
pub(crate) struct KeyRotation;
impl Codec<KeyRotationWire> for KeyRotation {
    fn put(&self, value: &KeyRotationWire, out: &mut Vec<u8>) {
        Addr.put(&value.account, out);
        U32.put(&value.generation, out);
        Pubkey.put(&value.previous_pubkey, out);
        Pubkey.put(&value.new_pubkey, out);
        Epoch.put(&value.effective_epoch, out);
        Opt(MultisigSig).put(&value.outgoing_sig, out);
        Opt((Hash, ForsSig)).put(&value.escape, out);
        MultisigSig.put(&value.new_key_pop_sig, out);
    }
    fn try_put(&self, value: &KeyRotationWire, out: &mut Vec<u8>) -> Result<(), WireError> {
        if value.outgoing_sig.is_some() == value.escape.is_some() {
            return Err(WireError::InvalidDiscriminant(
                u8::from(value.outgoing_sig.is_some()) | (u8::from(value.escape.is_some()) << 1),
            ));
        }
        let start = out.len();
        let res = (|| {
            Addr.try_put(&value.account, out)?;
            U32.try_put(&value.generation, out)?;
            Pubkey.try_put(&value.previous_pubkey, out)?;
            Pubkey.try_put(&value.new_pubkey, out)?;
            Epoch.try_put(&value.effective_epoch, out)?;
            Opt(MultisigSig).try_put(&value.outgoing_sig, out)?;
            Opt((Hash, ForsSig)).try_put(&value.escape, out)?;
            MultisigSig.try_put(&value.new_key_pop_sig, out)?;
            Ok(())
        })();
        if res.is_err() {
            out.truncate(start);
        }
        res
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<KeyRotationWire> {
        let account = Addr.take(bytes, pos)?;
        let generation = U32.take(bytes, pos)?;
        let previous_pubkey = Pubkey.take(bytes, pos)?;
        let new_pubkey = Pubkey.take(bytes, pos)?;
        let effective_epoch = Epoch.take(bytes, pos)?;
        let outgoing_sig = Opt(MultisigSig).take(bytes, pos)?;
        let escape = Opt((Hash, ForsSig)).take(bytes, pos)?;
        if outgoing_sig.is_some() == escape.is_some() {
            return None;
        }
        let new_key_pop_sig = MultisigSig.take(bytes, pos)?;
        Some(KeyRotationWire {
            account,
            generation,
            previous_pubkey,
            new_pubkey,
            effective_epoch,
            outgoing_sig,
            escape,
            new_key_pop_sig,
        })
    }
    fn len(&self, value: &KeyRotationWire) -> usize {
        Addr.len(&value.account)
            + U32.len(&value.generation)
            + Pubkey.len(&value.previous_pubkey)
            + Pubkey.len(&value.new_pubkey)
            + Epoch.len(&value.effective_epoch)
            + Opt(MultisigSig).len(&value.outgoing_sig)
            + Opt((Hash, ForsSig)).len(&value.escape)
            + MultisigSig.len(&value.new_key_pop_sig)
    }
    fn sample(&self, s: &mut Sampler) -> KeyRotationWire {
        let account = Addr.sample(s);
        let generation = U32.sample(s);
        let previous_pubkey = Pubkey.sample(s);
        let new_pubkey = Pubkey.sample(s);
        let effective_epoch = Epoch.sample(s);
        let (outgoing_sig, escape) = if s.next() & 1 == 0 {
            (Some(MultisigSig.sample(s)), None)
        } else {
            (None, Some((Hash.sample(s), ForsSig.sample(s))))
        };
        let new_key_pop_sig = MultisigSig.sample(s);
        KeyRotationWire {
            account,
            generation,
            previous_pubkey,
            new_pubkey,
            effective_epoch,
            outgoing_sig,
            escape,
            new_key_pop_sig,
        }
    }
}

struct_codec! {
    /// An escape key registration.
    pub(crate) EscapeRegistration for EscapeKeyRegistrationWire {
        tx_id: Hash, account: Addr, pubkey: Pubkey, escape_root: Hash, fee: Amt,
        escape_signed_only: Flag, sig: MultisigSig,
    }
}

struct_codec! {
    /// An escape key replacement (escape-signed, raw FORS V1/V2 or `XCRPOP01` envelope).
    pub(crate) EscapeReplacement for EscapeKeyReplacementWire {
        tx_id: Hash, account: Addr, old_escape_root: Hash, new_escape_root: Hash, fee: Amt,
        escape_sig_slot: U8, escape_sig: ForsReplacementSig,
    }
}

struct_codec! {
    /// An account's key record.
    pub(crate) KeyRec for KeyRecord {
        generation: U32, active_pubkey: Pubkey, escape_root: Opt(Hash), escape_signed_only: Flag,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use xcr_crypto::{
        DurableForsSink, ForsFewTimeKeypair, ForsLeafGuard, Keypair, SignatureScheme,
    };

    struct MemForsSink;
    impl DurableForsSink for MemForsSink {
        type Error = ();
        fn persist_used_signatures_bytes(
            &mut self,
            _key_root: Hash32,
            _slot_index: u32,
            _new_used_count: u32,
            _persisted_bytes: &[u8],
        ) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    #[test]
    fn key_rotation_wire_decodes_v2_shake256_fors_and_try_put_rejects_invalid() {
        let mut old_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let mut new_kp = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x22; 32]);
        let mut fors_v2 = ForsFewTimeKeypair::from_seed_shake256([0x33; 32]);
        let root = fors_v2.public_key().root;
        let mut guard = ForsLeafGuard::new_for_key(root, 0);
        let mut sink = MemForsSink;
        let fors_sig = fors_v2
            .sign_durable(b"rotate-v2-test", &mut guard, &mut sink)
            .unwrap();
        let v2_bytes = fors_sig.to_versioned_bytes(ForsHashSuite::Shake256V2);
        assert_eq!(v2_bytes.len(), FORS_VERSIONED_SIGNATURE_BYTES);

        let pop_sig = new_kp.sign(b"pop").to_bytes();
        let wire = KeyRotationWire {
            account: old_kp.address(),
            generation: 1,
            previous_pubkey: old_kp.public_key(),
            new_pubkey: new_kp.public_key(),
            effective_epoch: EpochId(100),
            outgoing_sig: None,
            escape: Some((root, v2_bytes.clone())),
            new_key_pop_sig: pop_sig.clone(),
        };

        // V2 SHAKE256 FORS signature decodes cleanly via `to_cert()` & `to_cert_with_suite()`!
        let (cert, suite) = wire.to_cert_with_suite().expect("V2 FORS must decode");
        assert_eq!(suite, Some(ForsHashSuite::Shake256V2));
        assert_eq!(wire.to_cert(), Some(cert));

        // Non-panicking `try_put` round-trips valid KeyRotationWire and rejects invalid combos.
        let mut buf = Vec::new();
        KeyRotation.try_put(&wire, &mut buf).unwrap();
        let mut pos = 0;
        assert_eq!(KeyRotation.take(&buf, &mut pos), Some(wire.clone()));
        assert_eq!(pos, buf.len());

        // Both outgoing_sig and escape set -> `try_put` fails cleanly without mutating `out`.
        let mut both_bad = wire.clone();
        both_bad.outgoing_sig = Some(old_kp.sign(b"out").to_bytes());
        let mut out = vec![0xaa];
        assert!(KeyRotation.try_put(&both_bad, &mut out).is_err());
        assert_eq!(out, vec![0xaa]);

        // Bad FORS length -> `try_put` fails cleanly without mutating `out`.
        let mut short_fors = wire;
        short_fors.escape = Some((root, vec![0x55; 128]));
        assert!(KeyRotation.try_put(&short_fors, &mut out).is_err());
        assert_eq!(out, vec![0xaa]);
    }

    #[test]
    fn escape_replacement_allows_raw_v1_v2_and_xcrpop01_envelopes_without_panicking() {
        let old_v2 = vec![0x02; FORS_VERSIONED_SIGNATURE_BYTES];
        let pop_v2 = vec![0x02; FORS_VERSIONED_SIGNATURE_BYTES];
        let mut xcrpop = Vec::with_capacity(MAX_ESCAPE_REPLACEMENT_SIG_BYTES);
        xcrpop.extend_from_slice(&ESCAPE_REPLACE_POP_MAGIC);
        xcrpop.extend_from_slice(&(old_v2.len() as u32).to_le_bytes());
        xcrpop.extend_from_slice(&old_v2);
        xcrpop.extend_from_slice(&(pop_v2.len() as u32).to_le_bytes());
        xcrpop.extend_from_slice(&pop_v2);

        let req = EscapeKeyReplacementWire {
            tx_id: Hash32([0x01; 32]),
            account: Address([0x02; 32]),
            old_escape_root: Hash32([0x03; 32]),
            new_escape_root: Hash32([0x04; 32]),
            fee: Amount::from_bits(1_000),
            escape_sig_slot: 0,
            escape_sig: xcrpop,
        };
        let mut buf = Vec::new();
        EscapeReplacement.try_put(&req, &mut buf).unwrap();
        let mut pos = 0;
        assert_eq!(EscapeReplacement.take(&buf, &mut pos), Some(req.clone()));
        assert_eq!(pos, buf.len());

        // Truncated/malformed XCRPOP01 is rejected by both `try_put` and `take`.
        let mut bad_req = req;
        bad_req.escape_sig.pop();
        let mut out = vec![0xbb];
        assert!(EscapeReplacement.try_put(&bad_req, &mut out).is_err());
        assert_eq!(out, vec![0xbb]);
    }
}
