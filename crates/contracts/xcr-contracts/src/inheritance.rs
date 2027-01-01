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
//! **Protocol-native multi-recipient heartbeat legacy splits.**
//!
//! A `LegacySplitPolicy` with stealth-blinded destinations and fixed-size `512`-byte
//! quantum-encrypted personal notes.
use alloc::string::String;
use alloc::vec::Vec;
use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::{
    Keypair, PublicKey, StealthKeypair, StealthMetaAddress, StealthOutput, chain_domain_hash,
    derive_stealth_output_with_memo_key, domain_hash,
};
use xcr_primitives::{
    Address, Amount, ChainDomain, EpochId, Hash32, KEM_ALG_ML_KEM_768, LEGACY_NOTE_PLAIN_BYTES,
    LEGACY_NOTE_SEALED_BYTES, LegacyAllocation, LegacySplitPolicy,
};
/// Maximum UTF-8 bytes of personal message text inside the `512`-byte zero-padded block (`2` bytes
/// at the start store the exact UTF-8 byte length so whitespace/newlines are preserved verbatim).
pub const MAX_LEGACY_NOTE_TEXT_BYTES: usize = LEGACY_NOTE_PLAIN_BYTES - 2;

/// Default inactivity window before a Legacy Split can begin its 30-day live-veto grace period:
/// `1 year` (`525,600` 60-second epochs).
pub const DEFAULT_LEGACY_INACTIVITY_EPOCHS: u64 = 525_600;

/// Default live-owner cancel grace window once an inactivity claim begins: `30 days` (`43,200` epochs).
pub const DEFAULT_LEGACY_GRACE_EPOCHS: u64 = 43_200;

/// Future clock tolerance (`4` 1-minute epochs) allowed on a `HeartbeatPing` (`ProofOfLife`),
/// preventing a leaked pre-signed companion batch file from submitting future months early.
pub const HEARTBEAT_FUTURE_SLACK_EPOCHS: u64 = 4;

/// Past acceptance window (`7 days` = `10,080` 1-minute epochs past `target_epoch`) on a
/// `HeartbeatPing` (`ProofOfLife`), allowing a watch-only companion device submitting pre-signed
/// air-gapped monthly or quarterly heartbeats to survive multi-day power or connectivity outages.
pub const HEARTBEAT_PAST_WINDOW_EPOCHS: u64 = 10_080;

/// Maximum number of epoch-gated pre-signed heartbeats generated in one cold-storage ceremony
/// (`120` = 10 years of monthly check-ins).
pub const MAX_PRESIGNED_HEARTBEAT_BATCH: usize = 120;

// =============================================================================================
// Fixed-Length Padded Quantum-Safe Personal Note Encryption (`[u8; 540]`)
// =============================================================================================

fn legacy_note_key(memo_key: &[u8; 32], destination: &Address) -> [u8; 32] {
    domain_hash(
        "XCR.LEGACY.NOTE_AEAD_KEY.V2",
        &[memo_key, destination.as_bytes()],
    )
    .0
}

/// Pads `message` (empty or up to `510` UTF-8 bytes) to **exact `512` bytes** and encrypts it
/// under ChaCha20-Poly1305 keyed by the allocation output's stealth `memo_key` (from
/// `derive_stealth_output_with_memo_key`), never by its `stealth_tweak`, which claiming the output
/// publishes.
///
/// Output is always `540` bytes (`12B` nonce + `512B` ciphertext + `16B` Poly1305 tag), so nobody
/// on-chain can tell whether a message was attached or how long it is, and no recipient can read
/// another recipient's message.
pub fn seal_legacy_note_512(
    memo_key: &[u8; 32],
    destination: &Address,
    nonce_entropy: &[u8; 32],
    message: &str,
) -> [u8; LEGACY_NOTE_SEALED_BYTES] {
    let trimmed = message.trim();
    let mut end = trimmed.len().min(MAX_LEGACY_NOTE_TEXT_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let msg_bytes = &trimmed.as_bytes()[..end];

    let mut plain = [0u8; LEGACY_NOTE_PLAIN_BYTES];
    plain[..2].copy_from_slice(&(end as u16).to_le_bytes());
    plain[2..2 + end].copy_from_slice(msg_bytes);

    let nonce_hash = domain_hash(
        "XCR.LEGACY.NOTE_NONCE.V1",
        &[nonce_entropy, destination.as_bytes()],
    )
    .0;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_hash[..12]);

    let key = legacy_note_key(memo_key, destination);
    let tag = seal_in_place(&key, &nonce, destination.as_bytes(), &mut plain);

    let mut out = [0u8; LEGACY_NOTE_SEALED_BYTES];
    out[..12].copy_from_slice(&nonce);
    out[12..12 + LEGACY_NOTE_PLAIN_BYTES].copy_from_slice(&plain);
    out[12 + LEGACY_NOTE_PLAIN_BYTES..].copy_from_slice(&tag);
    out
}

/// Decrypts and authenticates a `540`-byte `sealed_note` produced by [`seal_legacy_note_512`]
/// using the output's stealth `memo_key`.
///
/// Only valid for notes created with [`seal_legacy_note_512`]; for stealth-blinded allocations
/// produced by [`build_stealth_legacy_allocation`], use [`open_stealth_allocation_note`].
/// Returns `Some("")` if the owner left no message, `Some(text)` if a message was attached, or
/// `None` if `memo_key` / `tag` does not match.
pub fn open_legacy_note_512(
    memo_key: &[u8; 32],
    destination: &Address,
    sealed_note: &[u8; LEGACY_NOTE_SEALED_BYTES],
) -> Option<String> {
    let nonce: [u8; 12] = sealed_note[..12].try_into().ok()?;
    let mut buf = [0u8; LEGACY_NOTE_PLAIN_BYTES];
    buf.copy_from_slice(&sealed_note[12..12 + LEGACY_NOTE_PLAIN_BYTES]);
    let tag: [u8; 16] = sealed_note[12 + LEGACY_NOTE_PLAIN_BYTES..]
        .try_into()
        .ok()?;

    let key = legacy_note_key(memo_key, destination);
    if !open_in_place(&key, &nonce, destination.as_bytes(), &mut buf, &tag) {
        return None;
    }
    let len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    if len > MAX_LEGACY_NOTE_TEXT_BYTES || buf[2 + len..].iter().any(|&b| b != 0) {
        return None;
    }
    String::from_utf8(buf[2..2 + len].to_vec()).ok()
}

const STEALTH_JANUS_TAG_BYTES: usize = 16;
const STEALTH_NOTE_PLAIN_BYTES: usize = LEGACY_NOTE_PLAIN_BYTES - STEALTH_JANUS_TAG_BYTES;
/// Maximum UTF-8 byte length of a personal note packed inside a stealth allocation's `sealed_note`.
pub const STEALTH_NOTE_MAX_TEXT_BYTES: usize = STEALTH_NOTE_PLAIN_BYTES - 2;

/// Packs the 16-byte V3 PQ Carrot `janus_tag` into `sealed_note[0..16]` and seals up to `494`
/// UTF-8 bytes of personal note (padded to `496` bytes + 12B nonce + 16B Poly1305 tag = `524` B)
/// into `sealed_note[16..540]`, preserving the fixed 540-byte `LegacyAllocation::sealed_note`
/// wire slot.
fn seal_stealth_allocation_note(
    janus_tag: &[u8; STEALTH_JANUS_TAG_BYTES],
    memo_key: &[u8; 32],
    destination: &Address,
    nonce_entropy: &[u8; 32],
    message: &str,
) -> [u8; LEGACY_NOTE_SEALED_BYTES] {
    let trimmed = message.trim();
    let mut end = trimmed.len().min(STEALTH_NOTE_MAX_TEXT_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let msg_bytes = &trimmed.as_bytes()[..end];

    let mut plain = [0u8; STEALTH_NOTE_PLAIN_BYTES];
    plain[..2].copy_from_slice(&(end as u16).to_le_bytes());
    plain[2..2 + end].copy_from_slice(msg_bytes);

    let nonce_hash = domain_hash(
        "XCR.LEGACY.NOTE_NONCE.V2",
        &[nonce_entropy, destination.as_bytes(), janus_tag],
    )
    .0;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_hash[..12]);

    let key = legacy_note_key(memo_key, destination);
    let mut aad = [0u8; 48];
    aad[..32].copy_from_slice(destination.as_bytes());
    aad[32..48].copy_from_slice(janus_tag);
    let tag = seal_in_place(&key, &nonce, &aad, &mut plain);

    let mut out = [0u8; LEGACY_NOTE_SEALED_BYTES];
    out[..16].copy_from_slice(janus_tag);
    out[16..28].copy_from_slice(&nonce);
    out[28..28 + STEALTH_NOTE_PLAIN_BYTES].copy_from_slice(&plain);
    out[28 + STEALTH_NOTE_PLAIN_BYTES..].copy_from_slice(&tag);
    out
}

/// Decrypts and authenticates a `540`-byte stealth allocation `sealed_note` (prefixed by its
/// 16-byte V3 PQ Carrot `janus_tag`) produced by [`build_stealth_legacy_allocation`].
pub fn open_stealth_allocation_note(
    memo_key: &[u8; 32],
    destination: &Address,
    sealed_note: &[u8; LEGACY_NOTE_SEALED_BYTES],
) -> Option<String> {
    let janus_tag = &sealed_note[..16];
    let nonce: [u8; 12] = sealed_note[16..28].try_into().ok()?;
    let mut buf = [0u8; STEALTH_NOTE_PLAIN_BYTES];
    buf.copy_from_slice(&sealed_note[28..28 + STEALTH_NOTE_PLAIN_BYTES]);
    let tag: [u8; 16] = sealed_note[28 + STEALTH_NOTE_PLAIN_BYTES..]
        .try_into()
        .ok()?;

    let key = legacy_note_key(memo_key, destination);
    let mut aad = [0u8; 48];
    aad[..32].copy_from_slice(destination.as_bytes());
    aad[32..48].copy_from_slice(janus_tag);
    if !open_in_place(&key, &nonce, &aad, &mut buf, &tag) {
        return None;
    }
    let len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    if len > STEALTH_NOTE_MAX_TEXT_BYTES || buf[2 + len..].iter().any(|&b| b != 0) {
        return None;
    }
    String::from_utf8(buf[2..2 + len].to_vec()).ok()
}

/// Builds a **stealth-blinded** [`LegacyAllocation`] from a recipient's `StealthMetaAddress`
/// (`address/private:`), hiding who the recipient is on-chain while encrypting `personal_note`
/// exclusively for them via ML-KEM-768 + X25519.
pub fn build_stealth_legacy_allocation(
    recipient: &StealthMetaAddress,
    share_bps: u16,
    personal_note: &str,
    entropy: &[u8; 32],
) -> Option<LegacyAllocation> {
    if share_bps == 0 || share_bps > 10_000 {
        return None;
    }
    let (out, _stealth_tweak, memo_key) = derive_stealth_output_with_memo_key(recipient, entropy)?;
    let sealed_note = seal_stealth_allocation_note(
        &out.janus_tag,
        &memo_key,
        &out.one_time_address,
        entropy,
        personal_note,
    );
    Some(LegacyAllocation {
        destination: out.one_time_address,
        share_bps,
        kem_alg: KEM_ALG_ML_KEM_768,
        ephemeral_pub: out.ephemeral_pub,
        view_tag: out.view_tag,
        kem_ciphertext: out.kem_ciphertext,
        sealed_note,
    })
}

/// Builds a direct Account / Multisig [`LegacyAllocation`] when the owner specifies a bare `Address`
/// rather than a stealth meta-address (no ML-KEM key, so `sealed_note` is blank zero bytes).
pub fn build_direct_legacy_allocation(
    destination: Address,
    share_bps: u16,
) -> Option<LegacyAllocation> {
    if share_bps == 0 || share_bps > 10_000 {
        return None;
    }
    Some(LegacyAllocation {
        destination,
        share_bps,
        kem_alg: 0,
        ephemeral_pub: [0u8; 32],
        view_tag: 0,
        kem_ciphertext: Vec::new(),
        sealed_note: [0u8; LEGACY_NOTE_SEALED_BYTES],
    })
}

/// The held payments in which a finalized estate keeps what it pays heir `recipient_index` (an
/// allocation that is not a stealth address), when the plan has an heirs' claim window
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #19). Wave `0` holds the heir's share until they claim
/// it; claiming it is their proof of life. Each later payout tops up the first wave the heir has
/// not claimed yet, so an heir finds everything by claiming waves `0, 1, 2, …` in turn until one
/// does not exist.
pub fn heir_escrow_claim_id(owner: &Address, recipient_index: usize, wave: u32) -> Hash32 {
    domain_hash(
        "XCR.LEGACY.HEIR_ESCROW.V1",
        &[
            owner.as_bytes(),
            &(recipient_index as u32).to_le_bytes(),
            &wave.to_le_bytes(),
        ],
    )
}

/// Recipient-side scanner for a **finalized** [`LegacyAllocation`]: returns `(one_time_address,
/// share_bps, stealth_tweak, decrypted_personal_note)` if `alloc` belongs to `stealth_kp`.
pub fn scan_finalized_legacy_allocation(
    stealth_kp: &StealthKeypair,
    alloc: &LegacyAllocation,
) -> Option<(Address, u16, [u8; 32], String)> {
    if alloc.kem_ciphertext.is_empty() {
        return None;
    }
    let janus_tag: [u8; 16] = alloc.sealed_note[..16].try_into().ok()?;
    let candidate = StealthOutput {
        one_time_address: alloc.destination,
        ephemeral_pub: alloc.ephemeral_pub,
        view_tag: alloc.view_tag,
        janus_tag,
        out_ciphertext: Vec::new(),
        kem_ciphertext: alloc.kem_ciphertext.clone(),
    };
    let (stealth_tweak, memo_key) = stealth_kp.scan_and_open_with_memo_key(&candidate)?;
    let note = open_stealth_allocation_note(&memo_key, &alloc.destination, &alloc.sealed_note)
        .unwrap_or_default();
    Some((alloc.destination, alloc.share_bps, stealth_tweak, note))
}
pub fn policy_commitment_hash(policy: &LegacySplitPolicy) -> Hash32 {
    let alloc_count = u8::try_from(policy.allocations.len()).unwrap_or(u8::MAX);
    let mut raw =
        Vec::with_capacity(65usize.saturating_add(usize::from(alloc_count).saturating_mul(621)));
    raw.push(policy.version);
    raw.extend_from_slice(policy.owner.as_bytes());
    raw.extend_from_slice(&policy.inactivity_epochs.to_le_bytes());
    raw.extend_from_slice(&policy.grace_epochs.to_le_bytes());
    raw.push(policy.deeds_recipient_index);
    raw.extend_from_slice(policy.pool_owner_commitment.as_bytes());
    raw.push(alloc_count);
    for a in policy.allocations.iter().take(usize::from(alloc_count)) {
        raw.extend_from_slice(a.destination.as_bytes());
        raw.extend_from_slice(&a.share_bps.to_le_bytes());
        raw.push(a.kem_alg);
        raw.extend_from_slice(&a.ephemeral_pub);
        raw.push(a.view_tag);
        let kem_len = u32::try_from(a.kem_ciphertext.len()).unwrap_or(u32::MAX);
        raw.extend_from_slice(&kem_len.to_le_bytes());
        raw.extend_from_slice(&a.kem_ciphertext[..kem_len as usize]);
        raw.extend_from_slice(&a.sealed_note);
    }
    domain_hash("XCR.LEGACY.POLICY_HASH.V2", &[&raw])
}

pub fn legacy_set_policy_digest(
    chain: &ChainDomain,
    owner: &Address,
    clear: bool,
    policy: Option<&LegacySplitPolicy>,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    let pol_hash = policy.map_or(Hash32::ZERO, policy_commitment_hash);
    chain_domain_hash(
        "XCR.LEGACY.SET_POLICY.V2",
        chain,
        &[
            owner.as_bytes(),
            &[u8::from(clear)],
            pol_hash.as_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

pub fn heartbeat_ping_digest(
    chain: &ChainDomain,
    owner: &Address,
    epoch: EpochId,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.LEGACY.HEARTBEAT_PING.V2",
        chain,
        &[owner.as_bytes(), &epoch.0.to_le_bytes(), salt],
    )
}

/// How many epochs a signed Legacy status query may differ from the node's own epoch.
pub const LEGACY_STATUS_QUERY_EPOCH_SLACK: u64 = 1;

/// What an owner signs to read the status of their own Legacy Split plan: the network, an
/// epoch and the owner. A node answers only the owner, and only for an epoch within
/// [`LEGACY_STATUS_QUERY_EPOCH_SLACK`] of its own, so a query seen once can't be used to keep
/// watching the plan.
pub fn legacy_status_query_digest(chain: &ChainDomain, owner: &Address, epoch: EpochId) -> Hash32 {
    chain_domain_hash(
        "XCR.LEGACY.STATUS_QUERY.V1",
        chain,
        &[owner.as_bytes(), &epoch.0.to_le_bytes()],
    )
}

pub fn legacy_cancel_claim_digest(
    chain: &ChainDomain,
    owner: &Address,
    is_guardian_wots: bool,
    epoch: EpochId,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.LEGACY.CANCEL_CLAIM.V2",
        chain,
        &[
            owner.as_bytes(),
            &[u8::from(is_guardian_wots)],
            &epoch.0.to_le_bytes(),
            salt,
        ],
    )
}
/// Signs a legacy operation as the account owner, embedding the 1,984-byte
/// `HybridKeyBundle` when `kp` is a hybrid post-quantum keypair so verifiers can check the
/// signature even if the account has never spent before.
pub fn sign_legacy_owner(kp: &mut Keypair, digest: &Hash32) -> Vec<u8> {
    kp.sign_publishing_key_bundle(digest.as_bytes())
        .unwrap_or_else(|| kp.sign(digest.as_bytes()))
        .to_bytes()
}

/// One epoch-gated `ProofOfLife` check-in pre-signed on an air-gapped cold device for later
/// watch-only submission (`IFR-14`). Carries zero spending capability and is accepted only inside
/// `[target_epoch - HEARTBEAT_FUTURE_SLACK_EPOCHS ..= target_epoch + HEARTBEAT_PAST_WINDOW_EPOCHS]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreSignedHeartbeat {
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub target_epoch: EpochId,
    pub salt: [u8; 16],
    pub tx_id: Hash32,
    pub sig: Vec<u8>,
}

/// Generates a deterministic schedule of `count` (`1..=MAX_PRESIGNED_HEARTBEAT_BATCH`) epoch-gated
/// [`PreSignedHeartbeat`] envelopes spaced `interval_epochs` (`>= 60`) apart starting at
/// `first_target_epoch`, without exposing spend authority to the companion relay device (`IFR-14`).
pub fn build_presigned_heartbeat_batch(
    chain: &ChainDomain,
    kp: &mut Keypair,
    first_target_epoch: EpochId,
    interval_epochs: u64,
    count: usize,
    salt_seed: &[u8; 32],
) -> Result<Vec<PreSignedHeartbeat>, &'static str> {
    if count == 0 || count > MAX_PRESIGNED_HEARTBEAT_BATCH {
        return Err("presigned heartbeat batch count must be between 1 and 120");
    }
    if interval_epochs < 60 {
        return Err("presigned heartbeat interval must be at least 60 epochs");
    }
    let owner = kp.address();
    let owner_pubkey = kp.public_key();
    let mut batch = Vec::with_capacity(count);
    for idx in 0..count {
        let step = (idx as u64)
            .checked_mul(interval_epochs)
            .ok_or("presigned heartbeat target epoch overflow")?;
        let target_epoch = EpochId(
            first_target_epoch
                .0
                .checked_add(step)
                .ok_or("presigned heartbeat target epoch overflow")?,
        );
        let salt_hash = domain_hash(
            "XCR.LEGACY.PRESIGNED_HB_SALT.V1",
            &[salt_seed, &(idx as u64).to_le_bytes()],
        );
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_hash.as_bytes()[..16]);
        let tx_id = heartbeat_ping_digest(chain, &owner, target_epoch, &salt);
        let sig = sign_legacy_owner(kp, &tx_id);
        batch.push(PreSignedHeartbeat {
            owner,
            owner_pubkey,
            target_epoch,
            salt,
            tx_id,
            sig,
        });
    }
    Ok(batch)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stealth_legacy_allocations_isolate_messages_and_pad_to_constant_540_bytes() {
        let spouse = StealthKeypair::from_seed(&[0x21; 32]);
        let charity = StealthKeypair::from_seed(&[0x22; 32]);
        let stranger = StealthKeypair::from_seed(&[0x23; 32]);

        let a_spouse = build_stealth_legacy_allocation(
            &spouse.meta_address(),
            7_500,
            "Thank you for every year together — Sam",
            &[0x91; 32],
        )
        .unwrap();
        let a_charity = build_stealth_legacy_allocation(
            &charity.meta_address(),
            2_500,
            "", // Empty note must still produce an indistinguishable 540-byte ciphertext!
            &[0x92; 32],
        )
        .unwrap();

        assert_eq!(a_spouse.sealed_note.len(), LEGACY_NOTE_SEALED_BYTES);
        assert_eq!(a_charity.sealed_note.len(), LEGACY_NOTE_SEALED_BYTES);
        assert_ne!(a_spouse.destination, a_charity.destination);

        // Spouse sees ONLY their 75.00% allocation + personal message:
        let (_, bps1, _, msg1) = scan_finalized_legacy_allocation(&spouse, &a_spouse).unwrap();
        assert_eq!(bps1, 7_500);
        assert_eq!(msg1, "Thank you for every year together — Sam");
        assert!(scan_finalized_legacy_allocation(&spouse, &a_charity).is_none());

        // Charity sees ONLY their 25.00% allocation + empty note:
        let (_, bps2, _, msg2) = scan_finalized_legacy_allocation(&charity, &a_charity).unwrap();
        assert_eq!(bps2, 2_500);
        assert_eq!(msg2, "");
        assert!(scan_finalized_legacy_allocation(&charity, &a_spouse).is_none());

        // Stranger sees nothing at all:
        assert!(scan_finalized_legacy_allocation(&stranger, &a_spouse).is_none());
        assert!(scan_finalized_legacy_allocation(&stranger, &a_charity).is_none());
    }

    #[test]
    fn the_claim_witness_does_not_open_the_personal_note() {
        let heir = StealthKeypair::from_seed(&[0x31; 32]);
        let a = build_stealth_legacy_allocation(&heir.meta_address(), 10_000, "hi", &[0x93; 32])
            .unwrap();
        let (_, _, stealth_tweak, msg) = scan_finalized_legacy_allocation(&heir, &a).unwrap();
        assert_eq!(msg, "hi");
        // `stealth_tweak` is published when the output is claimed; it must not open the note (XCR-07).
        assert_eq!(
            open_legacy_note_512(&stealth_tweak, &a.destination, &a.sealed_note),
            None
        );
        assert_eq!(
            open_stealth_allocation_note(&stealth_tweak, &a.destination, &a.sealed_note),
            None
        );
    }

    #[test]
    fn build_presigned_heartbeat_batch_validates_bounds_and_produces_verifiable_schedule() {
        let chain = crate::TEST_CHAIN;
        let mut kp = crate::keys::account_keypair(&[0x44; 32]);
        let seed = [0x88; 32];

        assert!(
            build_presigned_heartbeat_batch(&chain, &mut kp, EpochId(1_000), 43_200, 0, &seed)
                .is_err()
        );
        assert!(
            build_presigned_heartbeat_batch(
                &chain,
                &mut kp,
                EpochId(1_000),
                43_200,
                MAX_PRESIGNED_HEARTBEAT_BATCH + 1,
                &seed,
            )
            .is_err()
        );
        assert!(
            build_presigned_heartbeat_batch(&chain, &mut kp, EpochId(1_000), 59, 12, &seed)
                .is_err()
        );
        assert!(
            build_presigned_heartbeat_batch(&chain, &mut kp, EpochId(u64::MAX - 10), 60, 2, &seed)
                .is_err()
        );

        let batch =
            build_presigned_heartbeat_batch(&chain, &mut kp, EpochId(10_000), 43_200, 12, &seed)
                .expect("12-month air-gapped batch");
        assert_eq!(batch.len(), 12);

        let mut seen_ids = std::collections::BTreeSet::new();
        let mut seen_salts = std::collections::BTreeSet::new();
        for (idx, item) in batch.iter().enumerate() {
            assert_eq!(item.owner, kp.address());
            assert_eq!(item.owner_pubkey, kp.public_key());
            assert_eq!(item.target_epoch, EpochId(10_000 + (idx as u64) * 43_200));

            let expected_salt_hash = domain_hash(
                "XCR.LEGACY.PRESIGNED_HB_SALT.V1",
                &[&seed, &(idx as u64).to_le_bytes()],
            );
            assert_eq!(&item.salt[..], &expected_salt_hash.as_bytes()[..16]);
            assert_eq!(
                item.tx_id,
                heartbeat_ping_digest(&chain, &item.owner, item.target_epoch, &item.salt)
            );
            assert!(crate::vault::verify_owner_sig(
                &item.owner,
                &item.owner_pubkey,
                &item.tx_id,
                &item.sig
            ));
            assert!(seen_ids.insert(item.tx_id));
            assert!(seen_salts.insert(item.salt));
        }
    }
}
