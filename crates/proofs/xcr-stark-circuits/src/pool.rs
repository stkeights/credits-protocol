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

//! **Quantum-safe shielded pool: keys, notes, the note tree and viewing keys**
//! (`docs/QUANTUM_READINESS.md` §6.7, stage 4). The spend proof itself is in [`crate::pool_air`].
//!
//! Everything is built from RPO (inside proofs), SHA-256 and SHAKE256 (outside proofs) and
//! ML-KEM-768 (note encryption). There are no elliptic curves anywhere.
//!
//! **Keys** (all derived from one 32-byte wallet seed):
//! - `ask`, the *spend secret* (4 field elements). Only `ak = H(ask)` enters the address, and a
//!   spend proves knowledge of `ask` in zero knowledge: there is no public key to reveal, so
//!   spends stay unlinkable.
//! - `nk`, the *nullifier key*: marks this wallet's notes as spent.
//! - An ML-KEM-768 key pair for receiving encrypted notes.
//!
//! **Address:** `owner = H(ak, H(nk))` plus the ML-KEM encapsulation key.
//!
//! **Note:** a value `v < 2^60` sent to `owner` with secret randomness `r` (3 field elements).
//! Its commitment `cm = H(owner, v, r)` is a leaf of the pool's append-only RPO Merkle tree.
//! Spending reveals the nullifier `nf = H(cm, nk; position)` and nothing else about the note.
//!
//! **Viewing keys:**
//! - [`IncomingViewingKey`] (`owner` and the ML-KEM decryption key) finds and decrypts every
//!   note sent to the wallet.
//! - [`FullViewingKey`] adds `nk`, so it also recognises the wallet's own spends, which is
//!   enough to audit the full balance and history.
//! - Neither can spend: that needs `ask`, which no viewing key contains (it isn't even
//!   derivable from `ak`, since RPO is one way).

use alloc::vec::Vec;
use core::ops::Deref;

use xcr_crypto::domain_hash;

use xcr_stark::field::{Fp, P};

#[cfg(test)]
use xcr_stark::rpo::Digest;

/// RAII wrapper volatile-zeroizing every column of a secret STARK witness trace on drop
/// (including early `Err` returns and unwinding paths).
pub(crate) struct ZeroizeMatrix<T: Copy + Default>(pub Vec<Vec<T>>);

impl<T: Copy + Default> Deref for ZeroizeMatrix<T> {
    type Target = [Vec<T>];
    #[inline]
    fn deref(&self) -> &[Vec<T>] {
        &self.0
    }
}

impl<T: Copy + Default> Drop for ZeroizeMatrix<T> {
    fn drop(&mut self) {
        for col in &mut self.0 {
            xcr_crypto::zeroize_slice(col);
        }
    }
}

#[inline]
pub(super) fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    xcr_crypto::ct_eq_slice(a, b)
}

#[inline]
pub(crate) fn zeroize_fp4(arr: &mut [Fp; 4]) {
    xcr_crypto::zeroize_slice(arr);
}

#[inline]
pub(super) fn zeroize_bytes(buf: &mut [u8]) {
    xcr_crypto::zeroize_bytes(buf);
}

pub(super) fn fp4_from(tag: &str, seed: &[u8; 32]) -> [Fp; 4] {
    let mut out = [Fp::ZERO; 4];
    let mut counter = 0u64;
    let mut i = 0;
    while i < 4 {
        let h = domain_hash(tag, &[seed, &counter.to_le_bytes()]);
        counter += 1;
        for chunk in h.0.as_chunks::<8>().0 {
            let v = u64::from_le_bytes(*chunk);
            if v < P && i < 4 {
                out[i] = Fp::new(v);
                i += 1;
            }
        }
    }
    out
}

mod emergency_exit;
mod keys;
mod note_tree;
mod notes;
mod viewing_keys;

pub use emergency_exit::{
    BACKUP_NOTE_ERA_DEPTH, BackupNoteTree384, EMERGENCY_EXIT_BINDING_DOMAIN,
    EMERGENCY_EXIT_M31_AIR_ID, EmergencyExitM31Air, EmergencyExitOpening, EmergencyExitProof,
    EmergencyExitStatement, EmergencyExitWitness, M31_DIGEST_ELEMS, M31_DOMAIN_EXIT_NF,
    M31_DOMAIN_OWNER, M31_HASH_WIDTH, M31_PERM_ROUNDS, M31Digest, RPO_SUNSET_ASK_AUTH_AIR_ID,
    SunsetTrigger, TurnstileSunsetCondition, backup_empty_root, backup_note_commitment,
    backup_root_from_path_u64, derive_emergency_m31_keys, derive_rpo_sunset_nk_m31,
    emergency_exit_binding, encode_exit_context_m31, m31_apply_round, m31_compress,
    m31_digest_from_bytes, m31_digest_to_bytes, m31_exit_nullifier, m31_linear_layer,
    m31_owner_commitment, m31_permute, m31_round_constants, prove_emergency_exit,
    prove_emergency_exit_with_params, prove_rpo_sunset_ask_auth, prove_rpo_sunset_ask_auth_default,
    verify_emergency_exit, verify_emergency_exit_with_params, verify_rpo_sunset_ask_auth,
};

pub use keys::{
    AK_DOMAIN, DIVERSIFIER_BYTES, DIVERSIFY_OWNER_DOMAIN, DIVERSIFY_OWNER_RPO_DOMAIN,
    LEGACY_SWEEP_KEY_PREFIX, LK_DOMAIN, LegacySweepKey, NKC_DOMAIN, OWNER_DOMAIN, ShieldedAddress,
    SpendingKey, compute_legacy_pool_commitment, diversifier_to_fps, diversify_owner,
    legacy_auth_key, nullifier_key_commitment, owner_of, spend_auth_key,
};
pub use note_tree::{
    CLEAN_SET_DEPTH, DEFAULT_ERA_COMPACTION_GRACE_EPOCHS, EraCompactionPolicy, MAX_NOTE_ERA,
    MAX_NOTE_TREE_DEPTH, MultiEraNoteForest, NoteFrontier, NoteTree, NoteTreeError,
    RETIRED_ERA_ARCHIVE_DOMAIN, RETIRED_ERA_ARCHIVE_ROOT_BYTES, RetiredEraArchiveRoot, TREE_DEPTH,
    anchor_key, root_from_path, root_from_path_u64,
};
pub use notes::{
    ASSET_CM_DOMAIN, ASSET_ID_DOMAIN, CM_DOMAIN, COMPACT_NOTE_HEADER_BYTES, CompactNoteHeader,
    DEFAULT_SCRIPT_ROOT, EncryptedNote, MAX_ASSET_MEMO_BYTES, MAX_MEMO_BYTES, MAX_NOTE_VALUE,
    MAX_OUT_CIPHERTEXT_BYTES, MEMO_PADDED_BYTES, NATIVE_ASSET_ID, NF_DOMAIN,
    NOTE_HYBRID_SHARED_V3_DOMAIN, NOTE_PLAINTEXT_BYTES, Note, PQ_VIEW_TAG_V3_DOMAIN,
    RECIPIENT_VIEW_TAG_DOMAIN, VALUE_BITS, asset_digest, cheap_kex_view_tag, compact_view_tag,
    create_note, create_note_v3, create_note_v3_with_asset, create_note_with_asset,
    derive_note_shared_secret_v3, digest_bytes, digest_from_bytes, global_position,
    note_commitment, note_commitment_with_asset, note_view_tag, nullifier, nullifier_domain,
    nullifier_global, nullifier_in_era, pq_view_tag_v3, split_global_position,
};
pub use viewing_keys::{FullViewingKey, IncomingViewingKey};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_reach_their_recipient_only() {
        let alice = SpendingKey::from_seed(&[1; 32]);
        let bob = SpendingKey::from_seed(&[2; 32]);
        let (note, enc) = create_note(&bob.address(), 1234, b"lunch", &[9; 32]).unwrap();
        let ivk = bob.incoming_viewing_key();
        assert_eq!(ivk.decrypt(&enc), Some(note.clone()));
        assert_eq!(alice.incoming_viewing_key().decrypt(&enc), None);

        // Viewing keys survive export, and the full key recognises the wallet's own spends.
        let ivk2 = IncomingViewingKey::from_bytes(&ivk.to_bytes()).unwrap();
        assert_eq!(ivk2.decrypt(&enc), Some(note.clone()));
        let fvk = FullViewingKey::from_bytes(&bob.full_viewing_key().to_bytes()).unwrap();
        let nf = nullifier(&note.commitment(), &bob.nk, 7);
        assert!(fvk.is_own_spend(&note, 7, &nf));
        assert!(!fvk.is_own_spend(&note, 8, &nf));
        assert!(!alice.full_viewing_key().is_own_spend(&note, 7, &nf));

        // Tampering with the ciphertext or the commitment is detected.
        let mut bad = enc.clone();
        bad.payload[0] ^= 1;
        assert_eq!(ivk.decrypt(&bad), None);
        let mut bad = enc.clone();
        bad.cm[0] += Fp::ONE;
        assert_eq!(ivk.decrypt(&bad), None);
        assert!(create_note(&bob.address(), MAX_NOTE_VALUE + 1, b"", &[1; 32]).is_none());
    }

    #[test]
    fn tree_paths_lead_to_the_root() {
        let mut tree = NoteTree::new();
        let empty_root = tree.root();
        let cms: Vec<Digest> = (0..5u64).map(|i| [Fp::new(i + 1); 4]).collect();
        for cm in &cms {
            tree.append(*cm).unwrap();
        }
        assert_ne!(tree.root(), empty_root);
        for (i, cm) in cms.iter().enumerate() {
            let path = tree.path(i as u64).unwrap();
            assert_eq!(path.len(), TREE_DEPTH);
            assert_eq!(root_from_path(cm, i as u32, &path), tree.root());
            assert_ne!(root_from_path(cm, i as u32 ^ 1, &path), tree.root());
        }
        assert!(tree.path(5).is_none());
    }
}

#[cfg(test)]
mod frontier_tests {
    use super::*;

    #[test]
    fn the_frontier_matches_the_full_tree() {
        let mut tree = NoteTree::new();
        let mut frontier = NoteFrontier::default();
        assert_eq!(frontier.root(), tree.root());
        for i in 0..40u64 {
            let leaf = [Fp::new(i * 3 + 1), Fp::new(i), Fp::new(7), Fp::new(9)];
            assert_eq!(
                frontier.append(leaf),
                Some(tree.append(leaf).unwrap() as u32)
            );
            assert_eq!(frontier.root(), tree.root(), "after {} leaves", i + 1);
            assert_eq!(
                NoteFrontier::from_bytes(&frontier.to_bytes()),
                Some(frontier.clone())
            );
        }

        // Multi-era forest (#17) preserves historical era roots across rollovers:
        let mut forest = MultiEraNoteForest::new();
        let (era0, pos0) = forest.append([Fp::new(42); 4]).unwrap();
        assert_eq!((era0, pos0), (0, 0));
        let root_era0 = forest.active_frontier.root();
        let (era1, _) = forest.rollover_era().unwrap();
        assert_eq!(era1, 1);
        let (era1_b, pos1) = forest.append([Fp::new(99); 4]).unwrap();
        assert_eq!((era1_b, pos1), (1, 0));
        assert!(forest.accepts_root(&root_era0));
        assert!(forest.accepts_root(&forest.active_frontier.root()));
    }
}
