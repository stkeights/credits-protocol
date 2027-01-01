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

//! Every catch-up sync item: its tag and the layout of its fields, one line each.
//!
//! Tags 10 to 12 were never given to an item this release reads. Tag 15 (`EpochProof`) is
//! retired: it carried a peer's word for the state root and its claimed work, with no
//! certificate behind either (audit finding XCR-04). An item from a newer release
//! is kept as [`SyncItem::Unrecognized`] by its frame (`SyncItem::decode_framed`) and never
//! reaches this table.
//!
//! To add an item, add its variant to [`SyncItem`] and one line here with a new tag.

use alloc::vec::Vec;
use xcr_codec::wire::WireError;
use xcr_codec::wire_table;
use xcr_consensus::COMMITTEE_DECODE_BOUND;
use xcr_contracts::wire::{
    Addr, Amt, Bundle, Bytes, Epoch, Hash, I128, List8, List32, NonEmptyBytes, Pubkey, Raw, U8,
    U64, Unique32,
};

use super::fields::{
    Account, AgileKem, EpochWorkWitnessCodec, HandoverCert, Header, Reserves, SEAT, SealCert,
    SealShares, Share,
};
use super::*;

wire_table! {
    SyncItem, delegates(encode_unrecognized, decode_unrecognized, unrecognized_len, try_encode: try_encode_unrecognized);
    1 => Header {
        active_epoch: Epoch, settled_epoch: Epoch, active_epoch_seed: Hash,
        circulating_supply: Amt, total_burned: Amt, endurance_balance: Amt,
        unsettled_fee_bits: I128, seal_time_unix: U64,
    },
    2 => CommitteeMember { address: Addr, public_key: Pubkey, weight: U64 },
    3 => ActiveShare { share: Share, author_pubkey: Pubkey, reward_pubkey: Pubkey },
    4 => Account { address: Addr, public_key: Pubkey, state: Account },
    5 => StealthUtxo { address: Addr, amount: Amt },
    6 => SpentNullifier(nullifier: Hash),
    7 => FinalizedTx(tx_id: Hash),
    8 => KeyBundle { address: Addr, bundle: Bundle },
    9 => ValidatorKeyBundle(bundle: Bundle),
    13 => ContractRecord(record: NonEmptyBytes(MAX_SYNC_CONTRACT_RECORD_BYTES)),
    14 => MinerBalance { address: Addr, amount: Amt },
    16 => GenesisSealLink {
        header: Header, shares: SealShares,
        next_committee: List32(0..=COMMITTEE_DECODE_BOUND, SEAT),
    },
    17 => SealLink {
        header: Header, certificate: SealCert,
        next_committee: List32(0..=COMMITTEE_DECODE_BOUND, SEAT),
    },
    18 => SealBody {
        epoch: Epoch, ops: Unique32(0..=MAX_SEAL_OPS, Hash), reserves: Reserves,
        settled_fees: Amt, shares: SealShares,
    },
    19 => HandoverSealLink {
        header: Header, handover: HandoverCert,
        next_committee: List32(0..=COMMITTEE_DECODE_BOUND, SEAT),
    },
    20 => StealthOutputV3 {
        one_time_address: Addr,
        kem_ciphertext: AgileKem,
        ephemeral_x25519: Raw,
        view_tag: U8,
        memo_encrypted: Bytes(crate::rpc::MAX_STEALTH_MEMO_V3_BYTES),
        janus_tag: Raw,
        out_ciphertext: Bytes(xcr_crypto::MAX_STEALTH_OUT_CIPHERTEXT_BYTES),
        epoch: Epoch,
    },
    21 => SnapshotPageProof {
        snapshot_pages_root: Hash,
        total_pages: U64,
        page_index: U64,
        siblings: List8(0..=MAX_SNAPSHOT_PAGE_PROOF_DEPTH, Hash),
    } if page_index < total_pages,
    22 => EpochWorkWitness {
        epoch: Epoch,
        witness: EpochWorkWitnessCodec,
    },
    // An unrecognised item has no tag of its own: it is the bytes it arrived as. `0` is
    // never read here, because a frame with an unknown tag is kept before the table is asked.
    0 => [Unrecognized] via super::sync_item_table::unrecognized,
}

/// The item kept from a newer release, written back exactly as it arrived.
pub(super) mod unrecognized {
    use super::SyncItem;
    use alloc::vec::Vec;
    use xcr_codec::wire::WireError;

    pub(crate) fn unrecognized_len(item: &SyncItem) -> usize {
        match item {
            SyncItem::Unrecognized { body, .. } => body.len(),
            _ => 0,
        }
    }

    pub(crate) fn encode_unrecognized(item: &SyncItem, out: &mut Vec<u8>) {
        if let SyncItem::Unrecognized { body, .. } = item {
            out.extend_from_slice(body);
        }
    }

    pub(crate) fn try_encode_unrecognized(
        item: &SyncItem,
        out: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        if let SyncItem::Unrecognized { body, .. } = item {
            if body.is_empty() {
                return Err(WireError::LengthUnderflow { len: 0, min: 1 });
            }
            if body.len() > crate::p2p::MAX_SYNC_CONTRACT_RECORD_BYTES {
                return Err(WireError::LengthOverflow {
                    len: body.len(),
                    max: crate::p2p::MAX_SYNC_CONTRACT_RECORD_BYTES,
                });
            }
            out.extend_from_slice(body);
        }
        Ok(())
    }

    pub(crate) fn decode_unrecognized(_tag: u8, _bytes: &[u8]) -> Option<SyncItem> {
        None
    }
}

const _: () = {
    let mut i = 0;
    while i < TAGS.len() {
        let tag = TAGS[i].0;
        assert!(tag != 0, "tag 0 is reserved for Unrecognized");
        assert!(tag != 15, "tag 15 (EpochProof) is permanently retired");
        let mut j = i + 1;
        while j < TAGS.len() {
            assert!(TAGS[j].0 != tag, "duplicate active SyncItem tag");
            j += 1;
        }
        i += 1;
    }
};

/// Whether this release reads items with tag `tag`. A frame starting with one of these that
/// fails to decode is corrupt, not new.
pub(super) fn is_known_tag(tag: u8) -> bool {
    TAGS.iter().any(|&(known, _)| known == tag)
}

impl SyncItem {
    /// Checked version of [`Self::encode_into`] returning [`WireError`] instead of panicking when
    /// any field violates its wire bounds. Leaves `out` unchanged on error.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        if let Self::SnapshotPageProof {
            total_pages,
            page_index,
            ..
        } = self
            && *page_index >= *total_pages
        {
            return Err(WireError::InvalidDiscriminant(21));
        }
        try_encode_into(self, out)
    }

    /// Checked version of [`Self::encode_into`] returning the newly encoded bytes.
    pub fn try_encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        self.try_encode_into(&mut out)?;
        Ok(out)
    }

    /// Appends the item: its tag and its fields.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        encode_into(self, out);
    }

    /// Exact length of [`Self::encode_into`]. Paging budgets rely on it.
    #[inline]
    pub fn encoded_len(&self) -> usize {
        size_hint(self)
    }

    /// Reads one item starting at `pos` and moves `pos` past it.
    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        decode_from(bytes, pos)
    }
}
