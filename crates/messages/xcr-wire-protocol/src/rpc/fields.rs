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

//! Field codecs for RPC messages, beside the general ones in `xcr_contracts::wire`. The
//! codecs of the wire record structs are next to the structs, in the module of their topic.

use alloc::boxed::Box;
use alloc::vec::Vec;
use xcr_codec::wire::WireError;
use xcr_contracts::wire::{
    Addr, Bytes, Bytes16, Codec, NonEmptyBytes, Raw, SampleMode, Sampler, U8, U16, U32, U64,
};

use super::wire::{
    COMPACT_STEALTH_HEADER_BYTES, MAX_BATCH_AUCTION_ORDERS_PER_RPC,
    MAX_CLEAR_BATCH_AUCTION_ORDERS_WIRE_BYTES, MAX_COOKIE_INNER_BYTES, MAX_OMR_DIGEST_BYTES,
    MAX_PQ_NOTE_WIRE_BYTES, MAX_PQ_POOL_TX_BYTES, MAX_SIGNED_BATCH_AUCTION_ORDER_WIRE_BYTES,
    OMR_WIRE_MAGIC, PQ_POOL_NOTES_PER_PAGE, PQ_POOL_PAGE_BYTES, is_valid_omr_digest_wire_bytes,
};
use super::{CompactStealthHeaderWire, NodeRpcRequest};
use crate::rpc_inheritance::{
    FinalizedEntry, FinalizedLegacyEntryWire, MAX_FINALIZED_LEGACY_PAGE,
    MAX_FINALIZED_LEGACY_PAGE_BYTES,
};

/// A byte that may be at most the given value: a status or a small count.
pub(crate) struct AtMost(pub u8);
impl Codec<u8> for AtMost {
    fn put(&self, value: &u8, out: &mut Vec<u8>) {
        out.push(*value);
    }
    fn try_put(&self, value: &u8, out: &mut Vec<u8>) -> Result<(), WireError> {
        if *value > self.0 {
            return Err(WireError::InvalidDiscriminant(*value));
        }
        out.push(*value);
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<u8> {
        U8.take(bytes, pos).filter(|v| *v <= self.0)
    }
    fn len(&self, _: &u8) -> usize {
        1
    }
    fn sample(&self, s: &mut Sampler) -> u8 {
        (s.next() % (u64::from(self.0) + 1)) as u8
    }
}

/// Tag of [`NodeRpcRequest::WithCookie`].
const WITH_COOKIE_TAG: u8 = 175;
/// Tag of [`NodeRpcRequest::WithAdminToken`].
const WITH_ADMIN_TOKEN_TAG: u8 = 193;
/// Retired tag of `UnlockMainnetGenesis` (loopback-only; refused inside `WithCookie`).
const UNLOCK_MAINNET_GENESIS_TAG: u8 = 7;
/// Tag of [`NodeRpcRequest::UnlockGenesisWithHeaders`].
const UNLOCK_GENESIS_WITH_HEADERS_TAG: u8 = 190;

/// The request a cookie wraps: its encoded bytes with a `u32` length. It may not wrap another
/// `WithCookie`, `WithAdminToken`, or loopback-only genesis unlock requests (`7` / `190`).
pub(crate) struct CookieInner;
impl Codec<Box<NodeRpcRequest>> for CookieInner {
    fn put(&self, value: &Box<NodeRpcRequest>, out: &mut Vec<u8>) {
        Bytes(MAX_COOKIE_INNER_BYTES).put(&value.encode(), out);
    }
    fn try_put(&self, value: &Box<NodeRpcRequest>, out: &mut Vec<u8>) -> Result<(), WireError> {
        let encoded = value.try_encode()?;
        if let Some(
            tag @ (WITH_COOKIE_TAG
            | WITH_ADMIN_TOKEN_TAG
            | UNLOCK_MAINNET_GENESIS_TAG
            | UNLOCK_GENESIS_WITH_HEADERS_TAG),
        ) = encoded.first().copied()
        {
            return Err(WireError::InvalidDiscriminant(tag));
        }
        Bytes(MAX_COOKIE_INNER_BYTES).try_put(&encoded, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Box<NodeRpcRequest>> {
        let inner = Bytes(MAX_COOKIE_INNER_BYTES).take(bytes, pos)?;
        if matches!(
            inner.first(),
            Some(
                &WITH_COOKIE_TAG
                    | &WITH_ADMIN_TOKEN_TAG
                    | &UNLOCK_MAINNET_GENESIS_TAG
                    | &UNLOCK_GENESIS_WITH_HEADERS_TAG
            )
        ) {
            return None;
        }
        NodeRpcRequest::decode(&inner).map(Box::new)
    }
    fn len(&self, value: &Box<NodeRpcRequest>) -> usize {
        4 + value.encoded_size_hint()
    }
    fn sample(&self, s: &mut Sampler) -> Box<NodeRpcRequest> {
        Box::new(match s.mode {
            SampleMode::Smallest => NodeRpcRequest::GetStatus,
            SampleMode::Typical => NodeRpcRequest::GetAccount {
                address: Addr.sample(s),
            },
            SampleMode::Largest => NodeRpcRequest::PqPoolTransact {
                tx_bytes: s.bytes(MAX_PQ_POOL_TX_BYTES),
            },
        })
    }
}

/// Encrypted pool notes in a `NodeRpcResponse::PqPoolNotes` page, enforcing both
/// [`PQ_POOL_NOTES_PER_PAGE`] and [`PQ_POOL_PAGE_BYTES`] (96 KiB) on decode.
pub(crate) struct PqPoolNotesList;
impl Codec<Vec<Vec<u8>>> for PqPoolNotesList {
    fn put(&self, value: &Vec<Vec<u8>>, out: &mut Vec<u8>) {
        let count = value.len().min(usize::from(u16::MAX)) as u16;
        U16.put(&count, out);
        for note in value.iter().take(usize::from(count)) {
            Bytes16(MAX_PQ_NOTE_WIRE_BYTES).put(note, out);
        }
    }
    fn try_put(&self, value: &Vec<Vec<u8>>, out: &mut Vec<u8>) -> Result<(), WireError> {
        let max_count = PQ_POOL_NOTES_PER_PAGE.min(usize::from(u16::MAX));
        if value.len() > max_count {
            return Err(WireError::LengthOverflow {
                len: value.len(),
                max: max_count,
            });
        }
        let count = u16::try_from(value.len()).map_err(|_| WireError::LengthOverflow {
            len: value.len(),
            max: max_count,
        })?;
        let start = out.len();
        U16.try_put(&count, out)?;
        let body_start = out.len();
        for note in value {
            if let Err(err) = Bytes16(MAX_PQ_NOTE_WIRE_BYTES).try_put(note, out) {
                out.truncate(start);
                return Err(err);
            }
            let used = out.len() - body_start;
            if used > PQ_POOL_PAGE_BYTES {
                out.truncate(start);
                return Err(WireError::LengthOverflow {
                    len: used,
                    max: PQ_POOL_PAGE_BYTES,
                });
            }
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<Vec<u8>>> {
        let count = usize::from(U16.take(bytes, pos)?);
        if count > PQ_POOL_NOTES_PER_PAGE || count > bytes.len().saturating_sub(*pos) / 2 {
            return None;
        }
        let start = *pos;
        let mut notes = Vec::with_capacity(count);
        for _ in 0..count {
            notes.push(Bytes16(MAX_PQ_NOTE_WIRE_BYTES).take(bytes, pos)?);
            if *pos - start > PQ_POOL_PAGE_BYTES {
                return None;
            }
        }
        Some(notes)
    }
    fn len(&self, value: &Vec<Vec<u8>>) -> usize {
        2 + value.iter().map(|n| 2 + n.len()).sum::<usize>()
    }
    fn min_encoded_bytes(&self) -> usize {
        2
    }
    fn sample(&self, s: &mut Sampler) -> Vec<Vec<u8>> {
        let target = match s.mode {
            SampleMode::Smallest => 0,
            SampleMode::Typical => (1 + (s.next() as usize % 8)).min(PQ_POOL_NOTES_PER_PAGE),
            SampleMode::Largest => PQ_POOL_NOTES_PER_PAGE,
        };
        let mut notes = Vec::with_capacity(target);
        let mut used = 0usize;
        while notes.len() < target {
            let note = Bytes16(MAX_PQ_NOTE_WIRE_BYTES).sample(s);
            let step = 2 + note.len();
            if used.saturating_add(step) > PQ_POOL_PAGE_BYTES {
                break;
            }
            used += step;
            notes.push(note);
        }
        notes
    }
}

/// Finalized legacy entries in a `NodeRpcResponse::FinalizedLegacyPage`, enforcing both
/// [`MAX_FINALIZED_LEGACY_PAGE`] and [`MAX_FINALIZED_LEGACY_PAGE_BYTES`] (96 KiB) on decode.
pub(crate) struct FinalizedLegacyList;
impl Codec<Vec<FinalizedLegacyEntryWire>> for FinalizedLegacyList {
    fn put(&self, value: &Vec<FinalizedLegacyEntryWire>, out: &mut Vec<u8>) {
        let count = value.len().min(usize::from(u8::MAX)) as u8;
        U8.put(&count, out);
        for entry in value.iter().take(usize::from(count)) {
            FinalizedEntry.put(entry, out);
        }
    }
    fn try_put(
        &self,
        value: &Vec<FinalizedLegacyEntryWire>,
        out: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        let max_count = MAX_FINALIZED_LEGACY_PAGE.min(usize::from(u8::MAX));
        if value.len() > max_count {
            return Err(WireError::LengthOverflow {
                len: value.len(),
                max: max_count,
            });
        }
        let count = u8::try_from(value.len()).map_err(|_| WireError::LengthOverflow {
            len: value.len(),
            max: max_count,
        })?;
        let start = out.len();
        U8.try_put(&count, out)?;
        let body_start = out.len();
        for entry in value {
            if let Err(err) = FinalizedEntry.try_put(entry, out) {
                out.truncate(start);
                return Err(err);
            }
            let used = out.len() - body_start;
            if used > MAX_FINALIZED_LEGACY_PAGE_BYTES {
                out.truncate(start);
                return Err(WireError::LengthOverflow {
                    len: used,
                    max: MAX_FINALIZED_LEGACY_PAGE_BYTES,
                });
            }
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<FinalizedLegacyEntryWire>> {
        let count = usize::from(U8.take(bytes, pos)?);
        let min_entry = FinalizedEntry.min_encoded_bytes().max(1);
        if count > MAX_FINALIZED_LEGACY_PAGE || count > bytes.len().saturating_sub(*pos) / min_entry
        {
            return None;
        }
        let start = *pos;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(FinalizedEntry.take(bytes, pos)?);
            if *pos - start > MAX_FINALIZED_LEGACY_PAGE_BYTES {
                return None;
            }
        }
        Some(entries)
    }
    fn len(&self, value: &Vec<FinalizedLegacyEntryWire>) -> usize {
        1 + value.iter().map(|e| FinalizedEntry.len(e)).sum::<usize>()
    }
    fn min_encoded_bytes(&self) -> usize {
        1
    }
    fn sample(&self, s: &mut Sampler) -> Vec<FinalizedLegacyEntryWire> {
        let target = match s.mode {
            SampleMode::Smallest => 0,
            SampleMode::Typical => (1 + (s.next() as usize % 2)).min(MAX_FINALIZED_LEGACY_PAGE),
            SampleMode::Largest => MAX_FINALIZED_LEGACY_PAGE,
        };
        let mut entries = Vec::with_capacity(target);
        let mut used = 0usize;
        while entries.len() < target {
            let entry = FinalizedEntry.sample(s);
            let step = FinalizedEntry.len(&entry);
            if used.saturating_add(step) > MAX_FINALIZED_LEGACY_PAGE_BYTES {
                break;
            }
            used += step;
            entries.push(entry);
        }
        entries
    }
}

/// Fixed 16-byte codec for [`CompactStealthHeaderWire`] (`[S5-E3]`).
pub(crate) struct CompactStealthHeader;
impl Codec<CompactStealthHeaderWire> for CompactStealthHeader {
    fn put(&self, value: &CompactStealthHeaderWire, out: &mut Vec<u8>) {
        U64.put(&value.seq, out);
        U8.put(&value.view_tag, out);
        U8.put(&value.pq_view_tag, out);
        U32.put(&value.epoch_hint, out);
        Raw.put(&value.short_digest, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<CompactStealthHeaderWire> {
        let seq = U64.take(bytes, pos)?;
        let view_tag = U8.take(bytes, pos)?;
        let pq_view_tag = U8.take(bytes, pos)?;
        let epoch_hint = U32.take(bytes, pos)?;
        let short_digest = Raw.take(bytes, pos)?;
        Some(CompactStealthHeaderWire {
            seq,
            view_tag,
            pq_view_tag,
            epoch_hint,
            short_digest,
        })
    }
    fn len(&self, _: &CompactStealthHeaderWire) -> usize {
        COMPACT_STEALTH_HEADER_BYTES
    }
    fn min_encoded_bytes(&self) -> usize {
        COMPACT_STEALTH_HEADER_BYTES
    }
    fn sample(&self, s: &mut Sampler) -> CompactStealthHeaderWire {
        CompactStealthHeaderWire {
            seq: U64.sample(s),
            view_tag: U8.sample(s),
            pq_view_tag: U8.sample(s),
            epoch_hint: U32.sample(s),
            short_digest: Raw.sample(s),
        }
    }
}

/// A `u16` bounded inclusively to `self.0..=self.1` on both `try_put` and `take`.
pub(crate) struct RangeU16(pub u16, pub u16);
impl Codec<u16> for RangeU16 {
    fn put(&self, value: &u16, out: &mut Vec<u8>) {
        U16.put(value, out);
    }
    fn try_put(&self, value: &u16, out: &mut Vec<u8>) -> Result<(), WireError> {
        if *value < self.0 {
            return Err(WireError::LengthUnderflow {
                len: usize::from(*value),
                min: usize::from(self.0),
            });
        }
        if *value > self.1 {
            return Err(WireError::LengthOverflow {
                len: usize::from(*value),
                max: usize::from(self.1),
            });
        }
        U16.put(value, out);
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<u16> {
        U16.take(bytes, pos).filter(|&v| v >= self.0 && v <= self.1)
    }
    fn len(&self, _: &u16) -> usize {
        2
    }
    fn min_encoded_bytes(&self) -> usize {
        2
    }
    fn sample(&self, s: &mut Sampler) -> u16 {
        match s.mode {
            SampleMode::Smallest => self.0,
            SampleMode::Largest => self.1,
            SampleMode::Typical => {
                let span = u64::from(self.1.saturating_sub(self.0)).saturating_add(1);
                self.0.saturating_add((s.next() % span) as u16)
            }
        }
    }
}

/// A `u32` bounded inclusively to `self.0..=self.1` on both `try_put` and `take`.
pub(crate) struct RangeU32(pub u32, pub u32);
impl Codec<u32> for RangeU32 {
    fn put(&self, value: &u32, out: &mut Vec<u8>) {
        U32.put(value, out);
    }
    fn try_put(&self, value: &u32, out: &mut Vec<u8>) -> Result<(), WireError> {
        if *value < self.0 {
            return Err(WireError::LengthUnderflow {
                len: usize::try_from(*value).unwrap_or(usize::MAX),
                min: usize::try_from(self.0).unwrap_or(usize::MAX),
            });
        }
        if *value > self.1 {
            return Err(WireError::LengthOverflow {
                len: usize::try_from(*value).unwrap_or(usize::MAX),
                max: usize::try_from(self.1).unwrap_or(usize::MAX),
            });
        }
        U32.put(value, out);
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<u32> {
        U32.take(bytes, pos).filter(|&v| v >= self.0 && v <= self.1)
    }
    fn len(&self, _: &u32) -> usize {
        4
    }
    fn min_encoded_bytes(&self) -> usize {
        4
    }
    fn sample(&self, s: &mut Sampler) -> u32 {
        match s.mode {
            SampleMode::Smallest => self.0,
            SampleMode::Largest => self.1,
            SampleMode::Typical => {
                let span = u64::from(self.1.saturating_sub(self.0)).saturating_add(1);
                self.0.saturating_add((s.next() % span) as u32)
            }
        }
    }
}

/// Signed batch-auction orders inside `NodeRpcRequest::ClearBatchAuction` (`tag 107`, `MD-18`):
/// `u16` count (`1..=MAX_BATCH_AUCTION_ORDERS_PER_RPC`), each order
/// `1..=MAX_SIGNED_BATCH_AUCTION_ORDER_WIRE_BYTES` (`64 KiB + 256 B` for `HybridMultisig`), and
/// aggregate body bytes `<= MAX_CLEAR_BATCH_AUCTION_ORDERS_WIRE_BYTES` (`768 KiB - 128 B`).
pub(crate) struct BatchAuctionOrdersList;
impl Codec<Vec<Vec<u8>>> for BatchAuctionOrdersList {
    fn put(&self, value: &Vec<Vec<u8>>, out: &mut Vec<u8>) {
        let count = u16::try_from(value.len()).unwrap_or(u16::MAX);
        U16.put(&count, out);
        for order in value.iter().take(usize::from(count)) {
            let len = u32::try_from(order.len()).unwrap_or(u32::MAX);
            U32.put(&len, out);
            out.extend_from_slice(&order[..len as usize]);
        }
    }
    fn try_put(&self, value: &Vec<Vec<u8>>, out: &mut Vec<u8>) -> Result<(), WireError> {
        if value.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        let max_count = MAX_BATCH_AUCTION_ORDERS_PER_RPC.min(usize::from(u16::MAX));
        if value.len() > max_count {
            return Err(WireError::LengthOverflow {
                len: value.len(),
                max: max_count,
            });
        }
        let count = u16::try_from(value.len()).map_err(|_| WireError::LengthOverflow {
            len: value.len(),
            max: max_count,
        })?;
        let start = out.len();
        U16.try_put(&count, out)?;
        let body_start = out.len();
        for order in value {
            if let Err(err) =
                NonEmptyBytes(MAX_SIGNED_BATCH_AUCTION_ORDER_WIRE_BYTES).try_put(order, out)
            {
                out.truncate(start);
                return Err(err);
            }
            let used = out.len() - body_start;
            if used > MAX_CLEAR_BATCH_AUCTION_ORDERS_WIRE_BYTES {
                out.truncate(start);
                return Err(WireError::LengthOverflow {
                    len: used,
                    max: MAX_CLEAR_BATCH_AUCTION_ORDERS_WIRE_BYTES,
                });
            }
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<Vec<u8>>> {
        let count = usize::from(U16.take(bytes, pos)?);
        if count == 0
            || count > MAX_BATCH_AUCTION_ORDERS_PER_RPC
            || count > bytes.len().saturating_sub(*pos) / 5
        {
            return None;
        }
        let start = *pos;
        let mut orders = Vec::with_capacity(count);
        for _ in 0..count {
            orders.push(NonEmptyBytes(MAX_SIGNED_BATCH_AUCTION_ORDER_WIRE_BYTES).take(bytes, pos)?);
            if *pos - start > MAX_CLEAR_BATCH_AUCTION_ORDERS_WIRE_BYTES {
                return None;
            }
        }
        Some(orders)
    }
    fn len(&self, value: &Vec<Vec<u8>>) -> usize {
        2 + value.iter().map(|o| 4 + o.len()).sum::<usize>()
    }
    fn min_encoded_bytes(&self) -> usize {
        7
    }
    fn sample(&self, s: &mut Sampler) -> Vec<Vec<u8>> {
        let target = s.count(1, MAX_BATCH_AUCTION_ORDERS_PER_RPC);
        let mut orders = Vec::with_capacity(target);
        let mut used = 0usize;
        while orders.len() < target {
            let order = NonEmptyBytes(MAX_SIGNED_BATCH_AUCTION_ORDER_WIRE_BYTES).sample(s);
            let step = 4 + order.len();
            if !orders.is_empty()
                && used.saturating_add(step) > MAX_CLEAR_BATCH_AUCTION_ORDERS_WIRE_BYTES
            {
                break;
            }
            used = used.saturating_add(step);
            orders.push(order);
        }
        orders
    }
}

/// Raw `b"XOMR"` [`xcr_crypto::omr::OmrDigest`] wire bytes (or empty when `found == false`),
/// rejecting plaintext `XCROMR01` envelopes on decode and `try_put` without ever panicking in
/// `put` (`RA2-LOW-03`, `MD-10`).
pub(crate) struct OmrDigestBytes;
impl Codec<Vec<u8>> for OmrDigestBytes {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
        U32.put(&len, out);
        out.extend_from_slice(&value[..len as usize]);
    }
    fn try_put(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), WireError> {
        if value.len() > MAX_OMR_DIGEST_BYTES {
            return Err(WireError::LengthOverflow {
                len: value.len(),
                max: MAX_OMR_DIGEST_BYTES,
            });
        }
        if !is_valid_omr_digest_wire_bytes(value) {
            return Err(WireError::InvalidDiscriminant(
                value.first().copied().unwrap_or(0),
            ));
        }
        Bytes(MAX_OMR_DIGEST_BYTES).try_put(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(MAX_OMR_DIGEST_BYTES)
            .take(bytes, pos)
            .filter(|v| is_valid_omr_digest_wire_bytes(v))
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn min_encoded_bytes(&self) -> usize {
        4
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        match s.mode {
            SampleMode::Smallest => Vec::new(),
            SampleMode::Typical => {
                let mut out = OMR_WIRE_MAGIC.to_vec();
                out.extend_from_slice(&s.bytes(60));
                out
            }
            SampleMode::Largest => {
                let mut out = Vec::with_capacity(MAX_OMR_DIGEST_BYTES);
                out.extend_from_slice(&OMR_WIRE_MAGIC);
                out.extend_from_slice(&s.bytes(MAX_OMR_DIGEST_BYTES - OMR_WIRE_MAGIC.len()));
                out
            }
        }
    }
}
