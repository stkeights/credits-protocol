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

//! Field codecs for P2P messages and sync items, beside the general ones in
//! `xcr_contracts::wire`: socket addresses, peers, mining shares, instant payments, and the
//! consensus messages, whose bytes `xcr_consensus` defines.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use xcr_codec::wire::WireError;
use xcr_consensus::vote_batch::{MAX_CERTIFICATE_VOTES, MAX_PROOF_DEPTH};
use xcr_consensus::{
    BatchVote, COMMITTEE_DECODE_BOUND, MAX_SEAL_SIGNATURE_BYTES, MAX_VOTE_SIGNATURE_BYTES,
    SealPrecommit,
};
use xcr_contracts::consensus_tx::{
    EncryptedEnvelope, MAX_ENCRYPTED_CIPHERTEXT_BYTES, MODE_COMMIT_REVEAL,
    MODE_THRESHOLD_LWE_RESERVED,
};
pub(super) use xcr_contracts::wire::AgileKem;
use xcr_contracts::wire::{
    Addr, Amt, Bundle, Bytes, Codec, Epoch, Hash, List8, NonEmptyBytes, Opt, Pubkey, Raw,
    SampleMode, Sampler, Sig, Str, U8, U16, U32, U64, U128, Unique32, UniqueSorted32, VarU128,
    ZeroIsUnset,
};
use xcr_ponc::{
    MAX_ZK_FOLD_PROOF_BYTES, MAX_ZK_STEP_COMMITMENTS, MAX_ZK_VERIFIED_TX_COUNT, ZkFoldBatchProof,
};

use super::*;
use crate::peer::{
    MAX_PEER_DESCRIPTOR_SIG_BYTES, PEER_DESCRIPTOR_VERSION_V2, decode_socket_addr_allow_loopback,
};

/// A socket address: the byte 4 and an IPv4 address, or the byte 6 and an IPv6 address, then
/// the port.
pub(super) struct SockAddr;
impl Codec<SocketAddr> for SockAddr {
    fn put(&self, value: &SocketAddr, out: &mut Vec<u8>) {
        encode_socket_addr(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SocketAddr> {
        decode_socket_addr_allow_loopback(bytes, pos)
    }
    fn len(&self, value: &SocketAddr) -> usize {
        match value {
            SocketAddr::V4(_) => 7,
            SocketAddr::V6(_) => 19,
        }
    }
    fn min_encoded_bytes(&self) -> usize {
        7
    }
    fn sample(&self, s: &mut Sampler) -> SocketAddr {
        let port = ((s.next() % u64::from(u16::MAX - 1)) as u16) + 1;
        let ip = if s.next() & 1 == 0 {
            let mut o = (s.next() as u32).to_be_bytes();
            // Avoid unspecified (0.x), loopback (127.x), multicast (224..=239).
            if matches!(o[0], 0 | 127 | 224..=239) {
                o[0] = 203;
            }
            IpAddr::V4(Ipv4Addr::from(o))
        } else {
            let mut segs = [0u16; 8];
            for seg in &mut segs {
                *seg = s.next() as u16;
            }
            // Use 2001:db8::/32 documentation prefix to avoid unspecified/loopback/multicast/v4-mapped.
            segs[0] = 0x2001;
            segs[1] = 0x0db8;
            IpAddr::V6(Ipv6Addr::from(segs))
        };
        SocketAddr::new(ip, port)
    }
}

/// A peer descriptor: version, address, static keys, socket address, metadata and signature.
pub(super) struct Peer;
impl Codec<PeerDescriptor> for Peer {
    fn put(&self, value: &PeerDescriptor, out: &mut Vec<u8>) {
        value.encode_into(out);
    }
    fn try_put(&self, value: &PeerDescriptor, out: &mut Vec<u8>) -> Result<(), WireError> {
        value.try_encode_into(out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<PeerDescriptor> {
        PeerDescriptor::decode_from(bytes, pos)
    }
    fn len(&self, value: &PeerDescriptor) -> usize {
        value.encoded_len()
    }
    fn min_encoded_bytes(&self) -> usize {
        PeerDescriptor::MIN_ENCODED_LEN
    }
    fn sample(&self, s: &mut Sampler) -> PeerDescriptor {
        let sig_len = match s.mode {
            SampleMode::Smallest => 0,
            SampleMode::Typical => 65,
            SampleMode::Largest => MAX_PEER_DESCRIPTOR_SIG_BYTES,
        };
        PeerDescriptor {
            protocol_version: PEER_DESCRIPTOR_VERSION_V2,
            address: Addr.sample(s),
            static_x25519: Raw.sample(s),
            static_pq_commit: Hash.sample(s),
            socket_addr: SockAddr.sample(s),
            capabilities: U64.sample(s),
            timestamp_unix: U64.sample(s),
            signature: s.bytes(sig_len),
        }
    }
}

/// A list with a `u32` count bounded by `self.1` on both `take()` and `sample()`.
pub(super) struct PacketBounded<C>(pub C, pub usize);
impl<T, C: Codec<T>> Codec<Vec<T>> for PacketBounded<C> {
    fn put(&self, value: &Vec<T>, out: &mut Vec<u8>) {
        let count = u32::try_from(value.len()).unwrap_or(u32::MAX);
        U32.put(&count, out);
        for item in value {
            self.0.put(item, out);
        }
    }
    fn try_put(&self, value: &Vec<T>, out: &mut Vec<u8>) -> Result<(), WireError> {
        let max = self.1.min(u32::MAX as usize);
        if value.len() > max {
            return Err(WireError::LengthOverflow {
                len: value.len(),
                max,
            });
        }
        let count = u32::try_from(value.len()).map_err(|_| WireError::LengthOverflow {
            len: value.len(),
            max,
        })?;
        let start = out.len();
        U32.try_put(&count, out)?;
        for item in value {
            if let Err(err) = self.0.try_put(item, out) {
                out.truncate(start);
                return Err(err);
            }
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<T>> {
        let count = U32.take(bytes, pos)? as usize;
        let min_item = self.0.min_encoded_bytes().max(1);
        if count > self.1 || count > bytes.len().saturating_sub(*pos) / min_item {
            return None;
        }
        let mut items = Vec::with_capacity(count.min(64));
        for _ in 0..count {
            items.push(self.0.take(bytes, pos)?);
        }
        Some(items)
    }
    fn len(&self, value: &Vec<T>) -> usize {
        4 + value.iter().map(|v| self.0.len(v)).sum::<usize>()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<T> {
        let count = s.count(0, self.1);
        (0..count).map(|_| self.0.sample(s)).collect()
    }
}

/// Bytes with a `u32` length bounded by `self.0` on both `take()` and `sample()`.
pub(super) struct PacketBoundedBytes(pub usize);
impl Codec<Vec<u8>> for PacketBoundedBytes {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        push_bytes(out, value);
    }
    fn try_put(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), WireError> {
        try_push_bytes(out, value, self.0)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(self.0).take(bytes, pos)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        Bytes(self.0).sample(s)
    }
}

/// Text that may not be empty, with a `u32` length of at most the given number of bytes.
pub(super) struct NonEmptyStr(pub usize);
impl Codec<String> for NonEmptyStr {
    fn put(&self, value: &String, out: &mut Vec<u8>) {
        Str(self.0).put(value, out);
    }
    fn try_put(&self, value: &String, out: &mut Vec<u8>) -> Result<(), WireError> {
        if value.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        Str(self.0).try_put(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<String> {
        Str(self.0).take(bytes, pos).filter(|text| !text.is_empty())
    }
    fn len(&self, value: &String) -> usize {
        4 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> String {
        let len = s.length(1, self.0);
        s.text(len)
    }
}

/// The message inside a `ReliableGossip`: an encoded `P2pMessage`, never empty and never
/// another `ReliableGossip` (tag 24) or a `GossipAck` (tag 25).
pub(super) struct GossipPayload;
impl Codec<Vec<u8>> for GossipPayload {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        push_bytes(out, value);
    }
    fn try_put(&self, value: &Vec<u8>, out: &mut Vec<u8>) -> Result<(), WireError> {
        match value.first().copied() {
            None => return Err(WireError::LengthUnderflow { len: 0, min: 1 }),
            Some(tag @ (24 | 25)) => return Err(WireError::InvalidDiscriminant(tag)),
            Some(_) => {}
        }
        try_push_bytes(out, value, crate::MAX_FRAGMENTED_PACKET_BYTES)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(crate::MAX_FRAGMENTED_PACKET_BYTES)
            .take(bytes, pos)
            .filter(|payload| !matches!(payload.first(), None | Some(24 | 25)))
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = s.length(1, 4096);
        let mut payload = s.bytes(len);
        if matches!(payload[0], 24 | 25) {
            payload[0] = 1;
        }
        payload
    }
}

/// A mining share. Its work decides its layout, so it is written by hand
/// (`encode_share`, `decode_share`).
pub(super) struct Share;
impl Codec<ComputeShare> for Share {
    fn put(&self, value: &ComputeShare, out: &mut Vec<u8>) {
        encode_share(value, out);
    }
    fn try_put(&self, value: &ComputeShare, out: &mut Vec<u8>) -> Result<(), WireError> {
        try_encode_share(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<ComputeShare> {
        decode_share(bytes, pos)
    }
    fn len(&self, value: &ComputeShare) -> usize {
        share_encoded_len(value)
    }
    fn sample(&self, s: &mut Sampler) -> ComputeShare {
        let id = Hash.sample(s);
        let epoch = EpochId(s.next());
        let author = Addr.sample(s);
        let parents = UniqueSorted32(0..=8, Hash).sample(s);
        // Only CPU and proof work can name a reward address.
        let (work, may_reward) = match s.next() % 4 {
            0 => (
                WorkProof::CpuVm {
                    nonce: s.next(),
                    digest: Hash.sample(s),
                },
                true,
            ),
            1 => (
                WorkProof::RecursiveZkState {
                    verified_tx_count: s.next() as u32,
                    zk_nonce: s.next(),
                    state_root: Hash.sample(s),
                    proof_digest: Hash.sample(s),
                },
                true,
            ),
            2 => (
                WorkProof::EdgeRelay {
                    relayed_packets: s.next() as u32,
                    receipt_root: Hash.sample(s),
                },
                false,
            ),
            _ => (
                WorkProof::EarnOnlyCpu {
                    nonce: s.next(),
                    digest: Hash.sample(s),
                },
                false,
            ),
        };
        let reward = (may_reward && s.next() & 1 == 1).then(|| Addr.sample(s));
        ComputeShare {
            id,
            epoch,
            author,
            parents,
            work,
            verified_weight: s.next(),
            signal_bits: s.next() as u32,
            reward,
            vrf_anchor: Raw.sample(s),
            shard_id: U16.sample(s),
            extra_nonce: 0,
            release_digest: None,
        }
    }
}

/// A share with its author's key and the key its reward is paid to.
pub(super) const SHARE_AND_KEYS: (Share, Pubkey, Pubkey) = (Share, Pubkey, Pubkey);

/// The shares of one seal: at most [`MAX_EPOCH_SEAL_SHARES`], taking at most
/// [`MAX_SEAL_SHARES_WIRE_BYTES`] together.
pub(super) struct SealShares;
impl Codec<Vec<(ComputeShare, PublicKey, PublicKey)>> for SealShares {
    fn put(&self, value: &Vec<(ComputeShare, PublicKey, PublicKey)>, out: &mut Vec<u8>) {
        let count = u32::try_from(value.len()).unwrap_or(u32::MAX);
        U32.put(&count, out);
        for share in value {
            SHARE_AND_KEYS.put(share, out);
        }
    }
    fn try_put(
        &self,
        value: &Vec<(ComputeShare, PublicKey, PublicKey)>,
        out: &mut Vec<u8>,
    ) -> Result<(), WireError> {
        if value.len() > MAX_EPOCH_SEAL_SHARES {
            return Err(WireError::LengthOverflow {
                len: value.len(),
                max: MAX_EPOCH_SEAL_SHARES,
            });
        }
        let count = u32::try_from(value.len()).map_err(|_| WireError::LengthOverflow {
            len: value.len(),
            max: MAX_EPOCH_SEAL_SHARES,
        })?;
        let start = out.len();
        U32.try_put(&count, out)?;
        let body_start = out.len();
        for share in value {
            if let Err(err) = SHARE_AND_KEYS.try_put(share, out) {
                out.truncate(start);
                return Err(err);
            }
            let used = out.len() - body_start;
            if used > MAX_SEAL_SHARES_WIRE_BYTES {
                out.truncate(start);
                return Err(WireError::LengthOverflow {
                    len: used,
                    max: MAX_SEAL_SHARES_WIRE_BYTES,
                });
            }
        }
        Ok(())
    }
    fn take(
        &self,
        bytes: &[u8],
        pos: &mut usize,
    ) -> Option<Vec<(ComputeShare, PublicKey, PublicKey)>> {
        let count = U32.take(bytes, pos)? as usize;
        if count > MAX_EPOCH_SEAL_SHARES
            || count > bytes.len().saturating_sub(*pos) / MIN_SHARE_TUPLE_WIRE_BYTES
        {
            return None;
        }
        let start = *pos;
        let mut shares = Vec::with_capacity(count);
        for _ in 0..count {
            shares.push(SHARE_AND_KEYS.take(bytes, pos)?);
        }
        (*pos - start <= MAX_SEAL_SHARES_WIRE_BYTES).then_some(shares)
    }
    fn len(&self, value: &Vec<(ComputeShare, PublicKey, PublicKey)>) -> usize {
        4 + seal_shares_wire_bytes(value)
    }
    fn sample(&self, s: &mut Sampler) -> Vec<(ComputeShare, PublicKey, PublicKey)> {
        let count = s.count(0, MAX_EPOCH_SEAL_SHARES);
        let mut shares = Vec::with_capacity(count);
        let mut used = 0;
        while shares.len() < count {
            let share = SHARE_AND_KEYS.sample(s);
            used += SHARE_AND_KEYS.len(&share);
            if used > MAX_SEAL_SHARES_WIRE_BYTES {
                break;
            }
            shares.push(share);
        }
        shares
    }
}

/// An instant payment (`TransactionKind::FastTransfer`) with its signature.
pub(super) struct FastTx;
impl Codec<Transaction> for FastTx {
    fn put(&self, value: &Transaction, out: &mut Vec<u8>) {
        encode_fast_tx(value, out);
    }
    fn try_put(&self, value: &Transaction, out: &mut Vec<u8>) -> Result<(), WireError> {
        try_encode_fast_tx(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Transaction> {
        decode_fast_tx(bytes, pos)
    }
    fn len(&self, value: &Transaction) -> usize {
        fast_tx_encoded_len(value)
    }
    fn sample(&self, s: &mut Sampler) -> Transaction {
        Transaction {
            version: U16.sample(s),
            shard_id: U16.sample(s),
            id: Hash.sample(s),
            kind: TransactionKind::FastTransfer {
                from: Addr.sample(s),
                to_stealth: Addr.sample(s),
                stealth_view_tag: U8.sample(s),
                amount: Amt.sample(s),
                fee: Amt.sample(s),
                nonce: s.next(),
                commitment: Hash.sample(s),
                innocence_nullifier: Opt(Hash).sample(s),
            },
            signature_bytes: Sig.sample(s),
            extensions: Bytes(match s.mode {
                SampleMode::Smallest => 0,
                SampleMode::Typical => 16,
                SampleMode::Largest => 256,
            })
            .sample(s),
        }
    }
}

/// A Bitcoin header chain: a `u16` count between [`MIN_GENESIS_CHAIN_HEADERS`] and
/// [`MAX_GENESIS_CHAIN_HEADERS`], then 80 bytes for each header.
pub(crate) struct BtcHeaders;
impl Codec<Vec<[u8; 80]>> for BtcHeaders {
    fn put(&self, value: &Vec<[u8; 80]>, out: &mut Vec<u8>) {
        encode_btc_header_chain(value, out);
    }
    fn try_put(&self, value: &Vec<[u8; 80]>, out: &mut Vec<u8>) -> Result<(), WireError> {
        try_encode_btc_header_chain(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<[u8; 80]>> {
        decode_btc_header_chain(bytes, pos)
    }
    fn len(&self, value: &Vec<[u8; 80]>) -> usize {
        btc_header_chain_encoded_len(value)
    }
    fn sample(&self, s: &mut Sampler) -> Vec<[u8; 80]> {
        let count = s.count(MIN_GENESIS_CHAIN_HEADERS, MAX_GENESIS_CHAIN_HEADERS);
        (0..count)
            .map(|_| {
                let mut header = [0u8; 80];
                s.fill(&mut header);
                header
            })
            .collect()
    }
}

/// What a seal's id commits to ([`SealHeader`]), in its fixed layout.
pub(super) struct Header;
impl Codec<SealHeader> for Header {
    fn put(&self, value: &SealHeader, out: &mut Vec<u8>) {
        value.encode_into(out);
    }
    fn try_put(&self, value: &SealHeader, out: &mut Vec<u8>) -> Result<(), WireError> {
        value.try_encode_into(out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SealHeader> {
        SealHeader::decode_from(bytes, pos)
    }
    fn len(&self, value: &SealHeader) -> usize {
        value.encoded_len()
    }
    fn min_encoded_bytes(&self) -> usize {
        SealHeader::ENCODED_LEN
    }
    fn sample(&self, s: &mut Sampler) -> SealHeader {
        let ext_len = match s.mode {
            SampleMode::Smallest => 0,
            SampleMode::Typical => 16,
            SampleMode::Largest => 256,
        };
        SealHeader {
            version: SEAL_HEADER_VERSION_V2,
            shard_id: U16.sample(s),
            epoch: EpochId(s.next()),
            epoch_seed: Hash.sample(s),
            prev_seal_id: Hash.sample(s),
            time_unix: s.next(),
            chain_domain_hash: Hash.sample(s),
            state_root: Hash.sample(s),
            cumulative_ponc_work: U128.sample(s),
            payout_root: Hash.sample(s),
            relay_context_digest: Hash.sample(s),
            body_digest: Hash.sample(s),
            next_epoch_seed: Hash.sample(s),
            next_committee_root: Hash.sample(s),
            endurance_after: Amt.sample(s),
            extensions: s.bytes(ext_len),
        }
    }
}

/// A committee seat: the member's address, its key and its voting weight.
pub(super) const SEAT: (Addr, Pubkey, U64) = (Addr, Pubkey, U64);

/// What a seal's operations are given to spend (`SealReserves`): two lists in address order.
pub(super) struct Reserves;
impl Codec<SealReserves> for Reserves {
    fn put(&self, value: &SealReserves, out: &mut Vec<u8>) {
        value.encode_into(out);
    }
    fn try_put(&self, value: &SealReserves, out: &mut Vec<u8>) -> Result<(), WireError> {
        value.try_encode_into(out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SealReserves> {
        SealReserves::decode_from(bytes, pos)
    }
    fn len(&self, value: &SealReserves) -> usize {
        value.encoded_len()
    }
    fn sample(&self, s: &mut Sampler) -> SealReserves {
        fn in_order(s: &mut Sampler, max: usize) -> Vec<Address> {
            let mut addresses: Vec<Address> =
                (0..s.count(0, max)).map(|_| Addr.sample(s)).collect();
            addresses.sort();
            addresses.dedup();
            addresses
        }
        let (pool, relay, dag_batches) = match s.mode {
            SampleMode::Smallest => (None, None, None),
            SampleMode::Typical => (
                Some(SealPoolListRef {
                    digest: Hash.sample(s),
                    spends: 2,
                    releases: 1,
                }),
                Some(SealRelayRef {
                    receipt_bundle_digest: Hash.sample(s),
                    confirm_ms: 250,
                    relay_count: 3,
                }),
                Some(SealDagOrderRef {
                    digest: Hash.sample(s),
                    wave_count: 2,
                    op_count: 4,
                }),
            ),
            SampleMode::Largest => (
                Some(SealPoolListRef {
                    digest: Hash.sample(s),
                    spends: MAX_SEAL_POOL_SPENDS as u32,
                    releases: MAX_SEAL_POOL_RELEASES as u32,
                }),
                Some(SealRelayRef {
                    receipt_bundle_digest: Hash.sample(s),
                    confirm_ms: s.next(),
                    relay_count: MAX_RELAY_RECEIPTS_PER_BUNDLE as u32,
                }),
                Some(SealDagOrderRef {
                    digest: Hash.sample(s),
                    wave_count: 8,
                    op_count: MAX_SEAL_OPS as u32,
                }),
            ),
        };
        SealReserves {
            account_nonce_pins: in_order(s, MAX_SEAL_RESERVED_ACCOUNTS)
                .into_iter()
                .map(|address| (address, s.next()))
                .collect(),
            stealth: in_order(s, MAX_SEAL_RESERVED_STEALTH)
                .into_iter()
                .map(|address| (address, Amount::from_bits(Amt.sample(s).bits().max(1))))
                .collect(),
            pool,
            relay,
            dag_batches,
        }
    }
}

/// An Account's balance, payment count, daily spending and spare commitment.
pub(super) struct Account;
impl Codec<AccountState> for Account {
    fn put(&self, value: &AccountState, out: &mut Vec<u8>) {
        Amt.put(&value.balance, out);
        U64.put(&value.nonce, out);
        Amt.put(&value.daily_spent, out);
        Amt.put(&value.daily_limit, out);
        U64.put(&value.current_day, out);
        Epoch.put(&value.last_touched_epoch, out);
        ZeroIsUnset.put(&value.aux_commitment, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<AccountState> {
        Some(AccountState {
            balance: Amt.take(bytes, pos)?,
            nonce: U64.take(bytes, pos)?,
            daily_spent: Amt.take(bytes, pos)?,
            daily_limit: Amt.take(bytes, pos)?,
            current_day: U64.take(bytes, pos)?,
            last_touched_epoch: Epoch.take(bytes, pos)?,
            aux_commitment: ZeroIsUnset.take(bytes, pos)?,
        })
    }
    fn len(&self, value: &AccountState) -> usize {
        72 + ZeroIsUnset.len(&value.aux_commitment)
    }
    fn sample(&self, s: &mut Sampler) -> AccountState {
        AccountState {
            balance: Amt.sample(s),
            nonce: s.next(),
            daily_spent: Amt.sample(s),
            daily_limit: Amt.sample(s),
            current_day: s.next(),
            last_touched_epoch: Epoch.sample(s),
            aux_commitment: ZeroIsUnset.sample(s),
        }
    }
}

/// A sync item inside a page: a flags byte, the item's length and the item
/// (`SyncItem::encode_framed`).
pub(super) struct FramedItem;
impl Codec<SyncItem> for FramedItem {
    fn put(&self, value: &SyncItem, out: &mut Vec<u8>) {
        value.encode_framed(out);
    }
    fn try_put(&self, value: &SyncItem, out: &mut Vec<u8>) -> Result<(), WireError> {
        value.try_encode_framed(out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SyncItem> {
        SyncItem::decode_framed(bytes, pos)
    }
    fn len(&self, value: &SyncItem) -> usize {
        value.framed_len()
    }
    /// An item of any kind. A page of the largest items would be far bigger than a packet, so
    /// items are never sampled at their largest here.
    fn sample(&self, s: &mut Sampler) -> SyncItem {
        let mode = match s.mode {
            SampleMode::Smallest => SampleMode::Smallest,
            _ => SampleMode::Typical,
        };
        let mut items = sync_item_table::samples(mode);
        items.push(SyncItem::Unrecognized {
            critical: mode == SampleMode::Typical,
            body: vec![200, 1, 2, 3],
        });
        items[s.next() as usize % items.len()].clone()
    }
}

/// Encrypted session AEAD overhead added by `xcr_crypto::SessionCipher::seal`
/// (`8`-byte nonce + `16`-byte Poly1305 tag = `24` bytes).
const SESSION_CIPHER_OVERHEAD_BYTES: usize = 24;

/// Maximum framed item payload bytes for a single-item [`P2pMessage::SyncChunkResponse`] so the
/// complete encrypted message fits strictly inside [`crate::MAX_FRAGMENTED_PACKET_BYTES`]
/// (`WireFrame` payload cap) after subtracting [`SYNC_PAGE_HEADER_BYTES`] (`29`) and
/// [`SESSION_CIPHER_OVERHEAD_BYTES`] (`24`).
pub(crate) const MAX_SYNC_PAGE_SINGLE_ITEM_BYTES: usize =
    crate::MAX_FRAGMENTED_PACKET_BYTES - SYNC_PAGE_HEADER_BYTES - SESSION_CIPHER_OVERHEAD_BYTES;

/// Worst-case non-items framing overhead of [`P2pMessage::SyncRangeResponse`]:
/// `tag(1) + root(32) + items_count(4) + boundary_proof_len(4) + MAX_SYNC_BOUNDARY_PROOF_BYTES + has_more(1)`.
const SYNC_RANGE_FRAMING_OVERHEAD_BYTES: usize = 1 + 32 + 4 + 4 + MAX_SYNC_BOUNDARY_PROOF_BYTES + 1;

/// Maximum framed item payload bytes for a single-item [`P2pMessage::SyncRangeResponse`] so the
/// complete encrypted message (even with a max-size `boundary_proof`) fits strictly inside
/// [`crate::MAX_FRAGMENTED_PACKET_BYTES`] after subtracting [`SYNC_RANGE_FRAMING_OVERHEAD_BYTES`]
/// and [`SESSION_CIPHER_OVERHEAD_BYTES`].
pub(crate) const MAX_SYNC_RANGE_SINGLE_ITEM_BYTES: usize = crate::MAX_FRAGMENTED_PACKET_BYTES
    - SYNC_RANGE_FRAMING_OVERHEAD_BYTES
    - SESSION_CIPHER_OVERHEAD_BYTES;

fn take_bounded_framed_items(
    bytes: &[u8],
    pos: &mut usize,
    max_items: usize,
    max_bytes: usize,
    header_bytes: usize,
    max_single_item_bytes: usize,
    allow_single_oversize: bool,
) -> Option<Vec<SyncItem>> {
    let count = U32.take(bytes, pos)? as usize;
    if count > max_items || count > bytes.len().saturating_sub(*pos) / (SYNC_ITEM_FRAME_BYTES + 1) {
        return None;
    }
    let start = *pos;
    let mut items = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        items.push(FramedItem.take(bytes, pos)?);
        let used = *pos - start;
        if used > max_single_item_bytes {
            return None;
        }
        let budget_exceeded = header_bytes.saturating_add(used) > max_bytes;
        if budget_exceeded && !(allow_single_oversize && count == 1) {
            return None;
        }
    }
    Some(items)
}

fn sample_bounded_framed_items(
    s: &mut Sampler,
    max_items: usize,
    max_bytes: usize,
    header_bytes: usize,
) -> Vec<SyncItem> {
    let target = match s.mode {
        SampleMode::Smallest => 0,
        SampleMode::Typical => (1 + (s.next() as usize % 8)).min(max_items),
        SampleMode::Largest => max_items.min(64),
    };
    let mut items = Vec::with_capacity(target);
    let mut used = header_bytes;
    while items.len() < target {
        let item = FramedItem.sample(s);
        let len = item.framed_len();
        if !items.is_empty() && used.saturating_add(len) > max_bytes {
            break;
        }
        used = used.saturating_add(len);
        items.push(item);
        if used > max_bytes {
            break;
        }
    }
    items
}

/// Items inside a [`P2pMessage::SyncChunkResponse`], enforcing [`MAX_SYNC_PAGE_ITEMS`] and
/// [`MAX_SYNC_PAGE_BYTES`] (with single oversized items permitted on a page of their own up to
/// [`MAX_SYNC_PAGE_SINGLE_ITEM_BYTES`], reserving framing + AEAD overhead).
pub(super) struct SyncPageItems;
impl Codec<Vec<SyncItem>> for SyncPageItems {
    fn put(&self, value: &Vec<SyncItem>, out: &mut Vec<u8>) {
        let count = u32::try_from(value.len()).unwrap_or(u32::MAX);
        U32.put(&count, out);
        for item in value {
            FramedItem.put(item, out);
        }
    }
    fn try_put(&self, value: &Vec<SyncItem>, out: &mut Vec<u8>) -> Result<(), WireError> {
        if value.len() > MAX_SYNC_PAGE_ITEMS {
            return Err(WireError::LengthOverflow {
                len: value.len(),
                max: MAX_SYNC_PAGE_ITEMS,
            });
        }
        let count = u32::try_from(value.len()).map_err(|_| WireError::LengthOverflow {
            len: value.len(),
            max: MAX_SYNC_PAGE_ITEMS,
        })?;
        let start = out.len();
        U32.try_put(&count, out)?;
        let body_start = out.len();
        for item in value {
            if let Err(err) = FramedItem.try_put(item, out) {
                out.truncate(start);
                return Err(err);
            }
            let used = out.len() - body_start;
            if used > MAX_SYNC_PAGE_SINGLE_ITEM_BYTES {
                out.truncate(start);
                return Err(WireError::LengthOverflow {
                    len: used,
                    max: MAX_SYNC_PAGE_SINGLE_ITEM_BYTES,
                });
            }
            let budget_exceeded = SYNC_PAGE_HEADER_BYTES.saturating_add(used) > MAX_SYNC_PAGE_BYTES;
            if budget_exceeded && value.len() != 1 {
                out.truncate(start);
                return Err(WireError::LengthOverflow {
                    len: SYNC_PAGE_HEADER_BYTES.saturating_add(used),
                    max: MAX_SYNC_PAGE_BYTES,
                });
            }
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<SyncItem>> {
        take_bounded_framed_items(
            bytes,
            pos,
            MAX_SYNC_PAGE_ITEMS,
            MAX_SYNC_PAGE_BYTES,
            SYNC_PAGE_HEADER_BYTES,
            MAX_SYNC_PAGE_SINGLE_ITEM_BYTES,
            true,
        )
    }
    fn len(&self, value: &Vec<SyncItem>) -> usize {
        4 + value.iter().map(|v| v.framed_len()).sum::<usize>()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<SyncItem> {
        sample_bounded_framed_items(
            s,
            MAX_SYNC_PAGE_ITEMS,
            MAX_SYNC_PAGE_BYTES,
            SYNC_PAGE_HEADER_BYTES,
        )
    }
}

/// Items inside a [`P2pMessage::SyncRangeResponse`], enforcing [`MAX_SYNC_RANGE_ITEMS`] and
/// [`MAX_SYNC_RANGE_BYTES`] while permitting a single oversized item (such as a 64-validator
/// `SLH-DSA-256s` `SealLink` certificate `~1.23–1.93 MiB`) up to
/// [`MAX_SYNC_RANGE_SINGLE_ITEM_BYTES`] (reserving `SyncRangeResponse` framing, max boundary
/// proof, and AEAD overhead inside [`crate::MAX_FRAGMENTED_PACKET_BYTES`], `A2-HIGH-04`).
pub(super) struct SyncRangeItems;
impl Codec<Vec<SyncItem>> for SyncRangeItems {
    fn put(&self, value: &Vec<SyncItem>, out: &mut Vec<u8>) {
        let count = u32::try_from(value.len()).unwrap_or(u32::MAX);
        U32.put(&count, out);
        for item in value {
            FramedItem.put(item, out);
        }
    }
    fn try_put(&self, value: &Vec<SyncItem>, out: &mut Vec<u8>) -> Result<(), WireError> {
        if value.len() > MAX_SYNC_RANGE_ITEMS {
            return Err(WireError::LengthOverflow {
                len: value.len(),
                max: MAX_SYNC_RANGE_ITEMS,
            });
        }
        let count = u32::try_from(value.len()).map_err(|_| WireError::LengthOverflow {
            len: value.len(),
            max: MAX_SYNC_RANGE_ITEMS,
        })?;
        let start = out.len();
        U32.try_put(&count, out)?;
        let body_start = out.len();
        for item in value {
            if let Err(err) = FramedItem.try_put(item, out) {
                out.truncate(start);
                return Err(err);
            }
            let used = out.len() - body_start;
            if used > MAX_SYNC_RANGE_SINGLE_ITEM_BYTES {
                out.truncate(start);
                return Err(WireError::LengthOverflow {
                    len: used,
                    max: MAX_SYNC_RANGE_SINGLE_ITEM_BYTES,
                });
            }
            if used > MAX_SYNC_RANGE_BYTES && value.len() != 1 {
                out.truncate(start);
                return Err(WireError::LengthOverflow {
                    len: used,
                    max: MAX_SYNC_RANGE_BYTES,
                });
            }
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<SyncItem>> {
        take_bounded_framed_items(
            bytes,
            pos,
            MAX_SYNC_RANGE_ITEMS,
            MAX_SYNC_RANGE_BYTES,
            0,
            MAX_SYNC_RANGE_SINGLE_ITEM_BYTES,
            true,
        )
    }
    fn len(&self, value: &Vec<SyncItem>) -> usize {
        4 + value.iter().map(|v| v.framed_len()).sum::<usize>()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<SyncItem> {
        sample_bounded_framed_items(s, MAX_SYNC_RANGE_ITEMS, MAX_SYNC_RANGE_BYTES, 0)
    }
}

/// A framed [`SyncItem`] restricted to `SealLink` or `HandoverSealLink` for
/// [`P2pMessage::SealLinkProof`].
pub(super) struct SealLinkItem;
impl Codec<SyncItem> for SealLinkItem {
    fn put(&self, value: &SyncItem, out: &mut Vec<u8>) {
        FramedItem.put(value, out);
    }
    fn try_put(&self, value: &SyncItem, out: &mut Vec<u8>) -> Result<(), WireError> {
        if !matches!(
            value,
            SyncItem::SealLink { .. } | SyncItem::HandoverSealLink { .. }
        ) {
            return Err(WireError::InvalidDiscriminant(0));
        }
        FramedItem.try_put(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SyncItem> {
        FramedItem.take(bytes, pos).filter(|item| {
            matches!(
                item,
                SyncItem::SealLink { .. } | SyncItem::HandoverSealLink { .. }
            )
        })
    }
    fn len(&self, value: &SyncItem) -> usize {
        FramedItem.len(value)
    }
    fn sample(&self, s: &mut Sampler) -> SyncItem {
        let mode = match s.mode {
            SampleMode::Smallest => SampleMode::Smallest,
            _ => SampleMode::Typical,
        };
        let mut inner = Sampler::new(s.next(), mode);
        if s.next() & 1 == 0 {
            SyncItem::SealLink {
                header: Header.sample(&mut inner),
                certificate: SealCert.sample(&mut inner),
                next_committee: Vec::new(),
            }
        } else {
            SyncItem::HandoverSealLink {
                header: Header.sample(&mut inner),
                handover: HandoverCert.sample(&mut inner),
                next_committee: Vec::new(),
            }
        }
    }
}

/// A `u32` restricted to an inclusive range.
pub(super) struct RangeU32(pub core::ops::RangeInclusive<u32>);
impl Codec<u32> for RangeU32 {
    fn put(&self, value: &u32, out: &mut Vec<u8>) {
        U32.put(value, out);
    }
    fn try_put(&self, value: &u32, out: &mut Vec<u8>) -> Result<(), WireError> {
        let lo = *self.0.start();
        let hi = *self.0.end();
        if *value < lo {
            return Err(WireError::LengthUnderflow {
                len: *value as usize,
                min: lo as usize,
            });
        }
        if *value > hi {
            return Err(WireError::LengthOverflow {
                len: *value as usize,
                max: hi as usize,
            });
        }
        U32.put(value, out);
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<u32> {
        U32.take(bytes, pos).filter(|v| self.0.contains(v))
    }
    fn len(&self, _: &u32) -> usize {
        4
    }
    fn min_encoded_bytes(&self) -> usize {
        4
    }
    fn sample(&self, s: &mut Sampler) -> u32 {
        let lo = *self.0.start();
        let hi = *self.0.end();
        match s.mode {
            SampleMode::Smallest => lo,
            SampleMode::Largest => hi,
            SampleMode::Typical => {
                let span = u64::from(hi - lo) + 1;
                lo + (s.next() % span) as u32
            }
        }
    }
}

/// Codec for `xcr_contracts::consensus_tx::EncryptedEnvelope` (`Q-04`).
pub(super) struct EncryptedEnvelopeCodec;
impl Codec<EncryptedEnvelope> for EncryptedEnvelopeCodec {
    fn put(&self, value: &EncryptedEnvelope, out: &mut Vec<u8>) {
        U8.put(&value.mode, out);
        Hash.put(&value.commit_hash, out);
        push_bytes(out, &value.ciphertext);
        VarU128.put(&value.bond_fee.bits(), out);
    }
    fn try_put(&self, value: &EncryptedEnvelope, out: &mut Vec<u8>) -> Result<(), WireError> {
        if !EncryptedEnvelope::is_valid_mode(value.mode) {
            return Err(WireError::InvalidDiscriminant(value.mode));
        }
        let start = out.len();
        if let Err(err) = U8
            .try_put(&value.mode, out)
            .and_then(|()| Hash.try_put(&value.commit_hash, out))
            .and_then(|()| Bytes(MAX_ENCRYPTED_CIPHERTEXT_BYTES).try_put(&value.ciphertext, out))
            .and_then(|()| VarU128.try_put(&value.bond_fee.bits(), out))
        {
            out.truncate(start);
            return Err(err);
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<EncryptedEnvelope> {
        let mut cur = *pos;
        let mode = U8.take(bytes, &mut cur)?;
        if !EncryptedEnvelope::is_valid_mode(mode) {
            return None;
        }
        let commit_hash = Hash.take(bytes, &mut cur)?;
        let ciphertext = Bytes(MAX_ENCRYPTED_CIPHERTEXT_BYTES).take(bytes, &mut cur)?;
        let bond_fee = Amount::from_bits(VarU128.take(bytes, &mut cur)?);
        *pos = cur;
        Some(EncryptedEnvelope {
            mode,
            commit_hash,
            ciphertext,
            bond_fee,
        })
    }
    fn len(&self, value: &EncryptedEnvelope) -> usize {
        1 + 32 + 4 + value.ciphertext.len() + VarU128.len(&value.bond_fee.bits())
    }
    fn sample(&self, s: &mut Sampler) -> EncryptedEnvelope {
        let mode = if s.next() & 1 == 0 {
            MODE_COMMIT_REVEAL
        } else {
            MODE_THRESHOLD_LWE_RESERVED
        };
        let ct_len = match s.mode {
            SampleMode::Smallest => 0,
            SampleMode::Typical => 64,
            SampleMode::Largest => 4_096,
        };
        EncryptedEnvelope {
            mode,
            commit_hash: Hash.sample(s),
            ciphertext: s.bytes(ct_len),
            bond_fee: Amt.sample(s),
        }
    }
}

/// A signature on a seal message: a `u16` length between 1 and [`MAX_SEAL_SIGNATURE_BYTES`].
fn sample_seal_signature(s: &mut Sampler) -> Vec<u8> {
    let len = match s.mode {
        SampleMode::Smallest => 1,
        SampleMode::Typical => 65,
        SampleMode::Largest => MAX_SEAL_SIGNATURE_BYTES,
    };
    s.bytes(len)
}

fn sample_inclusion_proof(s: &mut Sampler) -> InclusionProof {
    InclusionProof {
        leaf_count: s.next() as u32,
        index: s.next() as u32,
        siblings: (0..s.count(0, MAX_PROOF_DEPTH))
            .map(|_| Hash.sample(s))
            .collect(),
    }
}

fn check_seal_sig_wire(sig: &[u8]) -> Result<(), WireError> {
    if sig.is_empty() {
        return Err(WireError::LengthUnderflow { len: 0, min: 1 });
    }
    let max = MAX_SEAL_SIGNATURE_BYTES.min(usize::from(u16::MAX));
    if sig.len() > max {
        return Err(WireError::LengthOverflow {
            len: sig.len(),
            max,
        });
    }
    Ok(())
}

fn check_wide_commitment_wire(wide: Option<StateCommitment>) -> Result<(), WireError> {
    if matches!(wide, Some(StateCommitment::V1_256(_))) {
        return Err(WireError::InvalidDiscriminant(StateCommitment::TAG_V1_256));
    }
    Ok(())
}

/// A codec for a type whose bytes `xcr_consensus` defines with `encode_into`, `decode_from`
/// and `encoded_len`, plus non-panicking `try_put()` validation (`A3-MED-01`).
macro_rules! consensus_codec {
    ($(#[$doc:meta])* $name:ident, $ty:ty, validate |$v:ident| $validate:expr, |$s:ident| $sample:expr) => {
        $(#[$doc])*
        pub(super) struct $name;
        impl Codec<$ty> for $name {
            fn put(&self, value: &$ty, out: &mut Vec<u8>) {
                value.encode_into(out);
            }
            fn try_put(&self, $v: &$ty, out: &mut Vec<u8>) -> Result<(), WireError> {
                let res: Result<(), WireError> = $validate;
                res?;
                $v.encode_into(out);
                Ok(())
            }
            fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<$ty> {
                <$ty>::decode_from(bytes, pos)
            }
            fn len(&self, value: &$ty) -> usize {
                value.encoded_len()
            }
            fn sample(&self, $s: &mut Sampler) -> $ty {
                $sample
            }
        }
    };
}

consensus_codec!(
    /// The proof that a payment is in the batch a validator signed.
    Proof,
    InclusionProof,
    validate | v | {
        if v.siblings.len() > MAX_PROOF_DEPTH {
            return Err(WireError::LengthOverflow {
                len: v.siblings.len(),
                max: MAX_PROOF_DEPTH,
            });
        }
        Ok(())
    },
    |s| sample_inclusion_proof(s)
);
consensus_codec!(
    /// The votes that make an instant payment final.
    QuorumCert,
    QuorumCertificate,
    validate | v | {
        let max_votes = MAX_CERTIFICATE_VOTES.min(usize::from(u16::MAX));
        if v.votes.len() > max_votes {
            return Err(WireError::LengthOverflow {
                len: v.votes.len(),
                max: max_votes,
            });
        }
        let max_sig = MAX_VOTE_SIGNATURE_BYTES.min(usize::from(u16::MAX));
        for vote in &v.votes {
            if vote.proof.siblings.len() > MAX_PROOF_DEPTH {
                return Err(WireError::LengthOverflow {
                    len: vote.proof.siblings.len(),
                    max: MAX_PROOF_DEPTH,
                });
            }
            if vote.signature.len() > max_sig {
                return Err(WireError::LengthOverflow {
                    len: vote.signature.len(),
                    max: max_sig,
                });
            }
        }
        Ok(())
    },
    |s| QuorumCertificate {
        epoch: EpochId(s.next()),
        votes: (0..s.count(0, 4))
            .map(|_| BatchVote {
                validator: Addr.sample(s),
                proof: sample_inclusion_proof(s),
                signature: sample_seal_signature(s),
            })
            .collect(),
    }
);
consensus_codec!(
    /// A committee member's nomination of a seal.
    Proposal,
    SealProposal,
    validate | v | check_seal_sig_wire(&v.signature),
    |s| SealProposal {
        epoch: EpochId(s.next()),
        round: s.next() as u32,
        valid_round: Opt(U32).sample(s),
        seal_id: Hash.sample(s),
        proposer: Addr.sample(s),
        signature: sample_seal_signature(s),
    }
);
consensus_codec!(
    /// A committee member's prevote or precommit.
    Vote,
    SealVote,
    validate | v | check_seal_sig_wire(&v.signature),
    |s| SealVote {
        epoch: EpochId(s.next()),
        round: s.next() as u32,
        kind: if s.next() & 1 == 0 {
            xcr_consensus::SealVoteKind::Prevote
        } else {
            xcr_consensus::SealVoteKind::Precommit
        },
        seal_id: Opt(Hash).sample(s),
        state_root: Hash.sample(s),
        validator: Addr.sample(s),
        signature: sample_seal_signature(s),
        reported_unix: None,
        wide_state_commitment: None,
    }
);
consensus_codec!(
    /// The committee's decision on a seal: one to `COMMITTEE_DECODE_BOUND` precommits.
    SealCert,
    SealCertificate,
    validate | v | {
        if v.precommits.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        let max_members = COMMITTEE_DECODE_BOUND.min(usize::from(u16::MAX));
        if v.precommits.len() > max_members {
            return Err(WireError::LengthOverflow {
                len: v.precommits.len(),
                max: max_members,
            });
        }
        for p in &v.precommits {
            check_seal_sig_wire(&p.signature)?;
            check_wide_commitment_wire(p.wide_state_commitment)?;
        }
        Ok(())
    },
    |s| SealCertificate {
        epoch: EpochId(s.next()),
        round: s.next() as u32,
        seal_id: Hash.sample(s),
        precommits: (0..s.count(1, xcr_consensus::MAX_COMMITTEE_MEMBERS))
            .map(|_| SealPrecommit {
                validator: Addr.sample(s),
                state_root: Hash.sample(s),
                signature: sample_seal_signature(s),
                reported_unix: None,
                wide_state_commitment: None,
            })
            .collect(),
    }
);
consensus_codec!(
    /// A checkpoint committee member's handover to the next checkpoint seal.
    HandoverVoteCodec,
    HandoverVote,
    validate | v | {
        if v.to_epoch <= v.from_epoch {
            return Err(WireError::NotStrictlySorted);
        }
        check_seal_sig_wire(&v.signature)
    },
    |s| HandoverVote {
        from_epoch: EpochId(s.next() >> 1),
        from_seal_id: Hash.sample(s),
        to_epoch: EpochId(u64::MAX),
        to_seal_id: Hash.sample(s),
        validator: Addr.sample(s),
        signature: sample_seal_signature(s),
    }
);
consensus_codec!(
    /// A checkpoint committee's handover to the next checkpoint seal: one to `COMMITTEE_DECODE_BOUND` signatures.
    HandoverCert,
    HandoverCertificate,
    validate | v | {
        if v.to_epoch <= v.from_epoch {
            return Err(WireError::NotStrictlySorted);
        }
        if v.signatures.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        let max_members = COMMITTEE_DECODE_BOUND.min(usize::from(u16::MAX));
        if v.signatures.len() > max_members {
            return Err(WireError::LengthOverflow {
                len: v.signatures.len(),
                max: max_members,
            });
        }
        for sig in &v.signatures {
            check_seal_sig_wire(&sig.signature)?;
        }
        Ok(())
    },
    |s| HandoverCertificate {
        from_epoch: EpochId(s.next() >> 1),
        from_seal_id: Hash.sample(s),
        to_epoch: EpochId(u64::MAX),
        to_seal_id: Hash.sample(s),
        signatures: (0..s.count(1, xcr_consensus::MAX_COMMITTEE_MEMBERS))
            .map(|_| HandoverSignature {
                validator: Addr.sample(s),
                signature: sample_seal_signature(s),
            })
            .collect(),
    }
);

/// Extended committee member seal vote (`P2pMessage::SealVoteV2`, tag 67): V1 body followed by
/// optional `reported_unix` (`CLAIM-SAFE-10b`) and/or wide `StateCommitment` (`CLAIM-SAFE-14`).
pub(super) struct VoteV2;
impl Codec<SealVote> for VoteV2 {
    fn put(&self, value: &SealVote, out: &mut Vec<u8>) {
        value.encode_extended_into(out);
    }
    fn try_put(&self, value: &SealVote, out: &mut Vec<u8>) -> Result<(), WireError> {
        check_seal_sig_wire(&value.signature)?;
        check_wide_commitment_wire(value.wide_state_commitment)?;
        if value.reported_unix.is_none() && value.wide_state_commitment.is_none() {
            return Err(WireError::InvalidDiscriminant(0));
        }
        value.encode_extended_into(out);
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SealVote> {
        SealVote::decode_extended_from(bytes, pos)
            .filter(|vote| vote.reported_unix.is_some() || vote.wide_state_commitment.is_some())
    }
    fn len(&self, value: &SealVote) -> usize {
        value.encoded_extended_len()
    }
    fn sample(&self, s: &mut Sampler) -> SealVote {
        let mut vote = Vote.sample(s);
        match s.mode {
            SampleMode::Smallest => {
                vote.reported_unix = Some(0);
            }
            SampleMode::Typical => {
                vote.reported_unix = Some(s.next());
                let mut wide = [0u8; 48];
                s.fill(&mut wide);
                vote.wide_state_commitment = Some(StateCommitment::V2_384(wide));
            }
            SampleMode::Largest => {
                vote.reported_unix = Some(s.next());
                let mut wide = [0u8; 64];
                s.fill(&mut wide);
                vote.wide_state_commitment = Some(StateCommitment::V3_512(wide));
            }
        }
        vote
    }
}

/// Canonical network-profile tag (`1..=3`) + 32-byte genesis hash for a [`ChainDomain`].
///
/// Only the three canonical [`NetworkProfile`] chain IDs (`Mainnet`, `TestnetBeta`, `LocalDevnet`)
/// are valid on the wire. Unknown or custom tag-`0` chain IDs are rejected deterministically with
/// zero global state, zero locks, and zero memory leaks, matching `std` and `no_std` identically.
pub(super) struct ChainDomainCodec;
impl ChainDomainCodec {
    const CUSTOM_TAG: u8 = 0;
    const MAINNET_TAG: u8 = 1;
    const TESTNET_BETA_TAG: u8 = 2;
    const LOCAL_DEVNET_TAG: u8 = 3;

    fn tag_for(chain_id: &str) -> u8 {
        if chain_id == NetworkProfile::Mainnet.chain_id() {
            Self::MAINNET_TAG
        } else if chain_id == NetworkProfile::TestnetBeta.chain_id() {
            Self::TESTNET_BETA_TAG
        } else if chain_id == NetworkProfile::LocalDevnet.chain_id() {
            Self::LOCAL_DEVNET_TAG
        } else {
            Self::CUSTOM_TAG
        }
    }

    fn chain_id_for(tag: u8) -> Option<&'static str> {
        match tag {
            Self::MAINNET_TAG => Some(NetworkProfile::Mainnet.chain_id()),
            Self::TESTNET_BETA_TAG => Some(NetworkProfile::TestnetBeta.chain_id()),
            Self::LOCAL_DEVNET_TAG => Some(NetworkProfile::LocalDevnet.chain_id()),
            _ => None,
        }
    }
}
impl Codec<ChainDomain> for ChainDomainCodec {
    fn put(&self, value: &ChainDomain, out: &mut Vec<u8>) {
        let tag = Self::tag_for(value.chain_id);
        out.push(tag);
        if tag == Self::CUSTOM_TAG {
            let len = value.chain_id.len().min(usize::from(u8::MAX));
            out.push(len as u8);
            out.extend_from_slice(&value.chain_id.as_bytes()[..len]);
        }
        Hash.put(&value.genesis_hash, out);
    }
    fn try_put(&self, value: &ChainDomain, out: &mut Vec<u8>) -> Result<(), WireError> {
        let tag = Self::tag_for(value.chain_id);
        if tag == Self::CUSTOM_TAG {
            return Err(WireError::InvalidDiscriminant(Self::CUSTOM_TAG));
        }
        out.push(tag);
        Hash.try_put(&value.genesis_hash, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<ChainDomain> {
        let tag = U8.take(bytes, pos)?;
        let chain_id = Self::chain_id_for(tag)?;
        let genesis_hash = Hash.take(bytes, pos)?;
        Some(ChainDomain::new(chain_id, genesis_hash))
    }
    fn len(&self, value: &ChainDomain) -> usize {
        if Self::tag_for(value.chain_id) == Self::CUSTOM_TAG {
            1 + 1 + value.chain_id.len().min(usize::from(u8::MAX)) + 32
        } else {
            33
        }
    }
    fn min_encoded_bytes(&self) -> usize {
        33
    }
    fn sample(&self, s: &mut Sampler) -> ChainDomain {
        let tag = 1 + (s.next() % 3) as u8;
        let chain_id = match tag {
            Self::MAINNET_TAG => NetworkProfile::Mainnet.chain_id(),
            Self::TESTNET_BETA_TAG => NetworkProfile::TestnetBeta.chain_id(),
            _ => NetworkProfile::LocalDevnet.chain_id(),
        };
        ChainDomain::new(chain_id, Hash.sample(s))
    }
}

/// Signed forwarding receipt (`CLAIM-MINE-02`), checking `RelayTrafficKind::from_u8` and
/// bounding signature length to `1..=MAX_AGILE_SIG_BYTES` (`36,864` B, accommodating
/// `SLH-DSA-256s` `29,857 B`, `[E-04]`).
pub(super) struct RelayReceiptCodec;
impl Codec<SignedRelayReceipt> for RelayReceiptCodec {
    fn put(&self, value: &SignedRelayReceipt, out: &mut Vec<u8>) {
        ChainDomainCodec.put(&value.chain, out);
        Epoch.put(&value.epoch, out);
        Addr.put(&value.relay_node, out);
        Addr.put(&value.receiver_node, out);
        U8.put(&value.traffic_kind.as_u8(), out);
        Hash.put(&value.packet_digest, out);
        NonEmptyBytes(xcr_crypto::MAX_AGILE_SIG_BYTES).put(&value.signature, out);
    }
    fn try_put(&self, value: &SignedRelayReceipt, out: &mut Vec<u8>) -> Result<(), WireError> {
        let start = out.len();
        if let Err(err) = ChainDomainCodec
            .try_put(&value.chain, out)
            .and_then(|()| Epoch.try_put(&value.epoch, out))
            .and_then(|()| Addr.try_put(&value.relay_node, out))
            .and_then(|()| Addr.try_put(&value.receiver_node, out))
            .and_then(|()| U8.try_put(&value.traffic_kind.as_u8(), out))
            .and_then(|()| Hash.try_put(&value.packet_digest, out))
            .and_then(|()| {
                NonEmptyBytes(xcr_crypto::MAX_AGILE_SIG_BYTES).try_put(&value.signature, out)
            })
        {
            out.truncate(start);
            return Err(err);
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SignedRelayReceipt> {
        let chain = ChainDomainCodec.take(bytes, pos)?;
        let epoch = Epoch.take(bytes, pos)?;
        let relay_node = Addr.take(bytes, pos)?;
        let receiver_node = Addr.take(bytes, pos)?;
        let traffic_kind = RelayTrafficKind::from_u8(U8.take(bytes, pos)?)?;
        let packet_digest = Hash.take(bytes, pos)?;
        let signature = NonEmptyBytes(xcr_crypto::MAX_AGILE_SIG_BYTES).take(bytes, pos)?;
        Some(SignedRelayReceipt {
            chain,
            epoch,
            relay_node,
            receiver_node,
            traffic_kind,
            packet_digest,
            signature,
        })
    }
    fn len(&self, value: &SignedRelayReceipt) -> usize {
        ChainDomainCodec.len(&value.chain)
            + Epoch.len(&value.epoch)
            + Addr.len(&value.relay_node)
            + Addr.len(&value.receiver_node)
            + 1
            + Hash.len(&value.packet_digest)
            + NonEmptyBytes(xcr_crypto::MAX_AGILE_SIG_BYTES).len(&value.signature)
    }
    fn sample(&self, s: &mut Sampler) -> SignedRelayReceipt {
        let kind_u8 = 1 + (s.next() % 4) as u8;
        SignedRelayReceipt {
            chain: ChainDomainCodec.sample(s),
            epoch: Epoch.sample(s),
            relay_node: Addr.sample(s),
            receiver_node: Addr.sample(s),
            traffic_kind: RelayTrafficKind::from_u8(kind_u8)
                .unwrap_or(RelayTrafficKind::FastPayment),
            packet_digest: Hash.sample(s),
            signature: sample_seal_signature(s),
        }
    }
}

/// Authenticated BFT DAG vertex (`CLAIM-CONS-01`), enforcing `MAX_DAG_VERTEX_PARENTS` unique
/// parent hashes, `MAX_DAG_VERTEX_SHARED_TXS` shared op IDs, canonical `ChainDomain`, and a
/// validator signature (`FastSchnorr` or `Hybrid`) of at most `HYBRID_SIGNATURE_WITH_KEY_BYTES`.
pub(super) struct DagVertexCodec;
impl DagVertexCodec {
    fn sig_encoded_len(sig: &Signature) -> usize {
        match sig {
            Signature::FastSchnorr { .. } => 65,
            Signature::Hybrid {
                ml_dsa_sig,
                key_bundle: None,
                ..
            } => 1 + 64 + ml_dsa_sig.len() + 1,
            Signature::Hybrid {
                ml_dsa_sig,
                key_bundle: Some(_),
                ..
            } => 1 + 64 + ml_dsa_sig.len() + 1 + HYBRID_KEY_BUNDLE_BYTES,
            other => other.to_bytes().len(),
        }
    }
}
impl Codec<DagVertex> for DagVertexCodec {
    fn put(&self, value: &DagVertex, out: &mut Vec<u8>) {
        Hash.put(&value.id, out);
        ChainDomainCodec.put(&value.chain, out);
        Epoch.put(&value.epoch, out);
        U64.put(&value.round, out);
        Addr.put(&value.author, out);
        Pubkey.put(&value.public_key, out);
        Unique32(0..=MAX_DAG_VERTEX_PARENTS, Hash).put(&value.parents, out);
        Unique32(0..=MAX_DAG_VERTEX_SHARED_TXS, Hash).put(&value.shared_tx_ids, out);
        U64.put(&value.timestamp_ms, out);
        let sig_bytes = value.signature.to_bytes();
        NonEmptyBytes(xcr_crypto::MAX_AGILE_SIG_BYTES).put(&sig_bytes, out);
    }
    fn try_put(&self, value: &DagVertex, out: &mut Vec<u8>) -> Result<(), WireError> {
        let start = out.len();
        let sig_bytes = value.signature.to_bytes();
        if let Err(err) = Hash
            .try_put(&value.id, out)
            .and_then(|()| ChainDomainCodec.try_put(&value.chain, out))
            .and_then(|()| Epoch.try_put(&value.epoch, out))
            .and_then(|()| U64.try_put(&value.round, out))
            .and_then(|()| Addr.try_put(&value.author, out))
            .and_then(|()| Pubkey.try_put(&value.public_key, out))
            .and_then(|()| Unique32(0..=MAX_DAG_VERTEX_PARENTS, Hash).try_put(&value.parents, out))
            .and_then(|()| {
                Unique32(0..=MAX_DAG_VERTEX_SHARED_TXS, Hash).try_put(&value.shared_tx_ids, out)
            })
            .and_then(|()| U64.try_put(&value.timestamp_ms, out))
            .and_then(|()| NonEmptyBytes(xcr_crypto::MAX_AGILE_SIG_BYTES).try_put(&sig_bytes, out))
        {
            out.truncate(start);
            return Err(err);
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<DagVertex> {
        let id = Hash.take(bytes, pos)?;
        let chain = ChainDomainCodec.take(bytes, pos)?;
        let epoch = Epoch.take(bytes, pos)?;
        let round = U64.take(bytes, pos)?;
        let author = Addr.take(bytes, pos)?;
        let public_key = Pubkey.take(bytes, pos)?;
        let parents = Unique32(0..=MAX_DAG_VERTEX_PARENTS, Hash).take(bytes, pos)?;
        let shared_tx_ids = Unique32(0..=MAX_DAG_VERTEX_SHARED_TXS, Hash).take(bytes, pos)?;
        let timestamp_ms = U64.take(bytes, pos)?;
        let sig_bytes = NonEmptyBytes(xcr_crypto::MAX_AGILE_SIG_BYTES).take(bytes, pos)?;
        let signature = Signature::from_bytes(&sig_bytes)?;
        if !matches!(
            signature,
            Signature::FastSchnorr { .. }
                | Signature::Hybrid { .. }
                | Signature::Hybrid87 { .. }
                | Signature::SlhDsa(_)
        ) {
            return None;
        }
        Some(DagVertex {
            id,
            chain,
            epoch,
            round,
            author,
            public_key,
            parents,
            shared_tx_ids,
            timestamp_ms,
            signature,
        })
    }
    fn len(&self, value: &DagVertex) -> usize {
        Hash.len(&value.id)
            + ChainDomainCodec.len(&value.chain)
            + Epoch.len(&value.epoch)
            + U64.len(&value.round)
            + Addr.len(&value.author)
            + Pubkey.len(&value.public_key)
            + Unique32(0..=MAX_DAG_VERTEX_PARENTS, Hash).len(&value.parents)
            + Unique32(0..=MAX_DAG_VERTEX_SHARED_TXS, Hash).len(&value.shared_tx_ids)
            + 8
            + 4
            + Self::sig_encoded_len(&value.signature)
    }
    fn sample(&self, s: &mut Sampler) -> DagVertex {
        let id = Hash.sample(s);
        let chain = ChainDomainCodec.sample(s);
        let epoch = Epoch.sample(s);
        let round = U64.sample(s);
        let author = Addr.sample(s);
        let public_key = Pubkey.sample(s);
        let parents = Unique32(0..=MAX_DAG_VERTEX_PARENTS, Hash).sample(s);
        let shared_tx_ids = Unique32(0..=MAX_DAG_VERTEX_SHARED_TXS, Hash).sample(s);
        let timestamp_ms = U64.sample(s);
        let signature = match s.mode {
            SampleMode::Smallest => Signature::FastSchnorr {
                scheme: SignatureScheme::AccountSchnorr25519,
                sig64: Raw.sample(s),
            },
            SampleMode::Typical => Signature::Hybrid {
                sig64: Raw.sample(s),
                ml_dsa_sig: s.bytes(HYBRID_SIGNATURE_BYTES - 66).into_boxed_slice(),
                key_bundle: None,
            },
            SampleMode::Largest => Signature::Hybrid {
                sig64: Raw.sample(s),
                ml_dsa_sig: s.bytes(HYBRID_SIGNATURE_BYTES - 66).into_boxed_slice(),
                key_bundle: Some(Box::new(Bundle.sample(s))),
            },
        };
        DagVertex {
            id,
            chain,
            epoch,
            round,
            author,
            public_key,
            parents,
            shared_tx_ids,
            timestamp_ms,
            signature,
        }
    }
}

consensus_codec!(
    /// One committee member's signed vote attesting a linearized BFT DAG wave (`CLAIM-CONS-01`).
    DagOrderVoteCodec,
    DagOrderVote,
    validate | v | check_seal_sig_wire(&v.signature),
    |s| DagOrderVote {
        epoch: EpochId(s.next()),
        wave: s.next(),
        anchor_id: Hash.sample(s),
        batch_digest: Hash.sample(s),
        validator: Addr.sample(s),
        signature: sample_seal_signature(s),
    }
);

consensus_codec!(
    /// Quorum certificate over a linearized BFT DAG wave (`CLAIM-CONS-01`).
    DagOrderCertCodec,
    DagOrderCertificate,
    validate | v | {
        if v.votes.is_empty() {
            return Err(WireError::LengthUnderflow { len: 0, min: 1 });
        }
        let max_members = COMMITTEE_DECODE_BOUND.min(usize::from(u16::MAX));
        if v.votes.len() > max_members {
            return Err(WireError::LengthOverflow {
                len: v.votes.len(),
                max: max_members,
            });
        }
        for (_, sig) in &v.votes {
            check_seal_sig_wire(sig)?;
        }
        Ok(())
    },
    |s| DagOrderCertificate {
        epoch: EpochId(s.next()),
        wave: s.next(),
        anchor_id: Hash.sample(s),
        batch_digest: Hash.sample(s),
        votes: (0..s.count(1, xcr_consensus::MAX_COMMITTEE_MEMBERS))
            .map(|_| (Addr.sample(s), sample_seal_signature(s)))
            .collect(),
    }
);

/// Canonical non-panicking wire codec for [`SyncEpochWorkWitness`] (`SyncItem::EpochWorkWitness`, tag `22`).
pub(super) struct EpochWorkWitnessCodec;
impl Codec<SyncEpochWorkWitness> for EpochWorkWitnessCodec {
    fn put(&self, value: &SyncEpochWorkWitness, out: &mut Vec<u8>) {
        Unique32(0..=MAX_SEAL_OPS, Hash).put(&value.ops, out);
        Reserves.put(&value.reserves, out);
        Amt.put(&value.settled_fees, out);
        SealShares.put(&value.shares, out);
        Opt(U128).put(&value.trailing_fee_ems_after_bits, out);
        Opt(U32).put(&value.prev_difficulty_q8, out);
        SealShares.put(&value.prev_seal_shares, out);
        U64.put(&value.silent_intervals, out);
    }
    fn try_put(&self, value: &SyncEpochWorkWitness, out: &mut Vec<u8>) -> Result<(), WireError> {
        let start = out.len();
        if let Err(err) = Unique32(0..=MAX_SEAL_OPS, Hash)
            .try_put(&value.ops, out)
            .and_then(|()| Reserves.try_put(&value.reserves, out))
            .and_then(|()| Amt.try_put(&value.settled_fees, out))
            .and_then(|()| SealShares.try_put(&value.shares, out))
            .and_then(|()| Opt(U128).try_put(&value.trailing_fee_ems_after_bits, out))
            .and_then(|()| Opt(U32).try_put(&value.prev_difficulty_q8, out))
            .and_then(|()| SealShares.try_put(&value.prev_seal_shares, out))
            .and_then(|()| U64.try_put(&value.silent_intervals, out))
        {
            out.truncate(start);
            return Err(err);
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SyncEpochWorkWitness> {
        let ops = Unique32(0..=MAX_SEAL_OPS, Hash).take(bytes, pos)?;
        let reserves = Reserves.take(bytes, pos)?;
        let settled_fees = Amt.take(bytes, pos)?;
        let shares = SealShares.take(bytes, pos)?;
        let trailing_fee_ems_after_bits = Opt(U128).take(bytes, pos)?;
        let prev_difficulty_q8 = Opt(U32).take(bytes, pos)?;
        let prev_seal_shares = SealShares.take(bytes, pos)?;
        let silent_intervals = U64.take(bytes, pos)?;
        Some(SyncEpochWorkWitness {
            ops,
            reserves,
            settled_fees,
            shares,
            trailing_fee_ems_after_bits,
            prev_difficulty_q8,
            prev_seal_shares,
            silent_intervals,
        })
    }
    fn len(&self, value: &SyncEpochWorkWitness) -> usize {
        Unique32(0..=MAX_SEAL_OPS, Hash).len(&value.ops)
            + Reserves.len(&value.reserves)
            + Amt.len(&value.settled_fees)
            + SealShares.len(&value.shares)
            + Opt(U128).len(&value.trailing_fee_ems_after_bits)
            + Opt(U32).len(&value.prev_difficulty_q8)
            + SealShares.len(&value.prev_seal_shares)
            + U64.len(&value.silent_intervals)
    }
    fn min_encoded_bytes(&self) -> usize {
        4 + 8 + 16 + 4 + 1 + 1 + 4 + 8
    }
    fn sample(&self, s: &mut Sampler) -> SyncEpochWorkWitness {
        SyncEpochWorkWitness {
            ops: Unique32(0..=MAX_SEAL_OPS, Hash).sample(s),
            reserves: Reserves.sample(s),
            settled_fees: Amt.sample(s),
            shares: SealShares.sample(s),
            trailing_fee_ems_after_bits: Opt(U128).sample(s),
            prev_difficulty_q8: Opt(U32).sample(s),
            prev_seal_shares: SealShares.sample(s),
            silent_intervals: U64.sample(s),
        }
    }
}

/// Canonical non-panicking wire codec for [`ZkFoldBatchProof`] (`P2pMessage::GossipZkFoldBatchProof`, tag `92`).
pub(super) struct ZkFoldBatchProofCodec;
impl Codec<ZkFoldBatchProof> for ZkFoldBatchProofCodec {
    fn put(&self, value: &ZkFoldBatchProof, out: &mut Vec<u8>) {
        out.extend_from_slice(&ZK_FOLD_BATCH_PROOF_WIRE_MAGIC);
        out.push(ZK_FOLD_BATCH_PROOF_WIRE_VERSION_V3);
        Epoch.put(&value.epoch, out);
        Addr.put(&value.worker, out);
        U32.put(&value.signal_bits, out);
        Opt(Hash).put(&value.release_digest, out);
        Hash.put(&value.epoch_seed, out);
        Hash.put(&value.prev_state_root, out);
        Hash.put(&value.tx_batch_root, out);
        Hash.put(&value.new_state_root, out);
        U32.put(&value.verified_tx_count, out);
        let step_count = u32::try_from(value.step_commitments.len()).unwrap_or(u32::MAX);
        U32.put(&step_count, out);
        for cm in &value.step_commitments {
            Hash.put(cm, out);
        }
        let proof_len = u32::try_from(value.proof_bytes.len()).unwrap_or(u32::MAX);
        U32.put(&proof_len, out);
        out.extend_from_slice(&value.proof_bytes);
    }
    fn try_put(&self, value: &ZkFoldBatchProof, out: &mut Vec<u8>) -> Result<(), WireError> {
        try_encode_zk_fold_batch_proof_into(value, out)
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<ZkFoldBatchProof> {
        decode_zk_fold_batch_proof_at(bytes, pos)
    }
    fn len(&self, value: &ZkFoldBatchProof) -> usize {
        zk_fold_batch_proof_encoded_len(value)
    }
    fn min_encoded_bytes(&self) -> usize {
        ZK_FOLD_BATCH_PROOF_WIRE_MIN_BYTES + 32 + 1
    }
    fn sample(&self, s: &mut Sampler) -> ZkFoldBatchProof {
        let verified_tx_count = match s.mode {
            SampleMode::Smallest => 1,
            SampleMode::Typical => 1 + (s.next() % 64) as u32,
            SampleMode::Largest => MAX_ZK_VERIFIED_TX_COUNT,
        };
        let cm_count = match s.mode {
            SampleMode::Smallest => 1,
            SampleMode::Typical | SampleMode::Largest => MAX_ZK_STEP_COMMITMENTS,
        };
        let proof_len = match s.mode {
            SampleMode::Smallest => 1,
            SampleMode::Typical => 256,
            SampleMode::Largest => MAX_ZK_FOLD_PROOF_BYTES,
        };
        let mut worker = Addr.sample(s);
        if worker == Address::ZERO {
            worker.0[0] = 1;
        }
        ZkFoldBatchProof {
            epoch: Epoch.sample(s),
            worker,
            signal_bits: U32.sample(s),
            release_digest: Opt(Hash).sample(s),
            epoch_seed: Hash.sample(s),
            prev_state_root: Hash.sample(s),
            tx_batch_root: Hash.sample(s),
            new_state_root: Hash.sample(s),
            verified_tx_count,
            step_commitments: (0..cm_count).map(|_| Hash.sample(s)).collect(),
            proof_bytes: s.bytes(proof_len),
        }
    }
}

/// Wire codec for signed agile [`PeerEndpointRecord`] (`[S3-02]`, `[S3-09]`).
pub(super) struct PeerEndpointRecordCodec;
impl Codec<PeerEndpointRecord> for PeerEndpointRecordCodec {
    fn put(&self, value: &PeerEndpointRecord, out: &mut Vec<u8>) {
        Addr.put(&value.address, out);
        Epoch.put(&value.epoch, out);
        U64.put(&value.seq, out);
        U8.put(&value.nat_kind, out);
        List8(0..=MAX_PEER_ENDPOINT_DIRECT_ADDRS, SockAddr).put(&value.direct_addrs, out);
        List8(0..=MAX_PEER_ENDPOINT_RELAYS, Addr).put(&value.relay_peers, out);
        Pubkey.put(&value.public_key, out);
        NonEmptyBytes(xcr_crypto::MAX_AGILE_SIG_BYTES).put(&value.signature, out);
    }
    fn try_put(&self, value: &PeerEndpointRecord, out: &mut Vec<u8>) -> Result<(), WireError> {
        if value.nat_kind > 3 {
            return Err(WireError::InvalidDiscriminant(value.nat_kind));
        }
        let start = out.len();
        if let Err(err) = Addr
            .try_put(&value.address, out)
            .and_then(|()| Epoch.try_put(&value.epoch, out))
            .and_then(|()| U64.try_put(&value.seq, out))
            .and_then(|()| U8.try_put(&value.nat_kind, out))
            .and_then(|()| {
                List8(0..=MAX_PEER_ENDPOINT_DIRECT_ADDRS, SockAddr)
                    .try_put(&value.direct_addrs, out)
            })
            .and_then(|()| {
                List8(0..=MAX_PEER_ENDPOINT_RELAYS, Addr).try_put(&value.relay_peers, out)
            })
            .and_then(|()| Pubkey.try_put(&value.public_key, out))
            .and_then(|()| {
                NonEmptyBytes(xcr_crypto::MAX_AGILE_SIG_BYTES).try_put(&value.signature, out)
            })
        {
            out.truncate(start);
            return Err(err);
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<PeerEndpointRecord> {
        let address = Addr.take(bytes, pos)?;
        let epoch = Epoch.take(bytes, pos)?;
        let seq = U64.take(bytes, pos)?;
        let nat_kind = U8.take(bytes, pos)?;
        if nat_kind > 3 {
            return None;
        }
        let direct_addrs = List8(0..=MAX_PEER_ENDPOINT_DIRECT_ADDRS, SockAddr).take(bytes, pos)?;
        let relay_peers = List8(0..=MAX_PEER_ENDPOINT_RELAYS, Addr).take(bytes, pos)?;
        let public_key = Pubkey.take(bytes, pos)?;
        let signature = NonEmptyBytes(xcr_crypto::MAX_AGILE_SIG_BYTES).take(bytes, pos)?;
        Some(PeerEndpointRecord {
            address,
            epoch,
            seq,
            nat_kind,
            direct_addrs,
            relay_peers,
            public_key,
            signature,
        })
    }
    fn len(&self, value: &PeerEndpointRecord) -> usize {
        Addr.len(&value.address)
            + Epoch.len(&value.epoch)
            + U64.len(&value.seq)
            + 1
            + List8(0..=MAX_PEER_ENDPOINT_DIRECT_ADDRS, SockAddr).len(&value.direct_addrs)
            + List8(0..=MAX_PEER_ENDPOINT_RELAYS, Addr).len(&value.relay_peers)
            + Pubkey.len(&value.public_key)
            + NonEmptyBytes(xcr_crypto::MAX_AGILE_SIG_BYTES).len(&value.signature)
    }
    fn sample(&self, s: &mut Sampler) -> PeerEndpointRecord {
        PeerEndpointRecord {
            address: Addr.sample(s),
            epoch: Epoch.sample(s),
            seq: U64.sample(s),
            nat_kind: (s.next() % 4) as u8,
            direct_addrs: List8(0..=MAX_PEER_ENDPOINT_DIRECT_ADDRS, SockAddr).sample(s),
            relay_peers: List8(0..=MAX_PEER_ENDPOINT_RELAYS, Addr).sample(s),
            public_key: Pubkey.sample(s),
            signature: sample_seal_signature(s),
        }
    }
}

/// Wire codec for [`SwarmBitfieldWire`], enforcing `total_chunks in 1..=2048`, exact
/// `bitfield.len() == ceil(total_chunks / 8) <= 256`, and zero unused trailing bits (`[S3-10]`).
pub(super) struct SwarmBitfieldCodec;
impl Codec<SwarmBitfieldWire> for SwarmBitfieldCodec {
    fn put(&self, value: &SwarmBitfieldWire, out: &mut Vec<u8>) {
        U64.put(&value.build_number, out);
        NonEmptyStr(32).put(&value.target, out);
        U32.put(&value.total_chunks, out);
        Bytes(MAX_SWARM_BITFIELD_BYTES).put(&value.bitfield, out);
    }
    fn try_put(&self, value: &SwarmBitfieldWire, out: &mut Vec<u8>) -> Result<(), WireError> {
        if !value.is_canonical() {
            return Err(WireError::LengthOverflow {
                len: value.bitfield.len(),
                max: MAX_SWARM_BITFIELD_BYTES,
            });
        }
        let start = out.len();
        if let Err(err) = U64
            .try_put(&value.build_number, out)
            .and_then(|()| NonEmptyStr(32).try_put(&value.target, out))
            .and_then(|()| U32.try_put(&value.total_chunks, out))
            .and_then(|()| Bytes(MAX_SWARM_BITFIELD_BYTES).try_put(&value.bitfield, out))
        {
            out.truncate(start);
            return Err(err);
        }
        Ok(())
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SwarmBitfieldWire> {
        let build_number = U64.take(bytes, pos)?;
        let target = NonEmptyStr(32).take(bytes, pos)?;
        let total_chunks = U32.take(bytes, pos)?;
        let bitfield = Bytes(MAX_SWARM_BITFIELD_BYTES).take(bytes, pos)?;
        let wire = SwarmBitfieldWire {
            build_number,
            target,
            total_chunks,
            bitfield,
        };
        wire.is_canonical().then_some(wire)
    }
    fn len(&self, value: &SwarmBitfieldWire) -> usize {
        8 + NonEmptyStr(32).len(&value.target) + 4 + 4 + value.bitfield.len()
    }
    fn sample(&self, s: &mut Sampler) -> SwarmBitfieldWire {
        let total_chunks = match s.mode {
            SampleMode::Smallest => 1,
            SampleMode::Typical => 1 + (s.next() % 128) as u32,
            SampleMode::Largest => MAX_SWARM_BITFIELD_CHUNKS,
        };
        let byte_len = (total_chunks as usize).div_ceil(8);
        let mut bitfield = s.bytes(byte_len);
        let rem = (total_chunks % 8) as u8;
        if rem != 0
            && let Some(last) = bitfield.last_mut()
        {
            *last &= (1u8 << rem) - 1;
        }
        SwarmBitfieldWire {
            build_number: U64.sample(s),
            target: NonEmptyStr(32).sample(s),
            total_chunks,
            bitfield,
        }
    }
}
