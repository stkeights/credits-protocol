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

//! How a peer is described on the wire: its address, its static key and where to reach it.

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use xcr_codec::wire::WireError;
use xcr_primitives::{Address, Hash32};

/// Current [`PeerDescriptor`] protocol version (`2`).
pub const PEER_DESCRIPTOR_VERSION_V2: u16 = 2;

/// Maximum signature length attached to a [`PeerDescriptor`] (`36,864` bytes, accommodating
/// `SLH-DSA-SHAKE-256s` `29,857 B` alongside hybrid signatures, `[E-04]`).
pub const MAX_PEER_DESCRIPTOR_SIG_BYTES: usize = xcr_crypto::MAX_AGILE_SIG_BYTES;

/// Public routing descriptor exchanged during Kademlia DHT discovery and hole-punching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerDescriptor {
    pub protocol_version: u16,
    pub address: Address,
    pub static_x25519: [u8; 32],
    /// 32-byte commitment to the peer's hybrid post-quantum key bundle.
    pub static_pq_commit: Hash32,
    pub socket_addr: SocketAddr,
    pub capabilities: u64,
    pub timestamp_unix: u64,
    pub signature: Vec<u8>,
}

impl PeerDescriptor {
    /// Minimum wire length of an encoded V2 descriptor (IPv4 socket address, empty signature).
    pub const MIN_ENCODED_LEN: usize = 2 + 32 + 32 + 32 + 7 + 8 + 8 + 4;

    /// Constructs a V2 [`PeerDescriptor`] with default zeroed metadata and an empty signature.
    pub const fn new(address: Address, static_x25519: [u8; 32], socket_addr: SocketAddr) -> Self {
        Self {
            protocol_version: PEER_DESCRIPTOR_VERSION_V2,
            address,
            static_x25519,
            static_pq_commit: Hash32::ZERO,
            socket_addr,
            capabilities: 0,
            timestamp_unix: 0,
            signature: Vec::new(),
        }
    }

    /// Exact encoded byte length.
    pub fn encoded_len(&self) -> usize {
        let sock_len = match self.socket_addr {
            SocketAddr::V4(_) => 7,
            SocketAddr::V6(_) => 19,
        };
        2 + 32 + 32 + 32 + sock_len + 8 + 8 + 4 + self.signature.len()
    }

    /// Fallible wire encoder returning [`WireError`] when `self.signature` exceeds
    /// [`MAX_PEER_DESCRIPTOR_SIG_BYTES`] or `protocol_version != PEER_DESCRIPTOR_VERSION_V2`.
    /// Leaves `out` unchanged on error.
    pub fn try_encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        if self.protocol_version != PEER_DESCRIPTOR_VERSION_V2 {
            return Err(WireError::InvalidDiscriminant(
                (self.protocol_version & 0xff) as u8,
            ));
        }
        let max = MAX_PEER_DESCRIPTOR_SIG_BYTES.min(u32::MAX as usize);
        if self.signature.len() > max {
            return Err(WireError::LengthOverflow {
                len: self.signature.len(),
                max,
            });
        }
        let sig_len =
            u32::try_from(self.signature.len()).map_err(|_| WireError::LengthOverflow {
                len: self.signature.len(),
                max: u32::MAX as usize,
            })?;
        out.extend_from_slice(&self.protocol_version.to_le_bytes());
        out.extend_from_slice(self.address.as_bytes());
        out.extend_from_slice(&self.static_x25519);
        out.extend_from_slice(self.static_pq_commit.as_bytes());
        encode_socket_addr(&self.socket_addr, out);
        out.extend_from_slice(&self.capabilities.to_le_bytes());
        out.extend_from_slice(&self.timestamp_unix.to_le_bytes());
        out.extend_from_slice(&sig_len.to_le_bytes());
        out.extend_from_slice(&self.signature);
        Ok(())
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.protocol_version.to_le_bytes());
        out.extend_from_slice(self.address.as_bytes());
        out.extend_from_slice(&self.static_x25519);
        out.extend_from_slice(self.static_pq_commit.as_bytes());
        encode_socket_addr(&self.socket_addr, out);
        out.extend_from_slice(&self.capabilities.to_le_bytes());
        out.extend_from_slice(&self.timestamp_unix.to_le_bytes());
        let len = self.signature.len().min(u32::MAX as usize);
        out.extend_from_slice(&(len as u32).to_le_bytes());
        out.extend_from_slice(&self.signature[..len]);
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let ver_end = pos.checked_add(2)?;
        let protocol_version = u16::from_le_bytes(bytes.get(*pos..ver_end)?.try_into().ok()?);
        if protocol_version != PEER_DESCRIPTOR_VERSION_V2 {
            return None;
        }
        *pos = ver_end;
        let addr_end = pos.checked_add(32)?;
        let addr_slice: [u8; 32] = bytes.get(*pos..addr_end)?.try_into().ok()?;
        *pos = addr_end;
        let x_end = pos.checked_add(32)?;
        let static_x25519: [u8; 32] = bytes.get(*pos..x_end)?.try_into().ok()?;
        *pos = x_end;
        let pq_end = pos.checked_add(32)?;
        let pq_slice: [u8; 32] = bytes.get(*pos..pq_end)?.try_into().ok()?;
        *pos = pq_end;
        let socket_addr = decode_socket_addr_allow_loopback(bytes, pos)?;
        let cap_end = pos.checked_add(8)?;
        let capabilities = u64::from_le_bytes(bytes.get(*pos..cap_end)?.try_into().ok()?);
        *pos = cap_end;
        let ts_end = pos.checked_add(8)?;
        let timestamp_unix = u64::from_le_bytes(bytes.get(*pos..ts_end)?.try_into().ok()?);
        *pos = ts_end;
        let sig_len_end = pos.checked_add(4)?;
        let sig_len = usize::try_from(u32::from_le_bytes(
            bytes.get(*pos..sig_len_end)?.try_into().ok()?,
        ))
        .ok()?;
        if sig_len > MAX_PEER_DESCRIPTOR_SIG_BYTES {
            return None;
        }
        *pos = sig_len_end;
        let sig_end = pos.checked_add(sig_len)?;
        let signature = bytes.get(*pos..sig_end)?.to_vec();
        *pos = sig_end;
        Some(Self {
            protocol_version,
            address: Address::from_bytes(addr_slice),
            static_x25519,
            static_pq_commit: Hash32::from_bytes(pq_slice),
            socket_addr,
            capabilities,
            timestamp_unix,
            signature,
        })
    }
}

pub fn encode_socket_addr(addr: &SocketAddr, out: &mut Vec<u8>) {
    match addr {
        SocketAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_le_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_le_bytes());
        }
    }
}

fn is_valid_socket_addr(addr: SocketAddr, allow_loopback: bool) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(v4) => {
            !v4.is_unspecified() && !v4.is_multicast() && (allow_loopback || !v4.is_loopback())
        }
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_multicast()
                && v6.to_ipv4_mapped().is_none()
                && (allow_loopback || !v6.is_loopback())
        }
    }
}

fn decode_socket_addr_inner(
    bytes: &[u8],
    pos: &mut usize,
    allow_loopback: bool,
) -> Option<SocketAddr> {
    let mut cur = *pos;
    let family = *bytes.get(cur)?;
    cur = cur.checked_add(1)?;
    let addr = match family {
        4 => {
            let ip_end = cur.checked_add(4)?;
            let ip_b: [u8; 4] = bytes.get(cur..ip_end)?.try_into().ok()?;
            cur = ip_end;
            let port_end = cur.checked_add(2)?;
            let port = u16::from_le_bytes(bytes.get(cur..port_end)?.try_into().ok()?);
            cur = port_end;
            SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip_b)), port)
        }
        6 => {
            let ip_end = cur.checked_add(16)?;
            let ip_b: [u8; 16] = bytes.get(cur..ip_end)?.try_into().ok()?;
            cur = ip_end;
            let port_end = cur.checked_add(2)?;
            let port = u16::from_le_bytes(bytes.get(cur..port_end)?.try_into().ok()?);
            cur = port_end;
            SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip_b)), port)
        }
        _ => return None,
    };
    if !is_valid_socket_addr(addr, allow_loopback) {
        return None;
    }
    *pos = cur;
    Some(addr)
}

/// Decodes a routable socket address, rejecting port `0`, unspecified (`0.0.0.0` / `::`),
/// multicast, loopback (`127.0.0.0/8` / `::1`), and IPv4-mapped IPv6 addresses.
pub fn decode_socket_addr(bytes: &[u8], pos: &mut usize) -> Option<SocketAddr> {
    decode_socket_addr_inner(bytes, pos, false)
}

/// Like [`decode_socket_addr`], permitting loopback addresses (`127.0.0.0/8` / `::1`) for local
/// tests while still rejecting port `0`, unspecified, multicast, and IPv4-mapped IPv6 addresses.
pub fn decode_socket_addr_allow_loopback(bytes: &[u8], pos: &mut usize) -> Option<SocketAddr> {
    decode_socket_addr_inner(bytes, pos, true)
}
