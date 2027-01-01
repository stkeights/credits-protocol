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

//! The unencrypted handshake packets that open a session, and their bytes.

use super::*;
use alloc::vec::Vec;
use xcr_codec::wire::WireError;

/// Wire tags for additive Handshake V4 flights (`16..=19`, strictly disjoint from V3 tags
/// `3, 5, 6, 7, 8` and retired tags `1, 2, 4`, `[E-04]`).
pub const HANDSHAKE_V4_TAG_INIT: u8 = 16;
pub const HANDSHAKE_V4_TAG_RESP: u8 = 17;
pub const HANDSHAKE_V4_TAG_INITIATOR_AUTH: u8 = 18;
pub const HANDSHAKE_V4_TAG_RESPONDER_AUTH: u8 = 19;

/// Unencrypted outer control packets carried on `ChannelTag::P2pHandshake`.
///
/// The four handshake flights (`xcr_crypto::hybrid_handshake`, handshake version 3; `HandshakeInit::WIRE_LEN =
/// 1,251`, `HandshakeResp::WIRE_LEN = 1,122`, `HandshakeAuth::WIRE_LEN = 5,438`) each have a tag
/// of their own. Tags `1` and `2` were the two flights of handshake version 1, and tag `4` was
/// flight 1 without a return-routability cookie; they are retired and never parsed, so a peer
/// that still sends them gets no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P2pHandshakePacket {
    /// Flight 1: the initiator's network and fresh keys, behind the 8-byte return-routability
    /// cookie the responder's transport handed this source address (`XQR1`). The responder
    /// checks the cookie before it spends any key-exchange work on the flight.
    Init {
        cookie: [u8; 8],
        init: HandshakeInit,
    },
    /// Flight 2: the responder's fresh key and ML-KEM ciphertext.
    Resp(HandshakeResp),
    /// Flight 3: the initiator's hybrid identity proof.
    InitiatorAuth(HandshakeAuth),
    /// Flight 4: the responder's hybrid identity proof.
    ResponderAuth(HandshakeAuth),
    /// Simultaneous outbound NAT pinhole opener sent prior to `Init`.
    HolePunchProbe { sender: Address },
}

impl P2pHandshakePacket {
    /// Tags of retired flights, which are never parsed or sent again: version 1's two flights
    /// and flight 1 without a cookie.
    pub const RETIRED_TAGS: [u8; 3] = [1, 2, 4];

    pub fn encode(&self) -> Vec<u8> {
        let (tag, raw) = match self {
            Self::HolePunchProbe { sender } => (3, sender.as_bytes().to_vec()),
            Self::Init { cookie, init } => (8, [&cookie[..], &init.to_bytes()].concat()),
            Self::Resp(resp) => (5, resp.to_bytes()),
            Self::InitiatorAuth(auth) => (6, auth.to_bytes()),
            Self::ResponderAuth(auth) => (7, auth.to_bytes()),
        };
        let mut out = Vec::with_capacity(1 + raw.len());
        out.push(tag);
        out.extend_from_slice(&raw);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let &tag = bytes.first()?;
        let body = &bytes[1..];
        match tag {
            3 if body.len() == 32 => Some(Self::HolePunchProbe {
                sender: Address::from_bytes(body.try_into().ok()?),
            }),
            8 if body.len() > 8 => Some(Self::Init {
                cookie: body[..8].try_into().ok()?,
                init: HandshakeInit::from_bytes(&body[8..])?,
            }),
            5 => Some(Self::Resp(HandshakeResp::from_bytes(body)?)),
            6 => Some(Self::InitiatorAuth(HandshakeAuth::from_bytes(body)?)),
            7 => Some(Self::ResponderAuth(HandshakeAuth::from_bytes(body)?)),
            _ => None,
        }
    }
}

/// Unencrypted outer Handshake V4 packets (`SLH-DSA-256s` `0x07` + versioned KEMs `ML-KEM-768` /
/// `ML-KEM-1024`, `[E-04]`), carried on `ChannelTag::P2pHandshake` alongside V3 during negotiation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandshakePacketV4 {
    Init {
        cookie: [u8; 8],
        init: HandshakeInitV4,
    },
    Resp(HandshakeRespV4),
    InitiatorAuth(HandshakeAuthV4),
    ResponderAuth(HandshakeAuthV4),
}

impl HandshakePacketV4 {
    /// Fallible encoder validating every `u16`-length-prefixed V4 payload (`ciphertext.len() <= u16::MAX`
    /// and KEM envelope payload `<= u16::MAX`) before serializing to canonical wire bytes.
    pub fn try_encode(&self) -> Result<Vec<u8>, WireError> {
        let max_u16 = usize::from(u16::MAX);
        match self {
            Self::Init { init, .. } => {
                if init.kem_encapsulation_key.payload.len() > max_u16 {
                    return Err(WireError::LengthOverflow {
                        len: init.kem_encapsulation_key.payload.len(),
                        max: max_u16,
                    });
                }
            }
            Self::Resp(resp) => {
                if resp.kem_ciphertext.payload.len() > max_u16 {
                    return Err(WireError::LengthOverflow {
                        len: resp.kem_ciphertext.payload.len(),
                        max: max_u16,
                    });
                }
            }
            Self::InitiatorAuth(auth) | Self::ResponderAuth(auth) => {
                if auth.ciphertext.len() > max_u16 {
                    return Err(WireError::LengthOverflow {
                        len: auth.ciphertext.len(),
                        max: max_u16,
                    });
                }
            }
        }
        Ok(self.encode())
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (tag, raw) = match self {
            Self::Init { cookie, init } => (
                HANDSHAKE_V4_TAG_INIT,
                [&cookie[..], &init.to_bytes()].concat(),
            ),
            Self::Resp(resp) => (HANDSHAKE_V4_TAG_RESP, resp.to_bytes()),
            Self::InitiatorAuth(auth) => (HANDSHAKE_V4_TAG_INITIATOR_AUTH, auth.to_bytes()),
            Self::ResponderAuth(auth) => (HANDSHAKE_V4_TAG_RESPONDER_AUTH, auth.to_bytes()),
        };
        let mut out = Vec::with_capacity(1 + raw.len());
        out.push(tag);
        out.extend_from_slice(&raw);
        out
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let &tag = bytes.first()?;
        let body = &bytes[1..];
        match tag {
            HANDSHAKE_V4_TAG_INIT if body.len() > 8 => Some(Self::Init {
                cookie: body[..8].try_into().ok()?,
                init: HandshakeInitV4::from_bytes(&body[8..])?,
            }),
            HANDSHAKE_V4_TAG_RESP => Some(Self::Resp(HandshakeRespV4::from_bytes(body)?)),
            HANDSHAKE_V4_TAG_INITIATOR_AUTH => {
                Some(Self::InitiatorAuth(HandshakeAuthV4::from_bytes(body)?))
            }
            HANDSHAKE_V4_TAG_RESPONDER_AUTH => {
                Some(Self::ResponderAuth(HandshakeAuthV4::from_bytes(body)?))
            }
            _ => None,
        }
    }
}

/// Unified handshake packet supporting backwards-compatible V3 and post-lattice agile V4
/// (`SLH-DSA-256s` + versioned KEMs) on the same `ChannelTag::P2pHandshake` wire channel (`[E-04]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NegotiatedHandshakePacket {
    V3(P2pHandshakePacket),
    V4(HandshakePacketV4),
}

impl NegotiatedHandshakePacket {
    /// Fallible encoder validating V4 length bounds via [`HandshakePacketV4::try_encode`].
    pub fn try_encode(&self) -> Result<Vec<u8>, WireError> {
        match self {
            Self::V3(pkt) => Ok(pkt.encode()),
            Self::V4(pkt) => pkt.try_encode(),
        }
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::V3(pkt) => pkt.encode(),
            Self::V4(pkt) => pkt.encode(),
        }
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if let Some(v3) = P2pHandshakePacket::decode(bytes) {
            return Some(Self::V3(v3));
        }
        HandshakePacketV4::decode(bytes).map(Self::V4)
    }
}
