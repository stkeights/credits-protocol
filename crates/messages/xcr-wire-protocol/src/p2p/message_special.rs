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

//! The two messages whose layout is not a plain list of fields: `Hello`, which later releases
//! may make longer, and `GenesisSeal`, which carries a field that must be zero.

use alloc::vec::Vec;
use xcr_codec::wire::WireError;
use xcr_contracts::wire::{Amt, Codec, Hash, U16, U32, U64, UniqueSorted32};

use super::fields::SealShares;
use super::*;

const HELLO_TAG: u8 = 26;
const GENESIS_SEAL_TAG: u8 = 44;
const SEAL_POOL_SPENDS_TAG: u8 = 62;

pub(super) fn special_size_hint(message: &P2pMessage) -> usize {
    match message {
        P2pMessage::Hello { .. } => 1 + 32 + 2 + 2 + 8 + 8,
        P2pMessage::GenesisSeal { shares, .. } => 1 + 8 + 16 + SealShares.len(shares),
        P2pMessage::SealPoolSpends { spends, releases } => {
            1 + 4 + spends.len() * 32 + 4 + releases.len() * 32
        }
        _ => 0,
    }
}

pub(super) fn try_encode_special(message: &P2pMessage, out: &mut Vec<u8>) -> Result<(), WireError> {
    let start = out.len();
    match message {
        P2pMessage::Hello {
            chain_id_hash,
            protocol_version,
            max_known_version,
            build_number,
            feature_bits,
        } => {
            out.push(HELLO_TAG);
            Hash.put(chain_id_hash, out);
            U16.put(protocol_version, out);
            U16.put(max_known_version, out);
            U64.put(build_number, out);
            U64.put(feature_bits, out);
            Ok(())
        }
        P2pMessage::GenesisSeal { time_unix, shares } => {
            out.push(GENESIS_SEAL_TAG);
            U64.put(time_unix, out);
            Amt.put(&Amount::ZERO, out);
            if let Err(err) = SealShares.try_put(shares, out) {
                out.truncate(start);
                return Err(err);
            }
            Ok(())
        }
        P2pMessage::SealPoolSpends { spends, releases } => {
            if spends.is_empty() && releases.is_empty() {
                return Err(WireError::LengthUnderflow { len: 0, min: 1 });
            }
            out.push(SEAL_POOL_SPENDS_TAG);
            if let Err(err) = UniqueSorted32(0..=MAX_SEAL_POOL_SPENDS, Hash)
                .try_put(spends, out)
                .and_then(|()| {
                    UniqueSorted32(0..=MAX_SEAL_POOL_RELEASES, Hash).try_put(releases, out)
                })
            {
                out.truncate(start);
                return Err(err);
            }
            Ok(())
        }
        _ => Err(WireError::InvalidDiscriminant(0)),
    }
}

pub(super) fn encode_special(message: &P2pMessage, out: &mut Vec<u8>) {
    match message {
        P2pMessage::Hello {
            chain_id_hash,
            protocol_version,
            max_known_version,
            build_number,
            feature_bits,
        } => {
            out.push(HELLO_TAG);
            Hash.put(chain_id_hash, out);
            U16.put(protocol_version, out);
            U16.put(max_known_version, out);
            U64.put(build_number, out);
            U64.put(feature_bits, out);
        }
        // The layout of a seal's contents, with the fees an Epoch 0 seal cannot settle.
        P2pMessage::GenesisSeal { time_unix, shares } => {
            out.push(GENESIS_SEAL_TAG);
            U64.put(time_unix, out);
            Amt.put(&Amount::ZERO, out);
            SealShares.put(shares, out);
        }
        P2pMessage::SealPoolSpends { spends, releases } => {
            out.push(SEAL_POOL_SPENDS_TAG);
            let spends_len = u32::try_from(spends.len()).unwrap_or(u32::MAX);
            U32.put(&spends_len, out);
            for id in spends {
                Hash.put(id, out);
            }
            let releases_len = u32::try_from(releases.len()).unwrap_or(u32::MAX);
            U32.put(&releases_len, out);
            for id in releases {
                Hash.put(id, out);
            }
        }
        _ => unreachable!("only Hello, GenesisSeal, and SealPoolSpends are written by hand"),
    }
}

/// `bytes` starts at the tag and runs to the end of the packet.
pub(super) fn decode_special(tag: u8, bytes: &[u8]) -> Option<P2pMessage> {
    let pos = &mut 1usize;
    match tag {
        // Fields a later release appends are ignored (see `P2pMessage::Hello`).
        HELLO_TAG => Some(P2pMessage::Hello {
            chain_id_hash: Hash.take(bytes, pos)?,
            protocol_version: U16.take(bytes, pos)?,
            max_known_version: U16.take(bytes, pos)?,
            build_number: U64.take(bytes, pos)?,
            feature_bits: U64.take(bytes, pos)?,
        }),
        GENESIS_SEAL_TAG => {
            let time_unix = U64.take(bytes, pos)?;
            let settled_fees = Amt.take(bytes, pos)?;
            let shares = SealShares.take(bytes, pos)?;
            (settled_fees.is_zero() && *pos == bytes.len())
                .then_some(P2pMessage::GenesisSeal { time_unix, shares })
        }
        SEAL_POOL_SPENDS_TAG => {
            let spends = UniqueSorted32(0..=MAX_SEAL_POOL_SPENDS, Hash).take(bytes, pos)?;
            let releases = UniqueSorted32(0..=MAX_SEAL_POOL_RELEASES, Hash).take(bytes, pos)?;
            ((!spends.is_empty() || !releases.is_empty()) && *pos == bytes.len())
                .then_some(P2pMessage::SealPoolSpends { spends, releases })
        }
        _ => None,
    }
}
