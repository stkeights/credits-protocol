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

//! The two requests whose layout is not a plain list of fields: a fast payment, which carries a
//! whole transaction, and an admin request, which wraps another request.

use alloc::boxed::Box;
use alloc::vec::Vec;
use xcr_codec::wire::WireError;
use xcr_primitives::Transaction;

use super::NodeRpcRequest;
use crate::p2p::{
    decode_fast_tx_head, decode_fast_tx_tail, encode_fast_tx_head, encode_fast_tx_tail,
    fast_tx_head_encoded_len, fast_tx_tail_encoded_len, try_encode_fast_tx_head,
    try_encode_fast_tx_tail,
};
use xcr_contracts::wire::{Bytes, Codec, MAX_ACCOUNT_SIG_BYTES, Raw};

const FAST_PAY_TAG: u8 = 4;
const ADMIN_TOKEN_TAG: u8 = 193;
/// A transaction signature inside a fast payment (capped at `MAX_ACCOUNT_SIG_BYTES`).
const FAST_PAY_SIG: Bytes = Bytes(MAX_ACCOUNT_SIG_BYTES);
/// A range proof inside a fast payment (capped at 1,024 bytes).
const FAST_PAY_PROOF: Bytes = Bytes(1_024);
/// The request an admin token wraps (`1 MiB` so `SeedNodeReleaseChunk` carrying a `768 KiB`
/// `SLH-DSA-256s` manifest + `32 KiB` chunk fits cleanly, `[E-04]`).
const ADMIN_INNER: Bytes = Bytes(1024 * 1024);

pub(crate) fn request_size_hint(req: &NodeRpcRequest) -> usize {
    match req {
        NodeRpcRequest::SubmitBulletproofFastPay {
            tx,
            bulletproof_672,
            ..
        } => {
            1 + fast_tx_head_encoded_len(&tx.kind)
                + 4
                + tx.signature_bytes.len()
                + fast_tx_tail_encoded_len(tx)
                + 32
                + 4
                + bulletproof_672.len()
        }
        NodeRpcRequest::WithAdminToken { inner, .. } => 1 + 32 + 4 + inner.encoded_size_hint(),
        _ => 0,
    }
}

pub(crate) fn try_encode_request(req: &NodeRpcRequest, out: &mut Vec<u8>) -> Result<(), WireError> {
    let start = out.len();
    match req {
        NodeRpcRequest::SubmitBulletproofFastPay {
            tx,
            value_commitment,
            bulletproof_672,
        } => {
            out.push(FAST_PAY_TAG);
            if let Err(err) = try_encode_fast_tx_head(&tx.id, &tx.kind, out)
                .and_then(|()| FAST_PAY_SIG.try_put(&tx.signature_bytes, out))
                .and_then(|()| try_encode_fast_tx_tail(tx, out))
                .and_then(|()| {
                    Raw.put(value_commitment, out);
                    FAST_PAY_PROOF.try_put(bulletproof_672, out)
                })
            {
                out.truncate(start);
                return Err(err);
            }
            Ok(())
        }
        NodeRpcRequest::WithAdminToken { token, inner } => {
            let inner_bytes = inner.try_encode()?;
            if let Some(tag @ (ADMIN_TOKEN_TAG | 175)) = inner_bytes.first().copied() {
                return Err(WireError::InvalidDiscriminant(tag));
            }
            out.push(ADMIN_TOKEN_TAG);
            Raw.put(token, out);
            if let Err(err) = ADMIN_INNER.try_put(&inner_bytes, out) {
                out.truncate(start);
                return Err(err);
            }
            Ok(())
        }
        _ => Err(WireError::InvalidDiscriminant(0)),
    }
}

pub(crate) fn encode_request(req: &NodeRpcRequest, out: &mut Vec<u8>) {
    match req {
        NodeRpcRequest::SubmitBulletproofFastPay {
            tx,
            value_commitment,
            bulletproof_672,
        } => {
            out.push(FAST_PAY_TAG);
            encode_fast_tx_head(&tx.id, &tx.kind, out);
            FAST_PAY_SIG.put(&tx.signature_bytes, out);
            encode_fast_tx_tail(tx, out);
            Raw.put(value_commitment, out);
            FAST_PAY_PROOF.put(bulletproof_672, out);
        }
        NodeRpcRequest::WithAdminToken { token, inner } => {
            out.push(ADMIN_TOKEN_TAG);
            Raw.put(token, out);
            ADMIN_INNER.put(&inner.encode(), out);
        }
        _ => {}
    }
}

pub(crate) fn decode_request(tag: u8, bytes: &[u8]) -> Option<NodeRpcRequest> {
    let mut pos = 1usize;
    let pos = &mut pos;
    let request = match tag {
        FAST_PAY_TAG => {
            let (id, kind) = decode_fast_tx_head(bytes, pos)?;
            let signature_bytes = FAST_PAY_SIG.take(bytes, pos)?;
            let (version, shard_id, extensions) = decode_fast_tx_tail(bytes, pos)?;
            let value_commitment = Raw.take(bytes, pos)?;
            let bulletproof_672 = FAST_PAY_PROOF.take(bytes, pos)?;
            NodeRpcRequest::SubmitBulletproofFastPay {
                tx: Transaction {
                    version,
                    shard_id,
                    id,
                    kind,
                    signature_bytes,
                    extensions,
                },
                value_commitment,
                bulletproof_672,
            }
        }
        ADMIN_TOKEN_TAG => {
            let token = Raw.take(bytes, pos)?;
            let inner_bytes = ADMIN_INNER.take(bytes, pos)?;
            // An admin request cannot wrap another admin request or a UDP cookie wrapper.
            // Loopback admin requests legitimately wrap genesis unlocks (`7` / `190`).
            if matches!(inner_bytes.first(), Some(&ADMIN_TOKEN_TAG | &175)) {
                return None;
            }
            let inner = Box::new(NodeRpcRequest::decode(&inner_bytes)?);
            NodeRpcRequest::WithAdminToken { token, inner }
        }
        _ => return None,
    };
    (*pos == bytes.len()).then_some(request)
}
