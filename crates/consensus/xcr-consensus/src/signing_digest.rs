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

//! What a transaction's signature covers: the digest of its kind, bound to one network.

use super::*;
use alloc::vec::Vec;

/// The digest a whole [`xcr_primitives::Transaction`] signs (`Z-10`): identical to
/// [`tx_signing_digest`] except that a `FastTransfer` carrying the canonical `XCRE` expiry
/// header additionally commits its `expires_epoch` under `"XCR.TX.FAST_TRANSFER.EXPIRING.V1"`,
/// so the expiry can never be stripped, extended, or tampered with in flight.
pub fn tx_signing_digest_for_tx(chain: &ChainDomain, tx: &xcr_primitives::Transaction) -> Hash32 {
    let base = tx_signing_digest(chain, &tx.kind);
    match (&tx.kind, tx.fast_transfer_expires_epoch()) {
        (TransactionKind::FastTransfer { .. }, Some(expires_epoch)) => chain_domain_hash(
            "XCR.TX.FAST_TRANSFER.EXPIRING.V1",
            chain,
            &[base.as_bytes(), &expires_epoch.0.to_le_bytes()],
        ),
        _ => base,
    }
}

/// The digest a Layer-1 transaction's sender signs, which is also its id. It commits to the
/// network and its genesis (`chain`), so a payment signed for the practice network, or for an
/// earlier run of it, can never be replayed on mainnet or on a later run. There is no digest
/// without a network.
pub fn tx_signing_digest(chain: &ChainDomain, kind: &TransactionKind) -> Hash32 {
    match kind {
        TransactionKind::FastTransfer {
            from,
            to_stealth,
            stealth_view_tag,
            amount,
            fee,
            nonce,
            commitment,
            innocence_nullifier,
        } => {
            let null_bytes = innocence_nullifier.unwrap_or(Hash32::ZERO);
            let has_poi = [innocence_nullifier.is_some() as u8];
            chain_domain_hash(
                "XCR.TX.FAST_TRANSFER.V3",
                chain,
                &[
                    from.as_bytes(),
                    to_stealth.as_bytes(),
                    &[*stealth_view_tag],
                    &amount.bits().to_le_bytes(),
                    &fee.bits().to_le_bytes(),
                    &nonce.to_le_bytes(),
                    commitment.as_bytes(),
                    &has_poi,
                    null_bytes.as_bytes(),
                ],
            )
        }
        TransactionKind::BatchFastTransfer {
            from,
            outputs,
            fee,
            nonce,
            expires_epoch,
        } => {
            let mut buf = Vec::with_capacity(60 + outputs.len().saturating_mul(41));
            buf.extend_from_slice(from.as_bytes());
            buf.extend_from_slice(&nonce.to_le_bytes());
            buf.extend_from_slice(&fee.bits().to_le_bytes());
            buf.extend_from_slice(&expires_epoch.0.to_le_bytes());
            buf.extend_from_slice(&(outputs.len() as u32).to_le_bytes());
            for o in outputs {
                buf.extend_from_slice(o.to_stealth.as_bytes());
                buf.push(o.stealth_view_tag);
                buf.extend_from_slice(&o.amount.bits().to_le_bytes());
            }
            chain_domain_hash("XCR.TX.BATCH_FAST_TRANSFER.V1", chain, &[&buf])
        }
        TransactionKind::DirectStealthTransfer {
            input_one_time_address,
            input_amount,
            spend_pub,
            stealth_tweak,
            outputs,
            fee,
            expires_epoch,
        } => {
            let mut buf = Vec::with_capacity(124 + outputs.len().saturating_mul(41));
            buf.extend_from_slice(input_one_time_address.as_bytes());
            buf.extend_from_slice(&input_amount.bits().to_le_bytes());
            buf.extend_from_slice(spend_pub);
            buf.extend_from_slice(stealth_tweak);
            buf.extend_from_slice(&fee.bits().to_le_bytes());
            buf.extend_from_slice(&expires_epoch.0.to_le_bytes());
            buf.extend_from_slice(&(outputs.len() as u32).to_le_bytes());
            for o in outputs {
                buf.extend_from_slice(o.to_stealth.as_bytes());
                buf.push(o.stealth_view_tag);
                buf.extend_from_slice(&o.amount.bits().to_le_bytes());
            }
            chain_domain_hash("XCR.TX.DIRECT_STEALTH_TRANSFER.V1", chain, &[&buf])
        }
        TransactionKind::VaultQueueWithdrawal {
            vault_owner,
            destination,
            amount,
            fee,
            nonce,
        } => chain_domain_hash(
            "XCR.TX.VAULT_QUEUE.V3",
            chain,
            &[
                vault_owner.as_bytes(),
                destination.as_bytes(),
                &amount.bits().to_le_bytes(),
                &fee.bits().to_le_bytes(),
                &nonce.to_le_bytes(),
            ],
        ),
        TransactionKind::VaultEmergencyCancel {
            vault_owner,
            withdrawal_id,
            fee,
            nonce,
        } => chain_domain_hash(
            "XCR.TX.VAULT_CANCEL.V3",
            chain,
            &[
                vault_owner.as_bytes(),
                &withdrawal_id.to_le_bytes(),
                &fee.bits().to_le_bytes(),
                &nonce.to_le_bytes(),
            ],
        ),
    }
}

/// Compact zero-range-proof value and CLI commitment tag for plaintext `FastTransfer` (`IFR-11`).
pub fn plaintext_fast_transfer_commitment(
    from: &Address,
    nonce: u64,
    amount: Amount,
) -> ([u8; 32], Hash32) {
    let val = domain_hash(
        "XCR.TX.PLAIN_VALUE.V1",
        &[
            from.as_bytes(),
            &nonce.to_le_bytes(),
            &amount.bits().to_le_bytes(),
        ],
    )
    .0;
    let commit = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&val]);
    (val, commit)
}

/// Deterministic wire `value_commitment` tag for a plaintext fast-path transaction without a
/// 672-byte range proof (`IFR-11`).
pub fn plain_wire_value_commitment(tx_id: &Hash32) -> [u8; 32] {
    domain_hash("XCR.TX.PLAIN_WIRE.V1", &[tx_id.as_bytes()]).0
}

#[cfg(test)]
mod signing_digest_v1_tests {
    use super::*;
    use xcr_primitives::StealthTransferOutput;

    #[test]
    fn v1_signing_digests_and_plaintext_commitments_are_domain_separated() {
        let chain_a = ChainDomain::new("xcr-test-a", Hash32::from_bytes([1; 32]));
        let chain_b = ChainDomain::new("xcr-test-b", Hash32::from_bytes([1; 32]));
        let sender = Address::from_bytes([0x10; 32]);
        let recipient = Address::from_bytes([0x20; 32]);
        let out = StealthTransferOutput {
            to_stealth: recipient,
            stealth_view_tag: 7,
            amount: Amount::from_bits(500),
        };
        let (val, commit) = plaintext_fast_transfer_commitment(&sender, 3, Amount::from_bits(500));
        assert_ne!(val, commit.0);
        assert_ne!(
            plaintext_fast_transfer_commitment(&sender, 4, Amount::from_bits(500)),
            (val, commit)
        );

        let fast = TransactionKind::FastTransfer {
            from: sender,
            to_stealth: recipient,
            stealth_view_tag: 7,
            amount: Amount::from_bits(500),
            fee: Amount::from_bits(10),
            nonce: 3,
            commitment: commit,
            innocence_nullifier: None,
        };
        let batch_1 = TransactionKind::BatchFastTransfer {
            from: sender,
            outputs: vec![out],
            fee: Amount::from_bits(10),
            nonce: 3,
            expires_epoch: EpochId(42),
        };
        let batch_cancel = TransactionKind::BatchFastTransfer {
            from: sender,
            outputs: Vec::new(),
            fee: Amount::from_bits(20),
            nonce: 3,
            expires_epoch: EpochId(42),
        };
        let direct = TransactionKind::DirectStealthTransfer {
            input_one_time_address: sender,
            input_amount: Amount::from_bits(510),
            spend_pub: [0x30; 32],
            stealth_tweak: [0x40; 32],
            outputs: vec![out],
            fee: Amount::from_bits(10),
            expires_epoch: EpochId(42),
        };

        let d_fast = tx_signing_digest(&chain_a, &fast);
        let d_batch = tx_signing_digest(&chain_a, &batch_1);
        let d_cancel = tx_signing_digest(&chain_a, &batch_cancel);
        let d_direct = tx_signing_digest(&chain_a, &direct);
        let all = [d_fast, d_batch, d_cancel, d_direct];
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j], "collision between variants {i} and {j}");
            }
        }
        assert_ne!(d_batch, tx_signing_digest(&chain_b, &batch_1));
        assert_ne!(d_direct, tx_signing_digest(&chain_b, &direct));
        assert_ne!(
            plain_wire_value_commitment(&d_batch),
            plain_wire_value_commitment(&d_direct)
        );
    }
}
