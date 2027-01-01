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

//! The contract records a client or peer hands a node as bytes (checks, limited-key grants,
//! CredScripts and their witnesses, swap offers, bundles, metered checks and readings,
//! offline payments, trade-key bands, co-pilot changes) and the text codes a wallet reads,
//! fed hostile input: random bytes, cut short, changed, and with every 2 and 4-byte field set
//! to all ones. Each decoder returns `None` or a value; none panics.

use std::panic::{AssertUnwindSafe, catch_unwind};

use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
use xcr_contracts::bundles::{
    AtomicBundleOp, AtomicOpBundle, BundleOp, BundleOpV2, decode_bundle_ops, decode_bundle_ops_v2,
    encode_bundle_ops, encode_bundle_ops_v2,
};
use xcr_contracts::cheques::{DigitalCheque, DtnOfflineVoucher};
use xcr_contracts::cosigner_cancel::{CopilotChange, parse_copilot_key_code};
use xcr_contracts::credscript::{
    CredOp, CredScript, CredWitnessItem, decode_witness_stack, try_encode_witness_stack,
};
use xcr_contracts::cross_shard::{CrossShardReceipt, CrossShardReceiptProof};
use xcr_contracts::drops::decode_drop_uri;
use xcr_contracts::endorsements::EndorsementProof;
use xcr_contracts::extension_rollup::ExtensionDaCommitment;
use xcr_contracts::htlc::BtcSpvClaimWitness;
use xcr_contracts::key_rotation::{EscapeKeyKind, MultisigEscapePolicy};
use xcr_contracts::metered_cheques::{MeterReading, MeteredCheque};
use xcr_contracts::offline_allowance::{OfflineAllowanceTerms, OfflinePayment};
use xcr_contracts::restricted_keys::{AgentQuotaPolicy, TradeKeyBand};
use xcr_contracts::session_keys::LimitedKeyGrant;
use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_primitives::{Address, Amount, Hash32};

/// Any network will do: decoding must never panic, whatever network it is checked against.
const CHAIN: xcr_primitives::ChainDomain =
    xcr_primitives::ChainDomain::new("xcr-hostile-input-test", xcr_primitives::Hash32([0x48; 32]));

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn hostile(rng: &mut XorShift, valid: &[u8]) -> Vec<Vec<u8>> {
    let len = valid.len();
    let mut out = Vec::new();
    for _ in 0..3_000 {
        let mut m = valid.to_vec();
        match rng.below(6) {
            0 => m.truncate(rng.below(len + 1)),
            1 => {
                for _ in 0..=rng.below(4) {
                    let i = rng.below(len);
                    if let Some(b) = m.get_mut(i) {
                        *b = rng.next() as u8;
                    }
                }
            }
            2 if len >= 4 => {
                let i = rng.below(len - 3);
                m[i..i + 4].fill(0xff);
            }
            3 if len > 0 => {
                let i = rng.below(len);
                let n = 1 + rng.below((len - i).min(32));
                m.drain(i..i + n);
            }
            4 => {
                let i = rng.below(len + 1);
                let n = 1 + rng.below(32);
                let extra = rng.bytes(n);
                m.splice(i..i, extra);
            }
            _ => {
                let n = rng.below(len.max(64) + 1);
                m = rng.bytes(n);
            }
        }
        out.push(m);
    }
    for width in [1, 2, 4] {
        for i in 0..len.saturating_sub(width - 1) {
            let mut m = valid.to_vec();
            m[i..i + width].fill(0xff);
            out.push(m);
        }
    }
    out
}

fn never_panics<T>(what: &str, rng: &mut XorShift, valid: &[u8], decode: impl Fn(&[u8]) -> T) {
    assert!(
        catch_unwind(AssertUnwindSafe(|| drop(decode(valid)))).is_ok(),
        "{what}: the valid sample panicked"
    );
    for input in hostile(rng, valid) {
        let hex: String = input.iter().map(|b| format!("{b:02x}")).collect();
        assert!(
            catch_unwind(AssertUnwindSafe(|| drop(decode(&input)))).is_ok(),
            "{what} panicked on {hex}"
        );
    }
}

fn key(b: u8) -> PublicKey {
    PublicKey {
        scheme: SignatureScheme::AccountSchnorr25519,
        merkle_root: Hash32::from_bytes([b; 32]),
    }
}

fn addr(b: u8) -> Address {
    Address::from_bytes([b; 32])
}

fn id(b: u8) -> Hash32 {
    Hash32::from_bytes([b; 32])
}

#[test]
fn hostile_contract_records_never_panic() {
    let mut rng = XorShift(0x434f_4e54_0001);

    let check = DigitalCheque {
        check_id: id(1),
        drawer: addr(2),
        drawer_pubkey: key(3),
        payee: addr(4),
        max_amount: Amount::from_bits(500),
        expiry_unix: 1_900_000_000,
        salt: [5; 16],
        drawer_signature_bytes: vec![6; 65],
    };
    never_panics("check", &mut rng, &check.to_bytes(), |b: &[u8]| {
        DigitalCheque::from_bytes(&CHAIN, b)
    });

    for session_secret in [None, Some([9; 32])] {
        let grant = LimitedKeyGrant {
            session_id: id(1),
            owner: addr(2),
            owner_pubkey: key(3),
            session_pubkey: key(4),
            max_spend: Amount::from_bits(10),
            allowed_recipient: Some(addr(5)),
            expiry_unix: 7,
            salt: [8; 16],
            owner_signature_bytes: vec![1; 65],
            session_secret,
            allowed_opcodes: Vec::new(),
            per_asset_caps: Vec::new(),
            allowed_recipients: None,
            p256_webauthn_pk: None,
            webauthn_rp_id: String::new(),
            webauthn_origin: String::new(),
        };
        never_panics("limited key", &mut rng, &grant.to_bytes(), |b: &[u8]| {
            LimitedKeyGrant::from_bytes(&CHAIN, b)
        });
    }

    let script = CredScript {
        ops: vec![
            CredOp::PushTrue,
            CredOp::CheckSig(key(1)),
            CredOp::CheckThreshold {
                k: 2,
                keys: vec![key(2), key(3), key(4)],
            },
            CredOp::Sha256Eq(id(5)),
            CredOp::AfterUnix(9),
            CredOp::BeforeUnix(10),
            CredOp::RequireRecipient(addr(6)),
            CredOp::Not,
            CredOp::And,
            CredOp::Or,
            CredOp::PushFalse,
            CredOp::CheckRecipient(addr(7)),
            CredOp::CheckMinAmount(100),
            CredOp::CheckLockEpochs(50),
            CredOp::CheckOraclePrice {
                min_price_bits: 10,
                max_price_bits: 20,
            },
        ],
    };
    never_panics(
        "CredScript",
        &mut rng,
        &script.try_to_bytes().unwrap(),
        CredScript::from_bytes,
    );
    let witness = try_encode_witness_stack(&[
        CredWitnessItem::SignatureBytes(vec![1; 65]),
        CredWitnessItem::ThresholdSigs(vec![(0, vec![2; 65]), (2, vec![3; 65])]),
        CredWitnessItem::Preimage32([4; 32]),
    ])
    .unwrap();
    never_panics("witness stack", &mut rng, &witness, decode_witness_stack);

    let offer = AtomicSwapOffer {
        offer_id: id(1),
        maker_address: addr(2),
        maker_pubkey: key(3),
        xcr_amount: Amount::from_bits(4),
        counter_asset: "BTC".to_owned(),
        counter_amount: "0.001".to_owned(),
        hashlock: id(5),
        timelock_secs: 3_600,
        expiry_unix: 6,
        signature_bytes: vec![7; 65],
    };
    never_panics("swap offer", &mut rng, &offer.to_bytes(), |b: &[u8]| {
        AtomicSwapOffer::from_bytes(&CHAIN, b)
    });

    let ops = encode_bundle_ops(&[
        BundleOp::TransferXcr {
            to: addr(1),
            amount: Amount::from_bits(2),
        },
        BundleOp::TransferAsset {
            asset_id: id(3),
            to: addr(4),
            units: 5,
        },
        BundleOp::BuyToken {
            asset_id: id(6),
            units: 7,
            max_price_bits: 8,
        },
        BundleOp::SellToken {
            asset_id: id(9),
            units: 10,
            min_price_bits: 11,
        },
    ]);
    never_panics("bundle", &mut rng, &ops, decode_bundle_ops);
    let ops_v2 = encode_bundle_ops_v2(&[
        BundleOpV2::BuyToken {
            asset_id: id(6),
            units: 7,
            max_price_bits: u128::from(u64::MAX) + 100,
        },
        BundleOpV2::SellToken {
            asset_id: id(9),
            units: 10,
            min_price_bits: u128::from(u64::MAX) + 200,
        },
    ]);
    never_panics("bundle v2", &mut rng, &ops_v2, decode_bundle_ops_v2);

    let metered = MeteredCheque {
        check_id: id(1),
        drawer: addr(2),
        drawer_pubkey: key(3),
        payee: addr(4),
        max_amount: Amount::from_bits(5),
        expiry_unix: 6,
        meter_pubkey: key(7),
        salt: [8; 16],
        drawer_sig: vec![9; 65],
    };
    let bytes = metered.to_bytes();
    never_panics(
        "metered check",
        &mut rng,
        &bytes,
        MeteredCheque::decode_unverified,
    );
    never_panics("metered check", &mut rng, &bytes, |b: &[u8]| {
        MeteredCheque::from_bytes(&CHAIN, b)
    });
    let reading = MeterReading {
        check_id: id(1),
        cumulative_amount: Amount::from_bits(2),
        meter_sig: vec![3; 65],
    };
    never_panics(
        "meter reading",
        &mut rng,
        &reading.to_bytes(),
        MeterReading::from_bytes,
    );

    let terms = OfflineAllowanceTerms {
        owner: addr(1),
        owner_pubkey: key(2),
        amount: Amount::from_bits(3),
        pay_until_unix: 4,
        fee: Amount::from_bits(5),
        salt: [6; 16],
    };
    let mut bytes = Vec::new();
    terms.encode_into(&mut bytes);
    never_panics("offline terms", &mut rng, &bytes, |b| {
        let mut pos = 0;
        OfflineAllowanceTerms::decode_at(b, &mut pos)
    });
    let payment = OfflinePayment {
        terms,
        counter: 1,
        slice_start: Amount::from_bits(0),
        amount: Amount::from_bits(1),
        recipient: addr(7),
        made_unix: 8,
        sig: vec![9; 65],
    };
    never_panics(
        "offline payment",
        &mut rng,
        &payment.encode(),
        OfflinePayment::decode,
    );

    let band = TradeKeyBand {
        asset_id: id(1),
        min_sell_price_bits: 10,
        max_buy_price_bits: 5,
        max_units_per_order: Some(3),
        max_units_per_day: 9,
        max_fee_bits_per_order: 2,
        max_fee_bits_per_day: 4,
    };
    never_panics("trade band", &mut rng, &band.encode(), TradeKeyBand::decode);
    for change in [CopilotChange::Set(key(1)), CopilotChange::Remove] {
        never_panics(
            "co-pilot change",
            &mut rng,
            &change.encode(),
            CopilotChange::decode,
        );
    }

    let atomic_bundle = AtomicOpBundle {
        sender: addr(1),
        nonce: 2,
        expiry_epoch: 300,
        max_fee_bits: 500,
        ops: vec![AtomicBundleOp {
            opcode: xcr_contracts::consensus_tx::opcodes::OP_TOKENS,
            payload: vec![1, 2, 3],
        }],
    };
    never_panics(
        "atomic op bundle",
        &mut rng,
        &atomic_bundle.encode().unwrap(),
        AtomicOpBundle::decode,
    );

    let receipt = CrossShardReceipt {
        source_shard: 0,
        dest_shard: 1,
        source_epoch: 10,
        sequence: 1,
        sender: addr(2),
        recipient: addr(3),
        asset_id: id(4),
        amount: Amount::from_bits(50),
        payload_hash: id(6),
    };
    never_panics(
        "cross shard receipt",
        &mut rng,
        &receipt.encode(),
        CrossShardReceipt::decode,
    );
    let receipt_proof = CrossShardReceiptProof {
        leaf_index: 1,
        siblings: vec![id(7), id(8)],
    };
    never_panics(
        "cross shard receipt proof",
        &mut rng,
        &receipt_proof.encode().unwrap(),
        CrossShardReceiptProof::decode,
    );

    let da = ExtensionDaCommitment {
        blob_commitment: id(9),
        shred_count: 64,
    };
    never_panics(
        "extension da commitment",
        &mut rng,
        &da.encode(),
        ExtensionDaCommitment::decode,
    );

    let spv = BtcSpvClaimWitness {
        expected_btc_txid_le: [0x12; 32],
        expected_min_confirmations: 2,
        merkle_branch: vec![[0x34; 32], [0x56; 32]],
        tx_index: 1,
        header_chain: vec![[0x78; 80], [0x9a; 80]],
    };
    never_panics(
        "btc spv witness",
        &mut rng,
        &spv.encode().unwrap(),
        BtcSpvClaimWitness::decode,
    );

    let dtn = DtnOfflineVoucher {
        voucher_id: id(1),
        issuer: addr(2),
        issuer_pubkey: key(2),
        recipient: addr(3),
        amount: Amount::from_bits(100),
        issued_epoch: 10,
        valid_until_epoch: 20,
        max_hops: 5,
        tie_breaker: id(4),
        signature: vec![0xab; 65],
    };
    never_panics(
        "dtn offline voucher",
        &mut rng,
        &dtn.encode(),
        DtnOfflineVoucher::decode,
    );

    let agent_policy = AgentQuotaPolicy {
        agent_key: key(5),
        max_bits_per_epoch: 1_000,
        max_bits_per_tx: 250,
        allowed_recipients: vec![addr(6), addr(7)],
        revoked_by_owner: false,
        expiry_epoch: Some(1_000),
    };
    never_panics(
        "agent quota policy",
        &mut rng,
        &agent_policy.encode().unwrap(),
        AgentQuotaPolicy::decode,
    );

    let msig_escape = MultisigEscapePolicy::new(
        addr(8),
        1,
        vec![
            EscapeKeyKind::ForsRoot(id(9)),
            EscapeKeyKind::SlhDsaKey(id(10)),
            EscapeKeyKind::ForsShake256Root(id(11)),
            EscapeKeyKind::SlhDsa256sKey(id(12)),
        ],
        false,
    )
    .unwrap();
    never_panics(
        "multisig escape policy",
        &mut rng,
        &msig_escape.encode(),
        MultisigEscapePolicy::decode,
    );
}

#[test]
fn hostile_wallet_text_never_panics() {
    let mut rng = XorShift(0x5445_5854_0002);
    const PREFIXES: [&str; 5] = ["xcrdrop1_", "xcrcopilot1_", "xcrclaim1_", " ", ""];
    const LENGTHS: [usize; 6] = [128, 66, 96, 98, 130, 0];
    for _ in 0..40_000 {
        let mut text = String::from(PREFIXES[rng.below(PREFIXES.len())]);
        let n = if rng.below(2) == 0 {
            LENGTHS[rng.below(LENGTHS.len())]
        } else {
            rng.below(300)
        };
        for _ in 0..n {
            let r = rng.below(40);
            if r < 34 {
                text.push(char::from(b"0123456789abcdef0123456789ABCDEF:_"[r]));
            } else {
                text.push(['é', '\u{1f600}', ' ', '\n', 'g', '\0'][r - 34]);
            }
        }
        let shown = text.clone();
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _ = decode_drop_uri(&text);
            let _ = parse_copilot_key_code(&text);
            let _ = EndorsementProof::parse(&text);
        }));
        assert!(result.is_ok(), "a text decoder panicked on {shown:?}");
    }
}
