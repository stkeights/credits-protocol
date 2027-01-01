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

use super::*;

#[test]
fn display_amounts_read_like_money() {
    let a = |bits| Amount::from_bits(bits).format_display();
    assert_eq!(a(1_284_520_000_000_000), "1,284.52 XCR");
    assert_eq!(a(5_000_000_000_000), "5.00 XCR");
    assert_eq!(a(1_234_567_000_000), "1.234567 XCR");
    assert_eq!(a(1), "0.000000000001 XCR");
    assert_eq!(a(0), "0.00 XCR");
    assert_eq!(a(1_000_000 * BITS_PER_CREDIT), "1,000,000.00 XCR");
    assert_eq!(group_thousands(250_000), "250,000");
    assert_eq!(group_thousands(999), "999");
}

#[test]
fn denominations_and_fee_split_conserve_every_bit() {
    assert_eq!(AMOUNT_DECIMALS, 12);
    let one_credit = Amount::from_credits(1).unwrap();
    let hundred_chips = Amount::from_chips(100).unwrap();
    assert_eq!(one_credit, hundred_chips);
    assert_eq!(one_credit.bits(), 1_000_000_000_000);
    assert_eq!(one_credit.format_symbolic(), "∀ 1.000000000000 XCR");
    assert_eq!(Amount::MAX, Amount::from_bits(u128::MAX));

    // At 1B nodes, a 5 XCR tail emission yields 5,000 whole bits per node.
    assert_eq!(
        Amount::from_credits(5).unwrap().bits() / 1_000_000_000,
        5_000
    );

    for raw_fee in [0u128, 1, 2, 10, 17, 99, 100, 1_000, 999_999] {
        let split = FeeSplit::compute(Amount::from_bits(raw_fee));
        assert_eq!(
            split
                .worker_reward
                .checked_add(split.endurance_deposit)
                .unwrap()
                .checked_add(split.burned)
                .unwrap(),
            split.total
        );
    }
    let one_bit = FeeSplit::compute(Amount::from_bits(1));
    assert_eq!(one_bit.worker_reward.bits(), 1);
    assert_eq!(one_bit.endurance_deposit.bits(), 0);
    assert_eq!(one_bit.burned.bits(), 0);

    let mut endurance = SecurityEndurancePool::new();
    endurance
        .deposit(Amount::from_credits(525_600).unwrap())
        .unwrap();
    let drip = endurance.release_for_epoch();
    assert_eq!(drip, Amount::from_credits(1).unwrap());
}

/// Checks one fee against everything [`FeeSplit::compute`] promises.
fn assert_fee_split_exact(bits: u128) {
    let fee = Amount::from_bits(bits);
    let s = FeeSplit::compute(fee);
    assert_eq!(s.total, fee);
    let sum = s
        .worker_reward
        .bits()
        .checked_add(s.endurance_deposit.bits())
        .and_then(|x| x.checked_add(s.burned.bits()));
    assert_eq!(sum, Some(bits), "fee {bits}: parts must sum to the fee");

    let (w, e, burn) = (
        s.worker_reward.bits(),
        s.endurance_deposit.bits(),
        s.burned.bits(),
    );
    if bits == 0 {
        assert_eq!((w, e, burn), (0, 0, 0));
    } else if bits == 1 {
        assert_eq!((w, e, burn), (1, 0, 0));
    } else {
        let q = bits / 10_000;
        let r = bits % 10_000;
        assert_eq!(
            w,
            q * 7_000 + (r * 7_000) / 10_000,
            "fee {bits}: worker is 70% rounded down"
        );
        assert_eq!(
            e,
            q * 1_500 + (r * 1_500) / 10_000,
            "fee {bits}: endurance is 15% rounded down"
        );
        assert!(
            burn >= e,
            "fee {bits}: burn is never below the endurance part"
        );
    }

    for below_floor in [false, true] {
        let supply = Amount::from_bits(if below_floor { 0 } else { u128::MAX });
        let g = FeeSplit::compute_with_legacy_supply_floor(fee, supply, Amount::from_bits(1));
        assert_eq!(g.worker_reward, s.worker_reward);
        let sum = g
            .worker_reward
            .bits()
            .checked_add(g.endurance_deposit.bits())
            .and_then(|x| x.checked_add(g.burned.bits()));
        assert_eq!(
            sum,
            Some(bits),
            "fee {bits}: guarded parts must sum to the fee"
        );
        if below_floor {
            assert!(g.burned.is_zero());
        } else {
            assert_eq!(g, s);
        }
    }
}

/// The fee split loses and creates no bit for any fee a `u128` amount can hold, checked at the
/// edges and on two million deterministic pseudo-random fees spread over every magnitude.
#[test]
fn fee_split_conserves_every_bit_across_the_whole_u128_range() {
    let mut edges: Vec<u128> = (0..=1_000).collect();
    for k in 0..128 {
        let p = 1u128 << k;
        edges.extend([p - 1, p, p.saturating_add(1)]);
    }
    for m in [20u128, 10_000, BITS_PER_CREDIT] {
        let top = u128::MAX / m;
        edges.extend([top * m - 1, top * m, (top * m).saturating_add(1)]);
    }
    let wrap = u128::MAX / u128::from(FEE_WORKER_SHARE_BPS);
    edges.extend([wrap - 1, wrap, wrap + 1, u128::MAX - 1, u128::MAX]);
    for bits in edges {
        assert_fee_split_exact(bits);
    }

    let mut state = 0x243f_6a88_85a3_08d3u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..2_000_000 {
        let r = (u128::from(next()) << 64) | u128::from(next());
        let bits = r >> (next() % 128);
        assert_fee_split_exact(bits);
    }
}

#[test]
fn account_limit_and_vault_emergency_cancel() {
    let mut account = AccountState::new(
        Amount::from_credits(500).unwrap(),
        Amount::from_credits(100).unwrap(),
    );
    account
        .spend_fast(Amount::from_credits(60).unwrap(), 0, 1)
        .unwrap();
    assert_eq!(
        account.spend_fast(Amount::from_credits(50).unwrap(), 1, 1),
        Err(AccountError::DailyAccountLimitExceeded {
            remaining_today: Amount::from_credits(40).unwrap(),
            requested: Amount::from_credits(50).unwrap(),
        })
    );

    let mut vault = VaultState::new(
        Amount::from_credits(10_000).unwrap(),
        86_400_000,
        2,
        Hash32::from_bytes([7u8; 32]),
    );
    let dest = Address::from_bytes([9u8; 32]);
    let wid = vault
        .queue_withdrawal(dest, Amount::from_credits(5_000).unwrap(), 1_000)
        .unwrap();
    assert_eq!(vault.balance, Amount::from_credits(5_000).unwrap());
    assert!(vault.release_matured(50_000).is_empty());

    let restored = vault.emergency_cancel(wid).unwrap();
    assert_eq!(restored, Amount::from_credits(5_000).unwrap());
    assert_eq!(vault.balance, Amount::from_credits(10_000).unwrap());
}

#[test]
fn fast_hex_encode_and_decode_roundtrip() {
    let sample: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(17) ^ 0xa5);
    let hex = hex_encode(&sample);
    assert_eq!(hex, Hash32(sample).to_hex());
    assert_eq!(decode_hex_array::<32>(&hex), Some(sample));
    assert_eq!(decode_hex_array::<32>(&hex.to_uppercase()), Some(sample));
    assert_eq!(decode_hex_vec(&hex).as_deref(), Some(&sample[..]));

    assert_eq!(
        decode_hex_array::<4>("deadbeef"),
        Some([0xde, 0xad, 0xbe, 0xef])
    );
    assert_eq!(decode_hex_array::<4>("deadbee"), None);
    assert_eq!(decode_hex_array::<4>("deadbeeg"), None);
    assert_eq!(decode_hex_vec("abc"), None);
    assert_eq!(decode_hex_vec("zz"), None);
}

#[test]
fn build_number_and_short_git_hash_version_format() {
    assert_eq!(SEMVER_VERSION, "0.5");
    let expected = format!("{SEMVER_VERSION}.{BUILD_NUMBER}.{GIT_SHORT_SHA}");
    assert_eq!(FULL_VERSION, expected);
    const { assert!(BUILD_NUMBER >= 113) };
    assert_eq!(GIT_SHORT_SHA.len(), 7);
    assert!(
        GIT_SHORT_SHA
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
}

#[test]
fn legacy_split_policy_conserves_every_bit_across_people_and_charities() {
    let mk_alloc = |b: u8, bps: u16| LegacyAllocation {
        destination: Address::from_bytes([b; 32]),
        share_bps: bps,
        kem_alg: KEM_ALG_ML_KEM_768,
        ephemeral_pub: [0; 32],
        view_tag: 0,
        kem_ciphertext: Vec::new(),
        sealed_note: [0u8; LEGACY_NOTE_SEALED_BYTES],
    };
    // 50.00% partner, 20.00% child, 15.00% best friend, 15.00% charity = 10,000 bps:
    let policy = LegacySplitPolicy {
        version: LEGACY_POLICY_VERSION_V1,
        owner: Address::from_bytes([1; 32]),
        allocations: vec![
            mk_alloc(2, 5_000),
            mk_alloc(3, 2_000),
            mk_alloc(4, 1_500),
            mk_alloc(5, 1_500),
        ],
        inactivity_epochs: 525_600,
        grace_epochs: 43_200,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
    };
    assert_eq!(policy.validate(43_200, 2_628_000, 43_200, 129_600), Ok(()));

    for raw_bits in [
        0u128,
        1,
        3,
        7,
        9_999,
        1_000_000_003,
        u128::MAX / 2,
        u128::MAX,
    ] {
        let splits = policy.split_amount(Amount::from_bits(raw_bits)).unwrap();
        let sum: u128 = splits.iter().map(|(_, a)| a.bits()).sum();
        assert_eq!(sum, raw_bits);
    }

    // Sums != 10,000 bps are rejected:
    let mut bad = policy.clone();
    bad.allocations[3].share_bps = 1_499;
    assert_eq!(
        bad.validate(43_200, 2_628_000, 43_200, 129_600),
        Err(LegacyPolicyError::ShareBpsSumMismatch { actual_sum: 9_999 })
    );

    // Duplicate, self, zero destination, stealth metadata without KEM, and bad KEM alg rejected:
    let mut dup = policy.clone();
    dup.allocations[1].destination = dup.allocations[0].destination;
    assert_eq!(
        dup.validate(43_200, 2_628_000, 43_200, 129_600),
        Err(LegacyPolicyError::DuplicateDestination)
    );
    let mut self_dest = policy.clone();
    self_dest.allocations[0].destination = self_dest.owner;
    assert_eq!(
        self_dest.validate(43_200, 2_628_000, 43_200, 129_600),
        Err(LegacyPolicyError::SelfDestination)
    );
    let mut zero_dest = policy.clone();
    zero_dest.allocations[0].destination = Address::ZERO;
    assert_eq!(
        zero_dest.validate(43_200, 2_628_000, 43_200, 129_600),
        Err(LegacyPolicyError::ZeroDestination)
    );
    let mut stray_eph = policy.clone();
    stray_eph.allocations[0].ephemeral_pub[0] = 1;
    assert_eq!(
        stray_eph.validate(43_200, 2_628_000, 43_200, 129_600),
        Err(LegacyPolicyError::UnexpectedStealthMetadataWithoutKem)
    );
    let mut stray_tag = policy.clone();
    stray_tag.allocations[0].view_tag = 7;
    assert_eq!(
        stray_tag.validate(43_200, 2_628_000, 43_200, 129_600),
        Err(LegacyPolicyError::UnexpectedStealthMetadataWithoutKem)
    );
    let mut mlkem1024 = policy.clone();
    mlkem1024.allocations[0].kem_alg = KEM_ALG_ML_KEM_1024;
    mlkem1024.allocations[0].kem_ciphertext = vec![0xaa; LEGACY_KEM_CT_ML_KEM_1024_BYTES];
    assert_eq!(
        mlkem1024.validate(43_200, 2_628_000, 43_200, 129_600),
        Ok(())
    );
    let mut bad_alg = policy;
    bad_alg.allocations[0].kem_alg = 99;
    bad_alg.allocations[0].kem_ciphertext = vec![0xaa; LEGACY_KEM_CT_BYTES];
    assert_eq!(
        bad_alg.validate(43_200, 2_628_000, 43_200, 129_600),
        Err(LegacyPolicyError::UnsupportedKemAlgorithm { kem_alg: 99 })
    );
}

#[test]
fn large_fee_split_dynamic_fee_saturation_and_vault_pending_cap() {
    // Above 2.63B XCR (`u64::MAX / 7_000`), u128 FeeSplit preserves exact 70% / 15% / 15% shares:
    let ten_billion_xcr = Amount::from_bits(10_000_000_000 * BITS_PER_CREDIT);
    let split = FeeSplit::compute(ten_billion_xcr);
    assert_eq!(
        split.worker_reward,
        Amount::from_bits(7_000_000_000 * BITS_PER_CREDIT)
    );
    assert_eq!(
        split.endurance_deposit,
        Amount::from_bits(1_500_000_000 * BITS_PER_CREDIT)
    );
    assert_eq!(
        split.burned,
        Amount::from_bits(1_500_000_000 * BITS_PER_CREDIT)
    );

    let max_split = FeeSplit::compute(Amount::MAX);
    assert_eq!(
        max_split
            .worker_reward
            .checked_add(max_split.endurance_deposit)
            .unwrap()
            .checked_add(max_split.burned)
            .unwrap(),
        Amount::MAX
    );
    assert_eq!(
        max_split.worker_reward.bits(),
        (u128::MAX / 10_000) * 7_000 + ((u128::MAX % 10_000) * 7_000) / 10_000
    );

    // VaultState rejects 0-bit withdrawals and caps pending queue at MAX_PENDING_VAULT_WITHDRAWALS:
    let mut vault = VaultState::new(
        Amount::from_credits(1_000).unwrap(),
        60_000,
        1,
        Hash32::from_bytes([3u8; 32]),
    );
    let dest = Address::from_bytes([4u8; 32]);
    assert_eq!(
        vault.queue_withdrawal(dest, Amount::ZERO, 100),
        Err(AccountError::ZeroWithdrawalAmount)
    );
    for _ in 0..MAX_PENDING_VAULT_WITHDRAWALS {
        vault
            .queue_withdrawal(dest, Amount::from_bits(1), 100)
            .unwrap();
    }
    assert_eq!(vault.pending.len(), MAX_PENDING_VAULT_WITHDRAWALS);
    assert_eq!(
        vault.queue_withdrawal(dest, Amount::from_bits(1), 100),
        Err(AccountError::PendingWithdrawalLimitExceeded {
            max_pending: MAX_PENDING_VAULT_WITHDRAWALS,
        })
    );
    // Once matured and released, new withdrawals can be queued again:
    assert_eq!(
        vault.release_matured(60_100).len(),
        MAX_PENDING_VAULT_WITHDRAWALS
    );
    assert!(
        vault
            .queue_withdrawal(dest, Amount::from_bits(1), 60_200)
            .is_ok()
    );
}

#[test]
fn supply_floor_burn_guard_and_account_self_rescue_to_vault() {
    let fee = Amount::from_bits(1_000);
    let floor = Amount::from_credits(100_000_000).unwrap();

    // Above floor: standard 700 / 150 / 150 split:
    let normal = FeeSplit::compute_with_legacy_supply_floor(
        fee,
        Amount::from_credits(150_000_000).unwrap(),
        floor,
    );
    assert_eq!(normal.worker_reward.bits(), 700);
    assert_eq!(normal.endurance_deposit.bits(), 150);
    assert_eq!(normal.burned.bits(), 150);

    // Below floor: worker still gets 700 (30% anti-spam haircut intact), burn recycles to endurance:
    let guarded = FeeSplit::compute_with_legacy_supply_floor(
        fee,
        Amount::from_credits(80_000_000).unwrap(),
        floor,
    );
    assert_eq!(guarded.worker_reward.bits(), 700);
    assert_eq!(guarded.endurance_deposit.bits(), 300);
    assert_eq!(guarded.burned.bits(), 0);

    // Account with tiny historical `daily_limit` (5 bits < 100-bit future fee) cannot `spend_fast`
    // externally, yet CAN `rescue_to_own_vault` without bricking:
    let mut account = AccountState::new(Amount::from_bits(50_000), Amount::from_bits(5));
    assert!(matches!(
        account.spend_fast(Amount::from_bits(1_000), 0, 1),
        Err(AccountError::DailyAccountLimitExceeded { .. })
    ));
    account
        .rescue_to_own_vault(Amount::from_bits(49_900), Amount::from_bits(100), 0)
        .expect("self-rescue to own vault bypasses stale daily_limit");
    assert_eq!(account.balance, Amount::ZERO);
    assert_eq!(account.nonce, 1);

    // Elastic fee floor (#5) decays smoothly to ELASTIC_FEE_FLOOR_BITS when utilization < 50%:
    let mut elastic = DynamicFeeController::new_elastic_1bit_floor();
    for _ in 0..120 {
        elastic.on_window_utilization(500);
    }
    assert_eq!(
        elastic.base_fee(),
        Amount::from_bits(ELASTIC_FEE_FLOOR_BITS)
    );

    // Versioned StateCommitment envelopes (#14) roundtrip cleanly at 256, 384, and 512 bits:
    for env in [
        StateCommitment::V1_256(Hash32::from_bytes([0x11; 32])),
        StateCommitment::V2_384([0x22; 48]),
        StateCommitment::V3_512([0x33; 64]),
    ] {
        assert_eq!(StateCommitment::from_bytes(&env.to_bytes()), Some(env));
    }
    assert_eq!(StateCommitment::from_bytes(&[99, 0]), None);
}

/// The byte and hex decoders here read what peers and clients send: random input, every
/// length and every byte value give `None` or a value, never a panic.
#[test]
fn hostile_type_decoders_never_panic() {
    use std::panic::catch_unwind;
    let mut state = 0x5459_5045_0001u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    for round in 0..50_000usize {
        let len = (next() % 140) as usize;
        let mut bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        if round % 3 == 0
            && let Some(first) = bytes.first_mut()
        {
            *first = (round % 5) as u8;
        }
        // Text mostly made of hex digits, so the decoders get past the length check.
        let text: String = (0..len)
            .map(|_| {
                let r = next();
                if r.is_multiple_of(8) {
                    char::from_u32((r >> 8) as u32 % 0x11_0000).unwrap_or('\u{fffd}')
                } else {
                    char::from(b"0123456789abcdefABCDEFgx"[(r >> 8) as usize % 24])
                }
            })
            .collect();
        let shown = format!("{bytes:?} / {text:?}");
        let result = catch_unwind(|| {
            let _ = StateCommitment::from_bytes(&bytes);
            let _ = decode_hex_vec(&text);
            let _ = decode_hex_array::<32>(&text);
            let _ = decode_hex_array::<0>(&text);
            let _ = decode_hex_array::<65>(&text);
        });
        assert!(result.is_ok(), "a decoder panicked on {shown}");
    }
}

#[test]
fn rescue_to_own_vault_enforces_fee_ceiling_and_nonce_overflow_guards() {
    // CONS-09: Compromised hot Account key cannot drain balance via an excessive rescue fee.
    let initial = Amount::from_credits(50_000).unwrap();
    let mut account = AccountState::new(initial, DEFAULT_ACCOUNT_DAILY_LIMIT);
    let excessive_fee = Amount::from_bits(MAX_RESCUE_FEE_BITS + 1);
    assert_eq!(
        account.rescue_to_own_vault(Amount::from_bits(1), excessive_fee, 0),
        Err(AccountError::FeeExceedsRescueCap {
            max_fee: Amount::from_bits(MAX_RESCUE_FEE_BITS),
            fee: excessive_fee,
        })
    );
    assert_eq!(account.balance, initial);
    assert_eq!(account.nonce, 0);

    // Exact ceiling `MAX_RESCUE_FEE_BITS` succeeds cleanly:
    let exact_fee = Amount::from_bits(MAX_RESCUE_FEE_BITS);
    let sweep = initial.checked_sub(exact_fee).unwrap();
    account
        .rescue_to_own_vault(sweep, exact_fee, 0)
        .expect("rescue at exact MAX_RESCUE_FEE_BITS ceiling succeeds");
    assert_eq!(account.balance, Amount::ZERO);
    assert_eq!(account.nonce, 1);

    // `last_touched_epoch` advances monotonically via `touch`:
    assert_eq!(account.last_touched_epoch, EpochId(0));
    account.touch(EpochId(42));
    assert_eq!(account.last_touched_epoch, EpochId(42));
    account.touch(EpochId(10));
    assert_eq!(account.last_touched_epoch, EpochId(42));

    // CONS-16: `nonce == u64::MAX` returns `Err(AccountError::NonceOverflow)` without panicking or mutating state.
    let mut max_nonce_account =
        AccountState::new(Amount::from_bits(50_000), Amount::from_bits(50_000));
    max_nonce_account.nonce = u64::MAX;
    let snapshot = max_nonce_account.clone();
    assert_eq!(
        max_nonce_account.spend_fast(Amount::from_bits(100), u64::MAX, 1),
        Err(AccountError::NonceOverflow)
    );
    assert_eq!(max_nonce_account, snapshot);
    assert_eq!(
        max_nonce_account.rescue_to_own_vault(
            Amount::from_bits(100),
            Amount::from_bits(10),
            u64::MAX
        ),
        Err(AccountError::NonceOverflow)
    );
    assert_eq!(max_nonce_account, snapshot);
}

#[test]
fn v1_batch_fast_transfer_direct_stealth_fee_scaling_and_expiry_bounds() {
    let out = |tag: u8, bits: u128| StealthTransferOutput {
        to_stealth: Address::from_bytes([tag; 32]),
        stealth_view_tag: tag,
        amount: Amount::from_bits(bits),
    };
    let mk_batch = |outputs: Vec<StealthTransferOutput>, fee_bits: u128, exp: u64| {
        Transaction::new(
            Hash32::from_bytes([0x11; 32]),
            TransactionKind::BatchFastTransfer {
                from: Address::from_bytes([0x22; 32]),
                outputs,
                fee: Amount::from_bits(fee_bits),
                nonce: 7,
                expires_epoch: EpochId(exp),
            },
            vec![0xaa; 65],
        )
    };
    let mk_direct = |outputs: Vec<StealthTransferOutput>, fee_bits: u128, exp: u64| {
        Transaction::new(
            Hash32::from_bytes([0x33; 32]),
            TransactionKind::DirectStealthTransfer {
                input_one_time_address: Address::from_bytes([0x44; 32]),
                input_amount: Amount::from_bits(1_000),
                spend_pub: [0x55; 32],
                stealth_tweak: [0x66; 32],
                outputs,
                fee: Amount::from_bits(fee_bits),
                expires_epoch: EpochId(exp),
            },
            vec![0xbb; 65],
        )
    };

    // 1. BatchFastTransfer with 0 outputs = priority self-cancel (CancelPendingNonce):
    let cancel_tx = mk_batch(Vec::new(), 20, 100 + DEFAULT_TX_EXPIRY_EPOCHS);
    assert_eq!(cancel_tx.version, TX_VERSION_V1);
    assert_eq!(cancel_tx.shard_id, 0);
    assert!(cancel_tx.extensions.is_empty());
    assert!(cancel_tx.is_single_owner_fast_path());
    assert!(cancel_tx.is_nonce_cancel());
    assert_eq!(cancel_tx.fee(), Amount::from_bits(20));
    assert_eq!(cancel_tx.expires_epoch(), Some(EpochId(110)));
    assert_eq!(cancel_tx.checked_output_sum(), Some(Amount::ZERO));
    assert_eq!(cancel_tx.required_min_fee_bits(10), 20);
    assert_eq!(cancel_tx.required_min_fee_bits(100), 200);
    assert_eq!(cancel_tx.required_min_fee_bits(u128::MAX), u128::MAX);

    // 2. BatchFastTransfer with 1 output:
    let one_out = mk_batch(vec![out(1, 500)], 10, 110);
    assert!(one_out.is_single_owner_fast_path());
    assert!(!one_out.is_nonce_cancel());
    assert_eq!(one_out.checked_output_sum(), Some(Amount::from_bits(500)));
    assert_eq!(one_out.required_min_fee_bits(10), 10);
    assert_eq!(one_out.required_min_fee_bits(100), 100);

    // 3. BatchFastTransfer with 8 outputs (MAX_BATCH_FAST_OUTPUTS):
    let eight_outs: Vec<_> = (1..=MAX_BATCH_FAST_OUTPUTS as u8)
        .map(|i| out(i, u128::from(i) * 100))
        .collect();
    let max_batch = mk_batch(eight_outs.clone(), 45, 110);
    assert!(max_batch.is_single_owner_fast_path());
    assert!(!max_batch.is_nonce_cancel());
    assert_eq!(
        max_batch.checked_output_sum(),
        Some(Amount::from_bits(3_600))
    );
    // 1x base + 7 * ceil(0.5x base):
    assert_eq!(max_batch.required_min_fee_bits(10), 10 + 7 * 5);
    assert_eq!(max_batch.required_min_fee_bits(100), 100 + 7 * 50);
    assert_eq!(max_batch.required_min_fee_bits(11), 11 + 7 * 6);
    assert_eq!(max_batch.required_min_fee_bits(1), 1 + 7);

    // > 8 outputs, zero-amount output, and overflow are rejected by checked_output_sum:
    let mut nine_outs = eight_outs;
    nine_outs.push(out(9, 100));
    assert_eq!(mk_batch(nine_outs, 50, 110).checked_output_sum(), None);
    assert_eq!(
        mk_batch(vec![out(1, 100), out(2, 0)], 15, 110).checked_output_sum(),
        None
    );
    assert_eq!(
        mk_batch(vec![out(1, u128::MAX), out(2, 1)], 15, 110).checked_output_sum(),
        None
    );

    // 4. DirectStealthTransfer: 1 and 2 outputs valid; 0, > 2, zero-amount, and overflow rejected:
    let direct_1 = mk_direct(vec![out(1, 990)], 10, 200);
    assert!(direct_1.is_single_owner_fast_path());
    assert!(!direct_1.is_nonce_cancel());
    assert_eq!(direct_1.fee(), Amount::from_bits(10));
    assert_eq!(direct_1.expires_epoch(), Some(EpochId(200)));
    assert_eq!(direct_1.checked_output_sum(), Some(Amount::from_bits(990)));
    assert_eq!(direct_1.required_min_fee_bits(10), 10);
    assert_eq!(direct_1.required_min_fee_bits(100), 100);

    let direct_2 = mk_direct(vec![out(1, 700), out(2, 285)], 15, 200);
    assert_eq!(direct_2.checked_output_sum(), Some(Amount::from_bits(985)));
    assert_eq!(direct_2.required_min_fee_bits(10), 15);
    assert_eq!(direct_2.required_min_fee_bits(100), 150);
    assert_eq!(direct_2.required_min_fee_bits(1), 2);

    assert_eq!(mk_direct(Vec::new(), 10, 200).checked_output_sum(), None);
    assert_eq!(
        mk_direct(vec![out(1, 1), out(2, 2), out(3, 3)], 20, 200).checked_output_sum(),
        None
    );
    assert_eq!(
        mk_direct(vec![out(1, 500), out(2, 0)], 15, 200).checked_output_sum(),
        None
    );
    assert_eq!(
        mk_direct(vec![out(1, u128::MAX), out(2, 1)], 15, 200).checked_output_sum(),
        None
    );

    // 5. Expiry checks (`check_expiry_at`) across boundaries and 24-hour maximum horizon:
    let exp_tx = mk_batch(vec![out(1, 100)], 10, 1_540);
    assert_eq!(exp_tx.check_expiry_at(EpochId(100)), Ok(())); // exact +1,440 horizon
    assert_eq!(exp_tx.check_expiry_at(EpochId(1_540)), Ok(())); // exact expiry epoch
    assert_eq!(
        exp_tx.check_expiry_at(EpochId(1_541)),
        Err("transaction expired")
    );
    assert_eq!(
        exp_tx.check_expiry_at(EpochId(99)),
        Err("transaction expiry horizon exceeds 24-hour maximum")
    );

    let near_max = mk_direct(vec![out(1, 50)], 10, u64::MAX);
    assert_eq!(near_max.check_expiry_at(EpochId(u64::MAX - 5)), Ok(()));

    // Legacy FastTransfer and Vault variants have no expiry and preserve 1x fee floor:
    let legacy_fast = Transaction::new(
        Hash32::ZERO,
        TransactionKind::FastTransfer {
            from: Address::ZERO,
            to_stealth: Address::from_bytes([1; 32]),
            stealth_view_tag: 0,
            amount: Amount::from_bits(42),
            fee: Amount::from_bits(10),
            nonce: 0,
            commitment: Hash32::ZERO,
            innocence_nullifier: None,
        },
        Vec::new(),
    );
    assert_eq!(legacy_fast.expires_epoch(), None);
    assert_eq!(
        legacy_fast.checked_output_sum(),
        Some(Amount::from_bits(42))
    );
    assert_eq!(legacy_fast.required_min_fee_bits(10), 10);
    assert_eq!(legacy_fast.check_expiry_at(EpochId(999_999)), Ok(()));

    // Zero-amount FastTransfer is rejected by checked_output_sum:
    let zero_fast = Transaction::new(
        Hash32::ZERO,
        TransactionKind::FastTransfer {
            from: Address::ZERO,
            to_stealth: Address::from_bytes([1; 32]),
            stealth_view_tag: 0,
            amount: Amount::ZERO,
            fee: Amount::from_bits(10),
            nonce: 0,
            commitment: Hash32::ZERO,
            innocence_nullifier: None,
        },
        Vec::new(),
    );
    assert_eq!(zero_fast.checked_output_sum(), None);

    let vault_tx = Transaction::new(
        Hash32::ZERO,
        TransactionKind::VaultQueueWithdrawal {
            vault_owner: Address::ZERO,
            destination: Address::from_bytes([2; 32]),
            amount: Amount::from_bits(500),
            fee: Amount::from_bits(10),
            nonce: 0,
        },
        Vec::new(),
    );
    assert!(!vault_tx.is_single_owner_fast_path());
    assert!(!vault_tx.is_nonce_cancel());
    assert_eq!(vault_tx.expires_epoch(), None);
    assert_eq!(vault_tx.checked_output_sum(), None);
    assert_eq!(vault_tx.required_min_fee_bits(10), 10);
    assert_eq!(vault_tx.check_expiry_at(EpochId(999_999)), Ok(()));
}

#[test]
fn debit_contract_is_atomic_on_error_across_day_rollover_and_display_uses_account() {
    let mut account = AccountState::new(Amount::from_bits(50), Amount::from_bits(100));
    account.debit_contract(Amount::from_bits(20), 3).unwrap();
    let snapshot = account.clone();
    assert_eq!(account.current_day, 3);
    assert_eq!(account.daily_spent, Amount::from_bits(20));

    // Failing on InsufficientBalance on a later day must NOT mutate current_day or daily_spent.
    let err_bal = account
        .debit_contract(Amount::from_bits(40), 10)
        .unwrap_err();
    assert!(matches!(err_bal, AccountError::InsufficientBalance { .. }));
    assert_eq!(account, snapshot);

    // Failing on DailyAccountLimitExceeded on a later day must NOT mutate current_day or daily_spent.
    let err_lim = account
        .debit_contract(Amount::from_bits(101), 10)
        .unwrap_err();
    assert!(matches!(
        err_lim,
        AccountError::DailyAccountLimitExceeded { .. }
    ));
    assert_eq!(account, snapshot);
    assert!(
        err_lim.to_string().contains("daily Account tap limit"),
        "expected 'daily Account tap limit', got: {err_lim}"
    );
}

#[test]
fn rescue_to_own_vault_with_lane_fee_prevents_congestion_deadlock_while_capping_drain() {
    // Under normal fees (<= MAX_RESCUE_FEE_BITS / 2), floor remains MAX_RESCUE_FEE_BITS.
    assert_eq!(max_rescue_fee_bits_for_lane(0), MAX_RESCUE_FEE_BITS);
    assert_eq!(
        max_rescue_fee_bits_for_lane(MIN_BASE_FEE_BITS),
        MAX_RESCUE_FEE_BITS
    );
    assert_eq!(
        max_rescue_fee_bits_for_lane(MAX_RESCUE_FEE_BITS / 2),
        MAX_RESCUE_FEE_BITS
    );

    // During a congestion spike (e.g. 5 XCR base fee), cap scales to 2x lane fee (10 XCR).
    let spike_lane_fee = 5 * BITS_PER_CREDIT;
    let spike_cap = max_rescue_fee_bits_for_lane(spike_lane_fee);
    assert_eq!(spike_cap, 10 * BITS_PER_CREDIT);
    assert_eq!(max_rescue_fee_bits_for_lane(u128::MAX), u128::MAX);

    let mut account = AccountState::new(
        Amount::from_credits(100).unwrap(),
        Amount::from_bits(10), // stale tiny daily_limit
    );
    // Legacy `rescue_to_own_vault` would deadlock at spike_lane_fee > MAX_RESCUE_FEE_BITS.
    assert!(matches!(
        account.rescue_to_own_vault(
            Amount::from_credits(10).unwrap(),
            Amount::from_bits(spike_lane_fee),
            0
        ),
        Err(AccountError::FeeExceedsRescueCap { .. })
    ));
    // Excessive fee > 2x lane fee is still rejected by `rescue_to_own_vault_with_lane_fee`.
    assert_eq!(
        account.rescue_to_own_vault_with_lane_fee(
            Amount::from_credits(10).unwrap(),
            Amount::from_bits(spike_cap + 1),
            0,
            spike_lane_fee,
        ),
        Err(AccountError::FeeExceedsRescueCap {
            max_fee: Amount::from_bits(spike_cap),
            fee: Amount::from_bits(spike_cap + 1),
        })
    );
    // Legitimate rescue paying spike_lane_fee (or up to 2x spike_lane_fee) succeeds cleanly.
    account
        .rescue_to_own_vault_with_lane_fee(
            Amount::from_credits(90).unwrap(),
            Amount::from_bits(spike_cap),
            0,
            spike_lane_fee,
        )
        .expect("congestion-aware vault rescue must not deadlock");
    assert_eq!(account.balance, Amount::ZERO);
    assert_eq!(account.nonce, 1);
}

#[test]
fn unwrap_btc_ntime_u64_handles_pre_2106_rollover_and_year_3027() {
    // 2027-01-01 genesis reference: exact identity.
    let genesis_2027 = 1_798_761_600u64;
    assert_eq!(
        unwrap_btc_ntime_u64(genesis_2027 as u32, genesis_2027),
        genesis_2027
    );
    assert_eq!(
        unwrap_btc_ntime_u64((genesis_2027 + 600) as u32, genesis_2027),
        genesis_2027 + 600
    );
    assert_eq!(
        unwrap_btc_ntime_u64((genesis_2027 - 600) as u32, genesis_2027),
        genesis_2027 - 600
    );

    // 2106-02-07 32-bit wraparound boundary (`2^32 = 4_294_967_296`): forward and backward.
    let wrap = 1u64 << 32;
    assert_eq!(unwrap_btc_ntime_u64(5, wrap - 10), wrap + 5);
    assert_eq!(unwrap_btc_ntime_u64(u32::MAX - 9, wrap + 5), wrap - 10);

    // Year 3027+ (~7.77 wraps past 2^32): exact modular unwrapping.
    let year_3027 = 33_356_000_000u64;
    assert_eq!(
        unwrap_btc_ntime_u64((year_3027 + 3_600) as u32, year_3027),
        year_3027 + 3_600
    );
    assert_eq!(
        unwrap_btc_ntime_u64((year_3027 - 3_600) as u32, year_3027),
        year_3027 - 3_600
    );

    // Small reference underflow guard (ref < |negative delta|) falls back to ntime_u32 as u64.
    assert_eq!(unwrap_btc_ntime_u64(u32::MAX, 10), u64::from(u32::MAX));
}

#[test]
fn da_p1_tg6_year_3027_boundaries_and_legacy_policy_version_enforcement() {
    // Year-3027 constants (~1,000 years after 2027-01-01):
    // 1,000 years * 525,600 epochs/yr = 525,600,000 epochs; ~365,250 days;
    // Unix ms around 3027-01-01 ≈ 33,355,641,600,000 ms (~3.34e13 ms).
    const YEAR_3027_EPOCH: EpochId = EpochId(525_600_000);
    const YEAR_3027_DAY: u64 = 365_250;
    const YEAR_3027_MS: u64 = 33_355_641_600_000;
    const THIRTY_DAYS_MS: u64 = 30 * 86_400_000;

    // 1. AccountState at Year-3027+ epochs/days and near u64::MAX:
    let mut acct = AccountState::new(
        Amount::from_credits(1_000).unwrap(),
        Amount::from_credits(100).unwrap(),
    );
    acct.touch(YEAR_3027_EPOCH);
    assert_eq!(acct.last_touched_epoch, YEAR_3027_EPOCH);
    // Earlier epoch must never regress last_touched_epoch.
    acct.touch(EpochId(YEAR_3027_EPOCH.0 - 1));
    assert_eq!(acct.last_touched_epoch, YEAR_3027_EPOCH);
    acct.touch(EpochId(u64::MAX));
    assert_eq!(acct.last_touched_epoch, EpochId(u64::MAX));

    // Fast spend & contract debit at Year-3027 day index and rollover to next day:
    acct.spend_fast(Amount::from_credits(60).unwrap(), 0, YEAR_3027_DAY)
        .unwrap();
    assert_eq!(acct.current_day, YEAR_3027_DAY);
    assert_eq!(acct.daily_spent, Amount::from_credits(60).unwrap());
    acct.debit_contract(Amount::from_credits(40).unwrap(), YEAR_3027_DAY)
        .unwrap();
    assert_eq!(acct.daily_spent, Amount::from_credits(100).unwrap());
    // Exceeding limit on the same Year-3027 day fails without mutating state:
    assert!(matches!(
        acct.spend_fast(Amount::from_bits(1), 1, YEAR_3027_DAY),
        Err(AccountError::DailyAccountLimitExceeded { .. })
    ));
    // Next day resets daily_spent cleanly even at day ~365,251 and near u64::MAX:
    acct.spend_fast(Amount::from_credits(50).unwrap(), 1, YEAR_3027_DAY + 1)
        .unwrap();
    assert_eq!(acct.current_day, YEAR_3027_DAY + 1);
    assert_eq!(acct.daily_spent, Amount::from_credits(50).unwrap());
    acct.debit_contract(Amount::from_credits(25).unwrap(), u64::MAX)
        .unwrap();
    assert_eq!(acct.current_day, u64::MAX);
    assert_eq!(acct.daily_spent, Amount::from_credits(25).unwrap());
    // Rescue to own vault still works cleanly with high nonce near Year-3027:
    acct.rescue_to_own_vault(
        Amount::from_credits(100).unwrap(),
        Amount::from_bits(MIN_BASE_FEE_BITS),
        2,
    )
    .unwrap();
    assert_eq!(acct.nonce, 3);

    // 2. VaultState at Year-3027 ms timestamps (~3.34e13 ms) + overflow protection near u64::MAX:
    let mut vault = VaultState::new(
        Amount::from_credits(50_000).unwrap(),
        THIRTY_DAYS_MS,
        3,
        Hash32::from_bytes([0x5a; 32]),
    );
    let dest = Address::from_bytes([0x6b; 32]);
    let w1 = vault
        .queue_withdrawal(dest, Amount::from_credits(10_000).unwrap(), YEAR_3027_MS)
        .unwrap();
    assert_eq!(vault.pending[0].unlock_at_ms, YEAR_3027_MS + THIRTY_DAYS_MS);
    // 1 ms before maturity must NOT release:
    assert!(
        vault
            .release_matured(YEAR_3027_MS + THIRTY_DAYS_MS - 1)
            .is_empty()
    );
    // Exact maturity ms releases:
    let released = vault.release_matured(YEAR_3027_MS + THIRTY_DAYS_MS);
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].id, w1);

    // Emergency cancel at Year-3027 restores full balance:
    let w2 = vault
        .queue_withdrawal(
            dest,
            Amount::from_credits(5_000).unwrap(),
            YEAR_3027_MS + 10 * THIRTY_DAYS_MS,
        )
        .unwrap();
    assert_eq!(
        vault.emergency_cancel(w2),
        Ok(Amount::from_credits(5_000).unwrap())
    );
    assert_eq!(vault.balance, Amount::from_credits(40_000).unwrap());

    // Overflow of `now_ms + timelock_ms` near `u64::MAX` returns `Err(AccountError::AmountOverflow)`
    // atomically without mutating balance or pending queue:
    let vault_snap = vault.clone();
    assert_eq!(
        vault.queue_withdrawal(
            dest,
            Amount::from_credits(1).unwrap(),
            u64::MAX - THIRTY_DAYS_MS + 1,
        ),
        Err(AccountError::AmountOverflow)
    );
    assert_eq!(vault, vault_snap);

    // Exact boundary `now_ms = u64::MAX - timelock_ms` succeeds and matures at `u64::MAX`:
    let w_edge = vault
        .queue_withdrawal(
            dest,
            Amount::from_credits(1).unwrap(),
            u64::MAX - THIRTY_DAYS_MS,
        )
        .unwrap();
    assert!(vault.release_matured(u64::MAX - 1).is_empty());
    let edge_rel = vault.release_matured(u64::MAX);
    assert_eq!(edge_rel.len(), 1);
    assert_eq!(edge_rel[0].id, w_edge);
    assert_eq!(edge_rel[0].unlock_at_ms, u64::MAX);

    // 3. LegacySplitPolicy: DA-P5-7 version enforcement + Year-3027 inactivity/grace epoch bounds:
    let policy = LegacySplitPolicy {
        version: LEGACY_POLICY_VERSION_V1,
        owner: Address::from_bytes([0x11; 32]),
        allocations: vec![
            LegacyAllocation {
                destination: Address::from_bytes([0x22; 32]),
                share_bps: 6_000,
                kem_alg: KEM_ALG_ML_KEM_768,
                ephemeral_pub: [0; 32],
                view_tag: 0,
                kem_ciphertext: Vec::new(),
                sealed_note: [0u8; LEGACY_NOTE_SEALED_BYTES],
            },
            LegacyAllocation {
                destination: Address::from_bytes([0x33; 32]),
                share_bps: 4_000,
                kem_alg: KEM_ALG_ML_KEM_768,
                ephemeral_pub: [0; 32],
                view_tag: 0,
                kem_ciphertext: Vec::new(),
                sealed_note: [0u8; LEGACY_NOTE_SEALED_BYTES],
            },
        ],
        inactivity_epochs: YEAR_3027_EPOCH.0,
        grace_epochs: 525_600,
        deeds_recipient_index: 0,
        pool_owner_commitment: Hash32::ZERO,
    };
    assert_eq!(
        policy.validate(43_200, YEAR_3027_EPOCH.0, 43_200, 1_051_200),
        Ok(())
    );
    // Rejects unsupported versions (0, 2, u8::MAX) with `LegacyPolicyError::UnsupportedVersion`:
    for bad_ver in [0u8, 2u8, u8::MAX] {
        let mut bad_policy = policy.clone();
        bad_policy.version = bad_ver;
        assert_eq!(
            bad_policy.validate(43_200, YEAR_3027_EPOCH.0, 43_200, 1_051_200),
            Err(LegacyPolicyError::UnsupportedVersion)
        );
    }
    // Exact split conservation at huge balances:
    let estate = Amount::from_credits(1_000_000_000).unwrap();
    let splits = policy.split_amount(estate).unwrap();
    assert_eq!(splits.len(), 2);
    assert_eq!(splits[0].1.checked_add(splits[1].1).unwrap(), estate);
}
