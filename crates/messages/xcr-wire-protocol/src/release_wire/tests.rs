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

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use xcr_consensus::{
    Activation, NetworkProfile, QuorumCommittee, QuorumMember, RuleEntry, RuleSchedule,
    SealCertificate, SealPrecommit, SealVoteKind, seal_vote_signing_bytes,
};
use xcr_crypto::{Keypair, MultisigPolicy, SLH_DSA_256S_WIRE_SIG_BYTES, SignatureScheme, sha256};
use xcr_primitives::{Address, ChainDomain, EpochId, Hash32};

use super::pe_build_hash::{
    ASN1_TAG_SEQUENCE, PE32_PLUS_MAGIC, SECURITY_DIRECTORY, WIN_CERT_HEADER_BYTES,
    WIN_CERT_REVISION_2_0, WIN_CERT_TYPE_PKCS_SIGNED_DATA, u16_at, u32_at,
};
use super::*;
use crate::p2p::SealHeader;

fn test_certified_seal_header(
    chain: &ChainDomain,
    epoch: u64,
    extensions: Vec<u8>,
) -> (QuorumCommittee, SealHeader, SealCertificate) {
    let mut vals: Vec<Keypair> = (1..=3u8)
        .map(|i| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x60 + i; 32]))
        .collect();
    let members: Vec<QuorumMember> = vals
        .iter()
        .map(|k| QuorumMember {
            address: k.address(),
            public_key: k.public_key(),
            weight: 100,
            wan_rtt_ms: 10,
        })
        .collect();
    let mut committee = QuorumCommittee::new(EpochId(epoch), members);
    for k in &vals {
        let bundle = k.hybrid_key_bundle().expect("hybrid validator bundle");
        assert!(committee.attach_key_bundle(bundle));
    }
    let header = SealHeader {
        epoch: EpochId(epoch),
        extensions,
        ..SealHeader::default()
    };
    let seal_id = PreSunsetAnchor::seal_header_id(chain, &header);
    let mut precommits = Vec::new();
    for k in &mut vals {
        let msg = seal_vote_signing_bytes(
            chain,
            EpochId(epoch),
            0,
            SealVoteKind::Precommit,
            Some(seal_id),
            Hash32::ZERO,
            None,
            None,
        );
        let sig = k.sign(&msg);
        precommits.push(SealPrecommit {
            validator: k.address(),
            state_root: Hash32::ZERO,
            signature: sig.to_bytes(),
            reported_unix: None,
            wide_state_commitment: None,
        });
    }
    let cert = SealCertificate {
        epoch: EpochId(epoch),
        round: 0,
        seal_id,
        precommits,
    };
    assert!(cert.verify(chain, &committee));
    (committee, header, cert)
}

fn member(seed: u8) -> Keypair {
    Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32])
}

#[test]
fn release_authority_and_node_manifest_roundtrip_and_chunk_proofs() {
    let bin = vec![0x5a; NODE_RELEASE_CHUNK_BYTES * 2 + 123];
    let art = NodeBinaryArtifact::from_binary(
        PlatformTarget::LinuxX86_64,
        &bin,
        Some("https://example.invalid/xcr-console".to_owned()),
    )
    .unwrap();
    assert_eq!(art.total_chunks(), 3);
    assert!(art.verify_complete_binary(&bin));

    let tree = BinaryChunkTree::build(&bin).unwrap();
    for idx in 0..tree.total_chunks() {
        let start = idx as usize * NODE_RELEASE_CHUNK_BYTES;
        let end = (start + NODE_RELEASE_CHUNK_BYTES).min(bin.len());
        let proof = tree.prove(idx).unwrap();
        assert!(verify_binary_chunk(
            idx,
            tree.total_chunks(),
            &bin[start..end],
            &proof,
            &tree.root()
        ));
    }

    let (manifest, auth) = NodeReleaseManifest::sign(
        &[7u8; 32],
        "0.5.7",
        42,
        2,
        1,
        Some(50_000),
        1_440,
        "release notes",
        vec![art],
    )
    .unwrap();
    assert!(manifest.verify_signatures(&auth));
    let txt = manifest.to_manifest_text();
    let parsed = NodeReleaseManifest::from_manifest_text(&txt).unwrap();
    assert_eq!(parsed, manifest);
    assert!(parsed.verify_signatures(&auth));

    // Tamper version -> signature fails
    let mut tampered = parsed;
    tampered.version = "0.5.8".to_owned();
    assert!(!tampered.verify_signatures(&auth));
}

#[test]
fn release_policy_rotation_and_chain_verification() {
    let (mut m1, mut m2, mut m3, m4) = (member(1), member(2), member(3), member(4));
    let cur_pol =
        MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m3.public_key()]).unwrap();
    let next_pol =
        MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m4.public_key()]).unwrap();
    let (_, cls1) = derive_release_signing_keypair(&[10; 32]);
    let (_, cls2) = derive_release_signing_keypair(&[11; 32]);
    let root = ReleaseAuthority::threshold(cls1, &cur_pol).unwrap();
    let mut rot = ReleasePolicyRotation::draft(root, cls2, next_pol, "replace member 3").unwrap();
    let d = rot.signing_digest();
    let s1 = cur_pol.sign_share(&mut m1, d.as_bytes()).unwrap();
    let s2 = cur_pol.sign_share(&mut m2, d.as_bytes()).unwrap();
    let s3 = cur_pol.sign_share(&mut m3, d.as_bytes()).unwrap();
    // 2-of-3 is not enough for group change (needs 3 = approve + 1)
    let two = cur_pol
        .combine(&[s1.clone(), s2.clone()], d.as_bytes())
        .unwrap();
    assert!(!rot.attach_authority_signature(&two));
    let three = cur_pol.combine_at(&[s1, s2, s3], d.as_bytes(), 3).unwrap();
    assert!(rot.attach_authority_signature(&three));
    let txt = rot.to_text();
    assert_eq!(ReleasePolicyRotation::from_text(&txt), Some(rot.clone()));

    let mut chain = ReleaseAuthorityChain::new(root);
    assert_eq!(chain.extend(rot, 100), Ok(true));
    assert_ne!(chain.head(), &root);
}

#[test]
fn release_signal_archive_and_desktop_manifests_verify() {
    let mut miner_kp = member(9);
    let sig = ReleaseBuildSignal::sign(
        &mut miner_kp,
        Hash32([1; 32]),
        Hash32([2; 32]),
        Hash32([3; 32]),
    )
    .unwrap();
    assert!(sig.verify());
    assert_eq!(
        ReleaseBuildSignal::from_text(&sig.to_text()),
        Some(sig.clone())
    );

    let mut weights = BTreeMap::new();
    weights.insert(sig.signer_address(), 900);
    let mut tally = ReleaseSignalTally::default();
    assert_eq!(tally.add(&sig, &weights, &mut None), Ok(true));
    assert!(tally.is_backed(&Hash32([1; 32]), &weights, 1_000));

    // Archive manifest
    let data = b"tarball-bytes";
    let mut arch = ReleaseArchiveManifest::new(
        "v0.5.7",
        "mainnet",
        vec![ReleaseArchive {
            target: "linux-x86_64".to_owned(),
            file_name: "credits-v0.5.7-linux-x86_64.tar.gz".to_owned(),
            sha256: sha256(data),
        }],
    )
    .unwrap();
    let arch_auth = arch.sign_single(&[4u8; 32]);
    let arch_parsed = ReleaseArchiveManifest::from_manifest_text(&arch.to_manifest_text()).unwrap();
    assert!(
        arch_parsed
            .check_archive(
                &arch_auth,
                &ArchiveExpectation {
                    target: "linux-x86_64",
                    channel: Some("mainnet"),
                    tag: Some("v0.5.7"),
                    min_tag: Some("v0.5.6"),
                },
                data
            )
            .is_ok()
    );

    // Desktop update manifest
    let (desk, desk_auth) = DesktopUpdateManifest::sign_for_binary(
        &[5u8; 32],
        "0.5.7.abc1234",
        7,
        "https://example.invalid/xcr-desktop.exe",
        "Security fix",
        b"fake-exe",
    );
    let desk_parsed = DesktopUpdateManifest::from_manifest_text(&desk.to_manifest_text()).unwrap();
    assert!(desk_parsed.verify_downloaded_binary(&desk_auth, b"fake-exe"));
    assert!(!desk_parsed.verify_downloaded_binary(&desk_auth, b"tampered"));
}

fn make_valid_pe32_plus() -> Vec<u8> {
    let mut exe = vec![0u8; 0x400];
    exe[..2].copy_from_slice(b"MZ");
    exe[60..64].copy_from_slice(&0x80u32.to_le_bytes());
    exe[0x80..0x84].copy_from_slice(b"PE\0\0");
    // NumberOfSections = 1, SizeOfOptionalHeader = 240 (112 + 16*8)
    exe[0x80 + 6..0x80 + 8].copy_from_slice(&1u16.to_le_bytes());
    exe[0x80 + 20..0x80 + 22].copy_from_slice(&240u16.to_le_bytes());
    let opt = 0x80 + 24;
    exe[opt..opt + 2].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
    // SizeOfHeaders = 0x200
    exe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
    exe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    // Section 0: RawSize = 0x200, RawPtr = 0x200 -> ends at 0x400
    let sec0 = opt + 240;
    exe[sec0..sec0 + 5].copy_from_slice(b".text");
    exe[sec0 + 16..sec0 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    exe[sec0 + 20..sec0 + 24].copy_from_slice(&0x200u32.to_le_bytes());
    for (i, b) in exe.iter_mut().enumerate().skip(0x200) {
        *b = (i % 251) as u8;
    }
    exe
}

fn make_win_cert_pkcs7(content_len: usize) -> Vec<u8> {
    let mut der = Vec::with_capacity(4 + content_len);
    der.push(ASN1_TAG_SEQUENCE);
    if content_len < 0x80 {
        der.push(content_len as u8);
    } else if content_len <= 0xff {
        der.push(0x81);
        der.push(content_len as u8);
    } else {
        der.push(0x82);
        der.extend_from_slice(&(content_len as u16).to_be_bytes());
    }
    der.resize(der.len() + content_len, 0xA5);
    let dw_len = (WIN_CERT_HEADER_BYTES + der.len()) as u32;
    let mut cert = Vec::with_capacity(dw_len as usize);
    cert.extend_from_slice(&dw_len.to_le_bytes());
    cert.extend_from_slice(&WIN_CERT_REVISION_2_0.to_le_bytes());
    cert.extend_from_slice(&WIN_CERT_TYPE_PKCS_SIGNED_DATA.to_le_bytes());
    cert.extend_from_slice(&der);
    cert
}

#[test]
fn pe_authenticode_stripping_roundtrip_and_rejection() {
    let exe = make_valid_pe32_plus();
    let opt = 0x80 + 24;
    let entry = opt + 112 + SECURITY_DIRECTORY * 8;

    // Valid signed PE with strict DER WIN_CERTIFICATE strips back to exact `exe`.
    let mut signed = exe.clone();
    signed[opt + 64..opt + 68].copy_from_slice(&0x0012_3456u32.to_le_bytes());
    let offset = signed.len() as u32;
    let cert = make_win_cert_pkcs7(1_400);
    signed.extend_from_slice(&cert);
    signed[entry..entry + 4].copy_from_slice(&offset.to_le_bytes());
    signed[entry + 4..entry + 8].copy_from_slice(&(cert.len() as u32).to_le_bytes());

    assert_eq!(unsigned_form(&signed).unwrap().as_ref(), exe.as_slice());
    assert_eq!(build_hash(&signed).unwrap(), Hash32(sha256(&exe)));

    // Unhashed trailing overlay past certificate table -> rejected.
    let mut with_trailing = signed.clone();
    with_trailing.extend_from_slice(b"trailing");
    assert_eq!(
        unsigned_form(&with_trailing),
        Err(UnsignedFormError::UnexpectedCertificateTable)
    );

    // Arbitrary raw payload pointed to by SECURITY_DIRECTORY (non-WIN_CERTIFICATE) -> rejected.
    let mut raw_overlay = exe.clone();
    let junk = [0xA5u8; 1500];
    raw_overlay.extend_from_slice(&junk);
    raw_overlay[entry..entry + 4].copy_from_slice(&(exe.len() as u32).to_le_bytes());
    raw_overlay[entry + 4..entry + 8].copy_from_slice(&(junk.len() as u32).to_le_bytes());
    assert_eq!(
        unsigned_form(&raw_overlay),
        Err(UnsignedFormError::UnexpectedCertificateTable)
    );

    // Unhashed overlay smuggled inside dwLength past DER SEQUENCE end -> rejected.
    let mut smuggled = exe.clone();
    let mut bad_cert = make_win_cert_pkcs7(64);
    bad_cert.extend_from_slice(b"SMUGGLED_PAYLOAD");
    let new_dw_len = bad_cert.len() as u32;
    bad_cert[0..4].copy_from_slice(&new_dw_len.to_le_bytes());
    smuggled.extend_from_slice(&bad_cert);
    smuggled[entry..entry + 4].copy_from_slice(&(exe.len() as u32).to_le_bytes());
    smuggled[entry + 4..entry + 8].copy_from_slice(&(bad_cert.len() as u32).to_le_bytes());
    assert_eq!(
        unsigned_form(&smuggled),
        Err(UnsignedFormError::UnexpectedCertificateTable)
    );

    // Non-zero cert offset with cert_size == 0 -> rejected.
    let mut zero_size_nonzero_off = exe.clone();
    zero_size_nonzero_off[entry..entry + 4].copy_from_slice(&(exe.len() as u32).to_le_bytes());
    zero_size_nonzero_off[entry + 4..entry + 8].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        unsigned_form(&zero_size_nonzero_off),
        Err(UnsignedFormError::UnexpectedCertificateTable)
    );

    // Cert offset pointing inside PE section data -> rejected.
    let mut overlap = exe.clone();
    let small_cert = make_win_cert_pkcs7(40);
    let overlap_off = (exe.len() - small_cert.len()) & !7;
    let overlap_size = exe.len() - overlap_off;
    overlap[overlap_off..overlap_off + small_cert.len()].copy_from_slice(&small_cert);
    overlap[entry..entry + 4].copy_from_slice(&(overlap_off as u32).to_le_bytes());
    overlap[entry + 4..entry + 8].copy_from_slice(&(overlap_size as u32).to_le_bytes());
    assert_eq!(
        unsigned_form(&overlap),
        Err(UnsignedFormError::UnexpectedCertificateTable)
    );

    // Unaligned unsigned PE (1..7-byte zero-padding collision attack) -> rejected.
    let mut unaligned = exe.clone();
    unaligned.push(0x01);
    assert_eq!(unsigned_form(&unaligned), Err(UnsignedFormError::BadHeader));

    // SizeOfOptionalHeader too small to cover SECURITY_DIRECTORY -> rejected.
    let mut tiny_opt = exe.clone();
    tiny_opt[0x80 + 20..0x80 + 22].copy_from_slice(&120u16.to_le_bytes());
    assert_eq!(unsigned_form(&tiny_opt), Err(UnsignedFormError::BadHeader));
}

#[test]
fn release_signal_tally_single_miner_cannot_exhaust_16_slots_and_xcrsig01_roundtrips() {
    // HIGH-01 regression: one high-weight miner signing 20 bogus digests only holds 1 slot,
    // never blocking 16 lower-weight honest miners from tracking a real release.
    let mut attacker = member(77);
    let mut honest = member(78);
    let mut weights = BTreeMap::new();
    weights.insert(attacker.address(), 1_000);
    weights.insert(honest.address(), 100);
    let mut tally = ReleaseSignalTally::default();

    for i in 0u8..20 {
        let bogus = ReleaseBuildSignal::sign(
            &mut attacker,
            Hash32([i + 1; 32]),
            Hash32([0xaa; 32]),
            Hash32([0xbb; 32]),
        )
        .unwrap();
        let mut evicted = None;
        assert_eq!(tally.add(&bogus, &weights, &mut evicted), Ok(true));
        assert_eq!(tally.build_hashes().len(), 1);
    }

    let real_build = Hash32([0xee; 32]);
    let honest_sig = ReleaseBuildSignal::sign(
        &mut honest,
        real_build,
        Hash32([0x11; 32]),
        Hash32([0x22; 32]),
    )
    .unwrap();
    assert_eq!(tally.add(&honest_sig, &weights, &mut None), Ok(true));
    assert!(tally.build_hashes().contains(&real_build));
    assert_eq!(tally.build_hashes().len(), 2);

    // BI-M02: XCRSIG01 signal-log codec roundtrip, torn tail recovery, and keyed digest.
    let r1 = honest_sig.to_text();
    let log = encode_signal_log(core::slice::from_ref(&r1)).unwrap();
    assert_eq!(&log[..8], &SIGNAL_LOG_MAGIC);
    assert_eq!(decode_signal_log(&log), Some(vec![r1.clone()]));
    let mut torn = log.clone();
    torn.extend_from_slice(&100u32.to_le_bytes());
    torn.extend_from_slice(b"partial");
    assert_eq!(decode_signal_log(&torn), Some(vec![r1.clone()]));
    assert_eq!(decode_signal_log(b"BADMAGIC"), None);
    let rec_with_hdr = encode_signal_log_record(&r1, true).unwrap();
    assert_eq!(rec_with_hdr, log);
    assert_ne!(
        release_signal_store_digest(&[0x11; 32], &log),
        release_signal_store_digest(&[0x22; 32], &log)
    );
}

#[test]
fn oversized_and_malformed_manifests_and_hex_dos_rejected() {
    // Pre-decode hex length bounds reject huge or malformed hex without allocating.
    assert!(decode_hex_bounded("aabb", 1, 2).is_some());
    assert!(decode_hex_bounded("aabb", 3, 4).is_none());
    assert!(decode_hex_bounded("aabbcc", 1, 2).is_none());
    assert!(decode_hex_bounded("aab", 1, 4).is_none());
    assert!(decode_hex_bounded("aa", 1, usize::MAX).is_none());
    assert!(decode_hex_exact("aabb", 2).is_some());
    assert!(decode_hex_exact("aabb", 3).is_none());
    let huge_hex = "aa".repeat(MAX_RELEASE_MULTISIG_SIG_BYTES + 1);
    assert!(decode_hex_bounded(&huge_hex, 1, MAX_RELEASE_MULTISIG_SIG_BYTES).is_none());

    // NodeReleaseManifest: valid baseline, size cap, line caps, field caps, hex bounds.
    let bin = vec![0x42; 4_096];
    let art = NodeBinaryArtifact::from_binary(
        PlatformTarget::LinuxX86_64,
        &bin,
        Some("https://example.invalid/xcr-console".to_owned()),
    )
    .unwrap();
    let (manifest, _) =
        NodeReleaseManifest::sign(&[0x11; 32], "0.5.7", 10, 1, 1, None, 60, "ok", vec![art])
            .unwrap();
    let base_text = manifest.to_manifest_text();
    assert!(NodeReleaseManifest::from_manifest_text(&base_text).is_some());

    // Exact size cap with trailing blank lines still passes; +1 byte fails.
    let mut at_cap = base_text.clone();
    while at_cap.len() < MAX_RELEASE_MANIFEST_BYTES {
        at_cap.push('\n');
    }
    assert!(NodeReleaseManifest::from_manifest_text(&at_cap).is_some());
    at_cap.push('\n');
    assert!(NodeReleaseManifest::from_manifest_text(&at_cap).is_none());

    // Excess non-empty key=value lines and excess comment lines rejected.
    let mut many_keys = base_text.clone();
    for i in 0..=MAX_RELEASE_MANIFEST_LINES {
        many_keys.push_str(&format!("extra_{i}=1\n"));
    }
    assert!(NodeReleaseManifest::from_manifest_text(&many_keys).is_none());
    let mut many_comments = String::new();
    for _ in 0..=MAX_RELEASE_MANIFEST_LINES {
        many_comments.push_str("# c\n");
    }
    many_comments.push_str(&base_text);
    assert!(NodeReleaseManifest::from_manifest_text(&many_comments).is_none());

    // Oversized version, notes, URL, and half-present multisig rejected.
    let bad_ver = base_text.replacen(
        "version=0.5.7",
        &format!("version={}", "v".repeat(MAX_RELEASE_VERSION_BYTES + 1)),
        1,
    );
    assert!(NodeReleaseManifest::from_manifest_text(&bad_ver).is_none());
    let bad_notes = base_text.replacen(
        "notes=ok",
        &format!("notes={}", "n".repeat(MAX_RELEASE_NOTES_BYTES + 1)),
        1,
    );
    assert!(NodeReleaseManifest::from_manifest_text(&bad_notes).is_none());
    let bad_url = base_text.replacen(
        "https://example.invalid/xcr-console",
        &format!(
            "https://example.invalid/{}",
            "u".repeat(MAX_RELEASE_URL_BYTES)
        ),
        1,
    );
    assert!(NodeReleaseManifest::from_manifest_text(&bad_url).is_none());
    let orphan_ms_root = format!("{base_text}multisig_policy_root={}\n", "11".repeat(32));
    assert!(NodeReleaseManifest::from_manifest_text(&orphan_ms_root).is_none());
    let bad_hyb = base_text.replacen("hybrid_sig=", "hybrid_sig=aa", 1);
    assert!(NodeReleaseManifest::from_manifest_text(&bad_hyb).is_none());

    // ReleasePolicyRotation: oversized bytes, lines, next_policy hex, authority_sig hex.
    let (m1, m2, m3) = (member(1), member(2), member(3));
    let pol =
        MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m3.public_key()]).unwrap();
    let founder = ReleaseAuthority::single_signer(&[0x21; 32]);
    let (_, cls2) = derive_release_signing_keypair(&[0x22; 32]);
    let mut rot = ReleasePolicyRotation::draft(founder, cls2, pol, "handover").unwrap();
    assert!(rot.sign_as_single_signer(&[0x21; 32]));
    let rot_txt = rot.to_text();
    assert!(ReleasePolicyRotation::from_text(&rot_txt).is_some());
    let mut rot_over_comments = String::new();
    for _ in 0..=MAX_RELEASE_POLICY_ROTATION_LINES {
        rot_over_comments.push_str("# comment\n");
    }
    rot_over_comments.push_str(&rot_txt);
    assert!(ReleasePolicyRotation::from_text(&rot_over_comments).is_none());
    let bad_pol_hex = rot_txt
        .lines()
        .map(|l| {
            if l.starts_with("next_policy=") {
                format!(
                    "next_policy={}\n",
                    "aa".repeat(MAX_MULTISIG_POLICY_BYTES + 1)
                )
            } else {
                format!("{l}\n")
            }
        })
        .collect::<String>();
    assert!(ReleasePolicyRotation::from_text(&bad_pol_hex).is_none());

    // ReleaseAuthorityChain::parse_stored caps segment count and total bytes.
    let repeated_chain = vec![rot_txt.clone(); MAX_RELEASE_POLICY_CHAIN + 5].join("---\n");
    assert_eq!(
        ReleaseAuthorityChain::parse_stored(&repeated_chain).len(),
        MAX_RELEASE_POLICY_CHAIN
    );
    let huge_chain = "a".repeat(MAX_RELEASE_AUTHORITY_CHAIN_TEXT_BYTES + 1);
    assert!(ReleaseAuthorityChain::parse_stored(&huge_chain).is_empty());

    // ReleaseBuildSignal: excess lines and oversized text rejected.
    let mut miner_kp = member(9);
    let sig = ReleaseBuildSignal::sign(
        &mut miner_kp,
        Hash32([1; 32]),
        Hash32([2; 32]),
        Hash32([3; 32]),
    )
    .unwrap();
    let sig_txt = sig.to_text();
    assert!(ReleaseBuildSignal::from_text(&format!("{sig_txt}extra=1\n")).is_none());
    assert!(ReleaseBuildSignal::from_text(&"a".repeat(MAX_RELEASE_SIGNAL_BYTES + 1)).is_none());

    // ReleaseArchiveManifest: oversized bytes & duplicate signatures rejected.
    let mut arch = ReleaseArchiveManifest::new(
        "v1.0.0",
        "mainnet",
        vec![ReleaseArchive {
            target: "linux-x86_64".to_owned(),
            file_name: "credits.tar.gz".to_owned(),
            sha256: sha256(b"bin"),
        }],
    )
    .unwrap();
    arch.sign_single(&[0x33; 32]);
    let arch_txt = arch.to_manifest_text();
    assert!(ReleaseArchiveManifest::from_manifest_text(&arch_txt).is_some());
    let dup_sig = format!("{arch_txt}classical_sig={}\n", "00".repeat(64));
    assert!(ReleaseArchiveManifest::from_manifest_text(&dup_sig).is_none());
    assert!(
        ReleaseArchiveManifest::from_manifest_text(&"a".repeat(MAX_ARCHIVE_MANIFEST_BYTES + 1))
            .is_none()
    );

    // DesktopUpdateManifest: oversized bytes, excess lines, oversized hex rejected.
    let (desk, _) = DesktopUpdateManifest::sign_for_binary(
        &[0x44; 32],
        "0.5.7",
        7,
        "https://example.invalid/app.exe",
        "ok",
        b"exe",
    );
    let desk_txt = desk.to_manifest_text();
    assert!(DesktopUpdateManifest::from_manifest_text(&desk_txt).is_some());
    assert!(
        DesktopUpdateManifest::from_manifest_text(
            &"a".repeat(MAX_DESKTOP_UPDATE_MANIFEST_BYTES + 1)
        )
        .is_none()
    );
    let mut desk_many_lines = desk_txt.clone();
    for i in 0..=MAX_DESKTOP_UPDATE_MANIFEST_LINES {
        desk_many_lines.push_str(&format!("unknown_{i}=1\n"));
    }
    assert!(DesktopUpdateManifest::from_manifest_text(&desk_many_lines).is_none());

    // SealedComputeWindow: malformed extra tokens, duplicate first/last, excess buckets.
    assert_eq!(
        SealedComputeWindow::from_text(
            &format!(
                "window=10\nfirst=0\nfirst=1\nlast=9\nb=0 {} 1\n",
                "11".repeat(32)
            ),
            10
        ),
        SealedComputeWindow::new(10)
    );
    assert_eq!(
        SealedComputeWindow::from_text(
            &format!(
                "window=10\nfirst=0\nlast=9\nb=0 {} 1 trailing\n",
                "11".repeat(32)
            ),
            10
        ),
        SealedComputeWindow::new(10)
    );
    let mut too_many_buckets = String::from("window=60\nfirst=0\nlast=1000\n");
    for idx in 0..=MAX_COMPUTE_WINDOW_BUCKETS {
        too_many_buckets.push_str(&format!("b={idx} {} 1\n", "11".repeat(32)));
    }
    assert_eq!(
        SealedComputeWindow::from_text(&too_many_buckets, 60),
        SealedComputeWindow::new(60)
    );
}

#[test]
fn checked_arithmetic_and_overflow_safety() {
    // PE helpers at extreme offsets must never overflow.
    assert_eq!(u16_at(&[0u8; 4], usize::MAX), None);
    assert_eq!(u16_at(&[0u8; 4], usize::MAX - 1), None);
    assert_eq!(u32_at(&[0u8; 4], usize::MAX), None);
    assert_eq!(u32_at(&[0u8; 4], usize::MAX - 3), None);

    // MZ file with e_lfanew = u32::MAX (overflow hazard on `pe + 24` / `pe + 4`).
    let mut max_lfanew = vec![0u8; 128];
    max_lfanew[..2].copy_from_slice(b"MZ");
    max_lfanew[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        unsigned_form(&max_lfanew).unwrap().as_ref(),
        max_lfanew.as_slice()
    );

    // Valid PE32+ header with overflowing certificate table offset + size -> clean error.
    let mut bad_cert = make_valid_pe32_plus();
    let opt = 0x80 + 24;
    let entry = opt + 112 + SECURITY_DIRECTORY * 8;
    bad_cert[entry..entry + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    bad_cert[entry + 4..entry + 8].copy_from_slice(&16u32.to_le_bytes());
    assert_eq!(
        unsigned_form(&bad_cert),
        Err(UnsignedFormError::UnexpectedCertificateTable)
    );

    // Rollout wave arithmetic with rollout_window_epochs = u64::MAX must never overflow.
    let art = NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, b"bin", None).unwrap();
    let (manifest, _) = NodeReleaseManifest::sign(
        &[0x55; 32],
        "0.5.7",
        1,
        1,
        1,
        Some(0),
        u64::MAX,
        "max window",
        vec![art],
    )
    .unwrap();
    for i in 0..64u8 {
        let (_wave, unlock) = manifest.rollout_schedule_for_node(&Address([i; 32]), u64::MAX - 5);
        assert_eq!(unlock, 0);
    }

    // SealedComputeWindow at epoch = u64::MAX and bucket idx = u64::MAX must never overflow.
    let mut win = SealedComputeWindow::new(10);
    assert!(win.observe_seal(u64::MAX, [(Address([1; 32]), 5)]));
    assert!(!win.covers_full_window());
    let mut win_one = SealedComputeWindow::new(1);
    assert!(win_one.observe_seal(u64::MAX, [(Address([1; 32]), 5)]));
    assert!(win_one.covers_full_window());
    let parsed_max_bucket = SealedComputeWindow::from_text(
        &format!(
            "window=1\nfirst=0\nlast={}\nb={} {} 5\n",
            u64::MAX,
            u64::MAX,
            "11".repeat(32)
        ),
        1,
    );
    assert!(parsed_max_bucket.covers_full_window());

    // Huge byte_len saturates to u32::MAX rather than silently truncating.
    let huge_art = NodeBinaryArtifact {
        target: PlatformTarget::LinuxX86_64,
        byte_len: u64::MAX,
        sha256: [0; 32],
        chunk_merkle_root: Hash32::ZERO,
        https_url: None,
    };
    assert_eq!(huge_art.total_chunks(), u32::MAX);
}

#[test]
fn release_authority_chain_rebuild_at_epoch_and_fail_closed_sunset() {
    let founder_seed = [0x61; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let (mut m1, mut m2, mut m3, m4) = (member(1), member(2), member(3), member(4));
    let p1 =
        MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m3.public_key()]).unwrap();
    let (_, cls1) = derive_release_signing_keypair(&[0x62; 32]);
    let mut rot1 = ReleasePolicyRotation::draft(founder, cls1, p1.clone(), "to threshold").unwrap();
    assert!(rot1.sign_as_single_signer(&founder_seed));

    // Pre-sunset rebuild_at_epoch accepts founder -> threshold handover.
    let pre = ReleaseAuthorityChain::rebuild_at_epoch(
        founder,
        vec![rot1.clone()],
        EpochId(FOUNDER_RELEASE_KEY_SUNSET_EPOCHS - 1),
    );
    assert_eq!(pre.rotations().len(), 1);
    assert_ne!(pre.head(), &founder);

    // At sunset, rebuild_at_epoch refuses founder handover.
    let at_sunset = ReleaseAuthorityChain::rebuild_at_epoch(
        founder,
        vec![rot1.clone()],
        EpochId(FOUNDER_RELEASE_KEY_SUNSET_EPOCHS),
    );
    assert!(at_sunset.rotations().is_empty());
    assert_eq!(at_sunset.head(), &founder);

    // Stored pre-accepted founder -> threshold chain rebuilds cleanly via epoch-aware
    // `rebuild_at_epoch` before sunset.
    let stored_rebuilt = ReleaseAuthorityChain::rebuild_at_epoch(founder, vec![rot1], EpochId(100));
    assert_eq!(stored_rebuilt.rotations().len(), 1);
    assert_ne!(stored_rebuilt.head(), &founder);

    // Threshold roots rebuild cleanly both pre-sunset and post-sunset via `rebuild_at_epoch`.
    let thresh_root = ReleaseAuthority::threshold(cls1, &p1).unwrap();
    let p2 =
        MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m4.public_key()]).unwrap();
    let (_, cls2) = derive_release_signing_keypair(&[0x63; 32]);
    let mut rot2 = ReleasePolicyRotation::draft(thresh_root, cls2, p2, "replace m3").unwrap();
    let d = rot2.signing_digest();
    let s1 = p1.sign_share(&mut m1, d.as_bytes()).unwrap();
    let s2 = p1.sign_share(&mut m2, d.as_bytes()).unwrap();
    let s3 = p1.sign_share(&mut m3, d.as_bytes()).unwrap();
    let combined = p1.combine_at(&[s1, s2, s3], d.as_bytes(), 3).unwrap();
    assert!(rot2.attach_authority_signature(&combined));

    let rebuilt_thresh =
        ReleaseAuthorityChain::rebuild_at_epoch(thresh_root, vec![rot2.clone()], EpochId(200));
    assert_eq!(rebuilt_thresh.rotations().len(), 1);
    assert_ne!(rebuilt_thresh.head(), &thresh_root);

    let post_sunset_thresh = ReleaseAuthorityChain::rebuild_at_epoch(
        thresh_root,
        vec![rot2],
        EpochId(FOUNDER_RELEASE_KEY_SUNSET_EPOCHS + 5_000_000),
    );
    assert_eq!(post_sunset_thresh.head(), rebuilt_thresh.head());
}

#[test]
fn frozen_mainnet_protocol_invariant_and_installability_phases() {
    let seed = [0x71; 32];
    let (mut m1, mut m2, mut m3) = (member(11), member(12), member(13));
    let policy =
        MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m3.public_key()]).unwrap();
    let (_, cls_pk) = derive_release_signing_keypair(&seed);
    let threshold_auth = ReleaseAuthority::threshold(cls_pk, &policy).unwrap();
    let founder_auth = ReleaseAuthority::single_signer(&seed);

    let mk_manifest = |proto_ver: u16| -> NodeReleaseManifest {
        let art =
            NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, b"node", None).unwrap();
        NodeReleaseManifest::sign(
            &seed,
            "0.5.7",
            42,
            proto_ver,
            1,
            None,
            60,
            "security fix",
            vec![art],
        )
        .unwrap()
        .0
    };

    let mut sign_k_of_n = |mut m: NodeReleaseManifest, required: u8| -> NodeReleaseManifest {
        let d = m.authority_signing_digest();
        let mut shares = vec![
            policy.sign_share(&mut m1, d.as_bytes()).unwrap(),
            policy.sign_share(&mut m2, d.as_bytes()).unwrap(),
        ];
        if required == 3 {
            shares.push(policy.sign_share(&mut m3, d.as_bytes()).unwrap());
        }
        let sig = policy.combine_at(&shares, d.as_bytes(), required).unwrap();
        assert!(m.attach_authority_signature(&threshold_auth, &sig));
        m
    };

    let mainnet_rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let devnet_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let empty_window = SealedComputeWindow::new(10);
    let empty_signals = ReleaseSignalTally::default();

    // 1. Unpinned placeholder authority refused on Mainnet.
    let m_v1 = sign_k_of_n(mk_manifest(1), 2);
    let unpinned_placeholder = ReleaseAuthority::from_hex(
        OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX,
        "040000000000000000000000000000000000000000000000000000000000000000",
    )
    .expect("placeholder authority parses");
    let unpinned_ctx = ReleaseInstallContext {
        network: NetworkProfile::Mainnet,
        current_epoch: EpochId(100),
        authority: &unpinned_placeholder,
        phase: ReleaseAuthorityPhase::Keyholders,
        handover_rules: ReleaseHandoverRules::PHASE2,
        compute_window: &empty_window,
        signals: &empty_signals,
        backed_since_epoch: None,
        current_rules: &mainnet_rules,
        candidate_rules: None,
        candidate_rule_entries: None,
        last_authority_activity_epoch: None,
        compact_compute_window: None,
    };
    assert_eq!(
        verify_release_installable(&m_v1, &unpinned_ctx),
        Err(ReleaseInstallRefused::AuthorityNotPinned)
    );

    // 2. Frozen Mainnet Protocol Invariant rejects protocol_version != max_known_version().
    let m_v2 = sign_k_of_n(mk_manifest(2), 2);
    let proto_bump_ctx = ReleaseInstallContext {
        authority: &threshold_auth,
        ..unpinned_ctx
    };
    assert_eq!(
        verify_release_installable(&m_v2, &proto_bump_ctx),
        Err(ReleaseInstallRefused::FrozenMainnetProtocolVersionChange)
    );

    // On Devnet, protocol_version bump is permitted.
    let devnet_ctx = ReleaseInstallContext {
        network: NetworkProfile::LocalDevnet,
        current_rules: &devnet_rules,
        ..proto_bump_ctx
    };
    assert_eq!(
        verify_release_installable(&m_v2, &devnet_ctx),
        Ok(ReleaseInstallVerdict {
            supermajority_required: false,
            emergency_unanimous_grace: false,
            required_grace_epochs: 0,
            keyholder_free_phase2: false,
            custodian_inactivity_sunset_triggered: false,
        })
    );

    // 3. Frozen Mainnet rejects added/mutated RuleSchedule entries and PauseModule rules.
    let base_entry = mainnet_rules.entries()[0];
    let mut mutated_rules = base_entry.rules;
    mutated_rules.min_base_fee_bits += 1;
    let mutated_entries = [RuleEntry {
        activation: Activation::Genesis,
        rules: mutated_rules,
    }];
    let mut pause_rules = base_entry.rules;
    pause_rules.version = 2;
    let pause_entries = [
        base_entry,
        RuleEntry {
            activation: Activation::PauseModule {
                epoch: EpochId(1_000),
                module_id: 20,
                reason: "pause test",
            },
            rules: pause_rules,
        },
    ];
    for bad_entries in [mutated_entries.as_slice(), pause_entries.as_slice()] {
        let ctx = ReleaseInstallContext {
            candidate_rule_entries: Some(bad_entries),
            ..proto_bump_ctx
        };
        assert_eq!(
            verify_release_installable(&m_v1, &ctx),
            Err(ReleaseInstallRefused::FrozenMainnetRuleScheduleMutation)
        );
    }
    assert_eq!(
        verify_release_installable(
            &m_v1,
            &ReleaseInstallContext {
                current_rules: &devnet_rules,
                ..proto_bump_ctx
            }
        ),
        Err(ReleaseInstallRefused::NetworkScheduleMismatch)
    );

    // 4. Phase 1 Keyholders: single founder works before sunset, fails at sunset.
    let founder_m1 = mk_manifest(1);
    assert!(
        verify_release_installable(
            &founder_m1,
            &ReleaseInstallContext {
                authority: &founder_auth,
                current_epoch: EpochId(FOUNDER_RELEASE_KEY_SUNSET_EPOCHS - 1),
                ..proto_bump_ctx
            }
        )
        .is_ok()
    );
    assert_eq!(
        verify_release_installable(
            &founder_m1,
            &ReleaseInstallContext {
                authority: &founder_auth,
                current_epoch: EpochId(FOUNDER_RELEASE_KEY_SUNSET_EPOCHS),
                ..proto_bump_ctx
            }
        ),
        Err(ReleaseInstallRefused::FounderKeySunset)
    );

    // 5. Phase 2 Network on a snapshot node with empty window MUST refuse (no bypass!).
    let phase2 = ReleaseAuthorityPhase::Network {
        keys_retired_at_epoch: 50,
    };
    assert_eq!(
        verify_release_installable(
            &m_v1,
            &ReleaseInstallContext {
                phase: phase2,
                ..proto_bump_ctx
            }
        ),
        Err(ReleaseInstallRefused::IncompleteComputeWindow)
    );

    // 6. Broad compute window (20 equal 5% miners) enforces 85% supermajority + grace period,
    //    and unanimous n-of-n threshold emergency patches shorten grace to 24h (1,440 epochs).
    let mut miners: Vec<Keypair> = (1..=20u8)
        .map(|s| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x80 + s; 32]))
        .collect();
    let shares: Vec<(Address, u64)> = miners.iter().map(|m| (m.address(), 5)).collect();
    let mut broad_win = SealedComputeWindow::new(10);
    for ep in 1..=10 {
        assert!(broad_win.observe_seal(ep, shares.iter().copied()));
    }
    assert!(broad_win.requires_supermajority());

    let m_unanimous = sign_k_of_n(mk_manifest(1), 3);
    assert!(m_unanimous.verify_signatures(&threshold_auth));
    assert!(m_unanimous.verify_unanimous_threshold_signatures(&threshold_auth));
    assert!(!m_v1.verify_unanimous_threshold_signatures(&threshold_auth));
    assert_eq!(
        m_v1.reproducible_build_hash(),
        m_unanimous.reproducible_build_hash()
    );
    assert_eq!(
        required_release_grace_epochs(&m_v1, &threshold_auth, ReleaseHandoverRules::PHASE2),
        ReleaseHandoverRules::PHASE2.grace_epochs
    );
    assert_eq!(
        required_release_grace_epochs(&m_unanimous, &threshold_auth, ReleaseHandoverRules::PHASE2),
        EMERGENCY_PATCH_GRACE_EPOCHS
    );

    // 16 / 20 = 80% -> refused.
    let mut tally = ReleaseSignalTally::default();
    let weights = broad_win.weights();
    let build_hash = m_v1.reproducible_build_hash();
    for miner in miners.iter_mut().take(16) {
        let s =
            ReleaseBuildSignal::sign(miner, build_hash, Hash32([4; 32]), Hash32([5; 32])).unwrap();
        assert_eq!(tally.add(&s, &weights, &mut None), Ok(true));
    }
    let broad_ctx = ReleaseInstallContext {
        network: NetworkProfile::Mainnet,
        current_epoch: EpochId(100_000),
        authority: &threshold_auth,
        phase: phase2,
        handover_rules: ReleaseHandoverRules::PHASE2,
        compute_window: &broad_win,
        signals: &tally,
        backed_since_epoch: Some(EpochId(10)),
        current_rules: &mainnet_rules,
        candidate_rules: Some(&mainnet_rules),
        candidate_rule_entries: Some(mainnet_rules.entries()),
        last_authority_activity_epoch: None,
        compact_compute_window: None,
    };
    assert_eq!(
        verify_release_installable(&m_v1, &broad_ctx),
        Err(ReleaseInstallRefused::InsufficientComputeSupermajority)
    );

    // 17 / 20 = 85% -> backed!
    let s17 = ReleaseBuildSignal::sign(
        &mut miners[16],
        build_hash,
        Hash32([4; 32]),
        Hash32([5; 32]),
    )
    .unwrap();
    assert_eq!(tally.add(&s17, &weights, &mut None), Ok(true));

    let backed_ctx = ReleaseInstallContext {
        network: NetworkProfile::Mainnet,
        current_epoch: EpochId(100_000),
        authority: &threshold_auth,
        phase: phase2,
        handover_rules: ReleaseHandoverRules::PHASE2,
        compute_window: &broad_win,
        signals: &tally,
        backed_since_epoch: Some(EpochId(10)),
        current_rules: &mainnet_rules,
        candidate_rules: Some(&mainnet_rules),
        candidate_rule_entries: Some(mainnet_rules.entries()),
        last_authority_activity_epoch: None,
        compact_compute_window: None,
    };

    // Standard 2-of-3: refused at 24h (`10 + 1,440`), accepted at 30d (`10 + 43,200`).
    assert_eq!(
        verify_release_installable(
            &m_v1,
            &ReleaseInstallContext {
                current_epoch: EpochId(10 + EMERGENCY_PATCH_GRACE_EPOCHS),
                ..backed_ctx
            }
        ),
        Err(ReleaseInstallRefused::GracePeriodNotElapsed)
    );
    assert_eq!(
        verify_release_installable(
            &m_v1,
            &ReleaseInstallContext {
                current_epoch: EpochId(10 + ReleaseHandoverRules::PHASE2.grace_epochs),
                ..backed_ctx
            }
        ),
        Ok(ReleaseInstallVerdict {
            supermajority_required: true,
            emergency_unanimous_grace: false,
            required_grace_epochs: ReleaseHandoverRules::PHASE2.grace_epochs,
            keyholder_free_phase2: true,
            custodian_inactivity_sunset_triggered: false,
        })
    );

    // Unanimous 3-of-3 emergency patch: refused at `10 + 1,439`, accepted at `10 + 1,440`!
    assert_eq!(
        verify_release_installable(
            &m_unanimous,
            &ReleaseInstallContext {
                current_epoch: EpochId(10 + EMERGENCY_PATCH_GRACE_EPOCHS - 1),
                ..backed_ctx
            }
        ),
        Err(ReleaseInstallRefused::GracePeriodNotElapsed)
    );
    assert_eq!(
        verify_release_installable(
            &m_unanimous,
            &ReleaseInstallContext {
                current_epoch: EpochId(10 + EMERGENCY_PATCH_GRACE_EPOCHS),
                ..backed_ctx
            }
        ),
        Ok(ReleaseInstallVerdict {
            supermajority_required: true,
            emergency_unanimous_grace: true,
            required_grace_epochs: EMERGENCY_PATCH_GRACE_EPOCHS,
            keyholder_free_phase2: true,
            custodian_inactivity_sunset_triggered: false,
        })
    );

    // Overflowing backed_since + required_grace fails closed.
    assert_eq!(
        verify_release_installable(
            &m_unanimous,
            &ReleaseInstallContext {
                current_epoch: EpochId(u64::MAX),
                backed_since_epoch: Some(EpochId(u64::MAX - 10)),
                ..backed_ctx
            }
        ),
        Err(ReleaseInstallRefused::GracePeriodNotElapsed)
    );

    // Non-canonical intermediate share count (4 shares on a 3-of-5 policy) is rejected.
    let (mut k1, mut k2, mut k3, mut k4, k5) =
        (member(21), member(22), member(23), member(24), member(25));
    let p5 = MultisigPolicy::new(
        3,
        vec![
            k1.public_key(),
            k2.public_key(),
            k3.public_key(),
            k4.public_key(),
            k5.public_key(),
        ],
    )
    .unwrap();
    let auth5 = ReleaseAuthority::threshold(cls_pk, &p5).unwrap();
    let mut m5 = mk_manifest(1);
    let d5 = m5.authority_signing_digest();
    let four_shares = [
        p5.sign_share(&mut k1, d5.as_bytes()).unwrap(),
        p5.sign_share(&mut k2, d5.as_bytes()).unwrap(),
        p5.sign_share(&mut k3, d5.as_bytes()).unwrap(),
        p5.sign_share(&mut k4, d5.as_bytes()).unwrap(),
    ];
    let sig4 = p5.combine_at(&four_shares, d5.as_bytes(), 4).unwrap();
    assert!(!m5.attach_authority_signature(&auth5, &sig4));
}

#[test]
fn year_10_100_1000_rebuild_at_epoch_survives_and_enforces_monotonic_signed_epochs() {
    let founder_seed = [0x91; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let (mut m1, mut m2, mut m3, m4) = (member(31), member(32), member(33), member(34));
    let p1 =
        MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m3.public_key()]).unwrap();
    let (_, cls1) = derive_release_signing_keypair(&[0x92; 32]);

    // Historical founder -> M1 rotation signed at Year 1 (525,600 epochs).
    let year_1 = 525_600u64;
    let mut rot1 = ReleasePolicyRotation::draft_at_epoch(
        founder,
        cls1,
        p1.clone(),
        "year-1 handover to M1",
        year_1,
    )
    .unwrap();
    assert!(rot1.sign_as_single_signer(&founder_seed));
    assert_eq!(
        ReleasePolicyRotation::from_text(&rot1.to_text()),
        Some(rot1.clone())
    );

    let m1_auth = rot1.next_authority().unwrap();

    // Second rotation M1 -> M2 signed at Year 5 (2,628,000 epochs).
    let year_5 = 2_628_000u64;
    let p2 =
        MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m4.public_key()]).unwrap();
    let (_, cls2) = derive_release_signing_keypair(&[0x93; 32]);
    let mut rot2 = ReleasePolicyRotation::draft_at_epoch(
        m1_auth,
        cls2,
        p2,
        "year-5 custodian refresh",
        year_5,
    )
    .unwrap();
    let d2 = rot2.signing_digest();
    let shares = [
        p1.sign_share(&mut m1, d2.as_bytes()).unwrap(),
        p1.sign_share(&mut m2, d2.as_bytes()).unwrap(),
        p1.sign_share(&mut m3, d2.as_bytes()).unwrap(),
    ];
    let sig2 = p1.combine_at(&shares, d2.as_bytes(), 3).unwrap();
    assert!(rot2.attach_authority_signature(&sig2));
    let m2_auth = rot2.next_authority().unwrap();

    // Pre-sunset restart (Year 5 < FOUNDER_RELEASE_KEY_SUNSET_EPOCHS) succeeds without an anchor.
    let pre_sunset_rebuilt = ReleaseAuthorityChain::rebuild_at_epoch(
        founder,
        vec![rot1.clone(), rot2.clone()],
        EpochId(year_5),
    );
    assert_eq!(pre_sunset_rebuilt.head(), &m2_auth);
    assert_eq!(pre_sunset_rebuilt.total_rotations(), 2);

    // Post-sunset restart WITHOUT a verified pre-sunset on-chain anchor MUST reject the
    // unanchored founder rotation (P-C05: blocks Year-20 backdating!).
    let unanchored_year_10 = ReleaseAuthorityChain::rebuild_at_epoch(
        founder,
        vec![rot1.clone(), rot2.clone()],
        EpochId(FOUNDER_RELEASE_KEY_SUNSET_EPOCHS),
    );
    assert_eq!(unanchored_year_10.head(), &founder);
    assert_eq!(unanchored_year_10.total_rotations(), 0);

    // With a BFT-certified pre-sunset seal committing to `rot1.signing_digest()`, the chain
    // survives node restarts at Year 10, Year 100, and Year 1,000!
    let chain_domain = ChainDomain::new("xcr-mainnet-2027", Hash32([0x55; 32]));
    let ext = PreSunsetAnchor::extension_commitment(&rot1.signing_digest()).to_vec();
    let (committee, header, certificate) = test_certified_seal_header(&chain_domain, year_1, ext);
    let anchor = PreSunsetAnchor {
        header,
        certificate,
    };
    assert!(anchor.verify_for_rotation(&chain_domain, &committee, &rot1));

    for restart_epoch in [
        FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,       // Year 10 (5,256,000)
        FOUNDER_RELEASE_KEY_SUNSET_EPOCHS * 10,  // Year 100 (52,560,000)
        FOUNDER_RELEASE_KEY_SUNSET_EPOCHS * 100, // Year 1,000 (525,600,000)
    ] {
        let rebuilt = ReleaseAuthorityChain::rebuild_at_epoch_with_anchor(
            founder,
            vec![rot1.clone(), rot2.clone()],
            EpochId(restart_epoch),
            Some((&anchor, &chain_domain, &committee)),
        );
        assert_eq!(rebuilt.head(), &m2_auth, "failed at epoch {restart_epoch}");
        assert_eq!(rebuilt.total_rotations(), 2);
        assert_eq!(rebuilt.last_rotation_epoch(), Some(year_5));

        let verified = verify_authority_chain_at_epoch(
            founder,
            &[rot1.clone(), rot2.clone()],
            Some(EpochId(restart_epoch)),
            Some((&anchor, &chain_domain, &committee)),
        )
        .expect("anchored historical chain must verify");
        assert_eq!(verified.head(), &m2_auth);
    }

    // Future-dated rotation (rotation_epoch > current_epoch) is rejected.
    let mut chain_early = ReleaseAuthorityChain::new(founder);
    assert_eq!(
        chain_early.extend(rot1.clone(), year_1 - 1),
        Err(RotationRefused::FutureRotationEpoch)
    );

    // Non-monotonic rotation (rot2 epoch <= rot1 epoch) is rejected.
    let mut bad_mono = ReleasePolicyRotation::draft_at_epoch(
        m1_auth,
        cls2,
        MultisigPolicy::new(2, vec![m1.public_key(), m2.public_key(), m4.public_key()]).unwrap(),
        "non-monotonic",
        year_1,
    )
    .unwrap();
    let dm = bad_mono.signing_digest();
    let sm = [
        p1.sign_share(&mut m1, dm.as_bytes()).unwrap(),
        p1.sign_share(&mut m2, dm.as_bytes()).unwrap(),
        p1.sign_share(&mut m3, dm.as_bytes()).unwrap(),
    ];
    assert!(bad_mono.attach_authority_signature(&p1.combine_at(&sm, dm.as_bytes(), 3).unwrap()));
    let mut chain_mono = ReleaseAuthorityChain::new(founder);
    assert_eq!(chain_mono.extend(rot1.clone(), year_5), Ok(true));
    assert_eq!(
        chain_mono.extend(bad_mono, year_5),
        Err(RotationRefused::NonMonotonicEpoch)
    );

    // Founder rotation signed AT or AFTER Year 10 sunset is STILL rejected!
    let mut post_sunset_founder = ReleasePolicyRotation::draft_at_epoch(
        founder,
        cls1,
        p1,
        "too late founder",
        FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
    )
    .unwrap();
    assert!(post_sunset_founder.sign_as_single_signer(&founder_seed));
    let mut chain_late = ReleaseAuthorityChain::new(founder);
    assert_eq!(
        chain_late.extend(post_sunset_founder, FOUNDER_RELEASE_KEY_SUNSET_EPOCHS + 100),
        Err(RotationRefused::FounderKeySunset)
    );
}

#[test]
fn keyholder_free_phase2_custodian_inactivity_sunset_and_400_rotations_without_chain_full() {
    let mainnet_rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let art =
        NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, b"phase2-bin", None).unwrap();
    let unsigned_manifest = NodeReleaseManifest::unsigned(
        "10.0.0",
        9_001,
        1,
        1,
        None,
        60,
        "year-80 keyholder-free release",
        vec![art.clone()],
    )
    .unwrap();
    assert!(!unsigned_manifest.has_keyholder_signatures());
    // Unsigned Phase-2 manifest round-trips cleanly through text serialization.
    let txt = unsigned_manifest.to_manifest_text();
    assert!(txt.contains("unsigned_phase2=true"));
    assert_eq!(
        NodeReleaseManifest::from_manifest_text(&txt),
        Some(unsigned_manifest.clone())
    );

    // Build a compact 30-day window with 1,000,000,000 virtual miners backing the build at 85%.
    let build_hash = unsigned_manifest.reproducible_build_hash();
    let mut compact = CompactSealedComputeWindow::new(ReleaseHandoverRules::PHASE2.window_epochs);
    let total_work = 1_000_000_000u128;
    let backed_work = 850_000_000u128;
    // Feed 1 epoch per 60-epoch bucket (720 buckets covering 43,200 epochs) + final epoch.
    for b in 0..720u64 {
        let ep = b * 60 + 1;
        assert!(compact.observe_epoch(EpochReleaseWorkTally::new(
            ep,
            total_work,
            vec![(build_hash, backed_work)],
        )));
    }
    assert!(compact.observe_epoch(EpochReleaseWorkTally::new(
        43_200,
        total_work,
        vec![(build_hash, backed_work)],
    )));
    assert!(compact.covers_full_window());
    assert!(compact.requires_supermajority());
    assert_eq!(compact.backing_bps(&build_hash), 8_500);
    assert!(compact.is_backed(&build_hash));

    let empty_legacy_win = SealedComputeWindow::new(10);
    let empty_signals = ReleaseSignalTally::default();
    let unpinned_official = ReleaseAuthority::official();

    // 1. Explicit Phase 2 (`Network`) accepts unsigned manifest even with unpinned/extinct keys!
    let p2_ctx = ReleaseInstallContext {
        network: NetworkProfile::Mainnet,
        current_epoch: EpochId(100_000),
        authority: &unpinned_official,
        phase: ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: 50_000,
        },
        handover_rules: ReleaseHandoverRules::PHASE2,
        compute_window: &empty_legacy_win,
        signals: &empty_signals,
        backed_since_epoch: Some(EpochId(43_200)),
        current_rules: &mainnet_rules,
        candidate_rules: Some(&mainnet_rules),
        candidate_rule_entries: Some(mainnet_rules.entries()),
        last_authority_activity_epoch: None,
        compact_compute_window: Some(&compact),
    };
    assert_eq!(
        verify_release_installable(&unsigned_manifest, &p2_ctx),
        Ok(ReleaseInstallVerdict {
            supermajority_required: true,
            emergency_unanimous_grace: false,
            required_grace_epochs: ReleaseHandoverRules::PHASE2.grace_epochs,
            keyholder_free_phase2: true,
            custodian_inactivity_sunset_triggered: false,
        })
    );

    // Frozen Mainnet Protocol Invariant is STILL enforced in keyholder-free Phase 2!
    let bad_proto_unsigned = NodeReleaseManifest::unsigned(
        "10.0.1",
        9_002,
        2, // violates frozen protocol_version == 1
        1,
        None,
        60,
        "illegal proto bump",
        vec![art],
    )
    .unwrap();
    assert_eq!(
        verify_release_installable(&bad_proto_unsigned, &p2_ctx),
        Err(ReleaseInstallRefused::FrozenMainnetProtocolVersionChange)
    );

    // 2. CUSTODIAN_INACTIVITY_SUNSET_EPOCHS automatically transitions Phase 1 Keyholders
    //    into keyholder-free Phase 2 after 5 years (2,628,000 epochs) of custodian silence!
    let last_active = 10_000_000u64;
    let founder_auth = ReleaseAuthority::single_signer(&[0xaa; 32]);
    // 1 epoch before inactivity sunset -> still Phase 1 -> unsigned manifest refused!
    let before_sunset_ctx = ReleaseInstallContext {
        phase: ReleaseAuthorityPhase::Keyholders,
        authority: &founder_auth,
        current_epoch: EpochId(last_active + CUSTODIAN_INACTIVITY_SUNSET_EPOCHS - 1),
        last_authority_activity_epoch: Some(EpochId(last_active)),
        backed_since_epoch: Some(EpochId(
            last_active + CUSTODIAN_INACTIVITY_SUNSET_EPOCHS - 50_000,
        )),
        ..p2_ctx
    };
    assert!(verify_release_installable(&unsigned_manifest, &before_sunset_ctx).is_err());

    // Exactly at inactivity sunset -> automatically transitions to keyholder-free Phase 2!
    let at_sunset_ctx = ReleaseInstallContext {
        current_epoch: EpochId(last_active + CUSTODIAN_INACTIVITY_SUNSET_EPOCHS),
        ..before_sunset_ctx
    };
    assert_eq!(
        verify_release_installable(&unsigned_manifest, &at_sunset_ctx),
        Ok(ReleaseInstallVerdict {
            supermajority_required: true,
            emergency_unanimous_grace: false,
            required_grace_epochs: ReleaseHandoverRules::PHASE2.grace_epochs,
            keyholder_free_phase2: true,
            custodian_inactivity_sunset_triggered: true,
        })
    );

    // 3. 100+ rotations (beyond old MAX_RELEASE_POLICY_CHAIN = 64) never hit ChainFull and
    //    round-trip cleanly via checkpoint compaction!
    let (mut k1, mut k2, mut k3) = (member(41), member(42), member(43));
    let pol =
        MultisigPolicy::new(2, vec![k1.public_key(), k2.public_key(), k3.public_key()]).unwrap();
    let (_, cls0) = derive_release_signing_keypair(&[1u8; 32]);
    let root = ReleaseAuthority::threshold(cls0, &pol).unwrap();
    let mut chain = ReleaseAuthorityChain::new(root);
    let mut all_rotations = Vec::new();
    let total_test_rotations = MAX_RELEASE_POLICY_CHAIN + 36; // 100 rotations (> 64!)
    for i in 1..=total_test_rotations {
        let mut seed = [0u8; 32];
        seed[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        seed[8] = 0x5c;
        let (_, next_cls) = derive_release_signing_keypair(&seed);
        let cur_head = *chain.head();
        let ep = (i as u64) * 100_000;
        let mut rot = ReleasePolicyRotation::draft_at_epoch(
            cur_head,
            next_cls,
            pol.clone(),
            "quarterly classical rotation",
            ep,
        )
        .unwrap();
        let d = rot.signing_digest();
        let s1 = pol.sign_share(&mut k1, d.as_bytes()).unwrap();
        let s2 = pol.sign_share(&mut k2, d.as_bytes()).unwrap();
        let s3 = pol.sign_share(&mut k3, d.as_bytes()).unwrap();
        let combined = pol.combine_at(&[s1, s2, s3], d.as_bytes(), 3).unwrap();
        assert!(rot.attach_authority_signature(&combined));
        assert_eq!(chain.extend(rot.clone(), ep), Ok(true));
        all_rotations.push(rot);
    }
    assert_eq!(chain.total_rotations(), total_test_rotations as u64);
    assert_eq!(chain.rotations().len(), MAX_RELEASE_POLICY_CHAIN);
    assert_eq!(chain.compacted_rotations(), 36);

    // Full replay from genesis root across 100 rotations matches head & policy_chain_hash!
    let replayed =
        ReleaseAuthorityChain::rebuild_at_epoch(root, all_rotations, EpochId(500_000_000));
    assert_eq!(replayed.head(), chain.head());
    assert_eq!(replayed.policy_chain_hash(), chain.policy_chain_hash());
    assert_eq!(replayed.total_rotations(), total_test_rotations as u64);

    // Checkpointed text persistence + anchor round-trips cleanly!
    let ck_text = chain.to_checkpointed_text();
    let restored =
        ReleaseAuthorityChain::from_stored_text_at_epoch(root, &ck_text, EpochId(500_000_000));
    assert_eq!(restored.head(), chain.head());
    assert_eq!(restored.total_rotations(), chain.total_rotations());
    let anchored = chain.compact_and_anchor(Hash32([0xee; 32]));
    assert_eq!(anchored.anchor_seal_hash, Some(Hash32([0xee; 32])));
    assert_eq!(chain.rotations().len(), 0);
    assert_eq!(chain.total_rotations(), total_test_rotations as u64);
}

#[test]
fn slh_dsa_256s_release_authority_manifest_rotation_and_signal_verify() {
    let seed = [0x7c; 32];
    let bin = b"slh-dsa-256s-post-lattice-node-binary";
    let art = NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, bin, None).unwrap();

    // 1. Single-signer SLH-DSA-256s (29,857 B) NodeReleaseManifest sign + text round-trip.
    let (manifest, auth) = NodeReleaseManifest::sign_slh_dsa_256s(
        &seed,
        "50.0.0",
        50_000,
        1,
        1,
        None,
        60,
        "post-lattice SLH-DSA-256s release",
        vec![art],
    )
    .unwrap();
    assert_eq!(auth.quantum_safe_key().scheme, SignatureScheme::SlhDsa256s);
    assert_eq!(manifest.hybrid_sig.len(), SLH_DSA_256S_WIRE_SIG_BYTES);
    assert!(manifest.verify_signatures(&auth));
    let txt = manifest.to_manifest_text();
    let parsed = NodeReleaseManifest::from_manifest_text(&txt).unwrap();
    assert_eq!(parsed, manifest);
    assert!(parsed.verify_signatures(&auth));

    // 2. Single-signer SLH-DSA-256s policy rotation to a 2-of-3 SLH-DSA-256s multisig!
    let s1 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xa1; 32]);
    let s2 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xa2; 32]);
    let s3 = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xa3; 32]);
    let pol =
        MultisigPolicy::new(2, vec![s1.public_key(), s2.public_key(), s3.public_key()]).unwrap();
    let (_, cls2) = derive_release_signing_keypair(&[0x7d; 32]);
    let mut rot = ReleasePolicyRotation::draft_at_epoch(
        auth,
        cls2,
        pol,
        "migrate to SLH-DSA-256s multisig",
        100_000,
    )
    .unwrap();
    assert!(rot.sign_as_single_signer_slh_dsa_256s(&seed));
    assert_eq!(rot.authority_sig.len(), SLH_DSA_256S_WIRE_SIG_BYTES);
    assert!(rot.verify());
    assert_eq!(
        ReleasePolicyRotation::from_text(&rot.to_text()),
        Some(rot.clone())
    );

    // 3. SLH-DSA-256s ReleaseBuildSignal round-trips and verifies.
    let mut miner_slh = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0xa4; 32]);
    let signal = ReleaseBuildSignal::sign(
        &mut miner_slh,
        manifest.reproducible_build_hash(),
        Hash32([0x12; 32]),
        Hash32([0x34; 32]),
    )
    .unwrap();
    assert_eq!(signal.signature.len(), SLH_DSA_256S_WIRE_SIG_BYTES);
    assert!(signal.verify());
    assert_eq!(
        ReleaseBuildSignal::from_text(&signal.to_text()),
        Some(signal)
    );

    // 4. Archive & Desktop manifests with SLH-DSA-256s signatures.
    let mut arch = ReleaseArchiveManifest::new(
        "v50.0.0",
        "mainnet",
        vec![ReleaseArchive {
            target: "linux-x86_64".to_owned(),
            file_name: "credits-v50.0.0-linux-x86_64.tar.gz".to_owned(),
            sha256: sha256(bin),
        }],
    )
    .unwrap();
    let arch_auth = arch.sign_single_slh_dsa_256s(&seed);
    let arch_parsed = ReleaseArchiveManifest::from_manifest_text(&arch.to_manifest_text()).unwrap();
    assert!(arch_parsed.verify(&arch_auth));

    let (mut desk, _) = DesktopUpdateManifest::sign_classical_for_binary(
        &seed,
        "50.0.0",
        50_000,
        "https://example.invalid/xcr-desktop.exe",
        "SLH-DSA-256s",
        bin,
        ReleaseProtocol::default(),
    );
    desk.attach_v3_slh_dsa_256s(&seed);
    let desk_parsed = DesktopUpdateManifest::from_manifest_text(&desk.to_manifest_text()).unwrap();
    assert!(desk_parsed.verify_downloaded_binary(&auth, bin));
}

#[test]
fn compact_compute_window_1b_miners_under_2mib_and_defeats_slot_censorship() {
    let genuine = Hash32([0xaa; 32]);
    let spam_digests: Vec<Hash32> = (1u8..=24).map(|i| Hash32([i; 32])).collect();

    // Full 30-day window (43,200 epochs) with 1,000,000,000 virtual miners (10^9 work/epoch).
    // Attacker with 0.16% compute (1,600,000 work/epoch) floods ALL 16 digest slots FIRST
    // (100,000 work per spam digest across epochs 1..=60), then genuine candidate arrives
    // with 85% compute (850,000,000 work/epoch)!
    let total_epoch_work = 1_000_000_000u128;
    let genuine_work = 850_000_000u128;
    let spam_per_slot = 100_000u128; // 16 * 100,000 = 1,600,000 = 0.16% of network!

    let mut win = CompactSealedComputeWindow::new(ReleaseHandoverRules::PHASE2.window_epochs);
    // Bucket 0, epoch 1: attacker pre-fills all 16 slots with 0.16% compute.
    let spam_16: Vec<(Hash32, u128)> = spam_digests
        .iter()
        .take(16)
        .map(|&d| (d, spam_per_slot))
        .collect();
    assert!(win.observe_epoch(EpochReleaseWorkTally::new(
        1,
        total_epoch_work,
        spam_16.clone()
    )));
    assert_eq!(win.digest_work(&genuine), 0);

    // Bucket 0, epoch 2: genuine candidate enters with 85% compute alongside attacker's 16
    // spam slots -> top-K eviction immediately evicts a spam slot and promotes `genuine` to #1!
    let mut mixed_17 = spam_16.clone();
    mixed_17.push((genuine, genuine_work));
    assert!(win.observe_epoch(EpochReleaseWorkTally::new(2, total_epoch_work, mixed_17)));
    assert_eq!(win.digest_work(&genuine), genuine_work);

    // Fill all 720 buckets (full 30-day 43,200-epoch window) with all 16 digest slots
    // saturated (genuine + 15 attacker slots every single bucket!).
    let mut saturated_16: Vec<(Hash32, u128)> = spam_digests
        .iter()
        .take(15)
        .map(|&d| (d, spam_per_slot))
        .collect();
    saturated_16.push((genuine, genuine_work));

    for b in 1..720u64 {
        let ep = b * 60 + 1;
        // Even when attacker attempts to rotate new spam digests each bucket, genuine stays #1.
        assert!(win.observe_epoch(EpochReleaseWorkTally::new(
            ep,
            total_epoch_work,
            saturated_16.clone(),
        )));
    }
    assert!(win.observe_epoch(EpochReleaseWorkTally::new(
        43_200,
        total_epoch_work,
        saturated_16,
    )));

    assert!(win.covers_full_window());
    assert!(win.requires_supermajority());
    // Epoch 1 had 0% genuine, remaining 721 observations had 85% genuine -> ~84.88%; add one
    // more 86% bucket boundary or observe that genuine is strictly > 84.8% and after epoch 1
    // rolls off at epoch 43,261 it is >= 85.00% (8,500 bps)!
    let mut next_16: Vec<(Hash32, u128)> = spam_digests
        .iter()
        .take(15)
        .map(|&d| (d, spam_per_slot))
        .collect();
    next_16.push((genuine, genuine_work));
    assert!(win.observe_epoch(EpochReleaseWorkTally::new(
        43_261,
        total_epoch_work,
        next_16,
    )));
    assert_eq!(win.backing_bps(&genuine), 8_500);
    assert!(win.is_backed(&genuine));
    assert_eq!(win.tracked_digests()[0].0, genuine);

    // Serialized size MUST stay well under 2 MiB in BOTH binary and text formats even with
    // 720 saturated 16-digest buckets and 1B virtual miners!
    let bin_bytes = win.to_bytes();
    assert!(
        bin_bytes.len() < MAX_COMPACT_COMPUTE_WINDOW_BYTES,
        "binary size {} >= 2 MiB",
        bin_bytes.len()
    );
    assert_eq!(
        CompactSealedComputeWindow::from_bytes(&bin_bytes),
        Some(win.clone())
    );

    let txt = win.to_text();
    assert!(
        txt.len() < MAX_COMPACT_COMPUTE_WINDOW_BYTES,
        "text size {} >= 2 MiB",
        txt.len()
    );
    assert_eq!(
        CompactSealedComputeWindow::from_text(&txt, ReleaseHandoverRules::PHASE2.window_epochs),
        Some(win)
    );
}

#[test]
fn p_c05_founder_sunset_rejects_year_20_backdating_and_forged_anchors() {
    let founder_seed = [0xc1; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let (mut a1, mut a2) = (member(71), member(72));
    let attacker_pol = MultisigPolicy::new(2, vec![a1.public_key(), a2.public_key()]).unwrap();
    let (_, attacker_cls) = derive_release_signing_keypair(&[0xc2; 32]);

    // Attacker steals founder key at Year 20 and backdates `rotation_epoch: Some(1)`!
    let year_20 = FOUNDER_RELEASE_KEY_SUNSET_EPOCHS * 2;
    let mut backdated = ReleasePolicyRotation::draft_at_epoch(
        founder,
        attacker_cls,
        attacker_pol.clone(),
        "year-20 backdated hijack",
        1,
    )
    .unwrap();
    assert!(backdated.sign_as_single_signer(&founder_seed));
    assert!(backdated.verify());

    // 1. Direct `extend` at Year 20 rejects backdated founder rotation!
    let mut chain = ReleaseAuthorityChain::new(founder);
    assert_eq!(
        chain.extend(backdated.clone(), year_20),
        Err(RotationRefused::FounderKeySunset)
    );
    assert_eq!(chain.head(), &founder);

    // 2. `verify_authority_chain_at_epoch` rejects backdated founder rotation at Year 20!
    assert_eq!(
        verify_authority_chain_at_epoch(
            founder,
            core::slice::from_ref(&backdated),
            Some(EpochId(year_20)),
            None,
        ),
        Err(RotationRefused::FounderKeySunset)
    );

    // 3. `rebuild_at_epoch` rejects backdated founder rotation at Year 20!
    let rebuilt =
        ReleaseAuthorityChain::rebuild_at_epoch(founder, vec![backdated.clone()], EpochId(year_20));
    assert_eq!(rebuilt.head(), &founder);
    assert_eq!(rebuilt.total_rotations(), 0);

    // 4. Even if the attacker chains a second rotation at Year 20 and calls offline `rebuild`
    //    (with no explicit `current_epoch`), the implied post-sunset epoch rejects it!
    let att_auth = backdated.next_authority().unwrap();
    let (_, att_cls2) = derive_release_signing_keypair(&[0xc3; 32]);
    let mut hop2 = ReleasePolicyRotation::draft_at_epoch(
        att_auth,
        att_cls2,
        attacker_pol,
        "year-20 second hop",
        year_20,
    )
    .unwrap();
    let d2 = hop2.signing_digest();
    let s2 = [
        backdated
            .next_policy
            .sign_share(&mut a1, d2.as_bytes())
            .unwrap(),
        backdated
            .next_policy
            .sign_share(&mut a2, d2.as_bytes())
            .unwrap(),
    ];
    assert!(
        hop2.attach_authority_signature(
            &backdated
                .next_policy
                .combine_at(&s2, d2.as_bytes(), 2)
                .unwrap()
        )
    );
    let offline = ReleaseAuthorityChain::rebuild_at_epoch(
        founder,
        vec![backdated.clone(), hop2],
        EpochId(year_20),
    );
    assert_eq!(offline.head(), &founder);

    // 5. Post-sunset certified anchor (epoch == FOUNDER_RELEASE_KEY_SUNSET_EPOCHS) is REJECTED!
    let chain_domain = ChainDomain::new("xcr-mainnet-2027", Hash32([0x44; 32]));
    let ext = PreSunsetAnchor::extension_commitment(&backdated.signing_digest()).to_vec();
    let (post_comm, post_hdr, post_cert) =
        test_certified_seal_header(&chain_domain, FOUNDER_RELEASE_KEY_SUNSET_EPOCHS, ext);
    let post_anchor = PreSunsetAnchor {
        header: post_hdr,
        certificate: post_cert,
    };
    assert!(!post_anchor.verify_for_rotation(&chain_domain, &post_comm, &backdated));
    assert_eq!(
        verify_authority_chain_at_epoch(
            founder,
            core::slice::from_ref(&backdated),
            Some(EpochId(year_20)),
            Some((&post_anchor, &chain_domain, &post_comm)),
        ),
        Err(RotationRefused::FounderKeySunset)
    );

    // 6. Pre-sunset anchor committing to a DIFFERENT digest is REJECTED!
    let wrong_ext = PreSunsetAnchor::extension_commitment(&Hash32([0x99; 32])).to_vec();
    let (pre_comm, wrong_hdr, wrong_cert) =
        test_certified_seal_header(&chain_domain, 50, wrong_ext);
    let wrong_anchor = PreSunsetAnchor {
        header: wrong_hdr,
        certificate: wrong_cert,
    };
    assert_eq!(
        verify_authority_chain_at_epoch(
            founder,
            core::slice::from_ref(&backdated),
            Some(EpochId(year_20)),
            Some((&wrong_anchor, &chain_domain, &pre_comm)),
        ),
        Err(RotationRefused::FounderKeySunset)
    );

    // 7. Genuine pre-sunset anchor verified either via committee cert OR trusted seal id succeeds!
    let mut good_hdr = SealHeader {
        epoch: EpochId(50),
        ..SealHeader::default()
    };
    assert!(PreSunsetAnchor::append_to_seal_header(
        &mut good_hdr,
        &backdated
    ));
    let (ok_comm, ok_hdr, ok_cert) =
        test_certified_seal_header(&chain_domain, 50, good_hdr.extensions);
    let ok_anchor = PreSunsetAnchor {
        header: ok_hdr,
        certificate: ok_cert,
    };
    let trusted_seal_id = ok_anchor.seal_id(&chain_domain);
    let mut trusted_chain = ReleaseAuthorityChain::new(founder);
    assert_eq!(
        trusted_chain.extend_with_trusted_anchor(
            backdated,
            year_20,
            Some((&ok_anchor, &chain_domain, &trusted_seal_id)),
        ),
        Ok(true)
    );
    assert_eq!(trusted_chain.head(), &att_auth);
    assert!(ok_anchor.verify_for_rotation(&chain_domain, &ok_comm, &trusted_chain.rotations()[0]));
}

#[test]
fn p_c05_release_authority_checkpoint_requires_proof_and_preserves_revoked_keys() {
    let (mut k1, mut k2, mut k3) = (member(81), member(82), member(83));
    let pol =
        MultisigPolicy::new(2, vec![k1.public_key(), k2.public_key(), k3.public_key()]).unwrap();
    let (_, cls0) = derive_release_signing_keypair(&[0xd0; 32]);
    let (_, cls1) = derive_release_signing_keypair(&[0xd1; 32]);
    let (_, cls2) = derive_release_signing_keypair(&[0xd2; 32]);
    let (_, cls3) = derive_release_signing_keypair(&[0xd3; 32]);
    let root = ReleaseAuthority::threshold(cls0, &pol).unwrap();

    let sign_rot = |prev: ReleaseAuthority,
                    next_cls: [u8; 32],
                    ep: u64,
                    k1: &mut Keypair,
                    k2: &mut Keypair,
                    k3: &mut Keypair| {
        let mut rot = ReleasePolicyRotation::draft_at_epoch(
            prev,
            next_cls,
            pol.clone(),
            "scheduled rotation",
            ep,
        )
        .unwrap();
        let d = rot.signing_digest();
        let s = [
            pol.sign_share(k1, d.as_bytes()).unwrap(),
            pol.sign_share(k2, d.as_bytes()).unwrap(),
            pol.sign_share(k3, d.as_bytes()).unwrap(),
        ];
        assert!(rot.attach_authority_signature(&pol.combine_at(&s, d.as_bytes(), 3).unwrap()));
        rot
    };

    let mut chain = ReleaseAuthorityChain::new(root);
    let r1 = sign_rot(root, cls1, 100, &mut k1, &mut k2, &mut k3);
    let m1 = r1.next_authority().unwrap();
    let r2 = sign_rot(m1, cls2, 200, &mut k1, &mut k2, &mut k3);
    let m2 = r2.next_authority().unwrap();
    let r3 = sign_rot(m2, cls3, 300, &mut k1, &mut k2, &mut k3);
    let m3 = r3.next_authority().unwrap();
    assert_eq!(chain.extend(r1, 300), Ok(true));
    assert_eq!(chain.extend(r2, 300), Ok(true));
    assert_eq!(chain.extend(r3, 300), Ok(true));

    // Compact all 3 rotations into a verifiable checkpoint.
    let ck = chain.compact_and_anchor(Hash32([0xab; 32]));
    assert_eq!(ck.compacted_rotations, 3);
    assert_eq!(ck.proof_rotations.len(), 3);
    assert_eq!(ck.seen_authority_hashes.len(), 4); // root, m1, m2, m3
    assert_eq!(
        ck.verify_checkpoint_against_root(&root, Some(EpochId(500)), None),
        Ok(())
    );

    // 1. Text round-trip preserves proof_rotations AND all retired seen_authority_hashes,
    //    blocking replay of revoked intermediate authority `m1`!
    let ck_text = chain.to_checkpointed_text();
    let mut restored =
        ReleaseAuthorityChain::from_stored_text_at_epoch(root, &ck_text, EpochId(500));
    assert_eq!(restored.head(), &m3);
    assert_eq!(restored.policy_chain_hash(), chain.policy_chain_hash());
    assert!(restored.has_seen_authority(&m1));
    assert!(restored.has_seen_authority(&m2));

    let replay_m1 = sign_rot(m3, cls1, 400, &mut k1, &mut k2, &mut k3);
    assert_eq!(
        restored.extend(replay_m1, 500),
        Err(RotationRefused::Reused)
    );

    // 2. Forged checkpoint pointing to an attacker authority with NO proof_rotations fails closed!
    let attacker_auth = ReleaseAuthority::single_signer(&[0xfe; 32]);
    let forged = ReleaseAuthorityCheckpoint {
        root,
        checkpoint_authority: attacker_auth,
        compacted_rotations: 1,
        last_compacted_epoch: Some(100),
        policy_chain_hash: Hash32([0x11; 32]),
        anchor_seal_hash: Some(Hash32([0x22; 32])),
        seal_anchor_epoch: None,
        retired_authorities_root: Hash32::ZERO,
        seen_authority_hashes: vec![],
        proof_rotations: vec![],
    };
    assert_eq!(
        forged.verify_checkpoint_against_root(&root, Some(EpochId(500)), None),
        Err(RotationRefused::UnverifiedCheckpoint)
    );
    assert_eq!(
        ReleaseAuthorityChain::try_from_verified_checkpoint(
            forged.clone(),
            &root,
            Some(EpochId(500)),
            None
        ),
        Err(RotationRefused::UnverifiedCheckpoint)
    );
    assert_eq!(
        ReleaseAuthorityChain::from_stored_text_at_epoch(root, &forged.to_text(), EpochId(500))
            .head(),
        &root
    );

    // 3. Tampering with `seen_authority_hashes` (omitting revoked `m1`) is REJECTED!
    let mut dropped_revoked = ck.clone();
    dropped_revoked.seen_authority_hashes.pop();
    assert_eq!(
        dropped_revoked.verify_checkpoint_against_root(&root, Some(EpochId(500)), None),
        Err(RotationRefused::UnverifiedCheckpoint)
    );

    // 4. Pruned seal-anchored checkpoint (no `proof_rotations`) is rejected unanchored, accepted
    //    when verified against a BFT-certified SealHeader committing to `checkpoint_digest()`,
    //    and STILL rejects revoked `m1`!
    let chain_domain = ChainDomain::new("xcr-mainnet-2027", Hash32([0x66; 32]));
    let mut seal_hdr = SealHeader {
        epoch: EpochId(305),
        ..SealHeader::default()
    };
    assert!(ck.append_to_seal_header(&mut seal_hdr));
    let (comm, seal_hdr, seal_cert) =
        test_certified_seal_header(&chain_domain, 305, seal_hdr.extensions);
    let seal_id = PreSunsetAnchor::seal_header_id(&chain_domain, &seal_hdr);
    let pruned = ck.pruned_for_seal_anchor(seal_id);
    assert!(pruned.proof_rotations.is_empty());
    assert_eq!(pruned.checkpoint_digest(), ck.checkpoint_digest());

    // Without seal verification -> fails closed!
    assert_eq!(
        pruned.verify_checkpoint_against_root(&root, Some(EpochId(500)), None),
        Err(RotationRefused::UnverifiedCheckpoint)
    );
    assert_eq!(
        ReleaseAuthorityChain::try_from_verified_checkpoint(
            pruned.clone(),
            &root,
            Some(EpochId(500)),
            None
        ),
        Err(RotationRefused::UnverifiedCheckpoint)
    );

    // With verified on-chain seal -> succeeds AND remembers revoked `m1`!
    let mut sealed_chain = ReleaseAuthorityChain::try_from_sealed_checkpoint(
        pruned.clone(),
        &root,
        &seal_hdr,
        &seal_cert,
        &chain_domain,
        &comm,
    )
    .expect("seal-anchored pruned checkpoint must verify");
    assert_eq!(sealed_chain.head(), &m3);
    assert!(sealed_chain.has_seen_authority(&m1));
    let replay_m1_again = sign_rot(m3, cls1, 450, &mut k1, &mut k2, &mut k3);
    assert_eq!(
        sealed_chain.extend(replay_m1_again, 500),
        Err(RotationRefused::Reused)
    );

    // Tampering with `seen_authority_hashes` on the pruned checkpoint breaks `checkpoint_digest`!
    let mut tampered_pruned = pruned;
    tampered_pruned.seen_authority_hashes.remove(1);
    assert_eq!(
        ReleaseAuthorityChain::try_from_sealed_checkpoint(
            tampered_pruned.clone(),
            &root,
            &seal_hdr,
            &seal_cert,
            &chain_domain,
            &comm,
        ),
        Err(RotationRefused::UnverifiedCheckpoint)
    );
    assert_eq!(
        ReleaseAuthorityChain::try_from_trusted_checkpoint_digest(
            tampered_pruned,
            &root,
            &ck.checkpoint_digest(),
        ),
        Err(RotationRefused::UnverifiedCheckpoint)
    );
}

#[test]
fn compact_compute_window_merges_steady_miners_across_epochs_and_blocks_whales_and_cartels() {
    let addr = |id: u32| -> Address {
        let mut b = [0u8; 32];
        b[..4].copy_from_slice(&id.to_le_bytes());
        b[31] = 0x55;
        Address(b)
    };
    let build = Hash32([0xbe; 32]);

    // 1. Regression for subadditive per-epoch top-6 bug: 20 equal honest miners (5% each), where
    //    ONLY 4 distinct miners win 1 share in each individual epoch (rotating round-robin).
    //    Previously `top_six_authors_work == total` (100%) and `largest_author_work == 25%` every
    //    epoch, permanently disabling `requires_supermajority()`!
    let mut steady = CompactSealedComputeWindow::new(100);
    for ep in 1..=100u64 {
        let base = ((ep - 1) * 4) % 20;
        let shares = (0..4u64).map(|k| {
            let miner = ((base + k) % 20) as u32 + 1;
            (addr(miner), 10u64, Some(build))
        });
        assert!(steady.observe_seal_shares(ep, shares));
    }
    assert!(steady.covers_full_window());
    let vote = steady.compute_vote();
    assert_eq!(vote.largest_share_bps, 500, "exact 5.00% per steady miner");
    assert_eq!(vote.authors_for_half, 10, "exact 10 of 20 miners for 50%");
    assert!(
        steady.requires_supermajority(),
        "Phase-1 supermajority gate must engage for 20 steady equal miners"
    );
    assert_eq!(steady.tracked_window_authors().len(), 20);
    assert_eq!(steady.backing_bps(&build), 10_000);

    // Binary & text round-trip preserve exact author sketch and vote!
    let bin = steady.to_bytes();
    let decoded_bin = CompactSealedComputeWindow::from_bytes(&bin).unwrap();
    assert_eq!(decoded_bin, steady);
    assert_eq!(decoded_bin.compute_vote(), vote);

    let txt = steady.to_text();
    let decoded_txt = CompactSealedComputeWindow::from_text(&txt, 100).unwrap();
    assert_eq!(decoded_txt, steady);
    assert_eq!(decoded_txt.compute_vote(), vote);

    // 2. Fail-closed against a 16% whale (> 1,500 bps cap) alongside 50 honest miners!
    let mut whale_win = CompactSealedComputeWindow::new(50);
    for ep in 1..=50u64 {
        let mut shares = vec![(addr(999), 160u64, Some(build))];
        for k in 0..4u64 {
            let m = (((ep - 1) * 4 + k) % 50) as u32 + 1;
            shares.push((addr(m), 210u64, Some(build)));
        }
        assert!(whale_win.observe_seal_shares(ep, shares));
    }
    let whale_vote = whale_win.compute_vote();
    assert_eq!(whale_vote.largest_share_bps, 1_600);
    assert!(!whale_win.requires_supermajority());

    // 3. Fail-closed against a 6-miner 54% cartel (9% each = 54% >= 50%, authors_for_half == 6 < 7)!
    let mut cartel_win = CompactSealedComputeWindow::new(50);
    for ep in 1..=50u64 {
        let mut shares = Vec::new();
        for c in 1..=6u32 {
            shares.push((addr(10_000 + c), 90u64, Some(build)));
        }
        for k in 0..4u64 {
            let m = (((ep - 1) * 4 + k) % 50) as u32 + 1;
            shares.push((addr(m), 115u64, Some(build)));
        }
        assert!(cartel_win.observe_seal_shares(ep, shares));
    }
    let cartel_vote = cartel_win.compute_vote();
    assert!(cartel_vote.largest_share_bps <= COMPUTE_VOTE_MAX_AUTHOR_BPS);
    assert_eq!(cartel_vote.authors_for_half, 6);
    assert!(!cartel_win.requires_supermajority());

    // 4. Saturated 30-day window (>128 distinct miners per day bucket, Space-Saving active across
    //    all 30 day buckets): stays meaningful AND < 2 MiB in BOTH binary and text formats!
    let mut huge = CompactSealedComputeWindow::new(ReleaseHandoverRules::PHASE2.window_epochs);
    for day in 0..30u64 {
        let ep = day * 1_440 + 1;
        // 200 equal miners per day (> MAX_AUTHOR_BUCKET_ENTRIES = 128), exercising Space-Saving!
        let shares = (0..200u32).map(|m| (addr(day as u32 * 200 + m + 1), 10u64, Some(build)));
        assert!(huge.observe_seal_shares(ep, shares));
    }
    assert!(huge.observe_seal_shares(
        ReleaseHandoverRules::PHASE2.window_epochs,
        (0..200u32).map(|m| (addr(100_000 + m), 10u64, Some(build))),
    ));
    assert!(huge.covers_full_window());
    let huge_vote = huge.compute_vote();
    assert!(
        huge_vote.largest_share_bps <= 200,
        "unexpectedly high share bound {} bps",
        huge_vote.largest_share_bps
    );
    assert!(
        huge_vote.authors_for_half >= 25,
        "unexpectedly low authors_for_half {}",
        huge_vote.authors_for_half
    );
    assert!(huge.requires_supermajority());
    assert!(huge.tracked_window_authors().len() <= MAX_WINDOW_AUTHORS);

    let huge_bin = huge.to_bytes();
    assert!(huge_bin.len() < MAX_COMPACT_COMPUTE_WINDOW_BYTES);
    assert_eq!(
        CompactSealedComputeWindow::from_bytes(&huge_bin),
        Some(huge.clone())
    );
    let huge_txt = huge.to_text();
    assert!(huge_txt.len() < MAX_COMPACT_COMPUTE_WINDOW_BYTES);
    assert_eq!(
        CompactSealedComputeWindow::from_text(
            &huge_txt,
            ReleaseHandoverRules::PHASE2.window_epochs
        ),
        Some(huge)
    );
}

#[test]
#[ignore = "Mainnet readiness gate"]
fn official_release_authority_is_pinned() {
    assert!(
        !OFFICIAL_RELEASE_AUTHORITY_KEY_HEX.is_empty(),
        "OFFICIAL_RELEASE_AUTHORITY_KEY_HEX must be pinned before Mainnet launch (docs/KEY_CEREMONY.md)"
    );
    assert_eq!(
        OFFICIAL_RELEASE_AUTHORITY_KEY_HEX.len(),
        66,
        "OFFICIAL_RELEASE_AUTHORITY_KEY_HEX must be 66 hex chars (33-byte PublicKey)"
    );
    let raw = decode_hex_exact(OFFICIAL_RELEASE_AUTHORITY_KEY_HEX, 33)
        .expect("OFFICIAL_RELEASE_AUTHORITY_KEY_HEX must decode to 33 valid hex bytes");
    let scheme = SignatureScheme::from_u8(raw[0])
        .expect("OFFICIAL_RELEASE_AUTHORITY_KEY_HEX must carry a valid SignatureScheme");
    let root = Hash32::from_bytes(raw[1..33].try_into().unwrap());
    assert_ne!(
        root,
        Hash32::ZERO,
        "OFFICIAL_RELEASE_AUTHORITY_KEY_HEX must not be the all-zero placeholder key"
    );
    assert!(
        scheme.is_quantum_safe_account(),
        "OFFICIAL_RELEASE_AUTHORITY_KEY_HEX must use a quantum-safe account or multisig scheme"
    );
    let official = ReleaseAuthority::from_hex(
        OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX,
        OFFICIAL_RELEASE_AUTHORITY_KEY_HEX,
    )
    .expect("OFFICIAL_RELEASE_AUTHORITY_KEY_HEX must parse as a valid ReleaseAuthority");
    assert!(
        official.is_pinned(),
        "ReleaseAuthority::from_hex(official) must report is_pinned() == true"
    );
    assert!(
        official.is_mainnet_ready(),
        "ReleaseAuthority::from_hex(official) must report is_mainnet_ready() == true"
    );
    assert!(
        official.is_mainnet_ceremony_ready(),
        "Mainnet launch policy (L-08) requires a 3-of-5 HybridMultisig (05...) ceremony authority"
    );
}

#[test]
fn ra2_med02_compact_window_uses_author_total_and_rejects_mismatched_serialized_windows() {
    // 1. 14 miners (sum = 10_000/epoch, top 6 = 47.6% < 50%) where Miner 0 holds 14.80%
    //    (<= 15% cap) across 30 days + 23 hours (so hourly `buckets` holds 30.0 days while daily
    //    `author_buckets` holds 31 days!). Using `author_total` as the denominator MUST keep
    //    Miner 0 at 1,480 bps (<= 1,500 bps) instead of inflating by 31/30 (+3.3%) to 1,529 bps!
    let mut win = CompactSealedComputeWindow::new(43_200);
    let build = Hash32([0x5A; 32]);
    let mut miners: Vec<(Address, u64)> = vec![(Address([0x01; 32]), 1_480)];
    for i in 2u8..=6u8 {
        miners.push((Address([i; 32]), 656));
    }
    for i in 7u8..=14u8 {
        miners.push((Address([i; 32]), 655));
    }
    assert_eq!(miners.iter().map(|&(_, w)| w).sum::<u64>(), 10_000);
    // Feed 1 epoch per hour across 30 days + 23 hours (`720 + 23 = 743` hourly steps).
    for step in 0..743u64 {
        let ep = step * 60;
        let shares = miners.iter().map(|&(a, w)| (a, w, Some(build)));
        assert!(win.observe_seal_shares(ep, shares));
    }
    assert!(win.covers_full_window());
    let vote = win.compute_vote();
    assert_eq!(
        vote.largest_share_bps, 1_480,
        "author_total denominator must eliminate 31d vs 30d +3.3% inflation"
    );
    assert!(vote.is_meaningful());
    assert!(win.requires_supermajority());

    // Round-trip both binary and text cleanly.
    let bin = win.to_bytes();
    assert_eq!(
        CompactSealedComputeWindow::from_bytes(&bin),
        Some(win.clone())
    );
    let txt = win.to_text();
    assert_eq!(
        CompactSealedComputeWindow::from_text(&txt, 43_200),
        Some(win.clone())
    );

    // 2. Forged/tampered window where an interior day's `ab` total_work disagrees with `buckets`
    //    MUST be rejected by BOTH `from_text` and `from_bytes`!
    let tampered_txt = txt.replacen("ab=5 240000 ", "ab=5 999999 ", 1);
    assert_ne!(
        tampered_txt, txt,
        "sanity: replaced an interior author bucket"
    );
    assert_eq!(
        CompactSealedComputeWindow::from_text(&tampered_txt, 43_200),
        None
    );

    // Tamper BOTH the partially-pruned leading bucket (`ab_idx = 0`) AND an interior day
    // (`ab_idx = 5`) in the binary `AW01` section: BOTH MUST be rejected!
    let aw_pos = bin
        .windows(4)
        .position(|w| w == COMPACT_COMPUTE_WINDOW_AUTHOR_MAGIC)
        .expect("AW01 section present");
    for target_ab_idx in [0u64, 5u64] {
        let mut needle = [0u8; 24];
        needle[..8].copy_from_slice(&target_ab_idx.to_le_bytes());
        needle[8..24].copy_from_slice(&240_000u128.to_le_bytes());
        let rel = bin[aw_pos..]
            .windows(24)
            .position(|w| w == needle)
            .expect("target author bucket header in AW01");
        let mut tampered_bin = bin.clone();
        let abs = aw_pos + rel + 8;
        tampered_bin[abs..abs + 16].copy_from_slice(&999_999u128.to_le_bytes());
        assert_eq!(
            CompactSealedComputeWindow::from_bytes(&tampered_bin),
            None,
            "tampered total_work in ab_idx={target_ab_idx} must be rejected"
        );
    }
}

#[test]
fn release_authority_checkpoint_survives_10000_rotations_with_seal_anchor_and_retired_root() {
    let (mut k1, mut k2, mut k3) = (member(91), member(92), member(93));
    let pol =
        MultisigPolicy::new(2, vec![k1.public_key(), k2.public_key(), k3.public_key()]).unwrap();
    let (_, cls_root) = derive_release_signing_keypair(&[0xe0; 32]);
    let (_, cls_10000) = derive_release_signing_keypair(&[0xe1; 32]);
    let (_, cls_10001) = derive_release_signing_keypair(&[0xe2; 32]);
    let root = ReleaseAuthority::threshold(cls_root, &pol).unwrap();
    let head_10000 = ReleaseAuthority::threshold(cls_10000, &pol).unwrap();

    // Simulate 10,000 compacted rotations accumulating evicted authorities into
    // `retired_authorities_root` while keeping `seen_authority_hashes` bounded at `4,097`.
    let root_fp = ReleaseAuthorityChain::authority_fingerprint(&root);
    let head_fp = ReleaseAuthorityChain::authority_fingerprint(&head_10000);
    let mut retired_root = Hash32::ZERO;
    let total_compacted: u64 = 10_000;
    let evicted_count = total_compacted - (MAX_RELEASE_POLICY_REPLAY_ROTATIONS as u64);
    for idx in 1..=evicted_count {
        let ev_fp = xcr_crypto::domain_hash_shake256_256(
            RELEASE_AUTHORITY_FINGERPRINT_DOMAIN,
            &[b"test-evicted", &idx.to_le_bytes()],
        );
        retired_root = ReleaseAuthorityChain::fold_retired_authority(&retired_root, &ev_fp);
    }
    assert_ne!(retired_root, Hash32::ZERO);

    let mut seen = Vec::with_capacity(MAX_RELEASE_POLICY_REPLAY_ROTATIONS + 1);
    seen.push(root_fp);
    for idx in (evicted_count + 1)..total_compacted {
        let fp = xcr_crypto::domain_hash_shake256_256(
            RELEASE_AUTHORITY_FINGERPRINT_DOMAIN,
            &[b"test-recent", &idx.to_le_bytes()],
        );
        seen.push(fp);
    }
    seen.push(head_fp);
    assert_eq!(seen.len(), MAX_RELEASE_POLICY_REPLAY_ROTATIONS + 1);

    let base_ck = ReleaseAuthorityCheckpoint {
        root,
        checkpoint_authority: head_10000,
        compacted_rotations: total_compacted,
        last_compacted_epoch: Some(1_000_000),
        policy_chain_hash: Hash32([0x5a; 32]),
        anchor_seal_hash: None,
        seal_anchor_epoch: None,
        retired_authorities_root: retired_root,
        seen_authority_hashes: seen,
        proof_rotations: Vec::new(),
    };

    // Anchor into a BFT-certified on-chain SealHeader at epoch 1_000_005.
    let chain_domain = ChainDomain::new("xcr-mainnet-2027", Hash32([0x77; 32]));
    let mut seal_hdr = SealHeader {
        epoch: EpochId(1_000_005),
        ..SealHeader::default()
    };
    assert!(base_ck.append_to_seal_header(&mut seal_hdr));
    let (comm, seal_hdr, seal_cert) =
        test_certified_seal_header(&chain_domain, 1_000_005, seal_hdr.extensions);
    let seal_id = PreSunsetAnchor::seal_header_id(&chain_domain, &seal_hdr);
    let anchored = base_ck.pruned_for_seal_anchor_at_epoch(seal_id, EpochId(1_000_005));
    assert!(anchored.proof_rotations.is_empty());
    assert_eq!(anchored.checkpoint_digest(), base_ck.checkpoint_digest());

    // Text round-trip stays compact (< 400 KiB — well below 40.96 MiB AND gossip limits!).
    let text = anchored.to_text();
    assert!(
        text.len() < 400 * 1024,
        "10,000-rotation pruned checkpoint text must stay compact, got {} B",
        text.len()
    );
    assert_eq!(
        crate::update_abi::classify_release_document(&text),
        crate::update_abi::ReleaseDocumentKind::AuthorityCheckpoint
    );
    let parsed = ReleaseAuthorityCheckpoint::from_text(&text)
        .expect("10,000-rotation checkpoint must parse cleanly");
    assert_eq!(parsed, anchored);

    // Seal-anchored verification succeeds at rotation #10,000!
    assert_eq!(
        parsed.verify_checkpoint_with_seal_anchor(
            &root,
            &seal_hdr,
            &seal_cert,
            &chain_domain,
            &comm
        ),
        Ok(())
    );

    // Tampering with `retired_authorities_root` OR clearing it to ZERO fails closed!
    let mut tampered = parsed.clone();
    tampered.retired_authorities_root.0[0] ^= 0x01;
    assert_eq!(
        tampered.verify_checkpoint_with_seal_anchor(
            &root,
            &seal_hdr,
            &seal_cert,
            &chain_domain,
            &comm
        ),
        Err(RotationRefused::UnverifiedCheckpoint)
    );
    let mut zeroed = parsed.clone();
    zeroed.retired_authorities_root = Hash32::ZERO;
    assert_eq!(
        zeroed.verify_checkpoint_with_seal_anchor(
            &root,
            &seal_hdr,
            &seal_cert,
            &chain_domain,
            &comm
        ),
        Err(RotationRefused::UnverifiedCheckpoint)
    );

    // Restore chain from sealed checkpoint and apply real signed rotation #10,001!
    let mut chain = ReleaseAuthorityChain::try_from_sealed_checkpoint(
        parsed,
        &root,
        &seal_hdr,
        &seal_cert,
        &chain_domain,
        &comm,
    )
    .expect("restore 10,000-rotation sealed chain");
    assert_eq!(chain.total_rotations(), 10_000);
    assert_eq!(chain.retired_authorities_root(), retired_root);
    assert_eq!(chain.seal_anchor_epoch(), Some(1_000_005));

    let mut rot_10001 = ReleasePolicyRotation::draft_at_epoch(
        head_10000,
        cls_10001,
        pol.clone(),
        "rotation 10,001",
        1_000_100,
    )
    .unwrap();
    let d = rot_10001.signing_digest();
    let shares = [
        pol.sign_share(&mut k1, d.as_bytes()).unwrap(),
        pol.sign_share(&mut k2, d.as_bytes()).unwrap(),
        pol.sign_share(&mut k3, d.as_bytes()).unwrap(),
    ];
    assert!(
        rot_10001.attach_authority_signature(&pol.combine_at(&shares, d.as_bytes(), 3).unwrap())
    );
    assert_eq!(chain.extend(rot_10001, 1_000_200), Ok(true));
    assert_eq!(chain.total_rotations(), 10_001);

    // Compacting & pruning clears proof_rotations and updates retired_authorities_root cleanly!
    let ck_10001 = chain.compact_and_anchor_pruned(Hash32([0xcc; 32]), EpochId(1_000_205));
    assert_eq!(ck_10001.compacted_rotations, 10_001);
    assert!(ck_10001.proof_rotations.is_empty());
    assert_eq!(
        ck_10001.seen_authority_hashes.len(),
        MAX_RELEASE_POLICY_REPLAY_ROTATIONS + 1
    );
    assert_ne!(ck_10001.retired_authorities_root, retired_root);
    assert_eq!(ck_10001.seal_anchor_epoch, Some(1_000_205));
}

#[test]
fn smooth_rollout_schedule_eliminates_cliffs_preserves_ordering_and_caps_1b_canaries() {
    let art = NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, b"bin", None).unwrap();
    let (manifest, _) = NodeReleaseManifest::sign(
        &[0x59; 32],
        "2.0.0",
        200,
        1,
        1,
        None,
        1_600,
        "smooth rollout",
        vec![art],
    )
    .unwrap();

    let mut canary_unlocks = alloc::collections::BTreeSet::new();
    let mut early_unlocks = alloc::collections::BTreeSet::new();
    let mut canary_max = 0u64;
    let mut early_min = u64::MAX;
    let mut early_max = 0u64;
    let mut main_min = u64::MAX;
    let mut main_max = 0u64;

    for i in 0..2_000u32 {
        let mut raw = [0u8; 32];
        raw[..4].copy_from_slice(&i.to_le_bytes());
        let (wave, unlock) = manifest.rollout_schedule_for_node(&Address(raw), 1_000);
        let delay = unlock - 1_000;
        match wave {
            CanaryWave::CanaryOnePercent => {
                assert!(delay < 100); // window / 16 = 100
                canary_unlocks.insert(delay);
                canary_max = canary_max.max(delay);
            }
            CanaryWave::EarlyNinePercent => {
                assert!((100..400).contains(&delay)); // [window/16, window/4)
                early_unlocks.insert(delay);
                early_min = early_min.min(delay);
                early_max = early_max.max(delay);
            }
            CanaryWave::MainRollingWave => {
                assert!((400..1_600).contains(&delay)); // [window/4, window)
                main_min = main_min.min(delay);
                main_max = main_max.max(delay);
            }
        }
    }
    assert!(canary_unlocks.len() > 1, "canary wave must not cliff at 0");
    assert!(
        early_unlocks.len() > 10,
        "early wave must not cliff at window/4"
    );
    assert!(canary_max < early_min, "Canary < Early");
    assert!(early_max < main_min, "Early < Main");
    assert!(main_max > 1_400);

    // Scale-aware helper caps Canary at `min(1%, 10_000 / N_est)` at 1B nodes.
    let mut scaled_canaries = 0usize;
    for i in 0..5_000u32 {
        let mut raw = [0u8; 32];
        raw[..4].copy_from_slice(&i.to_le_bytes());
        let (wave, _) =
            rollout_schedule_for_node_at_scale(&Address(raw), &manifest, 1_000, 1_000_000_000);
        if wave == CanaryWave::CanaryOnePercent {
            scaled_canaries += 1;
        }
    }
    assert!(scaled_canaries <= 3, "got {scaled_canaries} canaries");
}

#[test]
fn cr07_release_authority_checkpoint_preserves_fifo_eviction_order_across_reload_at_4097() {
    let (mut k1, mut k2, mut k3) = (member(101), member(102), member(103));
    let pol =
        MultisigPolicy::new(2, vec![k1.public_key(), k2.public_key(), k3.public_key()]).unwrap();
    let (_, cls_root) = derive_release_signing_keypair(&[0xa0; 32]);
    let (_, cls_4095) = derive_release_signing_keypair(&[0xa1; 32]);
    let (_, cls_4096) = derive_release_signing_keypair(&[0xa2; 32]);
    let (_, cls_4097) = derive_release_signing_keypair(&[0xa3; 32]);
    let root = ReleaseAuthority::threshold(cls_root, &pol).unwrap();
    let auth_4095 = ReleaseAuthority::threshold(cls_4095, &pol).unwrap();
    let auth_4096 = ReleaseAuthority::threshold(cls_4096, &pol).unwrap();

    let sign_rot = |prev: ReleaseAuthority,
                    next_cls: [u8; 32],
                    ep: u64,
                    k1: &mut Keypair,
                    k2: &mut Keypair,
                    k3: &mut Keypair| {
        let mut rot = ReleasePolicyRotation::draft_at_epoch(
            prev,
            next_cls,
            pol.clone(),
            "fifo eviction test",
            ep,
        )
        .unwrap();
        let d = rot.signing_digest();
        let shares = [
            pol.sign_share(k1, d.as_bytes()).unwrap(),
            pol.sign_share(k2, d.as_bytes()).unwrap(),
            pol.sign_share(k3, d.as_bytes()).unwrap(),
        ];
        assert!(rot.attach_authority_signature(&pol.combine_at(&shares, d.as_bytes(), 3).unwrap()));
        rot
    };

    // Build chronological window of 4,095 compacted rotations (`root_fp`, `fp_1`, ..., `fp_4094`,
    // `auth_4095_fp`) where `fp_1` (the exact oldest authority) is guaranteed NOT to be the
    // lexicographically smallest hash (`fp_1 > fp_2`).
    let root_fp = ReleaseAuthorityChain::authority_fingerprint(&root);
    let auth_4095_fp = ReleaseAuthorityChain::authority_fingerprint(&auth_4095);
    let mut fp_1 = Hash32([0xff; 32]);
    fp_1.0[0] = 0xfe;
    let mut fp_2 = Hash32([0x00; 32]);
    fp_2.0[0] = 0x01;
    assert!(
        fp_2 < fp_1,
        "fp_2 must be lexicographically smaller than oldest fp_1"
    );

    let mut seen_4095 = Vec::with_capacity(MAX_RELEASE_POLICY_REPLAY_ROTATIONS);
    seen_4095.push(root_fp);
    seen_4095.push(fp_1);
    seen_4095.push(fp_2);
    for idx in 3..(MAX_RELEASE_POLICY_REPLAY_ROTATIONS as u64 - 1) {
        let fp = xcr_crypto::domain_hash_shake256_256(
            RELEASE_AUTHORITY_FINGERPRINT_DOMAIN,
            &[b"cr07-fifo", &idx.to_le_bytes()],
        );
        assert_ne!(fp, root_fp);
        assert_ne!(fp, auth_4095_fp);
        seen_4095.push(fp);
    }
    seen_4095.push(auth_4095_fp);
    assert_eq!(seen_4095.len(), MAX_RELEASE_POLICY_REPLAY_ROTATIONS);

    let ck_4095_base = ReleaseAuthorityCheckpoint {
        root,
        checkpoint_authority: auth_4095,
        compacted_rotations: (MAX_RELEASE_POLICY_REPLAY_ROTATIONS - 1) as u64,
        last_compacted_epoch: Some(409_500),
        policy_chain_hash: Hash32([0x44; 32]),
        anchor_seal_hash: None,
        seal_anchor_epoch: None,
        retired_authorities_root: Hash32::ZERO,
        seen_authority_hashes: seen_4095,
        proof_rotations: Vec::new(),
    };
    let chain_domain = ChainDomain::new("xcr-mainnet-2027", Hash32([0x88; 32]));
    let mut hdr_4095 = SealHeader {
        epoch: EpochId(409_505),
        ..SealHeader::default()
    };
    assert!(ck_4095_base.append_to_seal_header(&mut hdr_4095));
    let (comm_4095, hdr_4095, cert_4095) =
        test_certified_seal_header(&chain_domain, 409_505, hdr_4095.extensions);
    let seal_id_4095 = PreSunsetAnchor::seal_header_id(&chain_domain, &hdr_4095);
    let ck_4095 = ck_4095_base.pruned_for_seal_anchor_at_epoch(seal_id_4095, EpochId(409_505));

    // Online chain starts at 4,095, applies real rotation #4,096 (filling window to exact cap
    // `MAX_RELEASE_POLICY_REPLAY_ROTATIONS + 1 = 4,097`, still zero evictions), and checkpoints.
    let mut chain_online = ReleaseAuthorityChain::try_from_sealed_checkpoint(
        ck_4095,
        &root,
        &hdr_4095,
        &cert_4095,
        &chain_domain,
        &comm_4095,
    )
    .expect("restore 4,095-rotation chain");

    let rot_4096 = sign_rot(auth_4095, cls_4096, 409_600, &mut k1, &mut k2, &mut k3);
    assert_eq!(chain_online.extend(rot_4096, 409_650), Ok(true));
    assert_eq!(
        chain_online.total_rotations(),
        MAX_RELEASE_POLICY_REPLAY_ROTATIONS as u64
    );

    let seal_4096_placeholder = Hash32([0x96; 32]);
    let ck_4096 = chain_online.compact_and_anchor_pruned(seal_4096_placeholder, EpochId(409_655));
    assert_eq!(ck_4096.retired_authorities_root, Hash32::ZERO);
    assert_eq!(
        ck_4096.seen_authority_hashes.len(),
        MAX_RELEASE_POLICY_REPLAY_ROTATIONS + 1
    );
    // Exact chronological FIFO order preserved: [root_fp, fp_1, fp_2, ..., auth_4096_fp]!
    assert_eq!(ck_4096.seen_authority_hashes[0], root_fp);
    assert_eq!(ck_4096.seen_authority_hashes[1], fp_1);
    assert_eq!(ck_4096.seen_authority_hashes[2], fp_2);
    assert_eq!(
        *ck_4096.seen_authority_hashes.last().unwrap(),
        ReleaseAuthorityChain::authority_fingerprint(&auth_4096)
    );

    // Permuting FIFO order changes `checkpoint_digest()` so an attacker cannot reorder evictions!
    let mut permuted = ck_4096.clone();
    permuted.seen_authority_hashes.swap(1, 2);
    assert_ne!(permuted.checkpoint_digest(), ck_4096.checkpoint_digest());

    // Text round-trip preserves exact sequence order and rejects duplicates cleanly.
    let ck_4096_text = ck_4096.to_text();
    let parsed_4096 =
        ReleaseAuthorityCheckpoint::from_text(&ck_4096_text).expect("parse 4,096 checkpoint");
    assert_eq!(parsed_4096, ck_4096);
    assert_eq!(parsed_4096.checkpoint_digest(), ck_4096.checkpoint_digest());

    let dup_text = format!("{ck_4096_text}seen_authority={}\n", fp_1.to_hex());
    assert!(ReleaseAuthorityCheckpoint::from_text(&dup_text).is_none());

    // Seal-anchor `ck_4096` and reload a brand-new chain from the parsed text checkpoint.
    let mut hdr_4096 = SealHeader {
        epoch: EpochId(409_655),
        ..SealHeader::default()
    };
    assert!(parsed_4096.append_to_seal_header(&mut hdr_4096));
    let (comm_4096, hdr_4096, cert_4096) =
        test_certified_seal_header(&chain_domain, 409_655, hdr_4096.extensions);
    let seal_id_4096 = PreSunsetAnchor::seal_header_id(&chain_domain, &hdr_4096);
    let anchored_4096 = parsed_4096.pruned_for_seal_anchor_at_epoch(seal_id_4096, EpochId(409_655));

    // Permuted checkpoint fails seal verification even with the exact same set of hashes!
    let mut permuted_anchored = anchored_4096.clone();
    permuted_anchored.seen_authority_hashes.swap(1, 2);
    assert_eq!(
        ReleaseAuthorityChain::try_from_sealed_checkpoint(
            permuted_anchored,
            &root,
            &hdr_4096,
            &cert_4096,
            &chain_domain,
            &comm_4096,
        ),
        Err(RotationRefused::UnverifiedCheckpoint)
    );

    let mut chain_reloaded = ReleaseAuthorityChain::try_from_sealed_checkpoint(
        anchored_4096,
        &root,
        &hdr_4096,
        &cert_4096,
        &chain_domain,
        &comm_4096,
    )
    .expect("reload 4,096 checkpoint");

    // Apply real rotation #4,097 on BOTH the online chain and the reloaded chain!
    let rot_4097 = sign_rot(auth_4096, cls_4097, 409_700, &mut k1, &mut k2, &mut k3);
    assert_eq!(chain_online.extend(rot_4097.clone(), 409_750), Ok(true));
    assert_eq!(chain_reloaded.extend(rot_4097, 409_750), Ok(true));

    let seal_4097 = Hash32([0x97; 32]);
    let ck_4097_online = chain_online.compact_and_anchor_pruned(seal_4097, EpochId(409_755));
    let ck_4097_reloaded = chain_reloaded.compact_and_anchor_pruned(seal_4097, EpochId(409_755));

    // Exact oldest authority `fp_1` was evicted (NOT lexicographically smallest `fp_2`)!
    let expected_retired_root = ReleaseAuthorityChain::fold_retired_authority(&Hash32::ZERO, &fp_1);
    let wrong_lex_root = ReleaseAuthorityChain::fold_retired_authority(&Hash32::ZERO, &fp_2);
    assert_ne!(expected_retired_root, wrong_lex_root);
    assert_eq!(
        ck_4097_online.retired_authorities_root,
        expected_retired_root
    );
    assert_eq!(
        ck_4097_reloaded.retired_authorities_root,
        ck_4097_online.retired_authorities_root
    );
    assert_eq!(
        ck_4097_reloaded.seen_authority_hashes,
        ck_4097_online.seen_authority_hashes
    );
    assert_eq!(ck_4097_reloaded.seen_authority_hashes[0], root_fp);
    assert_eq!(ck_4097_reloaded.seen_authority_hashes[1], fp_2);
    assert!(!ck_4097_reloaded.seen_authority_hashes.contains(&fp_1));
    assert_eq!(
        ck_4097_reloaded.checkpoint_digest(),
        ck_4097_online.checkpoint_digest()
    );
}

#[test]
fn release_authority_new_rejects_identity_and_torsion_points() {
    use xcr_crypto::{EdwardsPoint, Keypair, Scalar, SignatureScheme, sha256};

    let pq_key =
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x44; 32]).public_key();

    // 1. Identity point (order 1) MUST be rejected.
    let identity = EdwardsPoint::identity();
    assert!(ReleaseAuthority::new(identity.to_bytes(), pq_key).is_none());

    // 2. Order-2 torsion point `(0, -1)` (`y = p - 1 = 2^255 - 20`):
    let mut t2_bytes = [0xffu8; 32];
    t2_bytes[0] = 0xec;
    t2_bytes[31] = 0x7f;
    let t2 = EdwardsPoint::from_bytes(&t2_bytes).expect("order-2 torsion point");
    assert!(t2.is_small_order());
    assert!(ReleaseAuthority::new(t2.to_bytes(), pq_key).is_none());

    // 3. Order-4 torsion point `(sqrt(-1), 0)` (`y = 0`):
    let t4 = EdwardsPoint::from_bytes(&[0u8; 32]).expect("order-4 torsion point");
    assert!(t4.is_small_order());
    assert!(ReleaseAuthority::new(t4.to_bytes(), pq_key).is_none());

    // 4. Order-8 torsion point found via `[l]P`:
    let order_l_minus_1 = Scalar::from_canonical_bytes(&[
        0xec, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ])
    .expect("l - 1 is canonical");
    let t8 = (0u64..10_000)
        .find_map(|ctr| {
            let raw = sha256(&ctr.to_le_bytes());
            let p = EdwardsPoint::from_bytes(&raw)?;
            let proj = order_l_minus_1 * &p + p;
            (proj.is_small_order() && proj != identity && proj != t2 && proj != t4 && proj != -t4)
                .then_some(proj)
        })
        .expect("find order-8 torsion point");
    assert!(ReleaseAuthority::new(t8.to_bytes(), pq_key).is_none());

    // 5. Mixed prime-order + torsion points `B + T` MUST be rejected.
    let base = EdwardsPoint::basepoint_b();
    for torsion in [t2, t4, t8] {
        let mixed = base + torsion;
        assert!(ReleaseAuthority::new(mixed.to_bytes(), pq_key).is_none());
    }

    // 6. Genuine prime-order points and official launch key MUST be accepted.
    assert!(ReleaseAuthority::new(base.to_bytes(), pq_key).is_some());
    let official = ReleaseAuthority::official();
    assert!(
        ReleaseAuthority::new(*official.classical_pubkey(), *official.quantum_safe_key()).is_some()
    );
}
