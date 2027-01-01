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

//! PE Authenticode-stripping canonical unsigned form and reproducible build hashing.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: PE Authenticode stripping and `build_sha256` are verified by
//!   deployed binaries; incompatible edits break trust in future updates.

use alloc::borrow::Cow;
use core::fmt;

use xcr_crypto::sha256;
use xcr_primitives::Hash32;
// ── PE Authenticode Stripping & Reproducible Build Hash ─────────────────────────────────────────

/// Why a file that looks like a PE executable cannot be put in its unsigned form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsignedFormError {
    BadHeader,
    UnexpectedCertificateTable,
}

impl fmt::Display for UnsignedFormError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadHeader => "the file's PE header is damaged or of an unknown kind",
            Self::UnexpectedCertificateTable => {
                "the file's certificate table is not at its end, so its signature can't be removed"
            }
        })
    }
}

impl core::error::Error for UnsignedFormError {}

const PE32_MAGIC: u16 = 0x10b;
pub(super) const PE32_PLUS_MAGIC: u16 = 0x20b;
pub(super) const SECURITY_DIRECTORY: usize = 4;
const PE_SECTION_HEADER_BYTES: usize = 40;
pub(super) const WIN_CERT_HEADER_BYTES: usize = 8;
pub(super) const WIN_CERT_REVISION_2_0: u16 = 0x0200;
pub(super) const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;
pub(super) const ASN1_TAG_SEQUENCE: u8 = 0x30;

pub(super) fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    Some(u16::from_le_bytes(b.get(at..end)?.try_into().ok()?))
}

pub(super) fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_le_bytes(b.get(at..end)?.try_into().ok()?))
}

/// Verifies that `der` is a single strict DER-encoded ASN.1 `SEQUENCE` covering the exact slice
/// with zero trailing unhashed overlay bytes.
fn is_exact_der_sequence(der: &[u8]) -> bool {
    if der.len() < 2 || der[0] != ASN1_TAG_SEQUENCE {
        return false;
    }
    let len_byte = der[1];
    let (header_len, content_len) = if len_byte < 0x80 {
        (2usize, usize::from(len_byte))
    } else {
        let count = usize::from(len_byte & 0x7f);
        // Reject indefinite length (0x80) and > 4-byte lengths.
        if count == 0 || count > 4 {
            return false;
        }
        let Some(len_bytes) = der.get(2..2 + count) else {
            return false;
        };
        // Canonical DER forbids leading zero bytes in definite length encodings.
        if len_bytes[0] == 0 {
            return false;
        }
        let mut acc = 0usize;
        for &b in len_bytes {
            acc = (acc << 8) | usize::from(b);
        }
        // Lengths < 128 must use the short form.
        if acc < 0x80 {
            return false;
        }
        (2 + count, acc)
    };
    header_len.checked_add(content_len) == Some(der.len())
}

/// Strictly validates the PE `SECURITY_DIRECTORY` payload as one or more 8-byte-aligned
/// `WIN_CERTIFICATE` PKCS#7 SignedData structures with zero unhashed overlay bytes.
fn validate_win_certificate_table(cert_table: &[u8]) -> bool {
    if cert_table.len() < WIN_CERT_HEADER_BYTES {
        return false;
    }
    let mut pos = 0usize;
    let mut records = 0usize;
    while pos < cert_table.len() {
        let Some(dw_length) = u32_at(cert_table, pos).map(|v| v as usize) else {
            return false;
        };
        let Some(w_revision) = u16_at(cert_table, pos + 4) else {
            return false;
        };
        let Some(w_cert_type) = u16_at(cert_table, pos + 6) else {
            return false;
        };
        if dw_length < WIN_CERT_HEADER_BYTES
            || w_revision != WIN_CERT_REVISION_2_0
            || w_cert_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA
        {
            return false;
        }
        let Some(rec_end) = pos.checked_add(dw_length) else {
            return false;
        };
        if rec_end > cert_table.len() {
            return false;
        }
        // Verify PKCS#7 SignedData DER ASN.1 SEQUENCE covers the exact `bCertificate` slice.
        let der_body = &cert_table[pos + WIN_CERT_HEADER_BYTES..rec_end];
        if !is_exact_der_sequence(der_body) {
            return false;
        }
        records += 1;
        if rec_end == cert_table.len() {
            pos = rec_end;
            break;
        }
        let Some(aligned_len) = dw_length.checked_next_multiple_of(8) else {
            return false;
        };
        let Some(next_pos) = pos.checked_add(aligned_len) else {
            return false;
        };
        if next_pos > cert_table.len() {
            return false;
        }
        // All alignment padding bytes between `rec_end` and `next_pos` must be zero.
        if cert_table[rec_end..next_pos].iter().any(|&b| b != 0) {
            return false;
        }
        pos = next_pos;
    }
    records > 0 && pos == cert_table.len()
}

/// Returns `bytes` without an Authenticode signature and with the PE checksum and
/// `SECURITY_DIRECTORY` entry cleared. Non-PE files are returned unchanged.
///
/// Validates COFF `SizeOfOptionalHeader`, all PE section raw bounds (`PointerToRawData +
/// SizeOfRawData`), `SizeOfHeaders`, strict `WIN_CERTIFICATE` PKCS#7 DER framing (rejecting
/// unhashed overlays and spoofed certificate tables), and rejects unaligned PE images to prevent
/// 1..7-byte zero-padding hash collisions.
pub fn unsigned_form(bytes: &[u8]) -> Result<Cow<'_, [u8]>, UnsignedFormError> {
    if bytes.len() < 64 || &bytes[..2] != b"MZ" {
        return Ok(Cow::Borrowed(bytes));
    }
    let Some(pe) = u32_at(bytes, 60).map(|v| v as usize) else {
        return Ok(Cow::Borrowed(bytes));
    };
    let Some(pe_end) = pe.checked_add(4) else {
        return Ok(Cow::Borrowed(bytes));
    };
    if bytes.get(pe..pe_end) != Some(b"PE\0\0".as_slice()) {
        return Ok(Cow::Borrowed(bytes));
    }
    let num_sections = u16_at(
        bytes,
        pe.checked_add(6).ok_or(UnsignedFormError::BadHeader)?,
    )
    .ok_or(UnsignedFormError::BadHeader)? as usize;
    let size_of_opt_header = u16_at(
        bytes,
        pe.checked_add(20).ok_or(UnsignedFormError::BadHeader)?,
    )
    .ok_or(UnsignedFormError::BadHeader)? as usize;
    let opt = pe.checked_add(24).ok_or(UnsignedFormError::BadHeader)?;
    let opt_end = opt
        .checked_add(size_of_opt_header)
        .ok_or(UnsignedFormError::BadHeader)?;
    if opt_end > bytes.len() {
        return Err(UnsignedFormError::BadHeader);
    }
    let dirs = match u16_at(bytes, opt).ok_or(UnsignedFormError::BadHeader)? {
        PE32_MAGIC => opt.checked_add(96).ok_or(UnsignedFormError::BadHeader)?,
        PE32_PLUS_MAGIC => opt.checked_add(112).ok_or(UnsignedFormError::BadHeader)?,
        _ => return Err(UnsignedFormError::BadHeader),
    };
    if dirs > opt_end {
        return Err(UnsignedFormError::BadHeader);
    }
    let count_at = dirs.checked_sub(4).ok_or(UnsignedFormError::BadHeader)?;
    let count = u32_at(bytes, count_at).ok_or(UnsignedFormError::BadHeader)? as usize;
    let dirs_bytes = count.checked_mul(8).ok_or(UnsignedFormError::BadHeader)?;
    let dirs_end = dirs
        .checked_add(dirs_bytes)
        .ok_or(UnsignedFormError::BadHeader)?;
    if dirs_end > opt_end {
        return Err(UnsignedFormError::BadHeader);
    }
    let size_of_headers = u32_at(
        bytes,
        opt.checked_add(60).ok_or(UnsignedFormError::BadHeader)?,
    )
    .ok_or(UnsignedFormError::BadHeader)? as usize;
    if size_of_headers > bytes.len() {
        return Err(UnsignedFormError::BadHeader);
    }
    let sec_table_len = num_sections
        .checked_mul(PE_SECTION_HEADER_BYTES)
        .ok_or(UnsignedFormError::BadHeader)?;
    let sec_table_end = opt_end
        .checked_add(sec_table_len)
        .ok_or(UnsignedFormError::BadHeader)?;
    if sec_table_end > bytes.len() {
        return Err(UnsignedFormError::BadHeader);
    }
    let mut max_raw_end = sec_table_end.max(size_of_headers);
    for i in 0..num_sections {
        let sec = opt_end + i * PE_SECTION_HEADER_BYTES;
        let raw_size = u32_at(bytes, sec + 16).ok_or(UnsignedFormError::BadHeader)? as usize;
        let raw_ptr = u32_at(bytes, sec + 20).ok_or(UnsignedFormError::BadHeader)? as usize;
        if raw_size > 0 {
            let sec_end = raw_ptr
                .checked_add(raw_size)
                .ok_or(UnsignedFormError::BadHeader)?;
            if sec_end > bytes.len() {
                return Err(UnsignedFormError::BadHeader);
            }
            max_raw_end = max_raw_end.max(sec_end);
        }
    }

    let checksum = opt.checked_add(64).ok_or(UnsignedFormError::BadHeader)?;
    let checksum_end = checksum
        .checked_add(4)
        .ok_or(UnsignedFormError::BadHeader)?;
    let mut out = bytes.to_vec();
    out.get_mut(checksum..checksum_end)
        .ok_or(UnsignedFormError::BadHeader)?
        .fill(0);
    if count > SECURITY_DIRECTORY {
        let entry_offset = SECURITY_DIRECTORY
            .checked_mul(8)
            .ok_or(UnsignedFormError::BadHeader)?;
        let entry = dirs
            .checked_add(entry_offset)
            .ok_or(UnsignedFormError::BadHeader)?;
        let entry_size_at = entry.checked_add(4).ok_or(UnsignedFormError::BadHeader)?;
        let entry_end = entry.checked_add(8).ok_or(UnsignedFormError::BadHeader)?;
        if entry_end > opt_end {
            return Err(UnsignedFormError::BadHeader);
        }
        let offset = u32_at(bytes, entry).ok_or(UnsignedFormError::BadHeader)? as usize;
        let size = u32_at(bytes, entry_size_at).ok_or(UnsignedFormError::BadHeader)? as usize;
        if size == 0 {
            if offset != 0 {
                return Err(UnsignedFormError::UnexpectedCertificateTable);
            }
        } else {
            if size < WIN_CERT_HEADER_BYTES
                || !offset.is_multiple_of(8)
                || offset < max_raw_end
                || offset.checked_add(size) != Some(bytes.len())
                || !validate_win_certificate_table(&bytes[offset..])
            {
                return Err(UnsignedFormError::UnexpectedCertificateTable);
            }
            out.truncate(offset);
        }
        out.get_mut(entry..entry_end)
            .ok_or(UnsignedFormError::BadHeader)?
            .fill(0);
    }
    if !out.len().is_multiple_of(8) {
        return Err(UnsignedFormError::BadHeader);
    }
    Ok(Cow::Owned(out))
}

/// The SHA-256 of `bytes` in [`unsigned_form`]: what a release's `SHA256SUMS` lists for it.
pub fn build_sha256(bytes: &[u8]) -> Result<[u8; 32], UnsignedFormError> {
    Ok(sha256(&unsigned_form(bytes)?))
}

/// Convenience wrapper returning [`build_sha256`] as a [`Hash32`].
pub fn build_hash(bytes: &[u8]) -> Result<Hash32, UnsignedFormError> {
    build_sha256(bytes).map(Hash32)
}
