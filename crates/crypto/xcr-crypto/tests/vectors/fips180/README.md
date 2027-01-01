<p align="center"><img src="../../../../../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# NIST FIPS 180-4 / SHAVS Test Vectors (SHA-256)

Official NIST Cryptographic Algorithm Validation Program (CAVP) byte-oriented SHA-256
test vectors, used unmodified by [`../../fips180_nist_vectors.rs`](../../fips180_nist_vectors.rs)
to check `xcr-crypto`'s from-scratch SHA-256 implementation against the Secure Hash
Algorithm Validation System (SHAVS) ShortMsg, LongMsg, and Monte Carlo procedures.

These files are US Government works published by NIST and are in the public domain.
They were mirrored into this tree from the widely redistributed CAVS 11.x response
files (same bytes as the NIST CAVP Secure Hashing SHA-2 byte-oriented suite).

## Source

- Spec: [FIPS 180-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf)
- Validation system: [SHAVS](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/SHAVS.pdf)
- CAVP overview: https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing

## Files (SHA-256 of file contents)

```
75e1cb83994638481808e225b9eb0c1ebd0c232d952ac42b61abce6363be283c  SHA256ShortMsg.rsp
6fac36f37360bcf74ffcf4465c18e30d6d5a04cc90885b901fc3130c16060974  SHA256LongMsg.rsp
29ea30c6bb4b84e425fb8c1d731c6bb852dac935825f2bd1143e5d3c4f10bfb9  SHA256Monte.rsp
```

## What each file tests

| File type | What it checks |
|---|---|
| `ShortMsg` | 65 byte-oriented messages of length 0, 8, …, 512 bits |
| `LongMsg` | 64 multi-block messages (SHAVS §6.3.2) |
| `Monte` | 100 checkpoints of the SHAVS §6.4 Monte Carlo chain (100,000 hashes) |

These tests exercise algorithm correctness only. They are **not** a NIST CAVP certificate
and do not imply FIPS 140 module validation.
