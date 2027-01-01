<p align="center"><img src="https://raw.githubusercontent.com/xcr-org/.github/main/assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Licensing

Everything in this repository (`xcr-org/xcr-protocol`) is free and open-source software, licensed under the
[Apache License, Version 2.0](LICENSE) (`Apache-2.0`).

- **Copyright and patent grants (Sections 2 and 3):** Anyone, including individuals, wallets,
  exchanges, custodians, payment processors, hardware signers, and mobile or desktop app-store
  publishers, may use, copy, modify, integrate and distribute the code in source or binary form
  under the terms of `Apache-2.0`. The licence includes an explicit patent grant, which ends for
  anyone who brings patent litigation over the work.
- **Contributions (Section 5):** Unless you explicitly state otherwise, any contribution
  intentionally submitted for inclusion in this repository is licensed under `Apache-2.0`,
  without additional terms or a separate contributor licence agreement (CLA). Do not contribute
  code you didn't write unless its licence allows distribution under `Apache-2.0`.
- **Trademarks (Section 6):** `Apache-2.0` does not grant permission to use the project's
  trademarks, currency ticker, or visual marks. Use of the **Credits** and **XCR** names and the
  `∀` mark is governed by [TRADEMARK.md](TRADEMARK.md).

## Third-party code

This protocol rules repository builds with **zero external Rust crates** (`Cargo.lock` contains only
the 14 workspace crates and zero `source =` entries, enforced by `deny.toml`). Reference files and
test vectors copied from external standards or projects keep their own upstream licences, as noted
beside them (for example the NIST ACVP/CAVP vectors, C2SP Wycheproof vectors, and the
[RPO reference files](crates/proofs/xcr-stark/tests/vectors/rpo/README.md)).
