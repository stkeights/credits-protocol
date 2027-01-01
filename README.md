# xcr-protocol

Rules every Credits node must compute identically. This repository is the only copy of those rules. The console, gateway, and phone builds pin a commit here and do not keep a second writable copy.

The code that computes a rule can change. The hard-coded rule values, and the bytes each function returns for a fixed input, must stay the same. A change to either of those breaks the network.

Golden vector tests (`tests/vectors/*.txt`), `layers.rs`, `firewall.rs`, and `xcr-crypto/src/domain_inventory.rs` pin every wire, WAL, digest, and domain-separation output. This repository locks read-only before Mainnet launch (`2027-01-01T00:00:00Z`, `MAINNET_GENESIS_UNIX = 1_798_761_600`, chain ID `xcr-mainnet-2027`, 12-decimal `Amount(u128)`), holding all deterministic consensus rules, wire/custody codecs, and all 11 `#![no_std]` Sans-I/O drivers. Every crate root carries `// Frozen. A change here breaks the network.`

The workspace has 14 `#![no_std]`-compatible crates (`#![cfg_attr(not(feature = "std"), no_std)]` with `extern crate alloc;`). The operating-system random source (`xcr-csprng`) lives alongside `xcr-crypto` so this repository compiles standalone with zero external dependencies; `unsafe` code is forbidden across the other 13 crates (`unsafe_code = "forbid"`) and isolated to `xcr-csprng`. This repository contains zero network socket code, zero filesystem I/O, and zero mutable operational config: OS sockets, durable disk I/O, and post-launch crossing hints live in `xcr-core`.

| Group | Crate | What it is |
| :--- | :--- | :--- |
| Primitives | `xcr-primitives` | Denominations, fees, supply, and the values every other rule uses |
| Messages | `xcr-codec` | Text and byte codecs |
| Messages | `xcr-wire-protocol` | The byte layout of every message nodes and wallets exchange |
| Sys | `xcr-csprng` | Operating-system randomness and volatile memory wipes |
| Crypto | `xcr-crypto` | Hashes, signatures, and key agreement |
| Proofs | `xcr-bulletproofs` | Value commitments, range proofs, and confidential balances |
| Proofs | `xcr-stark` | The generic STARK engine: Goldilocks field, RPO, FRI, prover and verifier |
| Proofs | `xcr-stark-circuits` | The shielded pool, proofs of innocence, holder signals, and proof of reserves |
| Consensus | `xcr-ponc` | Proof of network compute and the share record |
| Consensus | `xcr-consensus` | Quorum, the fast path, and the vote |
| Consensus | `xcr-epoch-kernel` | Difficulty, the seal, and the emission schedule |
| Ledger | `xcr-state` | Accounts, records, the state root, and light-client state proofs |
| Contracts | `xcr-contracts` | Signing digests and signature checks |
| Contracts | `xcr-state-transition` | What each request writes to the ledger |

`crates/contracts/xcr-contracts/tests/layers.rs` enforces the 9-tier dependency DAG across all 14 crates, and `tests/firewall.rs` keeps the protocol crates away from files, sockets, clocks, threads, floats, `HashMap`, `OnceLock`, and ambient randomness.

All 14 crate root files carry `// Frozen. A change here breaks the network.`, and every crate's `release_probe()` harness is gated behind `#[cfg(any(test, feature = "release-suite"))]` so default production builds exclude probe code.

## Security & Audit Posture

- **Permanently read-only protocol boundary:** Before Mainnet launch (`2027-01-01T00:00:00Z`, `MAINNET_GENESIS_UNIX = 1_798_761_600`, chain ID `xcr-mainnet-2027`), `xcr-protocol` locks read-only as the single canonical specification of every consensus rule, cryptographic primitive, wire/WAL/custody codec, and Sans-I/O state machine. Downstream runtimes (`xcr-core`, `xcr-console`, wallets, gateways) pin an exact commit here and never fork consensus logic.
- **`#![no_std]` zero-dependency architecture:** All 14 crates compile with `--no-default-features` (`#![no_std]` + `extern crate alloc`) and zero third-party `crates.io` dependencies (`Cargo.lock` has zero `source =` entries, verified by `cargo-deny`). `unsafe_code = "forbid"` is enforced in 13 of 14 crates and isolated solely to `xcr-csprng` for OS CSPRNG FFI and volatile memory wipes. Workspace lints deny `unused_must_use`, `unreachable_patterns`, `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::panic` across all production code.
- **Custom hand-rolled cryptography:** To maintain a self-contained, zero-third-party-dependency `#![no_std]` rules layer, every cryptographic primitive in `xcr-crypto`, `xcr-bulletproofs`, and `xcr-stark` (SHA-256, SHA-3/SHAKE, BLAKE2b, ChaCha20-Poly1305, Argon2id, Curve25519/X25519/Schnorr25519, ML-KEM, ML-DSA, SLH-DSA, Bulletproofs, and Goldilocks/M31 RPO STARKs) is implemented from scratch in Rust.
- **Automated pre-launch verification stack:** Every change is gated by official NIST CAVP/ACVP test vectors (FIPS 180-4, FIPS 202, FIPS 203, FIPS 204, FIPS 205), C2SP Wycheproof edge-case vectors, deterministic golden wire/WAL/digest vectors (`tests/vectors/*.txt`), domain-separation inventory checks (`domain_inventory.rs`, `new_domains.rs`), strict layer/determinism firewalls (`layers.rs`, `firewall.rs`), link-time panic-freedom verification (`link_time_no_panic`), plus differential testing, Kani bounded model checking, and fuzzing harnesses maintained in `xcr-core/tools/`.
- **Formal third-party audit plan:** Automated test vectors, formal harnesses, and in-repo checks are **not** a NIST FIPS 140 certification and do not replace independent human review. Independent third-party cryptographic and consensus security audits are planned post-launch alongside public bug-bounty coverage.

See:
- [Security policy & disclosure](https://github.com/xcr-org/.github/blob/main/docs/SECURITY.md)
- [Protocol specification](https://github.com/xcr-org/.github/blob/main/docs/PROTOCOL_SPEC.md)
- [Post-launch change boundaries](https://github.com/xcr-org/.github/blob/main/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md) for the standardized source-comment tags, non-obvious consensus traps, and which modules inside `xcr-protocol` are `[SAFE-LOCAL]`, off-chain only, or governed.
