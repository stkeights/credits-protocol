<p align="center"><img src="https://raw.githubusercontent.com/xcr-org/.github/main/assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Contributing to `xcr-protocol`

Thank you for your interest in Credits. `xcr-protocol` contains the **14 deterministic protocol-rules crates** that every node must compute identically (Tier 3 in [UPGRADES.md](https://github.com/xcr-org/.github/blob/main/docs/UPGRADES.md) §10).

Please report security vulnerabilities **privately** through [GitHub Security Advisories](https://github.com/xcr-org/xcr-core/security/advisories/new), never in a public issue or pull request (see [docs/SECURITY.md](https://github.com/xcr-org/.github/blob/main/docs/SECURITY.md) §5 and [docs/GOVERNANCE.md](https://github.com/xcr-org/.github/blob/main/docs/GOVERNANCE.md) §9).

## Required reading before making changes

Before editing any file in `xcr-protocol`, read:

- **[Coding Standards and Hardening (`docs/CODING_STANDARDS_AND_HARDENING.md`)](https://github.com/xcr-org/.github/blob/main/docs/CODING_STANDARDS_AND_HARDENING.md)** — mandatory defensive-Rust, consensus, cryptographic, wiring, and cross-platform hardening standards.
- **[Post-Launch Change Boundaries (`docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`)](https://github.com/xcr-org/.github/blob/main/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md)** — standardized `Post-Launch Change Impact` tags, consolidated frozen rules/codecs, evicted mutable operational surfaces, §3.4 Sans-I/O wiring rules, and consensus traps.

## How changes are made

[docs/GOVERNANCE.md](https://github.com/xcr-org/.github/blob/main/docs/GOVERNANCE.md) is the full process. In short:

- **Consensus changes start as a proposal.** Every change to `xcr-protocol` that alters what nodes compute, a wire or WAL record format, a cryptographic verifier, or a consensus rule needs an improvement proposal in [docs/proposals/](https://github.com/xcr-org/.github/blob/main/docs/proposals/README.md) and a new `RuleSchedule` entry (never editing past-epoch rules; [UPGRADES.md](https://github.com/xcr-org/.github/blob/main/docs/UPGRADES.md) §8).
- **Post-launch change impact tags.** Before editing any file, check its `Post-Launch Change Impact` header (`[CONSENSUS-FROZEN]`, `[P2P-WIRE-FROZEN]`, `[UPGRADE-ABI-FROZEN]`, `[CUSTODY-STORAGE-FROZEN]`, `[INTEROP-FROZEN]`, `[SAFE-LOCAL]`) and follow the cross-repo rules in [docs/POST_LAUNCH_CHANGE_BOUNDARIES.md](https://github.com/xcr-org/.github/blob/main/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md).
- **Work in a fork and open a pull request against `main`.** Sign every commit (`git config commit.gpgsign true`). Pull requests are rebased or squashed; there are no merge commits.
- **Review.** Rules-layer changes require green CI, two maintainer approvals, a consensus reviewer ([.github/CODEOWNERS](.github/CODEOWNERS)), and an outside review before shipping. Pure refactors must leave every pinned test vector file unchanged.
- **Releases** are tagged `protocol-X.Y.Z` first, then pinned in `xcr-core` (`core-X.Y.Z`) and downstream repositories ([docs/RELEASE_AND_OPERATIONS.md](https://github.com/xcr-org/.github/blob/main/docs/RELEASE_AND_OPERATIONS.md)).

## Commits made with an AI agent

Commits made with an AI agent name the human maintainer as author and credit the agent with a `Co-Authored-By:` trailer. CI fails if any commit is authored by an agent identity.

## Licence of your contribution

By opening a pull request or otherwise contributing, you agree that your contribution is licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`) under Section 5 of that licence, without additional terms (see [LICENSING.md](LICENSING.md)).

## File header

Every source file starts with the 33-line, 100-column Credits banner carrying `SPDX-License-Identifier: Apache-2.0` and the copyright line, followed by one blank line.

## Before you open a pull request

Run the same checks that CI enforces, with the pinned Rust toolchain (`1.100.0` in `rust-toolchain.toml` and `Cargo.toml` `rust-version`):

```sh
# 1. Confirm Cargo.lock has zero external crate sources and passes deny.toml
! grep -q '^source =' Cargo.lock
cargo deny check

# 2. Check formatting, #![no_std] purity, Clippy (default & all features), and all tests (including layers.rs and firewall.rs)
cargo fmt --all -- --check
cargo check --workspace --no-default-features
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

- `unsafe_code` is forbidden in **13 of the 14** crates; only `xcr-csprng` may call OS randomness (`BCryptGenRandom`, `getrandom`, `getentropy`, or cached `/dev/urandom`; `wasm32` returns `CsprngError::UnsupportedTarget`) and volatile memory zeroization.
- Every crate in `xcr-protocol` must be listed in `crates/contracts/xcr-contracts/tests/layers.rs`, and sealed crates must pass `crates/contracts/xcr-contracts/tests/firewall.rs` (zero sockets, files, clocks, threads, or ambient RNG).
