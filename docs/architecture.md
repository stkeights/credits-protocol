# Architecture Overview — xcr-protocol

> Keep this document concise and high-signal so any engineer or coding agent can understand the system in one read. Update it when boundaries or data flows change.

## System Summary

14 strictly layered `#![no_std]` crates (`Sys` -> `Primitives` -> `Crypto` -> `Proofs` -> `Contracts` -> `Consensus` -> `Ledger` -> `Messages` -> `Transition`) with zero external dependencies and enforced determinism firewall.

## Components & Boundaries

| Component | Location | Responsibility |
| :--- | :--- | :--- |
| _TBD_ | _TBD_ | _Populate as core modules are created._ |

## Key Invariants & Contracts

- Zero `source =` entries in `Cargo.lock`; `cargo deny check` passes.
- 13 of 14 crates enforce `#![forbid(unsafe_code)]` (only `xcr-csprng` touches OS entropy / volatile zeroize).
- All crates pass `xcr-contracts` `layers` and `firewall` tests and `#![no_std]` compilation.

## External Integrations & Data Stores

- _List external APIs, databases, queues, or third-party services as they are added._

## Decision History

Significant architectural choices are recorded in [`docs/decisions/`](./decisions/0000-template.md).
