# Crate Contract: `ot-mcp-gate-core` (`crates/gate-core`)

This crate is the pure, zero-I/O **Hexagonal core** of `ot-mcp-gate`. Follow all global OT safety, Rust lint, and supply-chain rules in [../../AGENTS.md](../../AGENTS.md) and [../../ARCHITECTURE.md](../../ARCHITECTURE.md).

## Hard Architectural Boundaries (CI-Enforced)

- **Zero Internal Workspace Dependencies:** `ot-mcp-gate-core` must never depend on `ot-mcp-gate-inbound`, `ot-mcp-gate-outbound`, or `ot-mcp-gate`.
- **Fail-Closed External Dependency Allowlist:** `Cargo.toml` dependencies are governed by `GATE_CORE_ALLOWED_EXTERNAL_DEPS` in `../../.github/scripts/check_architecture.py` (currently empty). Never add I/O, async-runtime, HTTP, UI, CLI, or protocol crates.
- **Zero-I/O Production Code:** Outside `#[cfg(test)]`, forbid `std::fs`, `std::net`, `std::env`, `std::process`, `std::os`, `use std as ...`, and `extern crate std`. Non-deterministic wall-clock reads must go through a `Clock` port trait (`std::time::Duration` is allowed).
- **Strict Internal Layer DAG:** Top-level modules under `src/` may only be `domain`, `ports`, and `application`:
  - `domain` -> depends on nothing internal.
  - `ports` -> may import `domain` only.
  - `application` -> may import `domain` and `ports`.
  (Enforced across both `crate::` and nested `super::` chains.)
- **Module & Config Hygiene:** Use `foo.rs` + `foo/bar.rs` (`mod.rs` is forbidden). No `build.rs`, `#[path = ...]`, `include!()`, or per-crate `clippy.toml`/`rustfmt.toml`/`deny.toml`. Keep `[lints] workspace = true`.

## Design & OT Safety Rules

- **Fail-Closed Defaults:** Unknown tags, paths, protocols, or policy states must be denied; default policy mode is `read_only`; writes/setpoints require explicit allowlist + HITL approval + audit record.
- **Pragmatic DI:** Keep pure domain logic as concrete structs/enums in `domain`; define traits in `ports` only at real I/O or swappable boundaries (OT clients, audit sink, policy store, HITL approval channel, clock).
- **Docs & Comments:** Public items require `///`/`//!` rustdoc (`missing_docs = "warn"`). Zero non-doc comments (`//`, `/* */`).

## Verification

Run fast crate checks during iteration, then the full workspace gate in [../../AGENTS.md](../../AGENTS.md) before hand-off:

```sh
cargo clippy -p ot-mcp-gate-core --locked --all-targets --all-features -- -D warnings
cargo test -p ot-mcp-gate-core --locked --all-targets --all-features
python3 ../../.github/scripts/check_architecture.py
```
