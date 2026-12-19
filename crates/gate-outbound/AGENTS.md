# Crate Contract: `gate-outbound`

This crate houses **driven (outbound) adapters** implementing `gate-core::ports` traits (OPC-UA, Modbus, MQTT/UNS connectors, YAML policy store, append-only JSONL audit sink, and system clock). Follow all global OT safety, Rust lint, and supply-chain rules in [../../AGENTS.md](../../AGENTS.md) and [../../ARCHITECTURE.md](../../ARCHITECTURE.md).

## Hard Architectural Boundaries (CI-Enforced)

- **`gate-core` Only:** `gate-outbound` may depend only on `gate-core`—never on `gate-inbound` or `ot-mcp-gate`.
- **Sibling Adapter Isolation:** Top-level adapters (e.g., `opcua`, `modbus`, `mqtt`, `policy_store`, `audit_log`) must never import one another via `crate::` or `super::` chains.
- **Module & Config Hygiene:** Use `foo.rs` + `foo/bar.rs` (`mod.rs` is forbidden). No `#[path = ...]`, `include!()`, or per-crate `clippy.toml`/`rustfmt.toml`/`deny.toml`. Keep `[lints] workspace = true`.

## OT Safety & Adapter Rules

- **Pure Port Implementations:** Implement `gate-core::ports` traits faithfully without embedding policy evaluation, circuit-breaker logic, or HITL authorization decisions inside connectors.
- **Fail-Closed & Append-Only:** Return explicit errors on protocol, parse, connection, or I/O failures (never silently succeed or coerce invalid values). Audit log writes must remain append-only JSONL.
- **Non-Blocking & Panic-Free:** Never call `std::thread::sleep` (disallowed in `clippy.toml`), never panic/unwrap/index unchecked in production, and never write to stdout/stderr (`print_stdout` / `print_stderr` denied).
- **Docs & Comments:** Public items require `///`/`//!` rustdoc (`missing_docs = "warn"`). Zero non-doc comments (`//`, `/* */`).

## Verification

Run fast crate checks during iteration, then the full workspace gate in [../../AGENTS.md](../../AGENTS.md) before hand-off:

```sh
cargo clippy -p gate-outbound --locked --all-targets --all-features -- -D warnings
cargo test -p gate-outbound --locked --all-targets --all-features
python3 ../../.github/scripts/check_architecture.py
```
