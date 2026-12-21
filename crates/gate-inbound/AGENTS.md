# Crate Contract: `ot-mcp-gate-inbound` (`crates/gate-inbound`)

This crate houses **driving (inbound) adapters** for `ot-mcp-gate` (MCP server and embedded Web UI via `rust-embed` on `127.0.0.1:8787`, framework-agnostic; `v0.2.0` Tauri v2 will plug in alongside this layer). Follow all global OT safety, Rust lint, and supply-chain rules in [../../AGENTS.md](../../AGENTS.md) and [../../ARCHITECTURE.md](../../ARCHITECTURE.md).

## Hard Architectural Boundaries (CI-Enforced)

- **`ot-mcp-gate-core` Only (OT Non-Bypass Invariant):** `ot-mcp-gate-inbound` may depend only on `ot-mcp-gate-core`—never on `ot-mcp-gate-outbound` or `ot-mcp-gate`. Driving surfaces must never bypass the core gate to access OT protocols, YAML policy files, or JSONL audit logs directly.
- **Sibling Adapter Isolation:** Top-level adapters (e.g., `mcp`, `web_ui`) must never import one another via `crate::` or `super::` chains.
- **Module & Config Hygiene:** Use `foo.rs` + `foo/bar.rs` (`mod.rs` is forbidden). No `#[path = ...]`, `include!()` (`include_str!`/`include_bytes!` and `rust-embed` are allowed), or per-crate `clippy.toml`/`rustfmt.toml`/`deny.toml`. Keep `[lints] workspace = true`.

## Security & Adapter Rules

- **Localhost Web UI Default:** The embedded Web UI (`:8787`) must bind to `127.0.0.1` by default. Never add unauthenticated remote policy mutation or gate-bypass endpoints.
- **Protect MCP Stdio Framing:** Never write to stdout or stderr (`print_stdout` / `print_stderr` are denied). Use structured tracing/logging once configured.
- **Thin Adapters:** Translate transport/UI requests and responses to/from `ot-mcp-gate-core` types and invoke `ot-mcp-gate-core` application/inbound services—never embed policy, circuit-breaker, or HITL logic in adapters.
- **Docs & Comments:** Public items require `///`/`//!` rustdoc (`missing_docs = "warn"`). Zero non-doc comments (`//`, `/* */`).

## Verification

Run fast crate checks during iteration, then the full workspace gate in [../../AGENTS.md](../../AGENTS.md) before hand-off:

```sh
cargo clippy -p ot-mcp-gate-inbound --locked --all-targets --all-features -- -D warnings
cargo test -p ot-mcp-gate-inbound --locked --all-targets --all-features
python3 ../../.github/scripts/check_architecture.py
```
