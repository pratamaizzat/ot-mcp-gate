# Engineering & Safety Contract for AI Agents and Contributors

This repository implements `ot-mcp-gate`, a single-binary OT/IT DMZ security gate for MCP-compatible AI agents. Every change—whether authored by a human or an AI coding agent—must uphold the invariants and verification gates below.

## 1. OT / ICS Security Invariants (Non-Negotiable)

- **Fail-Closed Default:** Unknown, ambiguous, or unconfigured tags, paths, protocols, or policy states must be denied. Never silently fall back to permissive behavior.
- **Read-Only Default:** The default policy mode is `read_only`. Any write or setpoint operation must be explicitly permitted in the ISA-95 allowlist policy.
- **HITL Write Gate & Audit Trail:** No write or setpoint tool call may execute against an OT target without explicit Human-in-the-Loop (HITL) operator approval and an append-only JSONL audit log entry recording the request, resolved tag, decision, and operator sign-off.
- **Localhost Web UI Default:** The embedded Web UI (`:8787`) must bind to `127.0.0.1` by default. Never add unauthenticated remote policy mutation or bypass endpoints.
- **Not a Safety Instrumented System (SIS):** `ot-mcp-gate` is a software defense-in-depth proxy only. Never claim or design it to replace PLC/DCS hardware interlocks or SIL-rated safety controls.

## 2. Architecture Invariants (Hexagonal Workspace)

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full specification. Every change must preserve these structural rules:

- **Strict Hexagonal Crate DAG:** The workspace consists of `crates/gate-core` (`ot-mcp-gate-core`), `crates/gate-inbound` (`ot-mcp-gate-inbound`), `crates/gate-outbound` (`ot-mcp-gate-outbound`), and the root `ot-mcp-gate` composition root. `ot-mcp-gate-inbound` and `ot-mcp-gate-outbound` may depend only on `ot-mcp-gate-core`—never on each other.
- **Pure `ot-mcp-gate-core`:** `crates/gate-core` must remain zero-I/O and framework-agnostic. Its external dependencies are governed by a fail-closed allowlist in `.github/scripts/check_architecture.py`, and production code in `crates/gate-core` must not use `std::fs`, `std::net`, `std::env`, `std::process`, or `std::os`.
- **Internal Layering & Sibling Isolation:** Inside `ot-mcp-gate-core`, dependencies flow strictly `application -> ports -> domain` (and `ports -> domain`). Adapters inside `ot-mcp-gate-inbound` and `ot-mcp-gate-outbound` must never import sibling adapters.
- **Pragmatic Manual DI:** Define port traits in `ot_mcp_gate_core::ports` only at real I/O or swappable boundaries; use concrete structs/enums in `domain`; wire concrete adapters manually in the root `ot-mcp-gate` composition root (no DI frameworks or global mutable singletons).
- **Modern Module Layout:** Use `foo.rs` + `foo/bar.rs`; `mod.rs` is forbidden.
- **No Shadow Configs or Path Smuggling:** Per-crate `clippy.toml`/`rustfmt.toml`/`deny.toml` overrides, `#[path = ...]`, `include!()`, and `crates/gate-core/build.rs` are forbidden by `.github/scripts/check_architecture.py`.
- **Never Weaken Architecture Checks:** Never bypass or relax `.github/scripts/check_architecture.py` or `[lints] workspace = true` inheritance.

## 3. Anti-Slop & Rust Lint Discipline

- **Never Weaken Guardrails:** Do not relax `[lints.rust]`, `[lints.clippy]`, `clippy.toml`, `deny.toml`, or CI workflow checks to make code compile.
- **No `unsafe`:** `unsafe_code` is forbidden (`"forbid"`).
- **No Production Panics, Silent Swallowing, or Unchecked Indexing:** `unwrap_used`, `expect_used`, `panic`, `panic_in_result_fn`, `unwrap_in_result`, `get_unwrap`, `indexing_slicing`, `string_slice`, `wildcard_enum_match_arm`, `as_conversions`, `arithmetic_side_effects`, `unused_result_ok`, `map_err_ignore`, `let_underscore_must_use`, `fallible_impl_from`, `print_stdout`, `print_stderr`, `dbg_macro`, `todo`, `unimplemented`, `unreachable`, and `exit` (`"forbid"`) are forbidden/denied in production code. Use proper error propagation (`Result`), `TryFrom`/`TryInto`, checked/saturating arithmetic, and safe indexing (`.get(...)`). Public items must be documented (`missing_docs = "warn"`).
- **No Silent `#[allow(...)]` or Blocking Calls:** `allow_attributes` and `allow_attributes_without_reason` are forbidden (`"forbid"`), as is `std::thread::sleep` via `clippy.toml`. Only use item-level `#[expect(lint_name, reason = "specific justification")]` when genuinely unavoidable (crate/file-wide `#![expect(...)]` is blocked in CI).
- **Keep Functions Focused:** Respect `clippy.toml` thresholds (`cognitive-complexity-threshold = 20`, `too-many-lines-threshold = 100`, `too-many-arguments-threshold = 6`). Extract well-named helpers instead of generating monolithic functions.

## 4. Dependency & Supply-Chain Rules

- **License Compatibility:** This project is dual-licensed `MIT OR Apache-2.0`. Never add dependencies with copyleft licenses (`GPL`, `LGPL`, `AGPL`, `MPL`) or unknown sources without explicit maintainer approval.
- **Lockfile Sync:** Keep `Cargo.lock` updated whenever `Cargo.toml` changes; CI runs with `--locked`.
- **MSRV Compliance:** `Cargo.toml` pins `rust-version = "1.101"`. Do not use stdlib APIs or syntax newer than MSRV unless intentionally bumping `rust-version` with maintainer approval.

## 5. Mandatory Local Verification Gate

Before reporting any task complete, run and pass all of the following commands:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo test --workspace --locked --all-targets --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --no-deps --all-features
python3 .github/scripts/check_no_inline_comments.py
python3 .github/scripts/check_test_integrity.py scan-attrs
python3 .github/scripts/check_architecture.py --self-test
python3 .github/scripts/check_architecture.py
```

If `cargo-deny` is installed locally, also run:

```sh
cargo deny check
```

Update `CHANGELOG.md` under `## [Unreleased]` for any user-facing change.
