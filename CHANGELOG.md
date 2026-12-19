# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initial project scaffolding, dual licensing (`MIT OR Apache-2.0`), CI workflow, and community documentation.
- Strict Rust/Clippy safety and anti-slop lints (`Cargo.toml`, `clippy.toml`, `rustfmt.toml`, `.editorconfig`), including `"forbid"` on zero-exception lints (`allow_attributes`, `todo`, `unimplemented`, `dbg_macro`, `cfg_not_test`, `mem_forget`, `unnecessary_safety_comment`, `assertions_on_result_states`), `wildcard_enum_match_arm`, `as_conversions`, `arithmetic_side_effects`, `unused_result_ok`, `iter_over_hash_type`, `error_impl_error`, `shadow_unrelated`, `unused_doc_comments`, and `std::thread::sleep` ban in `clippy.toml`.
- Hard CI gates for non-doc comment banning (`.github/scripts/check_no_inline_comments.py`), test-integrity ratchet & `#[ignore]`/`#[cfg(any())]` banning (`.github/scripts/check_test_integrity.py`), unused dependencies (`cargo-machete`), and PR diff mutation testing (`cargo-mutants --in-diff`).
- `cargo-deny` v2 supply-chain policy (`deny.toml`) and CI checks for MSRV (`1.85`), `cargo-deny`, and `rustdoc`.
- SHA-pinned GitHub Actions workflows, release tag/version verification, `aarch64-unknown-linux-musl` packaging, and build provenance attestations.
- `AGENTS.md` engineering/OT-safety contract, `TODOS.md` deferred hardening backlog, `.github/CODEOWNERS`, and OT non-SIS safety disclaimers.
- Hexagonal Cargo Workspace foundation (`crates/gate-core`, `crates/gate-inbound`, `crates/gate-outbound`, and root `ot-mcp-gate` composition root) with centralized `[workspace.lints]`, `ARCHITECTURE.md` specification, and automated CI boundary/purity guardrail (`.github/scripts/check_architecture.py`).
- Crate-scoped `AGENTS.md` contracts in `crates/gate-core`, `crates/gate-inbound`, and `crates/gate-outbound` for parallel agent and contributor workflows.

### Changed

- Hardened lint and guardrail enforcement: replaced blanket `clippy::nursery` with cherry-picked high-signal nursery lints (`fallible_impl_from`, `significant_drop_in_scrutinee`, `future_not_send`, etc.), added `print_stdout`, `print_stderr`, `missing_docs`, and `exit = "forbid"`, hardened `.github/scripts/check_architecture.py` and `.github/scripts/check_test_integrity.py` against bypass vectors, and updated `.github/CODEOWNERS`.

<!-- When releasing v0.1.0, move Unreleased items under:
## [0.1.0] - YYYY-MM-DD
and update the Unreleased link below to:
[Unreleased]: https://github.com/pratamaizzat/ot-mcp-gate/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/pratamaizzat/ot-mcp-gate/releases/tag/v0.1.0
-->

[Unreleased]: https://github.com/pratamaizzat/ot-mcp-gate/commits/main
