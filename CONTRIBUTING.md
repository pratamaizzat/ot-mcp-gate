# Contributing to `ot-mcp-gate`

Thank you for considering contributing to `ot-mcp-gate`! All contributions—bug reports, documentation fixes, feature proposals, and pull requests—are welcome.

Please note that this project is released with a [Code of Conduct](CODE_OF_CONDUCT.md). By participating in this project, you agree to abide by its terms.

## Prerequisites

- [Rust](https://www.rust-lang.org/tools/install) 1.85 or later (Edition 2024; MSRV `1.85`)
- `rustfmt` and `clippy` components (`rustup component add rustfmt clippy`)
- Optional: `cargo-deny` (`cargo install cargo-deny --locked`) for local supply-chain checks

## Development Workflow

1. Fork the repository and create a new branch from `main`:

   ```sh
   git checkout -b feat/short-description
   ```

2. Make your changes, keeping pull requests small and focused on a single concern.
3. Add or update tests for any new or changed behavior.
4. Update [CHANGELOG.md](CHANGELOG.md) under `## [Unreleased]` for user-facing changes.
5. Run the full local verification suite before pushing (see [AGENTS.md](AGENTS.md) for lint/OT-safety rules and [ARCHITECTURE.md](ARCHITECTURE.md) for Hexagonal workspace boundaries):

   ```sh
   cargo fmt --all -- --check
   cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
   cargo test --workspace --locked --all-targets --all-features
   RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --no-deps --all-features
   python3 .github/scripts/check_no_inline_comments.py
   python3 .github/scripts/check_test_integrity.py scan-attrs
   python3 .github/scripts/check_architecture.py --self-test
   python3 .github/scripts/check_architecture.py
   cargo deny check # if cargo-deny is installed
   ```

   Pull requests also automatically run `cargo-machete` (unused dependencies), `cargo-mutants --in-diff` (mutation testing on changed Rust lines), and the `Test Integrity` ratchet (rejecting `#[ignore]`, `#[cfg(any())]`, or deleted/renamed tests without the maintainer-applied `allow-test-removal` label).

6. Open a pull request using the PR template and link any relevant issues.

## Reporting Bugs & Requesting Features

- **Bugs:** Check existing issues first, then open a bug report with reproduction steps, expected vs. actual behavior, and your environment details.
- **Features:** Open a feature request describing the problem you are trying to solve before investing in a large implementation.
- **Security issues:** Do **not** open a public issue. Follow [SECURITY.md](SECURITY.md) instead.

## Licensing

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `ot-mcp-gate` by you, as defined in the Apache-2.0 license, shall be dual licensed under `MIT OR Apache-2.0`, without any additional terms or conditions.
