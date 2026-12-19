# Contributing to `ot-mcp-gate`

Thank you for considering contributing to `ot-mcp-gate`! All contributions—bug reports, documentation fixes, feature proposals, and pull requests—are welcome.

Please note that this project is released with a [Code of Conduct](CODE_OF_CONDUCT.md). By participating in this project, you agree to abide by its terms.

## Prerequisites

- [Rust](https://www.rust-lang.org/tools/install) 1.85 or later (Edition 2024)
- `rustfmt` and `clippy` components (`rustup component add rustfmt clippy`)

## Development Workflow

1. Fork the repository and create a new branch from `main`:

   ```sh
   git checkout -b feat/short-description
   ```

2. Make your changes, keeping pull requests small and focused on a single concern.
3. Add or update tests for any new or changed behavior.
4. Update [CHANGELOG.md](CHANGELOG.md) under `## [Unreleased]` for user-facing changes.
5. Run the full local verification suite before pushing:

   ```sh
   cargo fmt --all
   cargo clippy --locked --all-targets --all-features -- -D warnings
   cargo test --locked --all-targets --all-features
   ```

6. Open a pull request using the PR template and link any relevant issues.

## Reporting Bugs & Requesting Features

- **Bugs:** Check existing issues first, then open a bug report with reproduction steps, expected vs. actual behavior, and your environment details.
- **Features:** Open a feature request describing the problem you are trying to solve before investing in a large implementation.
- **Security issues:** Do **not** open a public issue. Follow [SECURITY.md](SECURITY.md) instead.

## Licensing

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `ot-mcp-gate` by you, as defined in the Apache-2.0 license, shall be dual licensed under `MIT OR Apache-2.0`, without any additional terms or conditions.
