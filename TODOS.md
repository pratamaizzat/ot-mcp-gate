# Project TODOs & Deferred Hardening Items

Items tracked here are intentionally deferred until after the pre-code foundation is pushed or until feature code lands in `v0.1.0`.

## 1. Post-Push GitHub Repository Settings (Before First Feature PR)

- [x] **Branch Protection / Ruleset on `main`:** Require pull requests, disallow force-push and branch deletion, and require all CI status checks:
  - `Format`
  - `Clippy`
  - `MSRV`
  - `Deny`
  - `Doc`
  - `No Inline Comments`
  - `Test Integrity`
  - `Unused Dependencies`
  - `Mutation Testing (PR Diff)`
  - `Test (ubuntu-latest)`
  - `Test (macos-latest)`
  - `Test (windows-latest)`
- [x] **Add `Architecture` to Required Status Checks on `main`:** Add the new `Architecture` CI check (`.github/scripts/check_architecture.py`) to the GitHub branch protection / ruleset on `main` (verified active in `protect-main` ruleset alongside `Coverage`).
- [x] **Create `allow-test-removal` Label:** Add a GitHub label named `allow-test-removal` (used as the maintainer-only escape hatch when intentionally removing or renaming tests in a PR).
- [x] **GitHub Actions Security:** In **Settings → Actions → General**, enable **"Require actions to be pinned to a full-length commit SHA"** and set default `GITHUB_TOKEN` permissions to read-only.
- [x] **Code Security Features:** Enable **Private vulnerability reporting**, **Dependabot alerts**, **Dependabot security updates**, and **Secret scanning + push protection**.
- [x] **Dry-Run Release Workflow:** Run **Actions → Release → Run workflow (`workflow_dispatch`)** to verify `x86_64` musl/deb/rpm, `aarch64` musl/deb/rpm (`ubuntu-24.04-arm`), and Windows `.zip` packaging before writing feature code.
- [ ] **Optional Git History Cleanup:** Decide before public launch whether to squash/amend commit `d7d70b4` so the personal Gmail address removed from `CODE_OF_CONDUCT.md` is also erased from git history.

## 2. Testing & Quality Gates (Activate on First Feature PR / `v0.1.0` Milestone 1)

- [x] **Coverage Floor & Ratchet (`cargo-llvm-cov`):** Add a CI job enforcing a minimum line/branch coverage floor (e.g. `--fail-under-lines 85`) and a non-decreasing PR coverage ratchet once real modules exist.
- [x] **Zero-Test Guard (`cargo-nextest`):** Switch or supplement `cargo test` with `cargo nextest run --no-tests=fail` once the first unit/integration test exists so a misconfigured test harness running 0 tests cannot pass silently.
- [x] **Three-Tier Test Layout (`unit → integration → e2e`):**
  - Unit tests (`#[cfg(test)] mod tests`) inside `src/**`
  - Integration tests (`tests/integration_*.rs`) covering ISA-95 policy engine, PLC circuit breaker, HITL write gate, and JSONL audit log
  - End-to-end tests (`tests/e2e_*.rs`) exercising the compiled `ot-mcp-gate` binary against mock OPC-UA / Modbus / MQTT targets, MCP tool calls, and the embedded Web UI
- [x] **Doctests in CI:** Add `cargo test --doc --locked --all-features` once a library target (`src/lib.rs`) is introduced.
- [ ] **Property-Based & Fuzz Testing:** Add `proptest` suites and `cargo-fuzz` targets for ISA-95 path parsing, YAML policy evaluation, and industrial protocol decoders.
- [ ] **Re-evaluate Blanket `clippy::nursery = "warn"`:** Currently using explicitly cherry-picked high-signal nursery lints in `Cargo.toml` to avoid experimental false positives and the `redundant_pub_crate` vs `unreachable_pub` conflict. Revisit enabling blanket `nursery = "warn"` if/when Clippy stabilizes the nursery group.

## 3. Packaging & Distribution (Before `v0.1.0` Release)

- [x] **Container Image (`Dockerfile`):** Add a multi-stage `Dockerfile` (non-root user, `gcr.io/distroless/static-debian12:nonroot` base + static musl binary) once CLI flags and config paths are finalized (container release workflow deferred post-`v0.1.0`).
- [x] **`systemd` Service Unit:** Add a hardened `ot-mcp-gate.service` unit file and bundle it into `.deb` (`[package.metadata.deb]`) and `.rpm` (`[package.metadata.generate-rpm]`) packages.
- [ ] **Crates.io Publishing:** Configure `cargo publish` automation (trusted publishing / release checklist) once `v0.1.0` is ready.
- [x] **Pure-Rust TLS Policy (`deny.toml`):** Once OPC-UA / MQTT crate selections are finalized, consider adding `openssl` and `openssl-sys` to `[bans].deny` in `deny.toml` to enforce pure-Rust `rustls`.
