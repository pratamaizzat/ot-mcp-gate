## Summary

<!-- Briefly describe what this PR changes and why. -->

## Related Issue

<!-- Closes #123 -->

## Type of Change

- [ ] Bug fix (non-breaking change fixing an issue)
- [ ] New feature (non-breaking change adding functionality)
- [ ] Breaking change (fix or feature causing existing behavior to change)
- [ ] Documentation / CI / maintenance

## Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --locked --all-targets --all-features -- -D warnings` passes
- [ ] `cargo test --locked --all-targets --all-features` passes
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features` passes
- [ ] `python3 .github/scripts/check_no_inline_comments.py` passes (no non-doc comments in Rust source)
- [ ] `python3 .github/scripts/check_test_integrity.py scan-attrs` passes (no `#[ignore]`, `#[cfg(any())]`, or deleted tests)
- [ ] `cargo deny check` passes (if dependencies changed)
- [ ] Fail-closed OT/ICS invariants preserved (read-only default, HITL write gate, audit logging; see `AGENTS.md`)
- [ ] Added or updated tests for behavioral changes
- [ ] Updated `CHANGELOG.md` under `## [Unreleased]` (if user-facing)
