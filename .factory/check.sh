#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

mode="${1:---fast}"
if [[ $# -gt 1 ]]; then
  echo "Usage: $0 [--fast|--full]" >&2
  exit 2
fi

case "${mode}" in
  --fast|--full)
    ;;
  *)
    echo "Usage: $0 [--fast|--full]" >&2
    exit 2
    ;;
esac

echo "==> [fmt]"
cargo fmt --all -- --check

echo "==> [clippy]"
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings

echo "==> [architecture]"
python3 .github/scripts/check_architecture.py --self-test
python3 .github/scripts/check_architecture.py

echo "==> [no-inline-comments]"
python3 .github/scripts/check_no_inline_comments.py --self-test
python3 .github/scripts/check_no_inline_comments.py

echo "==> [test-integrity-attrs]"
python3 .github/scripts/check_test_integrity.py --self-test
python3 .github/scripts/check_test_integrity.py scan-attrs

echo "==> [machete]"
if cargo machete --version >/dev/null 2>&1; then
  cargo machete
else
  echo "Error: cargo-machete is required. Install with: cargo install cargo-machete --locked" >&2
  exit 1
fi

if [[ "${mode}" == "--full" ]]; then
  echo "==> [doc]"
  RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --no-deps --all-features

  echo "==> [tests]"
  if cargo nextest --version >/dev/null 2>&1; then
    cargo nextest run --workspace --locked --all-targets --all-features --no-tests=fail
  else
    cargo test --workspace --locked --all-targets --all-features
  fi

  echo "==> [doctests]"
  cargo test --doc --workspace --locked --all-features

  echo "==> [test-integrity-ignored]"
  ignored_file="$(mktemp)"
  trap 'rm -f "${ignored_file}"' EXIT
  cargo test --workspace --locked --all-targets --all-features -- --list --ignored > "${ignored_file}"
  python3 .github/scripts/check_test_integrity.py check-ignored "${ignored_file}"
  rm -f "${ignored_file}"
  trap - EXIT

  echo "==> [deny]"
  if cargo deny --version >/dev/null 2>&1; then
    cargo_home="${CARGO_HOME:-${HOME}/.cargo}"
    advisory_dir="${cargo_home}/advisory-dbs"
    if [[ ( -d "${advisory_dir}" && -w "${advisory_dir}" ) || ( ! -e "${advisory_dir}" && -w "${cargo_home}" ) ]]; then
      cargo deny check
    else
      echo "Notice: ${advisory_dir} is read-only; running offline cargo deny checks (bans licenses sources)."
      cargo deny check bans licenses sources
    fi
  else
    echo "Error: cargo-deny is required. Install with: cargo install cargo-deny --locked" >&2
    exit 1
  fi

  echo "==> [coverage]"
  if cargo llvm-cov --version >/dev/null 2>&1; then
    cargo llvm-cov --workspace --locked --all-targets --all-features --fail-under-lines 85 --summary-only
  else
    echo "Error: cargo-llvm-cov is required. Install with: rustup component add llvm-tools-preview && cargo install cargo-llvm-cov --locked" >&2
    exit 1
  fi

  echo "==> [mutants]"
  if ! command -v cargo-mutants >/dev/null 2>&1; then
    echo "Warning: cargo-mutants is not installed; skipping local diff-scoped mutation testing (enforced in CI). Install with: cargo install cargo-mutants --locked" >&2
  else
    BASE_REF="${FACTORY_BASE_REF:-origin/main}"
    if ! git rev-parse --verify --quiet "${BASE_REF}" >/dev/null 2>&1; then
      BASE_REF="main"
    fi
    if ! git rev-parse --verify --quiet "${BASE_REF}" >/dev/null 2>&1; then
      echo "==> [mutants] base ref '${BASE_REF}' not found; skipping"
    else
      mutants_diff="$(mktemp)"
      trap 'rm -f "${mutants_diff}"' EXIT
      git diff "${BASE_REF}...HEAD" -- '*.rs' > "${mutants_diff}"
      if [[ ! -s "${mutants_diff}" ]]; then
        echo "==> [mutants] no diff against ${BASE_REF}; skipping"
      else
        mutant_count="$(cargo mutants --list --in-diff "${mutants_diff}" --workspace --all-features | wc -l | tr -d ' ')"
        if [[ "${mutant_count}" == "0" ]]; then
          echo "==> [mutants] no mutants in diff against ${BASE_REF}; skipping"
        else
          echo "Running ${mutant_count} mutant(s) from diff against ${BASE_REF}."
          mutants_args=(
            --in-diff "${mutants_diff}"
            --workspace
            --all-features
            --jobs 2
            --cargo-arg=--locked
          )
          if cargo nextest --version >/dev/null 2>&1; then
            mutants_args+=(--test-tool=nextest)
          fi
          cargo mutants "${mutants_args[@]}"
        fi
      fi
      rm -f "${mutants_diff}"
      trap - EXIT
    fi
  fi
fi
