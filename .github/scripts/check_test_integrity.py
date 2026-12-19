#!/usr/bin/env python3
"""CI gate preventing test deletion, `#[ignore]`, and `#[cfg(any())]` / `#[cfg(false)]` evasion.

Subcommands:
  scan-attrs [paths...]
  check-ignored <list_output_file>
  check-ratchet <base_list_file> <head_list_file> [--allow-removal]
  --self-test
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import NamedTuple

SKIP_DIR_NAMES = frozenset({"target", ".git", ".cargo"})


class Violation(NamedTuple):
    path: str
    line: int
    col: int
    message: str


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _try_raw_string_start(src: str, idx: int) -> tuple[int, int] | None:
    if idx > 0 and _is_ident_char(src[idx - 1]):
        return None

    prefix_len = 0
    if src.startswith("br", idx) or src.startswith("cr", idx):
        prefix_len = 2
    elif src[idx] == "r":
        prefix_len = 1
    else:
        return None

    pos = idx + prefix_len
    n = len(src)
    hashes = 0
    while pos < n and src[pos] == "#":
        hashes += 1
        pos += 1

    if pos < n and src[pos] == '"':
        return (pos, hashes)
    return None


def _try_char_literal_end(src: str, idx: int) -> int | None:
    if src[idx] == "b":
        if idx > 0 and _is_ident_char(src[idx - 1]):
            return None
        if idx + 1 >= len(src) or src[idx + 1] != "'":
            return None
        pos = idx + 2
    elif src[idx] == "'":
        pos = idx + 1
    else:
        return None

    n = len(src)
    if pos >= n:
        return None

    if src[pos] == "\\":
        pos += 1
        if pos >= n:
            return None
        esc = src[pos]
        pos += 1
        if esc == "x":
            if pos + 2 <= n and all(c in "0123456789abcdefABCDEF" for c in src[pos : pos + 2]):
                pos += 2
            else:
                return None
        elif esc == "u":
            if pos >= n or src[pos] != "{":
                return None
            close = src.find("}", pos + 1)
            if close == -1:
                return None
            pos = close + 1
        if pos < n and src[pos] == "'":
            return pos + 1
        return None

    if src[pos] not in ("'", "\n", "\r"):
        pos += 1
        if pos < n and src[pos] == "'":
            return pos + 1
    return None


def _skip_non_code(src: str, i: int) -> int | None:
    """If `src[i:]` starts a string, char literal, or comment, return index right after it."""
    n = len(src)
    ch = src[i]

    raw = _try_raw_string_start(src, i)
    if raw is not None:
        quote_idx, hashes = raw
        pos = quote_idx + 1
        closing = '"' + ("#" * hashes)
        end = src.find(closing, pos)
        return n if end == -1 else end + len(closing)

    if ch == '"' or (
        ch in ("b", "c")
        and i + 1 < n
        and src[i + 1] == '"'
        and (i == 0 or not _is_ident_char(src[i - 1]))
    ):
        pos = i + (1 if ch == '"' else 2)
        while pos < n:
            if src[pos] == "\\":
                pos += 2 if pos + 1 < n else 1
            elif src[pos] == '"':
                return pos + 1
            else:
                pos += 1
        return n

    if ch in ("'", "b"):
        char_end = _try_char_literal_end(src, i)
        if char_end is not None:
            return char_end

    if src.startswith("//", i):
        nl = src.find("\n", i + 2)
        return n if nl == -1 else nl + 1

    if src.startswith("/*", i):
        pos = i + 2
        depth = 1
        while pos < n and depth > 0:
            if src.startswith("/*", pos):
                depth += 1
                pos += 2
            elif src.startswith("*/", pos):
                depth -= 1
                pos += 2
            else:
                pos += 1
        return pos

    return None


def _strip_non_code_from_payload(payload: str) -> str:
    """Replace strings, char literals, and comments inside an attribute payload with spaces."""
    out: list[str] = []
    n = len(payload)
    i = 0
    while i < n:
        skipped = _skip_non_code(payload, i)
        if skipped is not None:
            out.append(" ")
            i = skipped
            continue
        out.append(payload[i])
        i += 1
    return "".join(out)


def _is_forbidden_attr(payload: str, is_inner: bool) -> str | None:
    stripped = _strip_non_code_from_payload(payload)
    norm = re.sub(r"\s+", "", stripped)

    if is_inner and (
        norm.startswith("expect(")
        or norm.startswith("allow(")
        or (norm.startswith("cfg_attr(") and re.search(r",(?:expect|allow)\(", norm))
    ):
        return "Forbidden crate/file-wide `#![expect(...)]` / `#![allow(...)]` attribute."

    if (
        norm == "ignore"
        or norm.startswith("ignore=")
        or norm.startswith("ignore(")
        or re.fullmatch(
            r"(?:::)?(?:core|std)::prelude::[^:]+::ignore(?:=.*|\(.*\))?", norm
        )
    ):
        return "Forbidden `#[ignore]` attribute: tests must not be ignored."

    always_false_cfg_re = re.compile(
        r"cfg\((?:any\(\)|false|not\(all\(\)\)|all\(false\)|any\(false\)|not\(true\))\)"
    )
    if always_false_cfg_re.search(norm):
        return "Forbidden always-false `#[cfg(...)]` attribute: do not compile out tests."

    if norm.startswith("cfg_attr(") and (
        ",ignore" in norm or "any()" in norm or "false" in norm or "not(all())" in norm or "not(true)" in norm
    ):
        if re.search(r",ignore(?:$|[),=])", norm):
            return "Forbidden `#[cfg_attr(..., ignore)]` attribute: tests must not be ignored."
        if re.search(
            r",cfg\((?:any\(\)|false|not\(all\(\)\)|all\(false\)|any\(false\)|not\(true\))\)",
            norm,
        ) or re.search(r",(?:all\(false\)|any\(false\)|not\(all\(\)\)|not\(true\))", norm):
            return "Forbidden `#[cfg_attr(..., cfg(always-false))]` attribute."

    return None


def scan_attrs_source(src: str, path: str) -> list[Violation]:
    violations: list[Violation] = []
    n = len(src)
    i = 0
    line = 1
    col = 1

    def advance_to(target: int) -> None:
        nonlocal i, line, col
        while i < target and i < n:
            if src[i] == "\n":
                line += 1
                col = 1
            else:
                col += 1
            i += 1

    while i < n:
        skipped = _skip_non_code(src, i)
        if skipped is not None:
            advance_to(skipped)
            continue

        if src.startswith("#[", i) or src.startswith("#![", i):
            attr_line, attr_col = line, col
            is_inner = src.startswith("#![", i)
            bracket_start = i + (2 if is_inner else 1)
            pos = bracket_start + 1
            depth = 1
            while pos < n and depth > 0:
                inner_skip = _skip_non_code(src, pos)
                if inner_skip is not None:
                    pos = inner_skip
                    continue
                if src[pos] == "[":
                    depth += 1
                elif src[pos] == "]":
                    depth -= 1
                pos += 1

            payload = src[bracket_start + 1 : pos - 1] if depth == 0 else src[bracket_start + 1 :]
            reason = _is_forbidden_attr(payload, is_inner)
            if reason is not None:
                violations.append(Violation(path=path, line=attr_line, col=attr_col, message=reason))
            advance_to(pos)
            continue

        advance_to(i + 1)

    return violations


def collect_rust_files(targets: list[str]) -> list[Path]:
    files: list[Path] = []
    roots = [Path(t) for t in targets] if targets else [Path(".")]
    for root in roots:
        if not root.exists():
            continue
        if root.is_file():
            if root.suffix == ".rs":
                files.append(root)
            continue
        for path in sorted(root.rglob("*.rs")):
            if any(part in SKIP_DIR_NAMES for part in path.parts):
                continue
            files.append(path)
    return files


def _emit_error(msg: str, file_path: str | None = None, line: int | None = None, col: int | None = None) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        if file_path is not None and line is not None and col is not None:
            print(f"::error file={file_path},line={line},col={col}::{msg}")
        else:
            print(f"::error::{msg}")
    if file_path is not None and line is not None and col is not None:
        print(f"{file_path}:{line}:{col}: {msg}", file=sys.stderr)
    else:
        print(msg, file=sys.stderr)


def cmd_scan_attrs(targets: list[str]) -> int:
    files = collect_rust_files(targets)
    violations: list[Violation] = []
    for path in files:
        violations.extend(scan_attrs_source(path.read_text(encoding="utf-8"), path.as_posix()))

    for v in violations:
        _emit_error(v.message, v.path, v.line, v.col)

    if violations:
        print(
            f"Found {len(violations)} forbidden test-disabling attribute(s) across {len(files)} file(s).",
            file=sys.stderr,
        )
        return 1

    print(f"Checked {len(files)} Rust file(s): 0 forbidden test-disabling attributes.")
    return 0


def parse_test_list(text: str) -> Counter[str]:
    counts: Counter[str] = Counter()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.endswith(": test"):
            counts[line[: -len(": test")]] += 1
    return counts


def cmd_check_ignored(list_file: str) -> int:
    counts = parse_test_list(Path(list_file).read_text(encoding="utf-8"))
    total = sum(counts.values())
    if total > 0:
        for name in sorted(counts):
            _emit_error(f"Ignored test detected: {name}")
        return 1
    print("0 ignored tests.")
    return 0


def cmd_check_ratchet(base_file: str, head_file: str, allow_removal: bool) -> int:
    base_counts = parse_test_list(Path(base_file).read_text(encoding="utf-8"))
    head_counts = parse_test_list(Path(head_file).read_text(encoding="utf-8"))
    removed = base_counts - head_counts
    base_total = sum(base_counts.values())
    head_total = sum(head_counts.values())

    if removed:
        removed_names = sorted(removed.elements())
        if allow_removal:
            print(
                "Test removal allowed by maintainer label `allow-test-removal`: "
                + ", ".join(removed_names)
            )
            return 0
        for name in removed_names:
            _emit_error(
                f"Test removed or renamed without `allow-test-removal` PR label: {name}"
            )
        _emit_error(
            "Test ratchet failed: removing/renaming existing tests requires the maintainer-applied "
            "`allow-test-removal` label."
        )
        return 1

    delta = head_total - base_total
    print(f"Test ratchet passed: base={base_total}, head={head_total} (+{delta}).")
    return 0


def run_self_test() -> int:
    allowed = """/// #[ignore] in doc comment
#[cfg(test)]
mod tests {
    #[test]
    #[allow_ignored_field]
    #[some_macro(a, ignore, b)]
    #[expect(clippy::unwrap_used, reason = "do not, ignore = true")]
    fn ok_test() {
        let _s = "#[ignore]";
        let _r = r#"#[cfg(any())]"#;
    }
}
"""
    if scan_attrs_source(allowed, "allowed.rs"):
        print("SELF-TEST FAILED: unexpected violation in allowed sample", file=sys.stderr)
        return 1

    forbidden = """#[ignore]
#[ignore = "flaky"]
#[ ignore ]
#[cfg(any())]
#[cfg( false )]
#[cfg_attr(unix, ignore)]
#[cfg(not(all()))]
#![expect(clippy::unwrap_used, reason = "file-wide")]
#![cfg_attr(all(), expect(clippy::unwrap_used, reason = "bypass"))]
#![cfg_attr(unix, allow(dead_code))]
#[cfg(all(false))]
#[cfg(any(false))]
#[cfg(not(true))]
#[core::prelude::v1::ignore]
fn bad() {}
"""
    found = scan_attrs_source(forbidden, "forbidden.rs")
    if [v.line for v in found] != [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]:
        print(f"SELF-TEST FAILED: expected lines [1..14], got {found}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        empty_ignored = tmp_path / "empty.txt"
        empty_ignored.write_text("0 tests, 0 benchmarks\n", encoding="utf-8")
        if cmd_check_ignored(str(empty_ignored)) != 0:
            print("SELF-TEST FAILED: empty ignored list should pass", file=sys.stderr)
            return 1

        some_ignored = tmp_path / "some.txt"
        some_ignored.write_text("foo::bar: test\n1 test, 0 benchmarks\n", encoding="utf-8")
        if cmd_check_ignored(str(some_ignored)) != 1:
            print("SELF-TEST FAILED: non-empty ignored list should fail", file=sys.stderr)
            return 1

        b0 = tmp_path / "b0.txt"
        h0 = tmp_path / "h0.txt"
        b0.write_text("0 tests, 0 benchmarks\n", encoding="utf-8")
        h0.write_text("0 tests, 0 benchmarks\n", encoding="utf-8")
        if cmd_check_ratchet(str(b0), str(h0), False) != 0:
            print("SELF-TEST FAILED: 0 -> 0 ratchet should pass", file=sys.stderr)
            return 1

        b2 = tmp_path / "b2.txt"
        h3 = tmp_path / "h3.txt"
        h_swap = tmp_path / "h_swap.txt"
        h_dup_drop = tmp_path / "h_dup.txt"
        b2.write_text("t1: test\nt1: test\nt2: test\n", encoding="utf-8")
        h3.write_text("t1: test\nt1: test\nt2: test\nt3: test\n", encoding="utf-8")
        h_swap.write_text("t1: test\nt1: test\nt_new: test\n", encoding="utf-8")
        h_dup_drop.write_text("t1: test\nt2: test\n", encoding="utf-8")

        if cmd_check_ratchet(str(b2), str(h3), False) != 0:
            print("SELF-TEST FAILED: additive ratchet should pass", file=sys.stderr)
            return 1
        if cmd_check_ratchet(str(b2), str(h_swap), False) != 1:
            print("SELF-TEST FAILED: swap-delete should fail without label", file=sys.stderr)
            return 1
        if cmd_check_ratchet(str(b2), str(h_dup_drop), False) != 1:
            print("SELF-TEST FAILED: duplicate-count drop should fail", file=sys.stderr)
            return 1
        if cmd_check_ratchet(str(b2), str(h_dup_drop), True) != 0:
            print("SELF-TEST FAILED: removal with label should pass", file=sys.stderr)
            return 1

    print("check_test_integrity.py: all self-tests passed.")
    return 0


def main(argv: list[str]) -> int:
    if not argv or argv[0] == "--self-test":
        return run_self_test()

    cmd = argv[0]
    rest = argv[1:]
    if cmd == "scan-attrs":
        return cmd_scan_attrs(rest)
    if cmd == "check-ignored" and len(rest) == 1:
        return cmd_check_ignored(rest[0])
    if cmd == "check-ratchet" and len(rest) in (2, 3):
        allow = len(rest) == 3 and rest[2] == "--allow-removal"
        if len(rest) == 3 and not allow:
            print("Usage: check-ratchet <base> <head> [--allow-removal]", file=sys.stderr)
            return 2
        return cmd_check_ratchet(rest[0], rest[1], allow)

    print(
        "Usage: check_test_integrity.py [--self-test | scan-attrs [paths...] | "
        "check-ignored <file> | check-ratchet <base> <head> [--allow-removal]]",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
