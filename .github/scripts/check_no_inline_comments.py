#!/usr/bin/env python3
"""CI gate forbidding non-doc comments (`//` and all `/* ... */`) and requirement ID patterns in Rust comments.

Only idiomatic line rustdoc comments (`///` and `//!`) are allowed, and
comments must not contain `FR-*`, `NFR-*`, or `SEC-*` requirement ID patterns.
Uses a Rust-aware lexer so URLs in strings, raw strings, byte/C strings,
char literals, and lifetimes (`'a`) are never misclassified as comments.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import NamedTuple

SKIP_DIR_NAMES = frozenset({"target", ".git", ".cargo"})

FORBIDDEN_REQ_ID_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:AC-)?(?:FR|NFR|SEC)-(?:[0-9]+|\*)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)


class Violation(NamedTuple):
    path: str
    line: int
    col: int
    message: str


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _try_raw_string_start(src: str, idx: int) -> tuple[int, int] | None:
    """If `src[idx:]` starts a raw string (`r#*"`, `br#*"`, `cr#*"`), return (quote_idx, hashes)."""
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
    """If `src[idx:]` is a Rust char or byte-char literal, return index after closing `'`."""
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


def scan_source(src: str, path: str) -> list[Violation]:
    violations: list[Violation] = []
    n = len(src)
    i = 0
    line = 1
    col = 1

    def advance(count: int = 1) -> None:
        nonlocal i, line, col
        for _ in range(count):
            if i >= n:
                break
            if src[i] == "\n":
                line += 1
                col = 1
            else:
                col += 1
            i += 1

    while i < n:
        ch = src[i]

        raw = _try_raw_string_start(src, i)
        if raw is not None:
            quote_idx, hashes = raw
            advance(quote_idx - i + 1)
            closing = '"' + ("#" * hashes)
            while i < n:
                if src.startswith(closing, i):
                    advance(len(closing))
                    break
                advance()
            continue

        if (ch == '"' ) or (
            ch in ("b", "c")
            and i + 1 < n
            and src[i + 1] == '"'
            and (i == 0 or not _is_ident_char(src[i - 1]))
        ):
            advance(1 if ch == '"' else 2)
            while i < n:
                if src[i] == "\\":
                    advance(2 if i + 1 < n else 1)
                elif src[i] == '"':
                    advance()
                    break
                else:
                    advance()
            continue

        if ch in ("'", "b"):
            char_end = _try_char_literal_end(src, i)
            if char_end is not None:
                advance(char_end - i)
                continue

        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            start_line, start_col = line, col
            comment_start = i
            is_outer_doc = i + 2 < n and src[i + 2] == "/" and (i + 3 >= n or src[i + 3] != "/")
            is_inner_doc = i + 2 < n and src[i + 2] == "!"
            while i < n and src[i] != "\n":
                advance()
            comment_text = src[comment_start:i]
            if not (is_outer_doc or is_inner_doc):
                violations.append(
                    Violation(
                        path=path,
                        line=start_line,
                        col=start_col,
                        message="Non-doc line comment (`//`) is forbidden; use `///` or `//!` rustdoc only.",
                    )
                )
            else:
                for m in FORBIDDEN_REQ_ID_RE.finditer(comment_text):
                    violations.append(
                        Violation(
                            path=path,
                            line=start_line,
                            col=start_col + m.start(),
                            message="Requirement ID pattern (`FR-*`/`NFR-*`/`SEC-*`) is forbidden in Rust comments.",
                        )
                    )
            continue

        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            start_line, start_col = line, col
            violations.append(
                Violation(
                    path=path,
                    line=start_line,
                    col=start_col,
                    message="Block comment (`/* ... */`) is forbidden; use `///` or `//!` rustdoc only.",
                )
            )
            advance(2)
            depth = 1
            while i < n and depth > 0:
                if src.startswith("/*", i):
                    depth += 1
                    advance(2)
                elif src.startswith("*/", i):
                    depth -= 1
                    advance(2)
                else:
                    advance()
            continue

        advance()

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


def run_self_test() -> int:
    allowed_sample = """//! Crate doc comment.
/// Outer doc comment.
/// Allows HTTP header Sec-Fetch-Site and identifier buffer-1.
fn demo<'a>(s: &'a str) -> &'static str {
    let _url = "opcua://plc-01.ot.local:4840";
    let _fake = "/* not a comment */";
    let _req = "FR-001 NFR-002 SEC-003";
    let _raw = r#"// raw string /* */"#;
    let _braw = br##"foo "# // bar"##;
    let _cstr = c"http://localhost:8787";
    let _c1 = '/';
    let _c2 = '\\'';
    let _c3 = b'/';
    let _c4 = '\\u{002f}';
    let _ = s;
    "ok"
}
"""
    allowed_violations = scan_source(allowed_sample, "allowed_test.rs")
    if allowed_violations:
        print(f"SELF-TEST FAILED (unexpected violations): {allowed_violations}", file=sys.stderr)
        return 1

    forbidden_sample = """// line 1: inline comment
//// line 2: four slashes is not a doc comment
/* line 3: block comment */
/**/
/*** line 5: three stars is not a doc comment */
/* line 6: /* nested */ block */
fn x() { let y = 1; // line 7: trailing comment
    let _ = y;
}
/** line 10: block outer doc is also forbidden */
/*! line 11: block inner doc is also forbidden */
//! line 12: (`FR-001`)
/// line 13: NFR-011
/// line 14: SEC-001
/// line 15: FR-*
/// line 16: NFR-*
/// line 17: SEC-*
/// line 18: AC-FR-001
"""
    forbidden_violations = scan_source(forbidden_sample, "forbidden_test.rs")
    expected_lines = [1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 18]
    actual_lines = [v.line for v in forbidden_violations]
    if actual_lines != expected_lines:
        print(
            f"SELF-TEST FAILED: expected lines {expected_lines}, got {actual_lines}: {forbidden_violations}",
            file=sys.stderr,
        )
        return 1

    print("check_no_inline_comments.py: all self-tests passed.")
    return 0


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        return run_self_test()

    files = collect_rust_files(argv)
    all_violations: list[Violation] = []
    for path in files:
        content = path.read_text(encoding="utf-8")
        all_violations.extend(scan_source(content, path.as_posix()))

    is_gha = os.environ.get("GITHUB_ACTIONS") == "true"
    for v in all_violations:
        if is_gha:
            print(f"::error file={v.path},line={v.line},col={v.col}::{v.message}")
        print(f"{v.path}:{v.line}:{v.col}: {v.message}", file=sys.stderr)

    if all_violations:
        print(
            f"Found {len(all_violations)} forbidden comment or requirement ID pattern violation(s) across {len(files)} file(s).",
            file=sys.stderr,
        )
        return 1

    print(f"Checked {len(files)} Rust file(s): 0 forbidden non-doc comments or requirement ID patterns.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
