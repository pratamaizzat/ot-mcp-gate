#!/usr/bin/env python3
"""CI guardrail enforcing Hexagonal (Ports & Adapters) architecture rules.

Checks:
1. Workspace topology, [workspace.lints] inheritance, and root/workspace metadata parity.
2. Inter-crate dependency DAG across all dependency tables (dependencies,
   dev-dependencies, build-dependencies, and target.* tables).
3. Fail-closed external dependency allowlist for crates/gate-core.
4. Production stdlib I/O ban (std::fs, std::net, std::env, std::process, std::os)
   in crates/gate-core (skipping #[cfg(test)] items, strings, and comments).
5. Modern Rust module layout (forbids mod.rs anywhere under src/ or crates/*/src/).
6. Intra-crate layer DAG in crates/gate-core (domain <- ports <- application).
7. Sibling adapter isolation inside crates/gate-inbound and crates/gate-outbound.
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import NamedTuple

EXPECTED_WORKSPACE_MEMBERS: tuple[str, ...] = (
    "crates/gate-core",
    "crates/gate-inbound",
    "crates/gate-outbound",
)

ROOT_CRATE_NAME = "ot-mcp-gate"

ALLOWED_INTERNAL_DEPS: dict[str, frozenset[str]] = {
    "gate-core": frozenset(),
    "gate-inbound": frozenset({"gate-core"}),
    "gate-outbound": frozenset({"gate-core"}),
    "ot-mcp-gate": frozenset({"gate-core", "gate-inbound", "gate-outbound"}),
}

GATE_CORE_ALLOWED_EXTERNAL_DEPS: frozenset[str] = frozenset()
GATE_CORE_ALLOWED_DEV_DEPS: frozenset[str] = frozenset()

GATE_CORE_FORBIDDEN_STD_MODULES: frozenset[str] = frozenset(
    {"fs", "net", "env", "process", "os"}
)

GATE_CORE_ALLOWED_TOP_MODULES: frozenset[str] = frozenset(
    {"domain", "ports", "application"}
)

GATE_CORE_FORBIDDEN_INTERNAL_IMPORTS: dict[str, frozenset[str]] = {
    "domain": frozenset({"ports", "application"}),
    "ports": frozenset({"application"}),
    "application": frozenset(),
}

INHERITED_PACKAGE_KEYS: tuple[str, ...] = (
    "version",
    "edition",
    "rust-version",
    "license",
)

CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
OUTER_ATTR_RE = re.compile(r"#\s*\[")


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
            if pos + 2 <= n and all(
                c in "0123456789abcdefABCDEF" for c in src[pos : pos + 2]
            ):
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


def strip_strings_and_comments(src: str) -> str:
    """Replace strings, raw strings, char literals, and comments with spaces, preserving newlines."""
    out: list[str] = []
    n = len(src)
    i = 0

    def emit_masked(start: int, end: int) -> None:
        for ch in src[start:end]:
            out.append("\n" if ch == "\n" else " ")

    while i < n:
        ch = src[i]

        raw = _try_raw_string_start(src, i)
        if raw is not None:
            quote_idx, hashes = raw
            closing = '"' + ("#" * hashes)
            pos = quote_idx + 1
            while pos < n:
                if src.startswith(closing, pos):
                    pos += len(closing)
                    break
                pos += 1
            emit_masked(i, pos)
            i = pos
            continue

        if (ch == '"') or (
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
                    pos += 1
                    break
                else:
                    pos += 1
            emit_masked(i, pos)
            i = pos
            continue

        if ch in ("'", "b"):
            char_end = _try_char_literal_end(src, i)
            if char_end is not None:
                emit_masked(i, char_end)
                i = char_end
                continue

        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            pos = i + 2
            while pos < n and src[pos] != "\n":
                pos += 1
            emit_masked(i, pos)
            i = pos
            continue

        if ch == "/" and i + 1 < n and src[i + 1] == "*":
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
            emit_masked(i, pos)
            i = pos
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _skip_balanced_brackets(src: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    n = len(src)
    depth = 1
    pos = open_idx + 1
    while pos < n and depth > 0:
        if src[pos] == open_ch:
            depth += 1
        elif src[pos] == close_ch:
            depth -= 1
        pos += 1
    return pos


def strip_cfg_test_items(sanitized_src: str) -> str:
    """Remove items/blocks annotated with `#[cfg(test)]`, preserving newlines."""
    chars = list(sanitized_src)
    n = len(sanitized_src)
    search_pos = 0

    while True:
        match = CFG_TEST_RE.search(sanitized_src, search_pos)
        if match is None:
            break

        start = match.start()
        pos = match.end()

        while pos < n:
            while pos < n and sanitized_src[pos].isspace():
                pos += 1
            attr_match = OUTER_ATTR_RE.match(sanitized_src, pos)
            if attr_match is None:
                break
            bracket_idx = sanitized_src.find("[", attr_match.start())
            pos = _skip_balanced_brackets(sanitized_src, bracket_idx, "[", "]")

        while pos < n:
            ch = sanitized_src[pos]
            if ch == "{":
                pos = _skip_balanced_brackets(sanitized_src, pos, "{", "}")
                break
            if ch == ";":
                pos += 1
                break
            pos += 1

        for idx in range(start, pos):
            if chars[idx] != "\n":
                chars[idx] = " "
        search_pos = pos

    return "".join(chars)


def _line_col_at(text: str, index: int) -> tuple[int, int]:
    line = text.count("\n", 0, index) + 1
    last_nl = text.rfind("\n", 0, index)
    col = index + 1 if last_nl == -1 else index - last_nl
    return (line, col)


def _split_top_level_braced_items(group_body: str) -> list[tuple[str, int]]:
    """Return (leading_segment_ident, relative_offset) for top-level entries in `{ ... }`."""
    items: list[tuple[str, int]] = []
    n = len(group_body)
    depth = 0
    seg_start = 0

    def record_segment(start: int, end: int) -> None:
        raw = group_body[start:end]
        stripped = raw.lstrip()
        if not stripped:
            return
        offset = start + (len(raw) - len(stripped))
        ident_match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", stripped)
        if ident_match is not None:
            items.append((ident_match.group(1), offset))

    i = 0
    while i < n:
        ch = group_body[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            if depth > 0:
                depth -= 1
        elif ch == "," and depth == 0:
            record_segment(seg_start, i)
            seg_start = i + 1
        i += 1

    record_segment(seg_start, n)
    return items


def find_submodule_references(
    sanitized_src: str,
    root_ident: str,
    forbidden_submodules: frozenset[str],
) -> list[tuple[int, int, str]]:
    """Find references to `<root_ident>::<forbidden>` or `<root_ident>::{..., <forbidden>, ...}`."""
    if not forbidden_submodules:
        return []

    hits: list[tuple[int, int, str]] = []
    escaped_root = re.escape(root_ident)

    direct_re = re.compile(
        rf"(?<![A-Za-z0-9_])(?:::)?{escaped_root}::([A-Za-z_][A-Za-z0-9_]*)\b"
    )
    for m in direct_re.finditer(sanitized_src):
        sub = m.group(1)
        if sub in forbidden_submodules:
            line, col = _line_col_at(sanitized_src, m.start(1))
            hits.append((line, col, sub))

    group_re = re.compile(rf"(?<![A-Za-z0-9_])(?:::)?{escaped_root}::\{{")
    for m in group_re.finditer(sanitized_src):
        open_brace = m.end() - 1
        close_after = _skip_balanced_brackets(sanitized_src, open_brace, "{", "}")
        body_start = open_brace + 1
        body_end = close_after - 1 if close_after <= len(sanitized_src) else len(sanitized_src)
        body = sanitized_src[body_start:body_end]
        for ident, rel_offset in _split_top_level_braced_items(body):
            if ident in forbidden_submodules:
                line, col = _line_col_at(sanitized_src, body_start + rel_offset)
                hits.append((line, col, ident))

    return hits


def _load_toml(path: Path) -> tuple[dict[str, object] | None, str | None]:
    try:
        with path.open("rb") as f:
            return (tomllib.load(f), None)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return (None, str(exc))


def _extract_dep_entries(manifest: dict[str, object]) -> list[tuple[str, str, bool]]:
    """Return list of (real_package_name, table_name, is_dev_only) across all dep tables."""
    entries: list[tuple[str, str, bool]] = []

    def add_table(table: object, table_name: str, is_dev: bool) -> None:
        if not isinstance(table, dict):
            return
        for alias, spec in table.items():
            pkg_name = alias
            if isinstance(spec, dict) and isinstance(spec.get("package"), str):
                pkg_name = spec["package"]
            entries.append((pkg_name, table_name, is_dev))

    add_table(manifest.get("dependencies"), "dependencies", False)
    add_table(manifest.get("dev-dependencies"), "dev-dependencies", True)
    add_table(manifest.get("build-dependencies"), "build-dependencies", False)

    target_table = manifest.get("target")
    if isinstance(target_table, dict):
        for target_cfg, cfg_table in target_table.items():
            if not isinstance(cfg_table, dict):
                continue
            add_table(
                cfg_table.get("dependencies"),
                f"target.{target_cfg}.dependencies",
                False,
            )
            add_table(
                cfg_table.get("dev-dependencies"),
                f"target.{target_cfg}.dev-dependencies",
                True,
            )
            add_table(
                cfg_table.get("build-dependencies"),
                f"target.{target_cfg}.build-dependencies",
                False,
            )

    return entries


def check_workspace_and_manifests(repo_root: Path) -> list[Violation]:
    violations: list[Violation] = []
    root_manifest_path = repo_root / "Cargo.toml"
    root_rel = "Cargo.toml"
    root_data, err = _load_toml(root_manifest_path)
    if err is not None or root_data is None:
        violations.append(
            Violation(root_rel, 1, 1, f"Failed to parse root Cargo.toml: {err}")
        )
        return violations

    workspace = root_data.get("workspace")
    if not isinstance(workspace, dict):
        violations.append(
            Violation(root_rel, 1, 1, "Root Cargo.toml must define a [workspace] table.")
        )
        return violations

    members = workspace.get("members")
    if not isinstance(members, list) or sorted(members) != sorted(EXPECTED_WORKSPACE_MEMBERS):
        violations.append(
            Violation(
                root_rel,
                1,
                1,
                f"[workspace].members must be exactly {list(EXPECTED_WORKSPACE_MEMBERS)}; found {members!r}.",
            )
        )

    ws_lints = workspace.get("lints")
    if not isinstance(ws_lints, dict) or not isinstance(ws_lints.get("rust"), dict) or not isinstance(
        ws_lints.get("clippy"), dict
    ):
        violations.append(
            Violation(
                root_rel,
                1,
                1,
                "Root Cargo.toml must define [workspace.lints.rust] and [workspace.lints.clippy].",
            )
        )

    root_pkg = root_data.get("package")
    ws_pkg = workspace.get("package")
    if not isinstance(root_pkg, dict) or not isinstance(ws_pkg, dict):
        violations.append(
            Violation(
                root_rel,
                1,
                1,
                "Root Cargo.toml must define both [package] and [workspace.package].",
            )
        )
    else:
        for key in INHERITED_PACKAGE_KEYS:
            root_val = root_pkg.get(key)
            ws_val = ws_pkg.get(key)
            if not isinstance(root_val, str) or root_val != ws_val:
                violations.append(
                    Violation(
                        root_rel,
                        1,
                        1,
                        f"[package].{key} ({root_val!r}) must be a literal string matching [workspace.package].{key} ({ws_val!r}).",
                    )
                )

    crate_manifests: list[tuple[str, Path, dict[str, object], bool]] = [
        (ROOT_CRATE_NAME, root_manifest_path, root_data, True)
    ]

    for member in EXPECTED_WORKSPACE_MEMBERS:
        member_path = repo_root / member / "Cargo.toml"
        rel = member_path.relative_to(repo_root).as_posix()
        data, m_err = _load_toml(member_path)
        if m_err is not None or data is None:
            violations.append(Violation(rel, 1, 1, f"Missing or invalid {rel}: {m_err}"))
            continue
        pkg = data.get("package")
        if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
            violations.append(Violation(rel, 1, 1, f"{rel} must define [package].name."))
            continue
        crate_manifests.append((pkg["name"], member_path, data, False))

    for crate_name, manifest_path, data, is_root in crate_manifests:
        rel = manifest_path.relative_to(repo_root).as_posix()

        lints = data.get("lints")
        if not isinstance(lints, dict) or lints != {"workspace": True}:
            violations.append(
                Violation(
                    rel,
                    1,
                    1,
                    f"Crate `{crate_name}` must inherit workspace lints strictly via `[lints] workspace = true`.",
                )
            )

        if not is_root:
            pkg = data.get("package")
            if isinstance(pkg, dict):
                for key in INHERITED_PACKAGE_KEYS:
                    if pkg.get(key) != {"workspace": True}:
                        violations.append(
                            Violation(
                                rel,
                                1,
                                1,
                                f"Member crate `{crate_name}` must inherit `{key}.workspace = true`.",
                            )
                        )

        allowed_internal = ALLOWED_INTERNAL_DEPS.get(crate_name)
        if allowed_internal is None:
            violations.append(
                Violation(rel, 1, 1, f"Unexpected crate `{crate_name}` not in ALLOWED_INTERNAL_DEPS.")
            )
            continue

        all_internal_crates = set(ALLOWED_INTERNAL_DEPS.keys())
        for dep_pkg, table_name, is_dev in _extract_dep_entries(data):
            if dep_pkg in all_internal_crates:
                if dep_pkg not in allowed_internal:
                    violations.append(
                        Violation(
                            rel,
                            1,
                            1,
                            f"Forbidden Hexagonal dependency in `{crate_name}` [{table_name}]: "
                            f"`{crate_name}` may only depend on {sorted(allowed_internal)}, not `{dep_pkg}`.",
                        )
                    )
            elif crate_name == "gate-core":
                allowed_ext = (
                    GATE_CORE_ALLOWED_EXTERNAL_DEPS | GATE_CORE_ALLOWED_DEV_DEPS
                    if is_dev
                    else GATE_CORE_ALLOWED_EXTERNAL_DEPS
                )
                if dep_pkg not in allowed_ext:
                    violations.append(
                        Violation(
                            rel,
                            1,
                            1,
                            f"Forbidden external dependency `{dep_pkg}` in `gate-core` [{table_name}]. "
                            f"`gate-core` uses a fail-closed allowlist (allowed: {sorted(allowed_ext)}).",
                        )
                    )

    return violations


def check_no_mod_rs(repo_root: Path) -> list[Violation]:
    violations: list[Violation] = []
    search_roots = [repo_root / "src"]
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        for child in sorted(crates_dir.iterdir()):
            src_dir = child / "src"
            if src_dir.is_dir():
                search_roots.append(src_dir)

    for root in search_roots:
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("mod.rs")):
            rel = path.relative_to(repo_root).as_posix()
            violations.append(
                Violation(
                    rel,
                    1,
                    1,
                    "Legacy `mod.rs` is forbidden; use modern Rust module files (`foo.rs` + `foo/bar.rs`).",
                )
            )
    return violations


def check_gate_core_purity_and_layers(repo_root: Path) -> list[Violation]:
    violations: list[Violation] = []
    core_src = repo_root / "crates" / "gate-core" / "src"
    if not core_src.is_dir():
        return violations

    for entry in sorted(core_src.iterdir()):
        rel = entry.relative_to(repo_root).as_posix()
        if entry.is_file():
            if entry.suffix == ".rs" and entry.name != "lib.rs" and entry.stem not in GATE_CORE_ALLOWED_TOP_MODULES:
                violations.append(
                    Violation(
                        rel,
                        1,
                        1,
                        f"Unexpected top-level module `{entry.name}` in `gate-core`; "
                        f"only {sorted(GATE_CORE_ALLOWED_TOP_MODULES)} are allowed.",
                    )
                )
        elif entry.is_dir():
            if entry.name not in GATE_CORE_ALLOWED_TOP_MODULES:
                violations.append(
                    Violation(
                        rel,
                        1,
                        1,
                        f"Unexpected top-level directory `{entry.name}` in `gate-core`; "
                        f"only {sorted(GATE_CORE_ALLOWED_TOP_MODULES)} are allowed.",
                    )
                )

    for rs_file in sorted(core_src.rglob("*.rs")):
        rel_to_src = rs_file.relative_to(core_src)
        rel_to_repo = rs_file.relative_to(repo_root).as_posix()
        src = rs_file.read_text(encoding="utf-8")
        stripped = strip_strings_and_comments(src)
        prod_only = strip_cfg_test_items(stripped)

        for line, col, mod_name in find_submodule_references(
            prod_only, "std", GATE_CORE_FORBIDDEN_STD_MODULES
        ):
            violations.append(
                Violation(
                    rel_to_repo,
                    line,
                    col,
                    f"Forbidden `std::{mod_name}` usage in `gate-core` production code; "
                    f"`gate-core` must remain zero-I/O and pure.",
                )
            )

        parts = rel_to_src.parts
        top_layer: str | None = None
        is_top_file = False
        if len(parts) == 1 and parts[0] != "lib.rs":
            top_layer = rs_file.stem
            is_top_file = True
        elif len(parts) > 1:
            top_layer = parts[0]

        if top_layer in GATE_CORE_FORBIDDEN_INTERNAL_IMPORTS:
            forbidden = GATE_CORE_FORBIDDEN_INTERNAL_IMPORTS[top_layer]
            for line, col, target in find_submodule_references(stripped, "crate", forbidden):
                violations.append(
                    Violation(
                        rel_to_repo,
                        line,
                        col,
                        f"Layer violation in `gate-core::{top_layer}`: cannot reference `crate::{target}`.",
                    )
                )
            if is_top_file:
                for line, col, target in find_submodule_references(stripped, "super", forbidden):
                    violations.append(
                        Violation(
                            rel_to_repo,
                            line,
                            col,
                            f"Layer violation in `gate-core::{top_layer}`: cannot reference `super::{target}`.",
                        )
                    )

    return violations


def check_sibling_adapter_isolation(repo_root: Path) -> list[Violation]:
    violations: list[Violation] = []
    for crate_dir_name in ("gate-inbound", "gate-outbound"):
        src_dir = repo_root / "crates" / crate_dir_name / "src"
        if not src_dir.is_dir():
            continue

        adapters: set[str] = set()
        for entry in src_dir.iterdir():
            if entry.is_file() and entry.suffix == ".rs" and entry.stem not in ("lib", "main"):
                adapters.add(entry.stem)
            elif entry.is_dir():
                adapters.add(entry.name)

        if len(adapters) < 2:
            continue

        for rs_file in sorted(src_dir.rglob("*.rs")):
            rel_to_src = rs_file.relative_to(src_dir)
            parts = rel_to_src.parts
            if len(parts) == 1:
                if parts[0] in ("lib.rs", "main.rs"):
                    continue
                owner = rs_file.stem
                is_top_file = True
            else:
                owner = parts[0]
                is_top_file = False

            siblings = frozenset(a for a in adapters if a != owner)
            if not siblings:
                continue

            rel_to_repo = rs_file.relative_to(repo_root).as_posix()
            stripped = strip_strings_and_comments(rs_file.read_text(encoding="utf-8"))

            for line, col, target in find_submodule_references(stripped, "crate", siblings):
                violations.append(
                    Violation(
                        rel_to_repo,
                        line,
                        col,
                        f"Sibling adapter isolation violation in `{crate_dir_name}::{owner}`: "
                        f"cannot reference `crate::{target}`.",
                    )
                )
            if is_top_file:
                for line, col, target in find_submodule_references(stripped, "super", siblings):
                    violations.append(
                        Violation(
                            rel_to_repo,
                            line,
                            col,
                            f"Sibling adapter isolation violation in `{crate_dir_name}::{owner}`: "
                            f"cannot reference `super::{target}`.",
                        )
                    )

    return violations


def run_all_checks(repo_root: Path) -> list[Violation]:
    violations: list[Violation] = []
    violations.extend(check_workspace_and_manifests(repo_root))
    violations.extend(check_no_mod_rs(repo_root))
    violations.extend(check_gate_core_purity_and_layers(repo_root))
    violations.extend(check_sibling_adapter_isolation(repo_root))
    return violations


def _write_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _create_valid_synthetic_workspace(root: Path) -> None:
    _write_file(
        root / "Cargo.toml",
        """[workspace]
resolver = "3"
members = [
  "crates/gate-core",
  "crates/gate-inbound",
  "crates/gate-outbound",
]

[workspace.package]
version = "0.1.0"
edition = "2024"
rust-version = "1.85"
license = "MIT OR Apache-2.0"

[workspace.lints.rust]
unsafe_code = "forbid"

[workspace.lints.clippy]
all = { level = "deny", priority = -1 }

[package]
name = "ot-mcp-gate"
version = "0.1.0"
edition = "2024"
rust-version = "1.85"
license = "MIT OR Apache-2.0"

[dependencies]
gate-core = { path = "crates/gate-core" }
gate-inbound = { path = "crates/gate-inbound" }
gate-outbound = { path = "crates/gate-outbound" }

[lints]
workspace = true
""",
    )
    _write_file(root / "src" / "main.rs", "fn main() {}\n")

    _write_file(
        root / "crates" / "gate-core" / "Cargo.toml",
        """[package]
name = "gate-core"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true

[dependencies]

[lints]
workspace = true
""",
    )
    _write_file(
        root / "crates" / "gate-core" / "src" / "lib.rs",
        "pub mod application;\npub mod domain;\npub mod ports;\n",
    )
    _write_file(
        root / "crates" / "gate-core" / "src" / "domain.rs",
        """use std::fmt;
use std::time::Duration;

pub fn ok_note() -> &'static str {
    let _ = Duration::from_secs(1);
    let _ = fmt::Error;
    "std::fs::read_to_string"
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_io_is_allowed_in_tests() {
        let _ = std::fs::read("fixture.yaml");
    }
}
""",
    )
    _write_file(
        root / "crates" / "gate-core" / "src" / "ports.rs",
        "use crate::domain;\npub fn p() { let _ = domain::ok_note(); }\n",
    )
    _write_file(
        root / "crates" / "gate-core" / "src" / "application.rs",
        "use crate::{domain, ports};\npub fn a() { let _ = domain::ok_note(); ports::p(); }\n",
    )

    for member in ("gate-inbound", "gate-outbound"):
        _write_file(
            root / "crates" / member / "Cargo.toml",
            f"""[package]
name = "{member}"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true

[dependencies]
gate-core = {{ path = "../gate-core" }}

[lints]
workspace = true
""",
        )

    _write_file(
        root / "crates" / "gate-inbound" / "src" / "lib.rs",
        "pub mod mcp;\npub mod web_ui;\n",
    )
    _write_file(
        root / "crates" / "gate-inbound" / "src" / "mcp.rs",
        "use gate_core::application;\npub fn run() { application::a(); }\n",
    )
    _write_file(
        root / "crates" / "gate-inbound" / "src" / "web_ui.rs",
        "use gate_core::application;\npub fn serve() { application::a(); }\n",
    )

    _write_file(
        root / "crates" / "gate-outbound" / "src" / "lib.rs",
        "pub mod modbus;\npub mod opcua;\n",
    )
    _write_file(
        root / "crates" / "gate-outbound" / "src" / "opcua.rs",
        "use gate_core::ports;\npub fn connect() { ports::p(); }\n",
    )
    _write_file(
        root / "crates" / "gate-outbound" / "src" / "modbus.rs",
        "use gate_core::ports;\npub fn connect() { ports::p(); }\n",
    )


def _assert_case(name: str, setup_fn, expected_substring: str | None) -> list[str]:
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _create_valid_synthetic_workspace(root)
        setup_fn(root)
        violations = run_all_checks(root)
        if expected_substring is None:
            if violations:
                failures.append(f"{name}: expected 0 violations, got {violations}")
        else:
            if not any(expected_substring in v.message for v in violations):
                failures.append(
                    f"{name}: expected violation containing {expected_substring!r}, got {violations}"
                )
    return failures


def run_self_test() -> int:
    failures: list[str] = []

    failures.extend(_assert_case("valid_workspace", lambda _r: None, None))

    def inbound_to_outbound_dev(root: Path) -> None:
        p = root / "crates" / "gate-inbound" / "Cargo.toml"
        p.write_text(
            p.read_text(encoding="utf-8")
            + '\n[dev-dependencies]\noutbound_alias = { package = "gate-outbound", path = "../gate-outbound" }\n',
            encoding="utf-8",
        )

    failures.extend(
        _assert_case(
            "inbound_to_outbound_dev_alias",
            inbound_to_outbound_dev,
            "Forbidden Hexagonal dependency in `gate-inbound`",
        )
    )

    def core_external_dep(root: Path) -> None:
        p = root / "crates" / "gate-core" / "Cargo.toml"
        text = p.read_text(encoding="utf-8").replace(
            "[dependencies]\n", '[dependencies]\ntokio = "1"\n'
        )
        p.write_text(text, encoding="utf-8")

    failures.extend(
        _assert_case(
            "core_external_dep",
            core_external_dep,
            "Forbidden external dependency `tokio` in `gate-core`",
        )
    )

    def missing_lint_inheritance(root: Path) -> None:
        p = root / "crates" / "gate-outbound" / "Cargo.toml"
        text = p.read_text(encoding="utf-8").replace("[lints]\nworkspace = true\n", "")
        p.write_text(text, encoding="utf-8")

    failures.extend(
        _assert_case(
            "missing_lint_inheritance",
            missing_lint_inheritance,
            "must inherit workspace lints strictly",
        )
    )

    def version_mismatch(root: Path) -> None:
        p = root / "Cargo.toml"
        text = p.read_text(encoding="utf-8").replace(
            '[package]\nname = "ot-mcp-gate"\nversion = "0.1.0"',
            '[package]\nname = "ot-mcp-gate"\nversion = "0.2.0"',
        )
        p.write_text(text, encoding="utf-8")

    failures.extend(
        _assert_case(
            "version_mismatch",
            version_mismatch,
            "[package].version",
        )
    )

    def core_std_net_group(root: Path) -> None:
        p = root / "crates" / "gate-core" / "src" / "domain.rs"
        p.write_text("use std::{fmt, net::TcpStream};\n", encoding="utf-8")

    failures.extend(
        _assert_case(
            "core_std_net_group",
            core_std_net_group,
            "Forbidden `std::net` usage in `gate-core`",
        )
    )

    def legacy_mod_rs(root: Path) -> None:
        _write_file(root / "crates" / "gate-core" / "src" / "domain" / "mod.rs", "")

    failures.extend(
        _assert_case(
            "legacy_mod_rs",
            legacy_mod_rs,
            "Legacy `mod.rs` is forbidden",
        )
    )

    def domain_imports_ports(root: Path) -> None:
        p = root / "crates" / "gate-core" / "src" / "domain.rs"
        p.write_text("use crate::{ports, application};\n", encoding="utf-8")

    failures.extend(
        _assert_case(
            "domain_imports_ports",
            domain_imports_ports,
            "Layer violation in `gate-core::domain`",
        )
    )

    def ports_imports_application(root: Path) -> None:
        p = root / "crates" / "gate-core" / "src" / "ports.rs"
        p.write_text("use super::application;\n", encoding="utf-8")

    failures.extend(
        _assert_case(
            "ports_imports_application",
            ports_imports_application,
            "Layer violation in `gate-core::ports`",
        )
    )

    def sibling_adapter_cross_import(root: Path) -> None:
        p = root / "crates" / "gate-outbound" / "src" / "opcua.rs"
        p.write_text("use crate::modbus;\n", encoding="utf-8")

    failures.extend(
        _assert_case(
            "sibling_adapter_cross_import",
            sibling_adapter_cross_import,
            "Sibling adapter isolation violation in `gate-outbound::opcua`",
        )
    )

    if failures:
        for f in failures:
            print(f"SELF-TEST FAILED: {f}", file=sys.stderr)
        return 1

    print("check_architecture.py: all self-tests passed.")
    return 0


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        return run_self_test()

    repo_root = Path(".").resolve()
    violations = run_all_checks(repo_root)
    is_gha = os.environ.get("GITHUB_ACTIONS") == "true"

    for v in violations:
        if is_gha:
            print(f"::error file={v.path},line={v.line},col={v.col}::{v.message}")
        print(f"{v.path}:{v.line}:{v.col}: {v.message}", file=sys.stderr)

    if violations:
        print(
            f"Found {len(violations)} architecture violation(s).",
            file=sys.stderr,
        )
        return 1

    print("Architecture checks passed: workspace DAG, gate-core purity, and module boundaries are valid.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
