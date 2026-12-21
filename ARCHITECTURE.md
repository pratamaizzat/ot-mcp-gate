# Architecture Specification (`ot-mcp-gate`)

`ot-mcp-gate` is structured as a **Hexagonal (Ports & Adapters)** Cargo workspace. Its primary architectural goal is to guarantee at compile time and in CI that no driving interface (MCP server, embedded Web UI, CLI, or future Tauri v2 desktop app) can bypass the security gate pipeline to reach industrial OT protocols or raw storage.

---

## 1. Workspace Crate Topology & Dependency DAG

```mermaid
flowchart TB
    Root["ot-mcp-gate (root binary)<br/>Composition Root · CLI · OS Service"]
    Inbound["crates/gate-inbound<br/>Driving Adapters (MCP, Embedded Web UI)"]
    Outbound["crates/gate-outbound<br/>Driven Adapters (OPC-UA, Modbus, MQTT, YAML, JSONL)"]

    subgraph Core["crates/gate-core (Pure Core · Zero I/O)"]
        App["application<br/>(Gate Pipeline: Policy -> Breaker -> HITL -> Audit)"]
        Ports["ports<br/>(Inbound & Outbound Traits)"]
        Domain["domain<br/>(ISA-95, Policy Rules, Breaker/HITL States, Models)"]
        App --> Ports
        App --> Domain
        Ports --> Domain
    end

    Root --> Inbound
    Root --> Core
    Root --> Outbound
    Inbound --> Core
    Outbound --> Core
```

### Crate Responsibilities & Allowed Edges

| Crate | Role | Allowed Internal Dependencies |
| --- | --- | --- |
| `crates/gate-core` (`ot-mcp-gate-core`) | Pure Hexagonal core: domain models/rules, boundary port traits, and the security gate pipeline. | *None* (`{}`) |
| `crates/gate-inbound` (`ot-mcp-gate-inbound`) | Driving adapters: MCP server and embedded Web UI (`rust-embed` on `127.0.0.1:8787`). Framework-agnostic. | `ot-mcp-gate-core` |
| `crates/gate-outbound` (`ot-mcp-gate-outbound`) | Driven adapters: OT protocol connectors (OPC-UA, Modbus, MQTT/UNS), YAML policy store, and append-only JSONL audit sink. | `ot-mcp-gate-core` |
| `ot-mcp-gate` (root) | Single-binary composition root: CLI parsing, OS service lifecycle (`systemd`, Windows Service), config loading, and manual dependency wiring. | `ot-mcp-gate-core`, `ot-mcp-gate-inbound`, `ot-mcp-gate-outbound` |

**OT Non-Bypass Invariant:** Because `ot-mcp-gate-inbound` cannot depend on `ot-mcp-gate-outbound` (in `dependencies`, `dev-dependencies`, `build-dependencies`, or `target.*` tables), it is a **compile error** for an MCP handler or Web UI endpoint to talk directly to an OT controller or bypass Policy, the PLC Circuit Breaker, the HITL Write Gate, or the JSONL Audit Log.

---

## 2. `gate-core` Purity & Internal Layer Rules

Inside `crates/gate-core/src/`, code is strictly partitioned into three layers:

1. **`domain`** (`domain.rs` / `domain/*.rs`): Pure structs, enums, value objects, and deterministic rules (ISA-95 path validation, fail-closed allowlist evaluation, circuit breaker state machine, HITL approval state machine, audit event models). Depends on **nothing** inside `gate-core`.
2. **`ports`** (`ports.rs` / `ports/*.rs`): Boundary traits defining what the core needs from or exposes to the outside world. May depend on `domain` only.
3. **`application`** (`application.rs` / `application/*.rs`): Gate orchestration pipeline coordinating policy, circuit breaker, HITL approval, audit logging, and OT dispatch. May depend on `domain` and `ports`.

### Zero-I/O & Fail-Closed Dependency Policy

- **External dependency allowlist:** `crates/gate-core/Cargo.toml` enforces a fail-closed external dependency allowlist (`GATE_CORE_ALLOWED_EXTERNAL_DEPS` in `.github/scripts/check_architecture.py`), starting empty (`{}`). Any pure, zero-I/O crate (such as `thiserror` or `serde`) requires explicit maintainer review and an allowlist update before `gate-core` may depend on it. I/O, async-runtime, HTTP, UI, CLI, and protocol crates are permanently prohibited in `gate-core`.
- **Production stdlib I/O ban:** Production code in `gate-core` must not use `std::fs`, `std::net`, `std::env`, `std::process`, or `std::os`. Non-deterministic wall-clock time must go through a `Clock` port trait; pure value types such as `std::time::Duration` are permitted.

---

## 3. Sibling Adapter Isolation

Adapters inside `crates/gate-inbound` (e.g., `mcp`, `web_ui`) and `crates/gate-outbound` (e.g., `opcua`, `modbus`, `mqtt`, `policy_store`, `audit_log`) must remain isolated from one another:

- An adapter module `<A>` must never import a sibling adapter module `<B>`.
- Cross-adapter coordination happens exclusively through `gate-core` ports and the root `ot-mcp-gate` composition root.

---

## 4. Pragmatic Manual Dependency Injection & Composition Root

`ot-mcp-gate` uses explicit, compile-time wiring without DI container frameworks or global mutable singletons:

- **Traits only at real boundaries:** Define port traits in `ot_mcp_gate_core::ports` only for real I/O or swappable boundaries (OT protocol clients, audit sink, policy store, HITL approval channel, clock). Keep pure domain logic as concrete structs and enums.
- **Application wiring:** Prefer `Arc<dyn Port>` at application service boundaries to avoid viral generic type parameters across driving adapters; use static-dispatch generics or enum dispatch only when a specific hot path or closed variant set justifies it.
- **Single composition root:** Concrete adapters are instantiated and wired together only in the root `ot-mcp-gate` binary crate.

---

## 5. Module Layout & Visibility Discipline

- **Modern Rust module files:** Use `foo.rs` + `foo/bar.rs`. Legacy `mod.rs` files are forbidden across the workspace.
- **Tight visibility:** Default to `pub(crate)` for internal helpers and types; expose `pub` items only at intentional crate boundaries with complete `//!` / `///` rustdoc (`RUSTDOCFLAGS="-D warnings"`).
- **Consistent lints:** Root `Cargo.toml` defines `[workspace.lints.rust]` and `[workspace.lints.clippy]`. Every workspace crate must inherit them via `[lints] workspace = true`.

---

## 6. `v0.1.0` to `v0.2.0` Evolution Path

- **`v0.1.0`:** Ships a single binary (`ot-mcp-gate`) bundling the MCP server, embedded Web UI (`rust-embed` on `127.0.0.1:8787`), security gate core, and OT connectors for 24/7 DMZ operation.
- **`v0.2.0` (Planned):** Adds a **Tauri v2** native desktop operator application alongside the embedded Web UI. Because `gate-core` is decoupled from transport and UI frameworks, Tauri v2 commands plug in as an additional driving adapter over `gate-core` without duplicating policy, breaker, HITL, or audit logic.

---

## 7. Automated Enforcement

| Guardrail | Enforced By |
| --- | --- |
| Crate-to-crate dependency isolation (`ot-mcp-gate-inbound` cannot import `ot-mcp-gate-outbound`) | Rust compiler (`Cargo.toml` DAG) + `.github/scripts/check_architecture.py` |
| Workspace topology, `[lints] workspace = true`, root/workspace metadata parity, & non-negotiable `[workspace.lints]` baseline | `.github/scripts/check_architecture.py` |
| Fail-closed `gate-core` external dependency allowlist, `std` aliasing/`std::fs/net/env/process/os` ban, & `build.rs` ban | `.github/scripts/check_architecture.py` |
| `gate-core` internal DAG (`domain` <- `ports` <- `application`) & depth-aware `super::` / sibling adapter isolation | `.github/scripts/check_architecture.py` |
| Modern module layout (no `mod.rs`), no per-crate config overrides, & no `#[path]` / `include!()` smuggling | `.github/scripts/check_architecture.py` |
| Strict Rust/Clippy/doc/comment/test-integrity/supply-chain rules | `Cargo.toml` (`[workspace.lints]`), `clippy.toml`, `deny.toml`, `.github/workflows/ci.yml` |
