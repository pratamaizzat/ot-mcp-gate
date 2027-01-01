# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Add pure, zero-I/O, zero-dependency history query and result value objects in `crates/gate-core/src/domain/history.rs` (exported via `ot_mcp_gate_core::domain::history`): `TimeWindow` (`u64` UTC epoch ms half-open `[start, end)` with checked arithmetic, `from_start_and_span`, `span_ms`, `span`, and `contains`), `HistoryInterval` (non-zero ms bucket width), exhaustive `HistoryAggregate` (`Average`, `Minimum`, `Maximum`, `Count`, `StandardDeviation`) and `HistoryQuality` (`Good`, `Uncertain`, `Bad`) enums without wildcard matches, `MaxPoints` (`1..=MAX_HISTORY_POINTS_CEILING`, `5_000`), `HistorySample`, `HistorySeries`, and `AggregateBucket` carrying `truncated: bool`, reusing `GateError::BoundsViolation` on invalid inputs, plus unit tests and `proptest` coverage in `tests/integration_proptest_history.rs` (#52).
- Support OPC-UA namespace URI addressing (`nsu=<namespace-uri>;<i|s|g|b>=<id>`) alongside numeric `ns=<index>;...` node IDs. Add `NODE_SERVER_NAMESPACE_ARRAY` (`2255`), bounded `Variant::StringArray` (`0x8C`) decoding/encoding, shared `UaNodeIdentifier` / `UaNodeTarget` parsing (preserving embedded semicolons in string identifiers), and strict fail-closed `NamespaceTable` validation rejecting empty, null, malformed, or ambiguous/duplicate URI entries. Resolve `NamespaceArray` lazily once per `OpcuaSession` without reusing indexes or `node_types` cache entries across sessions, preserve #43 `write_dispatched` no-retry safety on post-send write drops/timeouts, and document `nsu=` usage and `ns=` index instability in `README.md` (#44).

### Fixed

- Add operational asset health telemetry across core, MCP, and the embedded Web UI while keeping legacy `healthy: bool` backwards-compatible (reflecting only whether the circuit breaker is closed): introduce `BreakerStatusSnapshot::consecutive_failures` and `AssetHealthStatus` (`unknown`, `healthy`, `degraded`, `unhealthy`) in `crates/gate-core`, track `last_success_at_utc_ms` per asset on real OT read/write successes (excluding coalesced cache hits; resetting to `unknown` on new assets or endpoint/connection changes during policy reload), expose additive `health_status`, `consecutive_failures`, and `last_success_at_utc_ms` in MCP `list_assets` (with clarified tool description) and Web UI `/api/overview` + `/api/assets`, and render semantic `HEALTH` badges (with neutral `.pill-neutral` for `UNKNOWN`) and `Last OK` timestamps in the Overview table and Asset Browser (#40).
- Scope generated HITL approval IDs to a 128-bit per-process/per-instance `ApprovalBootId` (`req_<32-lowercase-hex-boot-id>_<seq>`) so approvals no longer restart at `req_1` and collide across restarts in the append-only JSONL audit log or alias pre-restart `get_approval_status` lookups. Generate OS CSPRNG boot IDs via `getrandom::fill` in `src/bootstrap.rs` (failing closed on RNG failure) injected through `GateConfig::with_approval_boot_id`, keep `crates/gate-core` zero-dependency and zero-I/O with a `std::collections::hash_map::RandomState` default in `HitlCoordinator::new()`/`Default::default()`, and fix `HitlCoordinator::default()` starting sequence numbers at `0` (#42).
- Accept exact whole-number `Int64` write values (`|n| <= 2^53`) for `float64` tags by losslessly normalizing them via `TagValue::coerce_for_write` in `GateService::write_tag` before `ValueBounds::check`, audit logging, and HITL approval creation; fail closed with `GateError::TypeMismatch` (`AuditEvent::BoundsDenied`) for non-exact integers (`|n| > 2^53`) and `float64` values targeting `int64` tags. Drop the overlapping `{ "type": "integer" }` branch from the MCP `write_tag` `inputSchema` `value.oneOf` so whole numbers pass strict JSON Schema validation (#41).
- Prevent OPC-UA approved writes from being retried when the wire outcome is unknown: track `WriteRequest` dispatch across encoding, socket transmission, and timeout handling so post-send transport drops, decode failures, and timeouts close/evict the session and return `GateError::WriteOutcomeUnknown` without resending, while preserving single bounded retry for pre-send failures (`DataType` discovery/encoding), explicit dead-session/channel rejections (including UA-TCP `ERR` frames), and idempotent reads. Record `AuditEvent::WriteOutcomeUnknown` (`"type": "write_outcome_unknown"` in JSONL audit logs, `("HITL", "OUTCOME_UNKNOWN")` in audit query), invalidate the `ReadCoalescer` entry for the target tag, and expose `"write_outcome_unknown"` in MCP tool errors and HTTP `502` Web UI API errors (#43).
- Replace expired or invalid OPC-UA sessions automatically instead of failing reads and approved writes with `BadSessionIdInvalid` until restart: classify dead session/channel status codes (`0x8022_0000`, `0x8025_0000`, `0x8026_0000`, `0x8027_0000`, `0x8086_0000`) via typed `StatusCode::is_dead_session_or_channel` across both `ServiceFault` and `ResponseHeader.service_result` with a single bounded reconnect-and-retry, and honor `CreateSessionResponse.revised_session_timeout` by proactively replacing idle-expired sessions at 75% of the revised timeout before issuing the next request (#39).

## [0.2.1] - 2026-12-28

### Fixed

- Fix `CTRL+C` / `SIGTERM` shutdown hang when Web UI (`/api/events`) or MCP Streamable HTTP (`GET /mcp`) SSE clients are connected by making both SSE streams shutdown-aware, adding a bounded 3s graceful-shutdown drain timeout, wiring `SIGINT`/`SIGTERM` cleanly in `--stdio` mode, bounding Tokio runtime shutdown (`1s`), bounding OPC-UA (`1s`) and MQTT (`2s` + interruptible reconnect) connector shutdowns, and making stderr tracing output best-effort so a closed stderr pipe cannot panic the shutdown task.

## [0.2.0] - 2026-12-27

### Added

- Add pure-Rust PKI bootstrap CLI subcommands (`ot-mcp-gate pki init` and `ot-mcp-gate pki inspect`) generating OPC-UA/mTLS RSA keypairs (`0o600` private keys on Unix), DER+PEM application instance certificates with `SubjectAltName` URIs/DNS/IPs, `--csr` PKCS#10 requests for enterprise OT CAs, and SHA-1/SHA-256 thumbprint inspection.

### Changed

- Bump workspace MSRV (`rust-version`) and builder image from Rust `1.85` to `1.101`.
- Harden outbound OT connection security policy & configuration (Phase 1): add host-only `--connections` profiles and `--certs-dir` path jailing, fail-closed `AssetPolicy` transport validation (`connection_profile` or explicit `allow_insecure_plaintext: true`), `modbuss://` scheme recognition, per-asset `OtConnector::read_asset`/`write_asset` routing, DMZ IP/CIDR egress guardrails, and `transport_security` posture metadata on write audit events.
- Implement pure-Rust modern OPC-UA security & session pooling (Phase 2) without OpenSSL: add `Basic256Sha256`, `Aes128_Sha256_RsaOaep`, and `Aes256_Sha256_RsaPss` (`Sign` & `SignAndEncrypt`), RSA-2048+ X.509/SAN validation and certificate pinning, encrypted `UserNameIdentityToken`, `X509IdentityToken` with `userTokenSignature`, dynamic `GetEndpoints` / `UserTokenPolicy.policyId` negotiation (#25), multi-chunk `'C'`/`'F'`/`'A'` UA-TCP framing (#21), real UTC FILETIME timestamps and `auditEntryId` support (#22), `ServiceFault` (`NodeId 397`) decoding (#23), and persistent SecureChannel/Session pooling with 75%-lifetime token renewal and graceful shutdown.
- Implement MQTT username/password authentication, mTLS client certificates, configurable TLS 1.2/1.3 floor and SNI `server_name`, and automatic exponential-backoff reconnect/resubscription (Phase 3).
- Implement Modbus/TCP Security (MBAPS TLS 1.2/1.3 with optional mTLS for `modbuss://` and `modbus+tls://`) and fail-closed broadcast unit ID `0` guard (`allow_broadcast_unit_id`) (Phase 4).

### Fixed

- Support `SByte`, `Byte`, and `UInt64` OPC-UA `Variant` reads (failing closed on `UInt64 > i64::MAX`), plus automatic target-width `WriteRequest` narrowing across all 12 built-in OPC-UA scalar types (including `Int32` and `Float`) via session-cached `AttributeId::DataType` (`14`) discovery (#24).
- Normalize OPC-UA endpoint URIs to the standard `opc.tcp://` transport scheme in UA-TCP `HEL` and `CreateSessionRequest` messages, and accept `opc.tcp://` alongside `opcua://` in YAML policy endpoints (#17).
- Support all six OPC 10000-6 `NodeId` binary encodings—adding `Guid` (`0x04`) and `ByteString` (`0x05`) alongside `ns=<u16>;g=<uuid>` and `ns=<u16>;b=<base64>` string forms—plus `ExpandedNodeId` decoding in `ExtensionObject` so `CreateSessionResponse.authenticationToken` and `sessionId` work with `async-opcua`, `UA-.NETStandard`, `open62541`, and `Eclipse Milo` (#18).

## [0.1.1] - 2026-12-22

### Changed

- Namespaced the three workspace library crates to `ot-mcp-gate-core`, `ot-mcp-gate-inbound`, and `ot-mcp-gate-outbound` (keeping `crates/gate-{core,inbound,outbound}` directory paths unchanged) for crates.io publishing, and added `documentation` links to their manifests.
- Added a SHA-pinned crates.io Trusted Publishing (`OIDC`) job (`publish-crates`) to `.github/workflows/release.yml` for future `v*` tag releases, publishing in strict Hexagonal DAG order.

## [0.1.0] - 2026-12-21

### Added

- Initial project scaffolding, dual licensing (`MIT OR Apache-2.0`), CI workflow, and community documentation.
- Strict Rust/Clippy safety and anti-slop lints (`Cargo.toml`, `clippy.toml`, `rustfmt.toml`, `.editorconfig`), including `"forbid"` on zero-exception lints (`allow_attributes`, `todo`, `unimplemented`, `dbg_macro`, `cfg_not_test`, `mem_forget`, `unnecessary_safety_comment`, `assertions_on_result_states`), `wildcard_enum_match_arm`, `as_conversions`, `arithmetic_side_effects`, `unused_result_ok`, `iter_over_hash_type`, `error_impl_error`, `shadow_unrelated`, `unused_doc_comments`, and `std::thread::sleep` ban in `clippy.toml`.
- Hard CI gates for non-doc comment banning (`.github/scripts/check_no_inline_comments.py`), test-integrity ratchet & `#[ignore]`/`#[cfg(any())]` banning (`.github/scripts/check_test_integrity.py`), unused dependencies (`cargo-machete`), and PR diff mutation testing (`cargo-mutants --in-diff`).
- `cargo-deny` v2 supply-chain policy (`deny.toml`) and CI checks for MSRV (`1.85`), `cargo-deny`, and `rustdoc`.
- SHA-pinned GitHub Actions workflows, release tag/version verification, `aarch64-unknown-linux-musl` packaging, and build provenance attestations.
- `AGENTS.md` engineering/OT-safety contract, `TODOS.md` deferred hardening backlog, `.github/CODEOWNERS`, and OT non-SIS safety disclaimers.
- Hexagonal Cargo Workspace foundation (`crates/gate-core`, `crates/gate-inbound`, `crates/gate-outbound`, and root `ot-mcp-gate` composition root) with centralized `[workspace.lints]`, `ARCHITECTURE.md` specification, and automated CI boundary/purity guardrail (`.github/scripts/check_architecture.py`).
- Crate-scoped `AGENTS.md` contracts in `crates/gate-core`, `crates/gate-inbound`, and `crates/gate-outbound` for parallel agent and contributor workflows.
- Milestone M1 (`crates/gate-core`): pure zero-I/O, zero-dependency Hexagonal core implementing `Isa95Path`/`Isa95Prefix` 2–5 segment validation, strong `TagValue`/`FiniteF64`/`ValueBounds` with bit-exact `i64`/`f64` bounds checks, fail-closed `Policy` with `read_only` master kill-switch, deterministic `RateLimiter` and `CircuitBreaker` state machines, single-use monotonic `HitlRequest` and `HitlCoordinator`, structured `AuditEvent` models, zero-dep `BoxFuture` async boundary port traits (including `!Send` `compile_fail` doctest), read-only `ReadCoalescer`, and `GateService` implementing `GateInbound` with fail-closed audit-before-execution.
- Root integration and `proptest` suites (`tests/integration_proptest_isa95_policy.rs`, `tests/integration_hitl_gate.rs`, `tests/integration_audit_pipeline.rs`, `tests/integration_security_fail_closed.rs`, `tests/integration_security_read_only_killswitch.rs`) keeping `crates/gate-core` at zero external dependencies and zero dev-dependencies.
- CI quality gates: `cargo-nextest --no-tests=fail`, `cargo test --doc`, and a `Coverage` job running `cargo-llvm-cov --fail-under-lines 85` with a non-decreasing PR coverage ratchet.
- Hardened `.github/scripts/check_no_inline_comments.py` to also reject requirement ID patterns (`FR-*`, `NFR-*`, `SEC-*`, and `AC-*` variants) in Rust comments, and stripped all such citations from `gate-core` and root integration test rustdoc.
- Milestone M2 (`crates/gate-outbound`): all seven sibling-isolated outbound driven adapters implementing `gate-core::ports` traits: `SystemClock` (`clock.rs`), deterministic `SimConnector` (`sim.rs`), fail-closed `YamlPolicyStore` via `yaml-rust2` with strict unknown-key rejection and atomic temp+`sync_all`+rename persistence (`policy_store.rs`), append-only 1-based SHA-256 hash-chained `JsonlAuditLog` and `verify_audit_log` with fail-closed startup recovery (`audit_log.rs`), pure-Rust Modbus TCP `ModbusConnector` via `tokio-modbus` (`modbus.rs`), pure-Rust MQTT/MQTTS v3.1.1 and v5 `MqttConnector` via `rumqttc` packet codecs + `tokio-rustls`/`rustls` (`ring`) (`mqtt.rs`), and pure-Rust UA-TCP binary `OpcuaConnector` implementing the M2 fallback contract (`opcua.rs`).
- Root outbound integration test suites (`tests/integration_policy_store.rs`, `tests/integration_audit_log.rs`, `tests/integration_outbound_modbus.rs`, `tests/integration_outbound_mqtt.rs`, `tests/integration_outbound_opcua.rs`) exercising atomic YAML persistence, hash-chain tamper detection, and in-process mock Modbus TCP, plain/TLS MQTT, and UA-TCP servers.
- Milestone M3 (`crates/gate-inbound`): sibling-isolated inbound driving adapters strictly depending on `gate-core` only: MCP JSON-RPC 2.0 server (`mcp.rs`) over Streamable HTTP (`127.0.0.1:8788`, `Mcp-Session-Id`, constant-time Bearer auth, pre-bind non-loopback refusal) and framing-isolated `--stdio` exposing all 6 gated tools (`list_assets`, `list_tags`, `read_tag`, `read_tags`, `write_tag`, `get_approval_status`); and embedded offline-first `axum` operator Web UI (`web_ui.rs`, `127.0.0.1:8787`) serving strictly 3 `rust-embed` static assets (`index.html`, `app.css`, `app.js`, zero Node/CDN), real-time SSE `/api/events` (`WebUiEventHub` implementing `ApprovalNotifier`), `Host`/CSRF middleware, non-loopback constant-time Bearer/`HttpOnly; SameSite=Strict` session cookie auth, mandatory trimmed non-empty `operator_id` sign-off, persistent non-SIS/non-SIL safety banner, all 5 operator views, 3-stage HITL flow, and all 10 fail-closed error states, plus `PolicyYamlCodec` and `AuditLogQuery` boundary traits.
- Read-only `GateInbound` inspection snapshots (`AssetHealth`, `current_policy`, `asset_health`) in `crates/gate-core` and root inbound integration test suites (`tests/integration_inbound_mcp_{http,stdio,tools}.rs`, `tests/integration_inbound_webui{,_sse,_views,_csrf,_operator_signoff}.rs`).
- Milestone M4 (`ot-mcp-gate` composition root, CLI, OS service, packaging, and E2E suite): manual `Arc<dyn Port>` dependency wiring with zero DI frameworks or global mutable singletons (`src/bootstrap.rs` + `src/bootstrap/{connector,adapters,audit_query}.rs`) with lazy per-endpoint MQTT connection reuse and pre-bind listener atomicity; `clap` builder CLI (`src/cli.rs`, `src/config.rs`, `src/main.rs`) supporting bare/`run`, `demo`, `init`, `validate`, `audit verify`, and `service <install|uninstall|status>` (`systemd` on Linux and Windows SCM on Windows via `windows-service`), hardened `packaging/systemd/ot-mcp-gate.service` bundled into `.deb` and `.rpm` metadata in `Cargo.toml`, multi-stage static musl non-root `Dockerfile` (`gcr.io/distroless/static-debian12:nonroot`) + `.dockerignore`, and full-binary E2E test suite (`tests/e2e_*.rs`).

### Changed

- Sped up CI `Mutation Testing (PR Diff)` by sharding across a 4-way matrix (`--sharding round-robin`) with `--jobs 2` and `--test-tool=nextest`, preserving the required `Mutation Testing (PR Diff)` check name via an aggregator job, and colocated inbound integration tests under `crates/gate-inbound/tests/` so `cargo-mutants` executes them on every `gate-inbound` mutant.
- Tightened `deny.toml` (`[bans].deny`) to explicitly ban `openssl` and `openssl-sys`, enforcing pure-Rust TLS (`rustls` + `ring`) across all configured targets.
- Hardened lint and guardrail enforcement: replaced blanket `clippy::nursery` with cherry-picked high-signal nursery lints (`fallible_impl_from`, `significant_drop_in_scrutinee`, `future_not_send`, etc.), added `print_stdout`, `print_stderr`, `missing_docs`, and `exit = "forbid"`, hardened `.github/scripts/check_architecture.py` and `.github/scripts/check_test_integrity.py` against bypass vectors, and updated `.github/CODEOWNERS`.

[Unreleased]: https://github.com/pratamaizzat/ot-mcp-gate/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/pratamaizzat/ot-mcp-gate/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/pratamaizzat/ot-mcp-gate/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/pratamaizzat/ot-mcp-gate/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/pratamaizzat/ot-mcp-gate/releases/tag/v0.1.0
