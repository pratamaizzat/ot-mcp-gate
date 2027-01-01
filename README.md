# ot-mcp-gate

[![CI](https://github.com/pratamaizzat/ot-mcp-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/pratamaizzat/ot-mcp-gate/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/ot-mcp-gate.svg)](https://crates.io/crates/ot-mcp-gate)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

A lightweight, single-binary **MCP server and OT/IT DMZ security gate** with an embedded Web UI (`rust-embed`) that sits between MCP-compatible AI agents and industrial OT data sources (OPC-UA, Modbus, MQTT/UNS).

> **Status:** `v0.2.1` is released on [GitHub Releases](https://github.com/pratamaizzat/ot-mcp-gate/releases) and [crates.io](https://crates.io/crates/ot-mcp-gate) across all four workspace crates (`ot-mcp-gate-core`, `ot-mcp-gate-outbound`, `ot-mcp-gate-inbound`, and root `ot-mcp-gate`).

> [!CAUTION]
> **Safety & Operational Disclaimer (Non-SIS / Non-SIL):** `ot-mcp-gate` is a software defense-in-depth proxy for OT/IT DMZ deployments—it is **not** a Safety Instrumented System (SIS) or SIL-rated control. Never use `ot-mcp-gate` to replace or bypass physical PLC/DCS hardware interlocks, emergency stops, or certified safety barriers. Prior to `v1.0.0`, treat this software as experimental and evaluate it only in isolated or non-critical testbeds.

## Why `ot-mcp-gate`?

Letting AI agents query plant-floor telemetry from sensors, PLCs, SCADA, DCS, and event servers unlocks faster diagnostics and operational visibility—but exposing raw industrial protocols (Modbus, OPC-UA, MQTT) directly to an LLM is an OT security nightmare. A hallucinated write, an unthrottled polling loop, or unrestricted tag browsing can disrupt physical equipment.

Production industrial MCP deployments also face two hard operational realities:

1. **24/7 DMZ Isolation:** The proxy must stay running 24/7 on a DMZ or data layer separate from the PLCs so AI clients never reach controllers directly.
2. **Operator Visibility & Control:** Human operators still need a clear visual surface to inspect scoped permissions, review audit logs, and approve any proposed write actions.

`ot-mcp-gate` solves both by bundling the MCP server, guardrail gate, and embedded Web UI (`:8787`) into a single binary built for **Windows 10/11 IoT**, **Windows Server**, and **Enterprise Linux (Ubuntu, Debian, RHEL)**.

## Architecture

See [ARCHITECTURE.md](ARCHITECTURE.md) for the Hexagonal Cargo Workspace boundaries (`ot-mcp-gate-core`, `ot-mcp-gate-inbound`, `ot-mcp-gate-outbound`, and root `ot-mcp-gate`) and automated enforcement rules.

```text
+-----------------------+
|  MCP-Compatible Agent |
+-----------+-----------+
            | MCP (tool calls)
            v
+------------------------------------------------------------------+
|  ot-mcp-gate (OT/IT DMZ · MCP Server + Gate · Web UI :8787)      |
|                                                                  |
|  1. ISA-95 Allowlist Policy Engine (read-only YAML default)      |
|  2. PLC Circuit Breaker (rate-limiting & request coalescing)     |
|  3. HITL Write Gate (pauses writes until operator approval)      |
|  4. Immutable JSONL Audit Log (calls, tags, results, sign-off)   |
+-----------+--------------------------------------+---------------+
            |                                      |
            | Approved / throttled reads/writes    | Approval request
            v                                      v
+-------------------------------+   +------------------------------+
|  Plant Floor / OT Zone        |   |  Operator Approval           |
|  (OPC-UA, Modbus, MQTT / UNS) |   |  (Web UI / integrated app)   |
+-------------------------------+   +------------------------------+
```

## Core Features

- **ISA-95 Allowlist Policy Engine:** Read-only by default with declarative YAML policies (also editable via the embedded Web UI) mapped to ISA-95 asset hierarchies (`enterprise/site/area/work-center/work-unit`).
- **PLC Protection Circuit Breaker:** Strict polling rate limits and request coalescing so a looping agent cannot DDoS a 15-year-old PLC.
- **Human-in-the-Loop (HITL) Write Gate:** Intercepts any write or setpoint tool call and pauses execution until an operator approves via the embedded Web UI or an integrated approval app.
- **Immutable JSONL Audit Logs:** Append-only JSONL records capturing every prompt tool call, resolved tag, response, and operator sign-off.
- **Single-Binary + Embedded Web UI:** Self-contained Rust binary powered by `rust-embed`, designed for low-footprint deployment in the OT/IT DMZ.

## Policy Example (`v0.2.0` Strict Schema)

```yaml
default_mode: read_only

circuit_breaker:
  max_polls_per_second: 2
  burst: 4
  failure_threshold: 3
  cooldown_ms: 30000
  coalesce_window_ms: 500

assets:
  - path: acme/jakarta/packaging/line-1/filler-01
    endpoint: opc.tcp://plc-filler-01.ot.local:4840 # opcua:// is also accepted and normalized to opc.tcp:// on the wire
    connection_profile: plc-filler-01 # resolves PKI/credentials/egress from host-only --connections YAML
    tags:
      - name: line_speed_rpm
        node: "nsu=urn:plant:filler;s=Filler01.SpeedRPM" # preferred: stable across restarts (i=, s=, g=, b=)
        data_type: float64
        access: read
        units: rpm
      - name: target_setpoint_rpm
        node: "ns=2;s=Filler01.TargetRPM" # numeric ns= indexes remain supported but can change on restart
        data_type: float64
        access: write
        approval: hitl_required
        units: rpm
        bounds:
          min: 0.0
          max: 1200.0
```

> **OPC-UA Namespace Addressing:** Prefer `nsu=<namespace-uri>;<i|s|g|b>=<id>` in policy `node` fields. When a session first accesses an `nsu=` tag, `ot-mcp-gate` reads `Server_NamespaceArray` (`ns=0;i=2255`) for that session and resolves the URI to its current index—never reusing indexes or cached `DataType` entries across sessions, and failing closed if the URI is missing, null, malformed, or ambiguous. Numeric `ns=<index>;...` addresses remain supported, but aside from namespace `0`, OPC-UA namespace indexes can change across server restarts or configuration changes.

Credentials, certificates, and DMZ IP egress allowlists stay isolated outside Web-UI-editable `policy.yaml` in a host-only `connections.yaml` passed via `--connections ./connections.yaml --certs-dir ./certs`:

```yaml
egress:
  allow_loopback: false
  allowed_cidrs: ["10.20.0.0/16"]

profiles:
  plc-filler-01:
    protocol: opcua
    allowed_endpoints: ["opc.tcp://plc-filler-01.ot.local:4840"]
    security_policy: basic256sha256 # or aes128_sha256_rsaoaep, aes256_sha256_rsapss
    security_mode: sign_and_encrypt
    client_cert_path: "client/gate.der"
    client_key_path: "client/gate.key"
    server_trust_cert_path: "trusted/plc-filler-01.der"
    expected_server_app_uri: "urn:plc-filler-01:opcua"
    auth:
      type: username_password # or x509 / anonymous
      username: "ot-mcp-gate"
      password_env: "OT_MCP_GATE_OT_FILLER_PASSWORD"

  broker-uns:
    protocol: mqtts
    allowed_endpoints: ["mqtts://uns-broker.ot.local:8883"]
    tls:
      ca_cert_path: "trusted/uns-ca.pem"
      client_cert_path: "client/gate.pem"
      client_key_path: "client/gate.key"
      server_name: "uns-broker.ot.local"
      min_tls_version: "1.3"
    auth:
      type: username_password
      username: "ot-mcp-gate"
      password_env: "OT_MCP_GATE_OT_MQTT_PASSWORD"

  mbaps-meter:
    protocol: modbuss
    allowed_endpoints: ["modbuss://meter-01.ot.local:802/1"]
    allow_broadcast_unit_id: false # fail-closed guard against unit ID 0 broadcast writes
    allow_reserved_unit_ids: false # fail-closed guard against reserved unit IDs 248..=255
    tls:
      ca_cert_path: "trusted/modbus-ca.pem"
      client_cert_path: "client/gate.pem"
      client_key_path: "client/gate.key"
```

## CLI Quick Start

```sh
# Generate an OPC-UA / OT mTLS client keypair (or pass --csr for an enterprise CA)
ot-mcp-gate pki init --out-dir ./certs/client --name gate
# Then copy ./certs/client/gate.der to your OPC-UA server's trusted cert store
# (e.g., UA-EdgeTranslator / Ignition / Kepware PKI/trusted/certs)
ot-mcp-gate pki init --out-dir ./certs/client --name gate --csr
ot-mcp-gate pki inspect --cert ./certs/client/gate.der

# Generate a fail-closed starter policy (default_mode: read_only)
ot-mcp-gate init --output ./policy.yaml

# Strictly validate policy + connections + jailed PKI files without starting listeners
ot-mcp-gate validate \
  --policy ./policy.yaml \
  --connections ./connections.yaml \
  --certs-dir ./certs

# Run immediately with the built-in sim:// plant simulator (read-only by default)
ot-mcp-gate demo

# Run in production (bare `ot-mcp-gate` is identical to `ot-mcp-gate run`)
ot-mcp-gate run \
  --policy ./policy.yaml \
  --connections ./connections.yaml \
  --certs-dir ./certs \
  --audit-log ./audit.jsonl \
  --ui-bind 127.0.0.1:8787 \
  --mcp-bind 127.0.0.1:8788 \
  --hitl-timeout-secs 120

# Run MCP over stdio framing (tracing routed to stderr)
ot-mcp-gate run --policy ./policy.yaml --audit-log ./audit.jsonl --stdio

# Verify SHA-256 hash-chain integrity of a JSONL audit log
ot-mcp-gate audit verify --audit-log ./audit.jsonl

# Manage OS service lifecycle (systemd on Linux, Windows SCM on Windows)
ot-mcp-gate service install
ot-mcp-gate service status
ot-mcp-gate service uninstall
```

### Environment Variables

| Variable | Purpose |
| --- | --- |
| `OT_MCP_GATE_POLICY` | Default path for `--policy` |
| `OT_MCP_GATE_CONNECTIONS` | Default path for `--connections` |
| `OT_MCP_GATE_CERTS_DIR` | Default root directory for `--certs-dir` |
| `OT_MCP_GATE_OT_*` | Required prefix for OT connector credential env vars referenced in `connections.yaml` |
| `OT_MCP_GATE_AUDIT_LOG` | Default path for `--audit-log` |
| `OT_MCP_GATE_UI_TOKEN` | Required bearer/session token when `--ui-bind` is non-loopback |
| `OT_MCP_GATE_MCP_TOKEN` | Required bearer token when `--mcp-bind` is non-loopback |

### Docker (Non-Root Static Musl Image)

```sh
docker build -t ot-mcp-gate:0.2.1 .
docker run --rm -p 127.0.0.1:8787:8787 -p 127.0.0.1:8788:8788 \
  -v "$(pwd)/policy.yaml:/etc/ot-mcp-gate/policy.yaml:ro" \
  -v "$(pwd)/connections.yaml:/etc/ot-mcp-gate/connections.yaml:ro" \
  -v "$(pwd)/certs:/etc/ot-mcp-gate/certs:ro" \
  -v "$(pwd)/audit:/var/lib/ot-mcp-gate" \
  ot-mcp-gate:0.2.1 run \
  --policy /etc/ot-mcp-gate/policy.yaml \
  --connections /etc/ot-mcp-gate/connections.yaml \
  --certs-dir /etc/ot-mcp-gate/certs \
  --audit-log /var/lib/ot-mcp-gate/audit.jsonl
```

## Roadmap

- **`v0.1.x`:** Single-binary MCP server & OT/IT DMZ security gate, embedded Web UI (`rust-embed` on `:8787`), Windows Service / `systemd` / Docker support, ISA-95 allowlist policy engine, PLC circuit breaker & request coalescing, HITL write gate, OPC-UA / Modbus / MQTT connectors, and hash-chained JSONL audit logs.
- **`v0.2.x` (Current):** Production-hardened outbound OT transport security—host-only `--connections` + `--certs-dir` secret/cert isolation, fail-closed plaintext opt-in, DMZ IP/CIDR egress guardrails, pure-Rust OPC-UA `Basic256Sha256` / `Aes128_Sha256_RsaOaep` / `Aes256_Sha256_RsaPss` (`Sign` & `SignAndEncrypt`) + session pooling + full `NodeId` and scalar width support, MQTT auth/mTLS/TLS 1.3/auto-reconnect, Modbus/TCP Security (MBAPS TLS + broadcast guard), and pure-Rust `ot-mcp-gate pki init`/`inspect`.
- **Next (`#26`):** Decoupled read-only `HistoryConnector` & `AlarmConnector` ports (OPC-UA Part 11 HA & Part 9 A&C with AI-safe aggregation/window guardrails), W3C WoT / OPC-UA policy onboarding (`init --from-wot` / `--from-opcua`), and Purdue Level 2–3 (`UA-EdgeTranslator` / Kepware / Ignition) + Level 3.5 reference architecture docs.

## Deployment & Installation

> [!NOTE]
> Prebuilt `v0.2.1` release artifacts are available on [GitHub Releases](https://github.com/pratamaizzat/ot-mcp-gate/releases), and the crate is published on [crates.io](https://crates.io/crates/ot-mcp-gate) (`cargo install ot-mcp-gate --locked`).

Download the release artifact for your platform from [GitHub Releases](https://github.com/pratamaizzat/ot-mcp-gate/releases):

### Windows (Windows 10/11 IoT & Windows Server)

1. Download `ot-mcp-gate-*-x86_64-pc-windows-msvc.zip` and extract it.
2. Double-click `ot-mcp-gate.exe` to run—or install it as a 24/7 Windows Service with one flag:

   ```powershell
   ot-mcp-gate service install
   ```

3. Open **`http://localhost:8787`** to manage everything visually: connection status, live tag browser, read-only/HITL policy toggles, and real-time MCP tool-call logs.

### Linux (Ubuntu, Debian, RHEL & Enterprise Linux)

- **Ubuntu / Debian (`.deb`):**

  ```sh
  sudo apt install ./ot-mcp-gate_*.deb
  ```

- **RHEL / Rocky / Alma (`.rpm`):**

  ```sh
  sudo dnf install ./ot-mcp-gate-*.rpm
  ```

- **Generic Linux Static Binary (`x86_64-unknown-linux-musl` & `aarch64-unknown-linux-musl`):** Works across Ubuntu, Debian, RHEL, and ARM64 industrial edge gateways without `glibc` version mismatches.

  ```sh
  tar -xzf ot-mcp-gate-*-x86_64-unknown-linux-musl.tar.gz
  # Or for ARM64 edge gateways:
  tar -xzf ot-mcp-gate-*-aarch64-unknown-linux-musl.tar.gz
  ```

Run the same binary 24/7 via **`systemd`** or **Docker**, then open its Web UI securely from your Windows laptop over the OT/IT DMZ or an SSH tunnel:

```sh
ssh -L 8787:127.0.0.1:8787 user@dmz-host
# Then open http://localhost:8787 in your browser
```

### Verify Integrity & Build Provenance (recommended for OT/DMZ transfers)

```sh
sha256sum -c SHA256SUMS.txt
gh attestation verify ot-mcp-gate-* --owner pratamaizzat
```

### Build from Source / Cargo

```sh
cargo install ot-mcp-gate --locked
```

### From source

Requires Rust 1.101 or later (Edition 2024).

```sh
git clone https://github.com/pratamaizzat/ot-mcp-gate.git
cd ot-mcp-gate
cargo install --path . --locked
```

## Development

```sh
# Format check
cargo fmt --all -- --check

# Lint with Clippy
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings

# Run tests
cargo test --workspace --locked --all-targets --all-features

# Check rustdoc builds without warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --no-deps --all-features

# Check dependency advisories, bans, and licenses (requires cargo-deny)
cargo deny check

# Verify no non-doc comments exist in Rust source
python3 .github/scripts/check_no_inline_comments.py

# Verify no #[ignore] or #[cfg(any())]/#[cfg(false)] test-disabling attributes
python3 .github/scripts/check_test_integrity.py scan-attrs

# Verify Hexagonal workspace boundaries and gate-core purity
python3 .github/scripts/check_architecture.py
```

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md), our architecture rules in [ARCHITECTURE.md](ARCHITECTURE.md), our engineering rules in [AGENTS.md](AGENTS.md), and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

## Security

To report a security vulnerability privately, please see [SECURITY.md](SECURITY.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
