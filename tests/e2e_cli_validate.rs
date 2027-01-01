//! End-to-end tests for `ot-mcp-gate validate`.

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    use tempfile::tempdir;

    const BIN: &str = env!("CARGO_BIN_EXE_ot-mcp-gate");

    #[test]
    fn validate_accepts_valid_policy_and_rejects_every_invalid_variant() {
        let dir = tempdir().unwrap();
        let valid_path = dir.path().join("valid.yaml");
        let init_status = Command::new(BIN)
            .args(["init", "--output", valid_path.to_str().unwrap()])
            .status()
            .unwrap();
        assert!(init_status.success());

        let ok = Command::new(BIN)
            .args(["validate", "--policy", valid_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(ok.status.success());

        let missing = Command::new(BIN)
            .args([
                "validate",
                "--policy",
                dir.path().join("nope.yaml").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!missing.status.success());

        let cases = [
            ("malformed.yaml", "default_mode: [unclosed"),
            (
                "unknown_field.yaml",
                "default_mode: read_only\nallow_all: true\nassets: []\n",
            ),
            (
                "bad_isa95.yaml",
                "default_mode: read_only\nassets:\n  - path: Enterprise/Site\n    endpoint: sim://r\n    tags: []\n",
            ),
            (
                "inverted_bounds.yaml",
                "default_mode: read_only\nassets:\n  - path: acme/site\n    endpoint: sim://r\n    tags:\n      - name: t\n        node: t\n        data_type: float64\n        access: read\n        bounds:\n          min: 50.0\n          max: 10.0\n",
            ),
            (
                "write_no_hitl.yaml",
                "default_mode: hitl_writes\nassets:\n  - path: acme/site\n    endpoint: sim://r\n    tags:\n      - name: sp\n        node: sp\n        data_type: float64\n        access: write\n",
            ),
        ];

        for (name, content) in cases {
            let path = dir.path().join(name);
            fs::write(&path, content).unwrap();
            let res = Command::new(BIN)
                .args(["validate", "--policy", path.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(!res.status.success(), "expected failure for {name}");
            assert!(!res.stderr.is_empty(), "expected diagnostic for {name}");
        }
    }

    const MULTI_PROTOCOL_POLICY: &str = "\
default_mode: read_only
circuit_breaker:
  max_polls_per_second: 2
  burst: 4
  failure_threshold: 3
  cooldown_ms: 30000
  coalesce_window_ms: 500
assets:
  - path: acme/plant-1/filler-01
    endpoint: opc.tcp://10.20.1.10:4840
    connection_profile: plc-filler-01
    tags:
      - name: speed_pv
        node: ns=2;i=1001
        data_type: float64
        access: read
  - path: acme/plant-1/uns-01
    endpoint: mqtts://10.20.1.11:8883
    connection_profile: broker-uns
    tags:
      - name: line_state
        node: plant/line1/state
        data_type: string
        access: read
  - path: acme/plant-1/meter-01
    endpoint: modbuss://10.20.1.12:802/1
    connection_profile: mbaps-meter
    tags:
      - name: kwh_total
        node: holding:100:u32be
        data_type: int64
        access: read
";

    const MULTI_PROTOCOL_CONNECTIONS: &str = "\
egress:
  allow_loopback: false
  allowed_cidrs: [\"10.20.0.0/16\"]
profiles:
  plc-filler-01:
    protocol: opcua
    allowed_endpoints: [\"opc.tcp://10.20.1.10:4840\"]
    security_policy: basic256sha256
    security_mode: sign_and_encrypt
    client_cert_path: \"client/gate.der\"
    client_key_path: \"client/gate.key\"
    server_trust_cert_path: \"trusted/server.der\"
    expected_server_app_uri: \"urn:plc-filler-01:opcua\"
    auth:
      type: x509
  broker-uns:
    protocol: mqtts
    allowed_endpoints: [\"mqtts://10.20.1.11:8883\"]
    tls:
      ca_cert_path: \"trusted/server.pem\"
      client_cert_path: \"client/gate.pem\"
      client_key_path: \"client/gate.key\"
      min_tls_version: \"1.3\"
    auth:
      type: username_password
      username: \"ot-gate\"
      password_env: \"OT_MCP_GATE_OT_MQTT_PW\"
  mbaps-meter:
    protocol: modbuss
    allowed_endpoints: [\"modbuss://10.20.1.12:802/1\"]
    allow_broadcast_unit_id: false
    tls:
      ca_cert_path: \"trusted/server.pem\"
      client_cert_path: \"client/gate.pem\"
      client_key_path: \"client/gate.key\"
";

    fn bootstrap_test_pki(certs_dir: &Path) {
        let client_dir = certs_dir.join("client");
        let trusted_dir = certs_dir.join("trusted");

        let boot_client = Command::new(BIN)
            .args([
                "pki",
                "init",
                "--out-dir",
                client_dir.to_str().unwrap(),
                "--name",
                "gate",
            ])
            .output()
            .unwrap();
        assert!(boot_client.status.success());

        let boot_srv = Command::new(BIN)
            .args([
                "pki",
                "init",
                "--out-dir",
                trusted_dir.to_str().unwrap(),
                "--name",
                "server",
                "--app-uri",
                "urn:plc-filler-01:opcua",
                "--dns",
                "plc-filler-01.ot.local",
            ])
            .output()
            .unwrap();
        assert!(boot_srv.status.success());
    }

    #[test]
    fn validate_checks_connections_certs_egress_and_secret_env_across_protocols() {
        let dir = tempdir().unwrap();
        let certs_dir = dir.path().join("certs");
        bootstrap_test_pki(&certs_dir);

        let policy_path = dir.path().join("policy.yaml");
        fs::write(&policy_path, MULTI_PROTOCOL_POLICY).unwrap();
        let conns_path = dir.path().join("connections.yaml");
        fs::write(&conns_path, MULTI_PROTOCOL_CONNECTIONS).unwrap();

        let ok = Command::new(BIN)
            .args([
                "validate",
                "--policy",
                policy_path.to_str().unwrap(),
                "--connections",
                conns_path.to_str().unwrap(),
                "--certs-dir",
                certs_dir.to_str().unwrap(),
            ])
            .env("OT_MCP_GATE_OT_MQTT_PW", "secret-pass")
            .output()
            .unwrap();
        assert!(
            ok.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
        let ok_stdout = String::from_utf8_lossy(&ok.stdout);
        assert!(ok_stdout.contains("profiles=3"));

        let missing_env = Command::new(BIN)
            .args([
                "validate",
                "--policy",
                policy_path.to_str().unwrap(),
                "--connections",
                conns_path.to_str().unwrap(),
                "--certs-dir",
                certs_dir.to_str().unwrap(),
            ])
            .env_remove("OT_MCP_GATE_OT_MQTT_PW")
            .output()
            .unwrap();
        assert!(!missing_env.status.success());

        assert_unprofiled_and_invalid_connections(dir.path(), &certs_dir, &policy_path);
    }

    fn assert_unprofiled_and_invalid_connections(dir: &Path, certs_dir: &Path, policy_path: &Path) {
        let unprofiled_policy = dir.join("unprofiled.yaml");
        fs::write(
            &unprofiled_policy,
            "\
default_mode: read_only
circuit_breaker:
  max_polls_per_second: 2
  burst: 4
  failure_threshold: 3
  cooldown_ms: 30000
  coalesce_window_ms: 500
assets:
  - path: acme/plant-1/filler-01
    endpoint: opc.tcp://10.20.1.10:4840
    tags:
      - name: speed_pv
        node: ns=2;i=1001
        data_type: float64
        access: read
",
        )
        .unwrap();
        let fail_unprofiled = Command::new(BIN)
            .args(["validate", "--policy", unprofiled_policy.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(!fail_unprofiled.status.success());
        let fail_unprofiled_err = String::from_utf8_lossy(&fail_unprofiled.stderr);
        assert!(
            fail_unprofiled_err.contains("connection_profile"),
            "unexpected stderr: {fail_unprofiled_err}"
        );

        let invalid_cases = [
            (
                "traversal.yaml",
                MULTI_PROTOCOL_CONNECTIONS.replace("\"client/gate.key\"", "\"../outside.key\""),
            ),
            (
                "bad_secret_prefix.yaml",
                MULTI_PROTOCOL_CONNECTIONS
                    .replace("\"OT_MCP_GATE_OT_MQTT_PW\"", "\"AWS_SECRET_ACCESS_KEY\""),
            ),
            (
                "endpoint_mismatch.yaml",
                MULTI_PROTOCOL_CONNECTIONS.replace(
                    "\"modbuss://10.20.1.12:802/1\"",
                    "\"modbuss://10.20.1.99:802/1\"",
                ),
            ),
            (
                "loopback_denied.yaml",
                MULTI_PROTOCOL_CONNECTIONS.replace(
                    "\"opc.tcp://10.20.1.10:4840\"",
                    "\"opc.tcp://127.0.0.1:4840\"",
                ),
            ),
        ];

        for (label, bad_conns) in invalid_cases {
            let bad_path = dir.join(label);
            fs::write(&bad_path, bad_conns).unwrap();
            let res = Command::new(BIN)
                .args([
                    "validate",
                    "--policy",
                    policy_path.to_str().unwrap(),
                    "--connections",
                    bad_path.to_str().unwrap(),
                    "--certs-dir",
                    certs_dir.to_str().unwrap(),
                ])
                .env("OT_MCP_GATE_OT_MQTT_PW", "secret-pass")
                .env("AWS_SECRET_ACCESS_KEY", "secret-pass")
                .output()
                .unwrap();
            assert!(!res.status.success(), "expected failure for {label}");
        }
    }

    fn run_validate_policy(
        dir: &Path,
        conns_path: Option<&Path>,
        name: &str,
        yaml: &str,
    ) -> std::process::Output {
        let p = dir.join(format!("{name}.yaml"));
        fs::write(&p, yaml).unwrap();
        let mut cmd = Command::new(BIN);
        let _c = cmd.args(["validate", "--policy", p.to_str().unwrap()]);
        if let Some(cp) = conns_path {
            let _c2 = cmd.args(["--connections", cp.to_str().unwrap()]);
        }
        cmd.output().unwrap()
    }

    fn modbus_policy(name: &str, unit_id: u8, auth_line: &str) -> String {
        format!(
            "default_mode: read_only\nassets:\n  - path: acme/plant-1/{name}\n    endpoint: modbus://10.20.1.12:502/{unit_id}\n    {auth_line}\n    max_polls_per_second: 1\n    tags: []\n"
        )
    }

    #[test]
    fn validate_rejects_reserved_modbus_unit_ids_unless_opted_in() {
        let dir = tempdir().unwrap();
        let conns_path = dir.path().join("connections.yaml");
        fs::write(
            &conns_path,
            "\
egress:
  allow_loopback: false
  allowed_cidrs: [\"10.20.0.0/16\"]
profiles:
  mb-default:
    protocol: modbus
    allowed_endpoints:
      - \"modbus://10.20.1.12:502/247\"
      - \"modbus://10.20.1.12:502/248\"
      - \"modbus://10.20.1.12:502/255\"
    allow_insecure_plaintext: true
  mb-reserved:
    protocol: modbus
    allowed_endpoints:
      - \"modbus://10.20.1.12:502/248\"
      - \"modbus://10.20.1.12:502/255\"
    allow_insecure_plaintext: true
    allow_reserved_unit_ids: true
",
        )
        .unwrap();

        for (name, unit_id, auth_line, with_conns) in [
            ("prof-247", 247, "connection_profile: mb-default", true),
            ("plain-247", 247, "allow_insecure_plaintext: true", true),
            ("plain-0", 0, "allow_insecure_plaintext: true", true),
            ("opt-248", 248, "connection_profile: mb-reserved", true),
            ("opt-255", 255, "connection_profile: mb-reserved", true),
        ] {
            let out = run_validate_policy(
                dir.path(),
                with_conns.then_some(conns_path.as_path()),
                name,
                &modbus_policy(name, unit_id, auth_line),
            );
            assert!(
                out.status.success(),
                "expected success for {name}, stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        for (name, unit_id, auth_line, with_conns) in [
            ("def-248", 248, "connection_profile: mb-default", true),
            ("def-255", 255, "connection_profile: mb-default", true),
            ("plain-248", 248, "allow_insecure_plaintext: true", false),
            ("plain-255", 255, "allow_insecure_plaintext: true", false),
        ] {
            let out = run_validate_policy(
                dir.path(),
                with_conns.then_some(conns_path.as_path()),
                name,
                &modbus_policy(name, unit_id, auth_line),
            );
            assert!(!out.status.success(), "expected failure for {name}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("reserved unit ID") && stderr.contains("allow_reserved_unit_ids"),
                "unexpected stderr for {name}: {stderr}"
            );
        }
    }
}
