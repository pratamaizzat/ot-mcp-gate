//! End-to-end tests for `ot-mcp-gate validate`.

#[cfg(test)]
mod tests {
    use std::fs;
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
}
