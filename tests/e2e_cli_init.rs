//! End-to-end tests for `ot-mcp-gate init`.

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::Command;

    use tempfile::tempdir;

    const BIN: &str = env!("CARGO_BIN_EXE_ot-mcp-gate");

    #[test]
    fn init_generates_valid_read_only_policy_and_protects_overwrite() {
        let dir = tempdir().unwrap();
        let policy_path = dir.path().join("policy.yaml");

        let created = Command::new(BIN)
            .args(["init", "--output", policy_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(created.status.success());

        let yaml = fs::read_to_string(&policy_path).unwrap();
        assert!(yaml.contains("default_mode: read_only"));
        assert!(yaml.contains("Non-SIS / Non-SIL"));

        let validated = Command::new(BIN)
            .args(["validate", "--policy", policy_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(validated.status.success());

        fs::write(&policy_path, "# existing").unwrap();
        let refused = Command::new(BIN)
            .args(["init", "--output", policy_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(!refused.status.success());
        assert_eq!(fs::read_to_string(&policy_path).unwrap(), "# existing");

        let forced = Command::new(BIN)
            .args(["init", "--output", policy_path.to_str().unwrap(), "--force"])
            .output()
            .unwrap();
        assert!(forced.status.success());
        assert!(
            fs::read_to_string(&policy_path)
                .unwrap()
                .contains("default_mode: read_only")
        );
    }
}
