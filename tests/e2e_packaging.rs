//! End-to-end verification of packaging manifests, systemd hardening, Dockerfile, and safety disclaimers.

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    const BIN: &str = env!("CARGO_BIN_EXE_ot-mcp-gate");

    #[test]
    fn systemd_unit_cargo_manifests_dockerfile_and_disclaimers_are_hardened() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));

        let unit = fs::read_to_string(root.join("packaging/systemd/ot-mcp-gate.service")).unwrap();
        for directive in [
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "RestrictAddressFamilies=AF_INET AF_INET6",
            "ReadWritePaths=/var/lib/ot-mcp-gate",
            "DynamicUser=yes",
            "StateDirectory=ot-mcp-gate",
            "ConfigurationDirectory=ot-mcp-gate",
        ] {
            assert!(unit.contains(directive), "missing directive {directive}");
        }

        let cargo_toml = fs::read_to_string(root.join("Cargo.toml")).unwrap();
        assert!(cargo_toml.contains("\"packaging/systemd/ot-mcp-gate.service\""));
        assert!(cargo_toml.contains("lib/systemd/system/ot-mcp-gate.service"));
        assert!(cargo_toml.contains("/usr/lib/systemd/system/ot-mcp-gate.service"));

        let dockerfile = fs::read_to_string(root.join("Dockerfile")).unwrap();
        assert!(dockerfile.contains("FROM gcr.io/distroless/static-debian12:nonroot"));
        assert!(dockerfile.contains("USER nonroot:nonroot"));
        assert!(dockerfile.contains("EXPOSE 8787 8788"));
        assert!(dockerfile.contains("ENTRYPOINT [\"/usr/local/bin/ot-mcp-gate\"]"));

        let help = Command::new(BIN).arg("--help").output().unwrap();
        assert!(help.status.success());
        assert!(String::from_utf8_lossy(&help.stdout).contains("Non-SIS / Non-SIL"));

        let readme = fs::read_to_string(root.join("README.md")).unwrap();
        assert!(readme.contains("Non-SIS / Non-SIL"));
    }
}
