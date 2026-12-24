//! End-to-end tests for `ot-mcp-gate pki`.

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::Command;

    use tempfile::tempdir;
    use x509_cert::der::DecodePem;
    use x509_cert::request::CertReq;

    const BIN: &str = env!("CARGO_BIN_EXE_ot-mcp-gate");

    #[test]
    fn pki_init_self_signed_csr_and_inspect_roundtrip() {
        let dir = tempdir().unwrap();
        let client_dir = dir.path().join("certs/client");

        let init = Command::new(BIN)
            .args([
                "pki",
                "init",
                "--out-dir",
                client_dir.to_str().unwrap(),
                "--name",
                "gate",
                "--dns",
                "dmz-gate.local",
                "--ip",
                "10.20.0.5",
            ])
            .output()
            .unwrap();
        assert!(init.status.success());
        let init_out = String::from_utf8_lossy(&init.stdout);
        assert!(init_out.contains("sha1_thumbprint:"));
        assert!(init_out.contains("sha256_thumbprint:"));
        assert!(init_out.contains("urn:ot-mcp-gate:client"));

        assert!(client_dir.join("gate.der").exists());
        assert!(client_dir.join("gate.pem").exists());
        assert!(client_dir.join("gate.key").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(client_dir.join("gate.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let overwrite_refused = Command::new(BIN)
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
        assert!(!overwrite_refused.status.success());
        assert_ne!(
            String::from_utf8_lossy(&overwrite_refused.stderr).trim(),
            ""
        );

        let overwrite_forced = Command::new(BIN)
            .args([
                "pki",
                "init",
                "--out-dir",
                client_dir.to_str().unwrap(),
                "--name",
                "gate",
                "--force",
            ])
            .output()
            .unwrap();
        assert!(overwrite_forced.status.success());

        for ext in ["der", "pem"] {
            let inspect = Command::new(BIN)
                .args([
                    "pki",
                    "inspect",
                    "--cert",
                    client_dir.join(format!("gate.{ext}")).to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(inspect.status.success());
            let out = String::from_utf8_lossy(&inspect.stdout);
            assert!(out.contains("URI:urn:ot-mcp-gate:client"));
            assert!(out.contains("rsa_bits: 2048"));
            assert!(out.contains("sha256_thumbprint:"));
        }

        let csr_dir = dir.path().join("certs/csr");
        let csr = Command::new(BIN)
            .args([
                "pki",
                "init",
                "--out-dir",
                csr_dir.to_str().unwrap(),
                "--name",
                "enterprise",
                "--csr",
            ])
            .output()
            .unwrap();
        assert!(csr.status.success());
        let csr_pem = fs::read_to_string(csr_dir.join("enterprise.csr.pem")).unwrap();
        drop(CertReq::from_pem(&csr_pem).unwrap());
        assert!(csr_dir.join("enterprise.key").exists());
    }

    #[test]
    fn pki_commands_fail_closed_on_invalid_arguments_and_corrupt_cert() {
        let dir = tempdir().unwrap();

        let bad_bits = Command::new(BIN)
            .args([
                "pki",
                "init",
                "--out-dir",
                dir.path().to_str().unwrap(),
                "--key-bits",
                "1024",
            ])
            .output()
            .unwrap();
        assert!(!bad_bits.status.success());

        let bad_name = Command::new(BIN)
            .args([
                "pki",
                "init",
                "--out-dir",
                dir.path().to_str().unwrap(),
                "--name",
                "../escape",
            ])
            .output()
            .unwrap();
        assert!(!bad_name.status.success());

        let bad_cert = dir.path().join("corrupt.pem");
        fs::write(&bad_cert, "corrupt").unwrap();
        let inspect = Command::new(BIN)
            .args(["pki", "inspect", "--cert", bad_cert.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(!inspect.status.success());
    }
}
