//! Pure-Rust PKI bootstrap and X.509 inspection helpers for OPC-UA and OT mTLS connections.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use ot_mcp_gate_outbound::opcua::security::parse_x509_der_from_bytes;
use rsa::pkcs8::{DecodePublicKey, EncodePrivateKey, LineEnding};
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey, PublicKey};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use x509_cert::SubjectPublicKeyInfo;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::certificate::{Certificate, TbsCertificate};
use x509_cert::der::asn1::{Ia5String, ObjectIdentifier};
use x509_cert::der::{Decode, Encode, EncodePem};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
    SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::request::RequestBuilder;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoRef;
use x509_cert::time::Validity;
use zeroize::Zeroizing;

use crate::cli::{PkiInitArgs, PkiInspectArgs, PkiSubcommand};

const ID_KP_CLIENT_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");
const SECONDS_PER_DAY: u64 = 86_400;

struct OpcuaApplicationProfile {
    subject: Name,
    san: SubjectAltName,
}

impl BuilderProfile for OpcuaApplicationProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let mut extensions = Vec::with_capacity(6);
        let subject = tbs.subject();
        push_ext(
            &mut extensions,
            subject,
            &BasicConstraints {
                ca: false,
                path_len_constraint: None,
            },
        )?;
        push_ext(
            &mut extensions,
            subject,
            &SubjectKeyIdentifier::try_from(spk)?,
        )?;
        push_ext(
            &mut extensions,
            subject,
            &AuthorityKeyIdentifier::try_from(issuer_spk)?,
        )?;
        push_ext(&mut extensions, subject, &application_key_usage())?;
        push_ext(&mut extensions, subject, &application_ext_key_usage())?;
        push_ext(&mut extensions, subject, &self.san)?;
        Ok(extensions)
    }
}

fn push_ext<E: ToExtension>(
    extensions: &mut Vec<Extension>,
    subject: &Name,
    ext: E,
) -> x509_cert::builder::Result<()>
where
    x509_cert::builder::Error: From<E::Error>,
{
    let encoded = ext.to_extension(subject, extensions)?;
    extensions.push(encoded);
    Ok(())
}

struct GeneratedMaterial {
    subject: Name,
    san: SubjectAltName,
    spki: SubjectPublicKeyInfo,
    signer: rsa::pkcs1v15::SigningKey<Sha256>,
    key_pem: Zeroizing<String>,
}

/// Dispatches `ot-mcp-gate pki <init|inspect>`.
pub(crate) fn run_pki_command(sub: PkiSubcommand, stdout: &mut impl Write) -> Result<(), String> {
    match sub {
        PkiSubcommand::Init(args) => run_pki_init(&args, stdout),
        PkiSubcommand::Inspect(args) => run_pki_inspect(&args, stdout),
    }
}

fn run_pki_init(args: &PkiInitArgs, stdout: &mut impl Write) -> Result<(), String> {
    validate_stem(&args.name)?;
    validate_dn_component(&args.common_name, "--common-name")?;
    validate_dn_component(&args.organization, "--org")?;
    validate_app_uri(&args.app_uri)?;
    validate_key_bits(args.key_bits)?;
    validate_validity_days(args.validity_days)?;

    let dns_names = effective_dns_names(&args.dns_names, &args.ip_addrs);
    for dns in &dns_names {
        validate_dns_name(dns)?;
    }

    check_target_paths(args)?;

    let subject = build_subject(&args.common_name, &args.organization)?;
    let san = build_san(&args.app_uri, &dns_names, &args.ip_addrs)?;
    let material = generate_rsa_material(args.key_bits, subject, san)?;

    fs::create_dir_all(&args.out_dir).map_err(|err| {
        format!(
            "failed to create certificate directory `{}`: {err}",
            args.out_dir.display()
        )
    })?;

    if args.csr {
        write_csr_outputs(args, &material, &dns_names, stdout)
    } else {
        write_self_signed_outputs(args, &material, &dns_names, stdout)
    }
}

fn generate_rsa_material(
    key_bits: u32,
    subject: Name,
    san: SubjectAltName,
) -> Result<GeneratedMaterial, String> {
    let bits = usize::try_from(key_bits)
        .map_err(|err| format!("invalid RSA key size `{key_bits}`: {err}"))?;
    let mut rng = getrandom::SysRng;
    let private_key = PrivateKey::new(&mut rng, bits)
        .map_err(|err| format!("RSA key generation failed: {err}"))?;
    let spki = SubjectPublicKeyInfo::from_key(&private_key.to_public_key())
        .map_err(|err| format!("failed to encode SubjectPublicKeyInfo: {err}"))?;
    let key_pem = private_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|err| format!("failed to encode PKCS#8 private key PEM: {err}"))?;
    let signer = rsa::pkcs1v15::SigningKey::<Sha256>::new(private_key);
    Ok(GeneratedMaterial {
        subject,
        san,
        spki,
        signer,
        key_pem,
    })
}

fn write_self_signed_outputs(
    args: &PkiInitArgs,
    material: &GeneratedMaterial,
    dns_names: &[String],
    stdout: &mut impl Write,
) -> Result<(), String> {
    let validity_secs = u64::from(args.validity_days)
        .checked_mul(SECONDS_PER_DAY)
        .ok_or_else(|| "validity_days overflows u64 seconds".to_owned())?;
    let validity = Validity::from_now(Duration::from_secs(validity_secs))
        .map_err(|err| format!("failed to construct X.509 validity window: {err}"))?;
    let serial = generate_serial()?;
    let profile = OpcuaApplicationProfile {
        subject: material.subject.clone(),
        san: material.san.clone(),
    };
    let builder = CertificateBuilder::new(profile, serial, validity, material.spki.clone())
        .map_err(|err| format!("failed to initialize X.509 certificate builder: {err}"))?;
    let cert = builder
        .build(&material.signer)
        .map_err(|err| format!("failed to sign X.509 certificate: {err}"))?;
    let der = cert
        .to_der()
        .map_err(|err| format!("failed to encode X.509 certificate DER: {err}"))?;
    let pem = cert
        .to_pem(LineEnding::LF)
        .map_err(|err| format!("failed to encode X.509 certificate PEM: {err}"))?;

    let der_path = args.out_dir.join(format!("{}.der", args.name));
    let pem_path = args.out_dir.join(format!("{}.pem", args.name));
    let key_path = args.out_dir.join(format!("{}.key", args.name));

    write_output_file(&der_path, &der, args.force, false)?;
    write_output_file(&pem_path, pem.as_bytes(), args.force, false)?;
    write_output_file(&key_path, material.key_pem.as_bytes(), args.force, true)?;

    let sha1_fp = format_colon_hex(&Sha1::digest(&der));
    let sha256_fp = format_colon_hex(&Sha256::digest(&der));

    writeln!(
        stdout,
        "generated self-signed application certificate:\n  \
         der: {}\n  \
         pem: {}\n  \
         key: {} (0600)\n  \
         subject: {}\n  \
         app_uri: {}\n  \
         dns: {}\n  \
         ips: {}\n  \
         key_bits: {}\n  \
         validity_days: {}\n  \
         sha1_thumbprint: {sha1_fp}\n  \
         sha256_thumbprint: {sha256_fp}\n\
         next: copy `{}` to your OPC-UA server trusted PKI store (or pin it on TLS brokers)",
        der_path.display(),
        pem_path.display(),
        key_path.display(),
        material.subject,
        args.app_uri,
        format_joined_str(dns_names),
        format_joined_ips(&args.ip_addrs),
        args.key_bits,
        args.validity_days,
        der_path.display(),
    )
    .map_err(|err| format!("failed to write stdout: {err}"))
}

fn write_csr_outputs(
    args: &PkiInitArgs,
    material: &GeneratedMaterial,
    dns_names: &[String],
    stdout: &mut impl Write,
) -> Result<(), String> {
    let mut builder = RequestBuilder::new(material.subject.clone())
        .map_err(|err| format!("failed to initialize PKCS#10 CSR builder: {err}"))?;
    builder
        .add_extension(&material.san)
        .map_err(|err| format!("failed to attach SubjectAltName to CSR: {err}"))?;
    builder
        .add_extension(&application_key_usage())
        .map_err(|err| format!("failed to attach KeyUsage to CSR: {err}"))?;
    builder
        .add_extension(&application_ext_key_usage())
        .map_err(|err| format!("failed to attach ExtendedKeyUsage to CSR: {err}"))?;

    let csr = builder
        .build::<_, rsa::pkcs1v15::Signature>(&material.signer)
        .map_err(|err| format!("failed to sign PKCS#10 CSR: {err}"))?;
    let csr_pem = csr
        .to_pem(LineEnding::LF)
        .map_err(|err| format!("failed to encode PKCS#10 CSR PEM: {err}"))?;

    let csr_path = args.out_dir.join(format!("{}.csr.pem", args.name));
    let key_path = args.out_dir.join(format!("{}.key", args.name));

    write_output_file(&csr_path, csr_pem.as_bytes(), args.force, false)?;
    write_output_file(&key_path, material.key_pem.as_bytes(), args.force, true)?;

    writeln!(
        stdout,
        "generated PKCS#10 CSR and private key:\n  \
         csr: {}\n  \
         key: {} (0600)\n  \
         subject: {}\n  \
         app_uri: {}\n  \
         dns: {}\n  \
         ips: {}\n  \
         key_bits: {}\n\
         next: submit `{}` to your enterprise OT CA and place the signed certificate alongside `{}`",
        csr_path.display(),
        key_path.display(),
        material.subject,
        args.app_uri,
        format_joined_str(dns_names),
        format_joined_ips(&args.ip_addrs),
        args.key_bits,
        csr_path.display(),
        key_path.display(),
    )
    .map_err(|err| format!("failed to write stdout: {err}"))
}

fn run_pki_inspect(args: &PkiInspectArgs, stdout: &mut impl Write) -> Result<(), String> {
    let raw = fs::read(&args.cert).map_err(|err| {
        format!(
            "failed to read certificate file `{}`: {err}",
            args.cert.display()
        )
    })?;
    let der = parse_x509_der_from_bytes(&raw).map_err(|err| {
        format!(
            "failed to decode certificate `{}`: {err}",
            args.cert.display()
        )
    })?;
    let cert = Certificate::from_der(&der)
        .map_err(|err| format!("invalid X.509 certificate `{}`: {err}", args.cert.display()))?;

    let tbs = cert.tbs_certificate();
    let sha1_fp = format_colon_hex(&Sha1::digest(&der));
    let sha256_fp = format_colon_hex(&Sha256::digest(&der));
    let serial_hex = format_plain_hex(tbs.serial_number().as_bytes());
    let rsa_bits =
        rsa_key_bits(&cert).map_or_else(|| "non-rsa".to_owned(), |bits| format!("{bits}"));
    let sans = extract_san_summary(&cert)?;

    writeln!(
        stdout,
        "certificate: {}\n  \
         subject: {}\n  \
         issuer: {}\n  \
         serial: {serial_hex}\n  \
         not_before: {}\n  \
         not_after: {}\n  \
         rsa_bits: {rsa_bits}\n  \
         san: {sans}\n  \
         sha1_thumbprint: {sha1_fp}\n  \
         sha256_thumbprint: {sha256_fp}",
        args.cert.display(),
        tbs.subject(),
        tbs.issuer(),
        tbs.validity().not_before,
        tbs.validity().not_after,
    )
    .map_err(|err| format!("failed to write stdout: {err}"))
}

fn check_target_paths(args: &PkiInitArgs) -> Result<(), String> {
    if args.force {
        return Ok(());
    }
    let key_path = args.out_dir.join(format!("{}.key", args.name));
    let candidates = if args.csr {
        vec![
            args.out_dir.join(format!("{}.csr.pem", args.name)),
            key_path,
        ]
    } else {
        vec![
            args.out_dir.join(format!("{}.der", args.name)),
            args.out_dir.join(format!("{}.pem", args.name)),
            key_path,
        ]
    };
    for path in candidates {
        let exists = path
            .try_exists()
            .map_err(|err| format!("failed to inspect `{}`: {err}", path.display()))?;
        if exists {
            return Err(format!(
                "refusing to overwrite existing file `{}` (pass --force to overwrite)",
                path.display()
            ));
        }
    }
    Ok(())
}

fn write_output_file(path: &Path, content: &[u8], force: bool, secret: bool) -> Result<(), String> {
    if !force {
        let exists = path
            .try_exists()
            .map_err(|err| format!("failed to inspect `{}`: {err}", path.display()))?;
        if exists {
            return Err(format!(
                "refusing to overwrite existing file `{}` (pass --force to overwrite)",
                path.display()
            ));
        }
    }

    let mut opts = OpenOptions::new();
    let _ = opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = opts.mode(if secret { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = secret;

    let mut file = opts
        .open(path)
        .map_err(|err| format!("failed to open `{}` for writing: {err}", path.display()))?;
    file.write_all(content)
        .and_then(|()| file.sync_all())
        .map_err(|err| format!("failed to write `{}`: {err}", path.display()))?;

    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|err| {
            format!(
                "failed to restrict permissions on `{}` to 0600: {err}",
                path.display()
            )
        })?;
    }
    Ok(())
}

fn application_key_usage() -> KeyUsage {
    let mut ku = KeyUsage(KeyUsages::DigitalSignature.into());
    ku.0.extend([
        KeyUsages::NonRepudiation,
        KeyUsages::KeyEncipherment,
        KeyUsages::DataEncipherment,
    ]);
    ku
}

fn application_ext_key_usage() -> ExtendedKeyUsage {
    ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH])
}

const fn clamp_rfc5280_serial_msb(byte: u8) -> u8 {
    (byte & 0x7f) | 0x40
}

fn generate_serial() -> Result<SerialNumber, String> {
    let mut serial_bytes = [0_u8; 16];
    getrandom::fill(&mut serial_bytes)
        .map_err(|err| format!("failed to generate X.509 serial entropy: {err}"))?;
    if let Some(first) = serial_bytes.first_mut() {
        *first = clamp_rfc5280_serial_msb(*first);
    }
    SerialNumber::new(&serial_bytes)
        .map_err(|err| format!("failed to construct X.509 serial number: {err}"))
}

fn build_subject(common_name: &str, organization: &str) -> Result<Name, String> {
    let rdn = format!("CN={common_name},O={organization}");
    Name::from_str(&rdn).map_err(|err| format!("invalid X.509 subject `{rdn}`: {err}"))
}

fn build_san(
    app_uri: &str,
    dns_names: &[String],
    ip_addrs: &[IpAddr],
) -> Result<SubjectAltName, String> {
    let mut names = Vec::new();
    let uri = Ia5String::new(app_uri)
        .map_err(|err| format!("invalid SubjectAltName URI `{app_uri}`: {err}"))?;
    names.push(GeneralName::UniformResourceIdentifier(uri));

    for dns in dns_names {
        let host = Ia5String::new(dns)
            .map_err(|err| format!("invalid SubjectAltName DNS name `{dns}`: {err}"))?;
        names.push(GeneralName::DnsName(host));
    }
    for ip in ip_addrs {
        names.push(GeneralName::from(*ip));
    }
    Ok(SubjectAltName(names))
}

fn effective_dns_names(dns_names: &[String], ip_addrs: &[IpAddr]) -> Vec<String> {
    if dns_names.is_empty() && ip_addrs.is_empty() {
        vec!["localhost".to_owned()]
    } else {
        dns_names.to_vec()
    }
}

fn validate_stem(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err("--name must be 1..=64 ASCII characters".to_owned());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("--name may contain only ASCII letters, digits, `-`, and `_`".to_owned());
    }
    Ok(())
}

fn validate_dn_component(value: &str, flag: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 128 {
        return Err(format!("{flag} must be 1..=128 printable ASCII characters"));
    }
    let forbidden = [',', '=', '+', '<', '>', ';', '\\', '"', '#'];
    if !value.is_ascii()
        || value
            .chars()
            .any(|ch| ch.is_ascii_control() || forbidden.contains(&ch))
    {
        return Err(format!(
            "{flag} must contain printable ASCII without DN delimiter characters"
        ));
    }
    Ok(())
}

fn validate_app_uri(uri: &str) -> Result<(), String> {
    if uri.is_empty() || uri.len() > 256 {
        return Err("--app-uri must be 1..=256 characters".to_owned());
    }
    if !uri.is_ascii()
        || uri
            .chars()
            .any(|ch| ch.is_ascii_control() || ch.is_ascii_whitespace())
    {
        return Err("--app-uri must contain graphic ASCII characters without spaces".to_owned());
    }
    if !uri.starts_with("urn:") && !uri.starts_with("http://") && !uri.starts_with("https://") {
        return Err("--app-uri must start with `urn:`, `http://`, or `https://`".to_owned());
    }
    Ok(())
}

fn validate_dns_name(dns: &str) -> Result<(), String> {
    if dns.is_empty() || dns.len() > 253 {
        return Err(format!("DNS SAN `{dns}` must be 1..=253 ASCII characters"));
    }
    if dns.starts_with('.')
        || dns.ends_with('.')
        || dns.starts_with('-')
        || dns.ends_with('-')
        || !dns
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(format!("invalid DNS SAN `{dns}`"));
    }
    Ok(())
}

fn validate_key_bits(bits: u32) -> Result<(), String> {
    match bits {
        2048 | 3072 | 4096 => Ok(()),
        _ => Err(format!(
            "unsupported RSA --key-bits `{bits}`; expected 2048, 3072, or 4096"
        )),
    }
}

fn validate_validity_days(days: u32) -> Result<(), String> {
    if !(1..=3650).contains(&days) {
        return Err(format!(
            "--validity-days `{days}` must be between 1 and 3650"
        ));
    }
    Ok(())
}

fn rsa_key_bits(cert: &Certificate) -> Option<u32> {
    let spki_der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .ok()?;
    PublicKey::from_public_key_der(&spki_der)
        .ok()
        .map(|key| key.n().bit_width())
}

fn extract_san_summary(cert: &Certificate) -> Result<String, String> {
    let san_ext = cert
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .map_err(|err| format!("failed to parse SubjectAltName extension: {err}"))?;
    let Some((_, SubjectAltName(names))) = san_ext else {
        return Ok("(none)".to_owned());
    };
    if names.is_empty() {
        return Ok("(none)".to_owned());
    }
    let formatted: Vec<String> = names.iter().map(format_general_name).collect();
    Ok(formatted.join(", "))
}

fn format_general_name(name: &GeneralName) -> String {
    match name {
        GeneralName::UniformResourceIdentifier(uri) => format!("URI:{uri}"),
        GeneralName::DnsName(dns) => format!("DNS:{dns}"),
        GeneralName::IpAddress(octets) => format_ip_octets(octets.as_bytes()),
        GeneralName::Rfc822Name(mail) => format!("RFC822:{mail}"),
        GeneralName::DirectoryName(dir) => format!("DIR:{dir}"),
        GeneralName::OtherName(_) => "OTHER".to_owned(),
        GeneralName::EdiPartyName(_) => "EDI".to_owned(),
        GeneralName::RegisteredId(oid) => format!("OID:{oid}"),
    }
}

fn format_ip_octets(bytes: &[u8]) -> String {
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        return format!("IP:{}", IpAddr::from(v4));
    }
    if let Ok(v6) = <[u8; 16]>::try_from(bytes) {
        return format!("IP:{}", IpAddr::from(v6));
    }
    format!("IP_HEX:{}", format_plain_hex(bytes))
}

fn format_colon_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(3));
    for (idx, &byte) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(':');
        }
        push_hex_byte(&mut out, byte);
    }
    out
}

fn format_plain_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        push_hex_byte(&mut out, byte);
    }
    out
}

fn push_hex_byte(out: &mut String, byte: u8) {
    for nibble in [byte >> 4, byte & 0x0f] {
        if let Some(ch) = char::from_digit(u32::from(nibble), 16) {
            out.push(ch.to_ascii_uppercase());
        }
    }
}

fn format_joined_str(items: &[String]) -> String {
    if items.is_empty() {
        "(none)".to_owned()
    } else {
        items.join(", ")
    }
}

fn format_joined_ips(items: &[IpAddr]) -> String {
    if items.is_empty() {
        "(none)".to_owned()
    } else {
        items
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};

    use ot_mcp_gate_outbound::opcua::security::{
        parse_pkcs8_or_pkcs1_private_key, parse_x509_der_from_bytes,
    };
    use rsa::traits::PublicKeyParts;
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    use tempfile::tempdir;
    use x509_cert::Certificate;
    use x509_cert::der::{Decode, DecodePem};
    use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName};
    use x509_cert::request::CertReq;

    use super::{ID_KP_CLIENT_AUTH, run_pki_command};
    use crate::cli::{PkiInitArgs, PkiInspectArgs, PkiSubcommand};

    fn default_init_args(out_dir: std::path::PathBuf) -> PkiInitArgs {
        PkiInitArgs {
            out_dir,
            name: "gate".to_owned(),
            common_name: "ot-mcp-gate".to_owned(),
            organization: "OT-MCP-Gate".to_owned(),
            app_uri: "urn:ot-mcp-gate:client".to_owned(),
            dns_names: Vec::new(),
            ip_addrs: Vec::new(),
            key_bits: 2048,
            validity_days: 365,
            csr: false,
            force: false,
        }
    }

    #[test]
    fn self_signed_bootstrap_writes_compatible_der_pem_key_and_extensions() {
        let dir = tempdir().unwrap();
        let mut args = default_init_args(dir.path().join("client"));
        args.dns_names = vec!["dmz-gate.local".to_owned()];
        args.ip_addrs = vec![IpAddr::V4(Ipv4Addr::new(10, 20, 0, 5))];

        let mut out = Vec::new();
        run_pki_command(PkiSubcommand::Init(args.clone()), &mut out).unwrap();
        let stdout = String::from_utf8(out).unwrap();
        assert!(stdout.contains("sha1_thumbprint:"));
        assert!(stdout.contains("sha256_thumbprint:"));
        assert!(stdout.contains("urn:ot-mcp-gate:client"));

        let der_bytes = fs::read(args.out_dir.join("gate.der")).unwrap();
        let pem_bytes = fs::read(args.out_dir.join("gate.pem")).unwrap();
        let key_bytes = fs::read(args.out_dir.join("gate.key")).unwrap();

        let parsed_der = parse_x509_der_from_bytes(&pem_bytes).unwrap();
        assert_eq!(parsed_der, der_bytes);

        let priv_key = parse_pkcs8_or_pkcs1_private_key(&key_bytes).unwrap();
        assert_eq!(priv_key.n().bit_width(), 2048);

        let rustls_certs: Vec<_> = CertificateDer::pem_slice_iter(&pem_bytes)
            .map(|res| res.unwrap())
            .collect();
        assert_eq!(rustls_certs.len(), 1);
        drop(PrivateKeyDer::from_pem_slice(&key_bytes).unwrap());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(args.out_dir.join("gate.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let cert = Certificate::from_der(&der_bytes).unwrap();
        assert!(
            cert.tbs_certificate()
                .subject()
                .to_string()
                .contains("CN=ot-mcp-gate")
        );
        assert_eq!(
            cert.tbs_certificate().subject(),
            cert.tbs_certificate().issuer()
        );
        let (_, bc) = cert
            .tbs_certificate()
            .get_extension::<BasicConstraints>()
            .unwrap()
            .unwrap();
        assert!(!bc.ca);

        let (_, ku) = cert
            .tbs_certificate()
            .get_extension::<KeyUsage>()
            .unwrap()
            .unwrap();
        assert!(ku.digital_signature());
        assert!(ku.non_repudiation());
        assert!(ku.key_encipherment());
        assert!(ku.data_encipherment());

        let (_, eku) = cert
            .tbs_certificate()
            .get_extension::<ExtendedKeyUsage>()
            .unwrap()
            .unwrap();
        assert!(eku.0.contains(&ID_KP_CLIENT_AUTH));

        let (_, san) = cert
            .tbs_certificate()
            .get_extension::<SubjectAltName>()
            .unwrap()
            .unwrap();
        assert_eq!(san.0.len(), 3);
    }

    #[test]
    fn csr_mode_emits_valid_pkcs10_request_and_inspect_reads_der_and_pem() {
        let dir = tempdir().unwrap();
        let mut csr_args = default_init_args(dir.path().join("csr"));
        csr_args.csr = true;
        csr_args.name = "dmz_gate".to_owned();
        let mut out = Vec::new();
        run_pki_command(PkiSubcommand::Init(csr_args.clone()), &mut out).unwrap();
        let csr_pem = fs::read_to_string(csr_args.out_dir.join("dmz_gate.csr.pem")).unwrap();
        let req = CertReq::from_pem(&csr_pem).unwrap();
        assert_eq!(req.info.attributes.len(), 1);
        assert!(csr_args.out_dir.join("dmz_gate.key").exists());

        let self_args = default_init_args(dir.path().join("cert"));
        out.clear();
        run_pki_command(PkiSubcommand::Init(self_args.clone()), &mut out).unwrap();

        for ext in ["der", "pem"] {
            out.clear();
            run_pki_command(
                PkiSubcommand::Inspect(PkiInspectArgs {
                    cert: self_args.out_dir.join(format!("gate.{ext}")),
                }),
                &mut out,
            )
            .unwrap();
            let summary = String::from_utf8(out.clone()).unwrap();
            assert!(summary.contains("rsa_bits: 2048"));
            assert!(summary.contains("URI:urn:ot-mcp-gate:client"));
            assert!(summary.contains("DNS:localhost"));
            assert!(summary.contains("sha256_thumbprint:"));
        }
    }

    #[test]
    fn bootstrap_and_inspect_fail_closed_on_overwrite_or_invalid_inputs() {
        let dir = tempdir().unwrap();
        let args = default_init_args(dir.path().join("client"));
        let mut out = Vec::new();
        run_pki_command(PkiSubcommand::Init(args.clone()), &mut out).unwrap();
        drop(run_pki_command(PkiSubcommand::Init(args.clone()), &mut out).unwrap_err());

        let partial_dir = dir.path().join("partial");
        fs::create_dir_all(&partial_dir).unwrap();
        fs::write(partial_dir.join("gate.pem"), b"existing").unwrap();
        let partial_args = PkiInitArgs {
            out_dir: partial_dir.clone(),
            ..args.clone()
        };
        drop(run_pki_command(PkiSubcommand::Init(partial_args), &mut out).unwrap_err());
        assert!(!partial_dir.join("gate.der").exists());

        let mut forced = args.clone();
        forced.force = true;
        run_pki_command(PkiSubcommand::Init(forced), &mut out).unwrap();

        let bad_stem = PkiInitArgs {
            name: "../escape".to_owned(),
            ..args.clone()
        };
        drop(run_pki_command(PkiSubcommand::Init(bad_stem), &mut out).unwrap_err());

        let bad_bits = PkiInitArgs {
            key_bits: 1024,
            ..args.clone()
        };
        drop(run_pki_command(PkiSubcommand::Init(bad_bits), &mut out).unwrap_err());

        let bad_days = PkiInitArgs {
            validity_days: 0,
            ..args.clone()
        };
        drop(run_pki_command(PkiSubcommand::Init(bad_days), &mut out).unwrap_err());

        let bad_uri = PkiInitArgs {
            app_uri: "ftp://invalid".to_owned(),
            ..args.clone()
        };
        drop(run_pki_command(PkiSubcommand::Init(bad_uri), &mut out).unwrap_err());

        let bad_cn = PkiInitArgs {
            common_name: "bad,cn=x".to_owned(),
            ..args.clone()
        };
        drop(run_pki_command(PkiSubcommand::Init(bad_cn), &mut out).unwrap_err());

        let bad_dns = PkiInitArgs {
            dns_names: vec!["-bad.local".to_owned()],
            ..args
        };
        drop(run_pki_command(PkiSubcommand::Init(bad_dns), &mut out).unwrap_err());

        let bogus = dir.path().join("bogus.der");
        fs::write(&bogus, b"not a cert").unwrap();
        drop(
            run_pki_command(
                PkiSubcommand::Inspect(PkiInspectArgs { cert: bogus }),
                &mut out,
            )
            .unwrap_err(),
        );
    }

    #[test]
    fn validators_and_formatting_cover_boundaries_and_san_variants() {
        use std::str::FromStr;
        use x509_cert::der::asn1::{Ia5String, OctetString};
        use x509_cert::ext::pkix::name::GeneralName;
        use x509_cert::name::Name;

        super::validate_stem(&"a".repeat(64)).unwrap();
        drop(super::validate_stem("").unwrap_err());
        drop(super::validate_stem(&"a".repeat(65)).unwrap_err());

        super::validate_dn_component(&"x".repeat(128), "--common-name").unwrap();
        drop(super::validate_dn_component("", "--common-name").unwrap_err());
        drop(super::validate_dn_component(&"x".repeat(129), "--common-name").unwrap_err());
        drop(super::validate_dn_component("bad=cn", "--common-name").unwrap_err());

        super::validate_app_uri("http://plc.local/ua").unwrap();
        super::validate_app_uri(&format!("https://{}", "a".repeat(248))).unwrap();
        drop(super::validate_app_uri("").unwrap_err());
        drop(super::validate_app_uri(&format!("urn:{}", "a".repeat(253))).unwrap_err());
        drop(super::validate_app_uri("urn:has space").unwrap_err());
        drop(super::validate_app_uri("urn:non_ascii_\u{00e9}").unwrap_err());
        drop(super::validate_app_uri("spiffe://gate").unwrap_err());

        super::validate_dns_name(&"a".repeat(253)).unwrap();
        drop(super::validate_dns_name("").unwrap_err());
        drop(super::validate_dns_name(&"a".repeat(254)).unwrap_err());
        drop(super::validate_dns_name(".lead").unwrap_err());
        drop(super::validate_dns_name("trail.").unwrap_err());
        drop(super::validate_dns_name("trail-").unwrap_err());
        drop(super::validate_dns_name("bad host").unwrap_err());

        super::validate_key_bits(2048).unwrap();
        super::validate_key_bits(3072).unwrap();
        super::validate_key_bits(4096).unwrap();
        drop(super::validate_key_bits(2049).unwrap_err());

        super::validate_validity_days(1).unwrap();
        super::validate_validity_days(3650).unwrap();
        drop(super::validate_validity_days(3651).unwrap_err());

        assert_eq!(
            super::effective_dns_names(&[], &[IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            Vec::<String>::new()
        );
        assert_eq!(super::format_colon_hex(&[0x0a, 0xff]), "0A:FF");
        assert_eq!(super::format_joined_str(&[]), "(none)");
        assert_eq!(
            super::format_joined_str(&["a".to_owned(), "b".to_owned()]),
            "a, b"
        );
        assert_eq!(super::format_joined_ips(&[]), "(none)");
        assert_eq!(
            super::format_joined_ips(&[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]),
            "10.0.0.1"
        );

        let uri = GeneralName::UniformResourceIdentifier(Ia5String::new("urn:a").unwrap());
        let dns = GeneralName::DnsName(Ia5String::new("h.local").unwrap());
        let v4 = GeneralName::IpAddress(OctetString::new(vec![10, 0, 0, 1]).unwrap());
        let mut v6_bytes = vec![0_u8; 16];
        v6_bytes[15] = 1;
        let v6 = GeneralName::IpAddress(OctetString::new(v6_bytes).unwrap());
        let bad_ip = GeneralName::IpAddress(OctetString::new(vec![0xab, 0xcd]).unwrap());
        let mail = GeneralName::Rfc822Name(Ia5String::new("op@ot.local").unwrap());
        let dir_name = GeneralName::DirectoryName(Name::from_str("CN=d").unwrap());

        assert_eq!(super::format_general_name(&uri), "URI:urn:a");
        assert_eq!(super::format_general_name(&dns), "DNS:h.local");
        assert_eq!(super::format_general_name(&v4), "IP:10.0.0.1");
        assert_eq!(super::format_general_name(&v6), "IP:::1");
        assert_eq!(super::format_general_name(&bad_ip), "IP_HEX:ABCD");
        assert_eq!(super::format_general_name(&mail), "RFC822:op@ot.local");
        assert!(super::format_general_name(&dir_name).starts_with("DIR:"));

        assert_eq!(super::clamp_rfc5280_serial_msb(0x00), 0x40);
        assert_eq!(super::clamp_rfc5280_serial_msb(0xff), 0x7f);
        let ser = super::generate_serial().unwrap();
        let ser_first = ser.as_bytes()[0];
        assert!((0x40..=0x7f).contains(&ser_first));
        let subj = super::build_subject("gate", "OT").unwrap();
        assert!(subj.to_string().contains("CN=gate"));
    }

    #[test]
    fn pki_error_paths_other_san_variants_and_io_failures() {
        use std::io;
        use x509_cert::der::oid::ObjectIdentifier;
        use x509_cert::der::{Any, Tag};
        use x509_cert::ext::pkix::name::{EdiPartyName, GeneralName, OtherName};

        struct FailWriter;
        impl io::Write for FailWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("sink error"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let dir = tempdir().unwrap();
        let file_blocker = dir.path().join("blocker");
        fs::write(&file_blocker, b"existing").unwrap();

        let mut init_args = default_init_args(file_blocker.clone());
        init_args.name = "app".to_owned();
        drop(run_pki_command(PkiSubcommand::Init(init_args.clone()), &mut Vec::new()).unwrap_err());

        init_args.out_dir = dir.path().join("out");
        drop(run_pki_command(PkiSubcommand::Init(init_args.clone()), &mut FailWriter).unwrap_err());

        let mut csr_args = default_init_args(dir.path().join("out_csr"));
        csr_args.name = "csrapp".to_owned();
        csr_args.csr = true;
        drop(run_pki_command(PkiSubcommand::Init(csr_args), &mut FailWriter).unwrap_err());

        let cert_path = dir.path().join("out/app.der");
        drop(
            run_pki_command(
                PkiSubcommand::Inspect(PkiInspectArgs {
                    cert: cert_path.clone(),
                }),
                &mut FailWriter,
            )
            .unwrap_err(),
        );
        drop(
            run_pki_command(
                PkiSubcommand::Inspect(PkiInspectArgs {
                    cert: dir.path().join("missing.der"),
                }),
                &mut Vec::new(),
            )
            .unwrap_err(),
        );
        drop(
            run_pki_command(
                PkiSubcommand::Inspect(PkiInspectArgs { cert: file_blocker }),
                &mut Vec::new(),
            )
            .unwrap_err(),
        );

        drop(super::write_output_file(&cert_path, b"x", false, false).unwrap_err());
        drop(
            super::write_output_file(&dir.path().join("missing_parent/f.key"), b"x", true, true)
                .unwrap_err(),
        );

        let oid = ObjectIdentifier::new_unwrap("1.2.3.4");
        let empty_any = Any::new(Tag::Null, []).unwrap();
        assert_eq!(
            super::format_general_name(&GeneralName::OtherName(OtherName {
                type_id: oid,
                value: empty_any
            })),
            "OTHER"
        );
        assert_eq!(
            super::format_general_name(&GeneralName::EdiPartyName(EdiPartyName {
                name_assigner: None,
                party_name: x509_cert::ext::pkix::name::DirectoryString::Utf8String("p".to_owned())
            })),
            "EDI"
        );
        assert_eq!(
            super::format_general_name(&GeneralName::RegisteredId(oid)),
            "OID:1.2.3.4"
        );
    }
}
