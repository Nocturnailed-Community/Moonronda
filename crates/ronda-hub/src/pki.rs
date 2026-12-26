//! CA milik Hub: sertifikat server dan sertifikat klien untuk tiap agen.

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use ronda_core::snapshot::hash;
use std::path::Path;
use time::{Duration, OffsetDateTime};

/// Buat berkas baru yang hanya bisa dibaca pemiliknya (di Unix).
pub fn write_private(path: &Path, content: &str) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("tidak bisa membuat {}", path.display()))?;
    std::io::Write::write_all(&mut file, content.as_bytes())?;
    Ok(())
}

fn params(names: Vec<String>, common_name: &str, days: i64) -> Result<CertificateParams> {
    let mut p = CertificateParams::new(names)?;
    p.distinguished_name.push(DnType::CommonName, common_name);
    let now = OffsetDateTime::now_utc();
    // Mundur sehari untuk perangkat yang jamnya sedikit terlambat.
    p.not_before = now - Duration::days(1);
    p.not_after = now + Duration::days(days);
    Ok(p)
}

fn ca_params() -> Result<CertificateParams> {
    let mut p = params(Vec::new(), "Moonronda Hub CA", 3650)?;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    Ok(p)
}

fn leaf(
    names: Vec<String>,
    common_name: &str,
    usage: ExtendedKeyUsagePurpose,
    ca_key: &str,
) -> Result<(rcgen::Certificate, KeyPair)> {
    let mut p = params(names, common_name, 730)?;
    p.extended_key_usages = vec![usage];
    p.use_authority_key_identifier_extension = true;
    let key = KeyPair::generate()?;
    let issuer = Issuer::new(ca_params()?, KeyPair::from_pem(ca_key)?);
    let cert = p.signed_by(&key, &issuer)?;
    Ok((cert, key))
}

/// Buat CA dan sertifikat server. `names` adalah nama host atau IP yang dipakai agen.
pub fn init(dir: &Path, names: &[String]) -> Result<()> {
    let ca_key = KeyPair::generate()?;
    let ca = ca_params()?.self_signed(&ca_key)?;
    write_private(&dir.join("ca-key.pem"), &ca_key.serialize_pem())?;
    write_private(&dir.join("ca.pem"), &ca.pem())?;
    let (cert, key) = leaf(
        names.to_vec(),
        "Moonronda Hub",
        ExtendedKeyUsagePurpose::ServerAuth,
        &ca_key.serialize_pem(),
    )?;
    write_private(&dir.join("server-key.pem"), &key.serialize_pem())?;
    write_private(&dir.join("server.pem"), &cert.pem())?;
    Ok(())
}

pub struct Issued {
    pub cert: String,
    pub key: String,
    /// SHA-256 sertifikat (DER): identitas perangkat di Hub.
    pub fingerprint: String,
}

pub fn issue(dir: &Path, name: &str) -> Result<Issued> {
    let ca_key = std::fs::read_to_string(dir.join("ca-key.pem"))
        .context("Hub belum dibuat: ronda-hub init")?;
    let (cert, key) = leaf(
        Vec::new(),
        name,
        ExtendedKeyUsagePurpose::ClientAuth,
        &ca_key,
    )?;
    Ok(Issued {
        fingerprint: hash(cert.der()),
        cert: cert.pem(),
        key: key.serialize_pem(),
    })
}
