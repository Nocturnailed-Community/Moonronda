//! Agen: menyusun laporan dan mengirimnya ke Hub lewat HTTPS dengan sertifikat klien (mTLS).
//! Koneksi hanya keluar. Isi jawaban Hub diabaikan, jadi Hub tidak bisa memerintah perangkat.

use anyhow::{anyhow, bail, Context, Result};
use ronda_core::report::{Report, ToolResults};
use ronda_core::{exec, now};
use ronda_store::Store;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;
use ureq::tls::{Certificate, ClientCert, PrivateKey, RootCerts, TlsConfig};

/// Berkas pendaftaran buatan `ronda-hub enroll`. Berisi kunci pribadi perangkat.
#[derive(Debug, Serialize, Deserialize)]
pub struct Bundle {
    pub name: String,
    /// Alamat port agen Hub, misalnya `https://hub.contoh.internal:8444`.
    pub hub: String,
    pub ca: String,
    pub cert: String,
    pub key: String,
}

const FILE: &str = "agent.json";

fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(FILE)
}

/// `None` jika perangkat belum bergabung ke Hub.
pub fn load(data_dir: &Path) -> Result<Option<Bundle>> {
    match std::fs::read_to_string(path(data_dir)) {
        Ok(s) => Ok(Some(serde_json::from_str(&s).context(FILE)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context(FILE),
    }
}

/// Simpan berkas pendaftaran. `elevated` di Windows membatasi ACL ke SYSTEM dan Administrators.
pub fn join(data_dir: &Path, bundle: &Path, elevated: bool) -> Result<Bundle> {
    let text = std::fs::read_to_string(bundle)
        .with_context(|| format!("cannot read {}", bundle.display()))?;
    let b: Bundle = serde_json::from_str(&text).context("invalid enrollment file")?;
    client(&b)?;
    std::fs::create_dir_all(data_dir)?;
    let target = path(data_dir);
    let _ = std::fs::remove_file(&target);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    std::io::Write::write_all(&mut options.open(&target)?, text.as_bytes())?;
    if cfg!(windows) && elevated {
        let file = target.display().to_string();
        let acl = [
            file.as_str(),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:F",
            "*S-1-5-32-544:F",
        ];
        if let Err(e) = exec::stdout("icacls", &acl) {
            let _ = std::fs::remove_file(&target);
            bail!("could not restrict access to the key file: {e}");
        }
    }
    Ok(b)
}

pub fn leave(data_dir: &Path) -> Result<()> {
    std::fs::remove_file(path(data_dir)).context("this device has not joined a Hub")
}

pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .or_else(|| exec::stdout("hostname", &[]).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Laporan dari hasil terakhir yang tersimpan; daftar paket dibaca langsung.
pub fn report(data_dir: &Path) -> Result<Report> {
    let store = Store::open(data_dir)?;
    let linux = cfg!(target_os = "linux");
    let mut inventory: Vec<ronda_core::Item> = store.get("inventory")?.unwrap_or_default();
    if linux {
        // Paket dikirim terpisah beserta nama sumbernya.
        inventory.retain(|i| i.category != "package");
    }
    Ok(Report {
        agent_version: env!("CARGO_PKG_VERSION").into(),
        hostname: hostname(),
        os: std::env::consts::OS.into(),
        distro: distro(),
        ts: now(),
        findings: store.get("findings")?,
        tools: store.get::<ToolResults>("tools")?.unwrap_or_default(),
        packages: if linux {
            ronda_linux::packages()
        } else {
            Vec::new()
        },
        inventory,
        events: store.recent(500)?,
    })
}

/// The system release the Hub uses to choose its advisories.
fn distro() -> Option<ronda_core::report::Distro> {
    match std::env::consts::OS {
        "windows" => ronda_windows::distro(),
        "macos" => ronda_macos::distro(),
        _ => ronda_linux::distro(),
    }
}

fn client(b: &Bundle) -> Result<ureq::Agent> {
    if !b.hub.starts_with("https://") {
        bail!("the Hub address must be https://");
    }
    let pem =
        |s: &str| Certificate::from_pem(s.as_bytes()).map_err(|e| anyhow!("certificate: {e}"));
    let key = PrivateKey::from_pem(b.key.as_bytes()).map_err(|e| anyhow!("key: {e}"))?;
    let tls = TlsConfig::builder()
        // Hanya CA milik Hub yang dipercaya, bukan CA publik.
        .root_certs(RootCerts::new_with_certs(&[pem(&b.ca)?]))
        .client_cert(Some(ClientCert::new_with_certs(&[pem(&b.cert)?], key)))
        .build();
    Ok(ureq::Agent::config_builder()
        .tls_config(tls)
        .https_only(true)
        .max_redirects(0)
        // Proxy dari lingkungan tidak dipakai: agen hanya bicara ke Hub.
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(60)))
        .build()
        .into())
}

pub fn send(b: &Bundle, report: &Report) -> Result<()> {
    let url = format!("{}/v1/report", b.hub.trim_end_matches('/'));
    client(b)?
        .post(&url)
        .send_json(report)
        .with_context(|| format!("could not send to {}", b.hub))?;
    Ok(())
}
