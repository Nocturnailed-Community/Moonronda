//! Operasi Hub: inisialisasi, pendaftaran perangkat, dan kedua layanan HTTPS.

use crate::db::Db;
use crate::http::{self, Response};
use crate::{create_dir, pki, web};
use anyhow::{bail, Context, Result};
use ronda_core::report::Report;
use ronda_core::snapshot::hash;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::{Arc, Mutex};

const MAX_REPORT: usize = 16 << 20;

pub fn open(dir: &Path) -> Result<Db> {
    if !dir.join("ca.pem").is_file() {
        bail!(
            "Hub belum dibuat di {}: jalankan ronda-hub init",
            dir.display()
        );
    }
    Db::open(dir)
}

pub fn new_token(db: &Db) -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("acak: {e}"))?;
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    db.put("token", &hash(token.as_bytes()))?;
    Ok(token)
}

/// Mengembalikan token dashboard.
pub fn init(dir: &Path, names: &[String], agent_port: u16) -> Result<String> {
    let first = names.first().context("butuh --name")?;
    if names
        .iter()
        .any(|n| n.is_empty() || n.contains(['/', ' ', '\n']))
    {
        bail!("--name harus nama host atau alamat IP");
    }
    if dir.join("ca.pem").exists() {
        bail!("Hub sudah ada di {}", dir.display());
    }
    create_dir(dir)?;
    pki::init(dir, names)?;
    let db = Db::open(dir)?;
    // IPv6 perlu kurung siku di URL.
    let host = if first.contains(':') {
        format!("[{first}]")
    } else {
        first.clone()
    };
    db.put("url", &format!("https://{host}:{agent_port}"))?;
    new_token(&db)
}

pub fn enroll(dir: &Path, name: &str, label: &str, out: &Path) -> Result<()> {
    // Nama dipakai di URL dashboard dan nama berkas.
    let valid = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    if name.is_empty() || name.len() > 64 || name.starts_with('.') || !name.chars().all(valid) {
        bail!("nama hanya boleh huruf, angka, '-', '_', dan '.' (maksimal 64)");
    }
    let db = open(dir)?;
    let issued = pki::issue(dir, name)?;
    let bundle = ronda_agent::Bundle {
        name: name.into(),
        hub: db.get("url")?.context("alamat Hub tidak ada")?,
        ca: std::fs::read_to_string(dir.join("ca.pem"))?,
        cert: issued.cert,
        key: issued.key,
    };
    pki::write_private(out, &serde_json::to_string_pretty(&bundle)?)?;
    db.enroll(name, label, &issued.fingerprint)
}

fn certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect)
        .with_context(|| path.display().to_string())
}

/// `client_auth` mewajibkan sertifikat klien dari CA Hub.
fn tls(dir: &Path, client_auth: bool) -> Result<Arc<ServerConfig>> {
    let provider = Arc::new(default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = if client_auth {
        let mut roots = RootCertStore::empty();
        for c in certs(&dir.join("ca.pem"))? {
            roots.add(c)?;
        }
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build()?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let key = PrivateKeyDer::from_pem_file(dir.join("server-key.pem")).context("server-key.pem")?;
    Ok(Arc::new(
        builder.with_single_cert(certs(&dir.join("server.pem"))?, key)?,
    ))
}

fn receive(db: &Mutex<Db>, peer: Option<&[u8]>, request: &http::Request) -> Result<Response> {
    let mut db = db
        .lock()
        .map_err(|_| anyhow::anyhow!("penyimpanan rusak"))?;
    // Identitas perangkat hanya dari sertifikatnya, bukan dari isi laporan.
    let device = match peer {
        Some(cert) => db.authorize(&hash(cert))?,
        None => None,
    };
    let Some(device) = device else {
        return Ok(Response::text(403, "perangkat tidak terdaftar"));
    };
    if request.method != "POST" || request.path != "/v1/report" {
        return Ok(Response::text(404, "tidak ada"));
    }
    let report: Report = serde_json::from_slice(&request.body).context("laporan tidak valid")?;
    db.save_report(device, report)?;
    // Sengaja tanpa isi: Hub tidak mengirim perintah ke agen.
    Ok(Response::text(200, ""))
}

fn failed(e: anyhow::Error) -> Response {
    eprintln!("{e:#}");
    Response::text(500, "galat di Hub")
}

pub struct Running {
    pub agents: SocketAddr,
    pub web: SocketAddr,
}

/// Jalankan kedua layanan di thread latar.
pub fn start(dir: &Path, agents: &str, web_addr: &str) -> Result<Running> {
    let db = open(dir)?;
    let token: String = db.get("token")?.context("token dashboard tidak ada")?;
    let agent_listener = TcpListener::bind(agents).with_context(|| agents.to_string())?;
    let web_listener = TcpListener::bind(web_addr).with_context(|| web_addr.to_string())?;
    let running = Running {
        agents: agent_listener.local_addr()?,
        web: web_listener.local_addr()?,
    };
    let agent_tls = tls(dir, true)?;
    let web_tls = tls(dir, false)?;
    let agent_db = Mutex::new(db);
    std::thread::spawn(move || {
        http::serve(agent_listener, agent_tls, MAX_REPORT, move |peer, r| {
            receive(&agent_db, peer, r).unwrap_or_else(failed)
        });
    });
    let dir = dir.to_path_buf();
    std::thread::spawn(move || {
        http::serve(web_listener, web_tls, 0, move |_, r| {
            // Token dibaca ulang supaya `ronda-hub token` langsung berlaku.
            open(&dir)
                .and_then(|db| {
                    let current = db.get("token")?.unwrap_or_else(|| token.clone());
                    web::handle(&db, &current, r)
                })
                .unwrap_or_else(failed)
        });
    });
    Ok(running)
}
