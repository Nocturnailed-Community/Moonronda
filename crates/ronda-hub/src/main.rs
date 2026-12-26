//! Moonronda Hub: menerima laporan agen lewat mTLS dan menampilkan dashboard.

mod db;
mod http;
mod pki;
mod server;
mod vuln;
mod web;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "ronda-hub",
    version,
    about = "Moonronda Hub yang di-host sendiri"
)]
struct Cli {
    /// Direktori data Hub (berisi kunci CA; batasi aksesnya).
    #[arg(
        long,
        env = "MOONRONDA_HUB_DATA",
        default_value = "moonronda-hub",
        global = true
    )]
    data: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Buat CA, sertifikat server, dan token dashboard.
    Init {
        /// Nama host atau IP Hub yang dipakai agen dan browser. Bisa lebih dari satu.
        #[arg(long = "name", required = true)]
        names: Vec<String>,
        /// Port agen, ditulis ke berkas pendaftaran.
        #[arg(long, default_value_t = 8444)]
        agent_port: u16,
    },
    /// Buat berkas pendaftaran untuk satu perangkat.
    Enroll {
        name: String,
        /// Kelompok, misalnya produksi, kantor, atau nama klien.
        #[arg(long, default_value = "")]
        label: String,
        /// Lokasi berkas; bawaan `<nama>.ronda.json`.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Cabut akses satu perangkat.
    Revoke { name: String },
    /// Daftar perangkat.
    Devices,
    /// Buat token dashboard baru.
    Token,
    /// Jalankan Hub.
    Serve {
        /// Alamat untuk agen (mTLS).
        #[arg(long, default_value = "0.0.0.0:8444")]
        agents: String,
        /// Alamat dashboard. Bawaan hanya bisa dibuka dari mesin Hub sendiri.
        #[arg(long, default_value = "127.0.0.1:8443")]
        web: String,
        /// Jangan hubungi OSV.dev dan CISA (cek kerentanan mati).
        #[arg(long)]
        no_vuln: bool,
    },
}

fn create_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    // Direktori ini berisi kunci CA: hanya pembuatnya, SYSTEM, dan Administrators.
    #[cfg(windows)]
    {
        let var = |k: &str| std::env::var(k).with_context(|| format!("{k} tidak ada"));
        let user = format!("{}\\{}:(OI)(CI)F", var("USERDOMAIN")?, var("USERNAME")?);
        let path = dir.display().to_string();
        let args = [
            path.as_str(),
            "/inheritance:r",
            "/grant:r",
            user.as_str(),
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ];
        ronda_core::exec::stdout("icacls", &args)
            .map_err(|e| anyhow::anyhow!("gagal membatasi akses {path}: {e}"))?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let dir = cli.data.as_path();
    match cli.cmd {
        Cmd::Init { names, agent_port } => {
            let token = server::init(dir, &names, agent_port)?;
            println!("Hub dibuat di {}.", dir.display());
            print_token(&token);
            println!("Berikutnya: ronda-hub enroll <nama>, lalu ronda-hub serve.");
        }
        Cmd::Enroll { name, label, out } => {
            let out = out.unwrap_or_else(|| format!("{name}.ronda.json").into());
            server::enroll(dir, &name, &label, &out)?;
            println!(
                "{} dibuat. Salin dengan aman ke perangkat, jalankan `ronda agent join`, lalu hapus.",
                out.display()
            );
        }
        Cmd::Revoke { name } => {
            if !server::open(dir)?.revoke(&name)? {
                bail!("tidak ada perangkat aktif bernama '{name}'");
            }
            println!("Akses {name} dicabut.");
        }
        Cmd::Devices => {
            for d in server::open(dir)?.devices()? {
                let seen = match d.last_seen {
                    Some(t) => format!("{} detik lalu", ronda_core::now().saturating_sub(t)),
                    None => "belum pernah".into(),
                };
                println!("{:<24} {:<16} {seen}", d.name, d.label);
            }
        }
        Cmd::Token => print_token(&server::new_token(&server::open(dir)?)?),
        Cmd::Serve {
            agents,
            web,
            no_vuln,
        } => {
            let hub = server::start(dir, &agents, &web)?;
            eprintln!(
                "Agen: {} (mTLS). Dashboard: https://{}",
                hub.agents, hub.web
            );
            if no_vuln {
                eprintln!("Cek kerentanan dimatikan.");
                loop {
                    std::thread::park();
                }
            }
            let db = server::open(dir)?;
            let source = vuln::Online::new();
            loop {
                if let Err(e) = vuln::refresh(&db, &source).context("cek kerentanan") {
                    eprintln!("{e:#}");
                }
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
        }
    }
    Ok(())
}

fn print_token(token: &str) {
    println!("Masuk ke dashboard dengan pengguna 'admin' dan kata sandi: {token}");
    println!("Hanya ditampilkan sekali. Ganti dengan `ronda-hub token`.");
}

#[cfg(test)]
mod tests;
