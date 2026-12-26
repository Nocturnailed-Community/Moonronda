//! Moonronda Hub: receives agent reports over mTLS and shows a dashboard.

mod db;
mod http;
mod mcp;
mod pki;
mod server;
mod vendor;
mod vuln;
mod web;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "ronda-hub", version, about = "Self-hosted Moonronda Hub")]
struct Cli {
    /// Hub data directory (holds the CA key; restrict access).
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
    /// Create the CA, server certificate, and dashboard token.
    Init {
        /// Host name or IP of the Hub used by agents and browsers. Repeatable.
        #[arg(long = "name", required = true)]
        names: Vec<String>,
        /// Agent port, written into enrollment files.
        #[arg(long, default_value_t = 8444)]
        agent_port: u16,
    },
    /// Create an enrollment file for one device.
    Enroll {
        name: String,
        /// Group, such as production, office, or a client name.
        #[arg(long, default_value = "")]
        label: String,
        /// Output file; default `<name>.ronda.json`.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Revoke one device.
    Revoke { name: String },
    /// List devices.
    Devices,
    /// Read-only MCP server (stdio) for AI agents: devices, findings, vulnerabilities, events.
    Mcp,
    /// Create a new dashboard token.
    Token,
    /// Run the Hub.
    Serve {
        /// Address for agents (mTLS).
        #[arg(long, default_value = "0.0.0.0:8444")]
        agents: String,
        /// Dashboard address. By default only reachable from the Hub machine.
        #[arg(long, default_value = "127.0.0.1:8443")]
        web: String,
        /// Do not contact OSV.dev, CISA, Microsoft, or SOFA (vulnerability checks off).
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
        let var = |k: &str| std::env::var(k).with_context(|| format!("{k} is not set"));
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
            .map_err(|e| anyhow::anyhow!("could not restrict access to {path}: {e}"))?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let dir = cli.data.as_path();
    match cli.cmd {
        Cmd::Init { names, agent_port } => {
            let token = server::init(dir, &names, agent_port)?;
            println!("Hub created in {}.", dir.display());
            print_token(&token);
            println!("Next: ronda-hub enroll <name>, then ronda-hub serve.");
        }
        Cmd::Enroll { name, label, out } => {
            let out = out.unwrap_or_else(|| format!("{name}.ronda.json").into());
            server::enroll(dir, &name, &label, &out)?;
            println!(
                "{} created. Copy it to the device securely, run `ronda agent join`, then delete it.",
                out.display()
            );
        }
        Cmd::Revoke { name } => {
            if !server::open(dir)?.revoke(&name)? {
                bail!("no active device named '{name}'");
            }
            println!("Access of {name} revoked.");
        }
        Cmd::Devices => {
            for d in server::open(dir)?.devices()? {
                let seen = match d.last_seen {
                    Some(t) => format!("{} seconds ago", ronda_core::now().saturating_sub(t)),
                    None => "never".into(),
                };
                println!("{:<24} {:<16} {seen}", d.name, d.label);
            }
        }
        Cmd::Mcp => mcp::serve(
            &server::open(dir)?,
            std::io::stdin().lock(),
            std::io::stdout().lock(),
        )?,
        Cmd::Token => print_token(&server::new_token(&server::open(dir)?)?),
        Cmd::Serve {
            agents,
            web,
            no_vuln,
        } => {
            let hub = server::start(dir, &agents, &web)?;
            eprintln!(
                "Agents: {} (mTLS). Dashboard: https://{}",
                hub.agents, hub.web
            );
            if no_vuln {
                eprintln!("Vulnerability checks are off.");
                loop {
                    std::thread::park();
                }
            }
            let db = server::open(dir)?;
            let source = vuln::Online::new();
            loop {
                if let Err(e) = vuln::refresh(&db, &source).context("vulnerability check") {
                    eprintln!("{e:#}");
                }
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
        }
    }
    Ok(())
}

fn print_token(token: &str) {
    println!("Sign in to the dashboard as 'admin' with password: {token}");
    println!("Shown only once. Replace it with `ronda-hub token`.");
}

#[cfg(test)]
mod tests;
