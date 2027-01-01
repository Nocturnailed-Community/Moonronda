use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use ronda_checks::alerts;
use ronda_core::{Event, Finding, Item, Severity, Status};
use ronda_daemon::{mcp, proposals};
use ronda_ipc::{Request, Response};
use ronda_store::Store;
use std::io::Write;

#[derive(Parser)]
#[command(
    name = "ronda",
    version,
    about = "Moonronda: a security monitor for Linux, Windows, and macOS"
)]
struct Cli {
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Table, global = true)]
    format: Format,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Format {
    Table,
    Json,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the security checks.
    Scan,
    /// Show a fix, run it, then check again.
    Fix {
        /// Check ID (see `ronda scan`).
        id: Option<String>,
        /// Everything that failed, except fixes that can cut off access.
        #[arg(long, conflicts_with = "id")]
        all: bool,
        /// Run without asking.
        #[arg(long)]
        yes: bool,
        /// The fixes an AI agent proposed. Each one is shown and asked about.
        #[arg(long, conflicts_with_all = ["id", "all", "yes"])]
        proposed: bool,
    },
    /// Fixes proposed by AI agents that wait for your decision.
    Proposals {
        /// Discard all of them (run as your normal user).
        #[arg(long)]
        clear: bool,
    },
    /// Compare files and persistence entries with the baseline.
    Integrity,
    /// Packages, open ports, extensions, MCP servers, and hooks.
    Inventory,
    /// Security logs: sudo, SSH/RDP, failed logins, new accounts.
    Logs {
        #[arg(long, default_value_t = 24)]
        hours: u32,
    },
    /// History of changes and incidents.
    Events {
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Connect this device to a Moonronda Hub.
    Agent {
        #[command(subcommand)]
        action: AgentCmd,
    },
    /// Passively check your own site (headers, HTTPS, cookies, exposed files; OWASP Top 10).
    Web {
        /// Domain, IP (optionally with port), or full address. Only sites you are authorized to test.
        #[arg(required = true)]
        urls: Vec<String>,
        /// SSH login of the server behind the addresses (user@host[:port]), to prove it is yours.
        /// Not needed for this computer. Uses your key or agent; for a password login set
        /// the RONDA_SSH_PASSWORD environment variable.
        #[arg(long)]
        ssh: Option<String>,
    },
    /// Run the extra tools (Lynis, OSV-Scanner) enabled in tools.json.
    Tools,
    /// Find hard-coded keys, tokens, and passwords in a project. Exit 1 if any.
    Secrets {
        /// Folders or files.
        #[arg(default_value = ".")]
        paths: Vec<std::path::PathBuf>,
    },
    /// Check project dependencies against OSV.dev (names and versions are sent). Exit 1 if vulnerable.
    Deps {
        #[arg(default_value = ".")]
        dir: std::path::PathBuf,
    },
    /// Diagnostic report (system, disks, network, ports, findings) for an IT team.
    Report {
        /// Save to a file; without this it is printed.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Send alerts to Telegram, Discord, and email.
    Notify {
        #[command(subcommand)]
        action: NotifyCmd,
    },
    /// Block known malware domains through the hosts file.
    Dns {
        #[command(subcommand)]
        action: DnsCmd,
    },
    /// Read-only MCP server (stdio) for AI agents.
    Mcp,
    /// Check the hash chain.
    Verify,
    /// Ask the rondad daemon.
    Daemon {
        #[arg(value_enum)]
        query: Query,
    },
}

#[derive(Subcommand)]
enum DnsCmd {
    /// Show how many names are blocked.
    Status,
    /// Download a list and block its names (needs admin/root). Run again to update.
    Block {
        /// An https:// address or a file, in hosts or one-name-per-line format.
        #[arg(long, default_value = ronda_checks::blocklist::DEFAULT_SOURCE)]
        source: String,
        /// Also block ad and tracking servers.
        #[arg(long)]
        ads: bool,
        /// Names to keep reachable even if the list has them.
        #[arg(long)]
        allow: Vec<String>,
        /// Change the hosts file without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Remove every name Moonronda added.
    Unblock,
}

#[derive(Subcommand)]
enum NotifyCmd {
    /// Create a sample settings file (alerts.json) to fill in.
    Init,
    /// Send a test message to every filled-in channel.
    Test,
    /// Check now and send failed findings (for cron without rondad).
    Send,
}

#[derive(Subcommand)]
enum AgentCmd {
    /// Store the enrollment file from `ronda-hub enroll`.
    Join { bundle: std::path::PathBuf },
    /// Check now and send a report to the Hub.
    Send,
    /// Stop reporting and delete the device key.
    Leave,
}

#[derive(Clone, Copy, ValueEnum)]
enum Query {
    Ping,
    Findings,
    Events,
    Inventory,
    Rescan,
}

fn notify(action: NotifyCmd) -> Result<()> {
    let dir = ronda_daemon::data_dir();
    if let NotifyCmd::Init = action {
        let path = alerts::init(&dir, ronda_daemon::is_elevated()).map_err(anyhow::Error::msg)?;
        println!("Fill in {} then run `ronda notify test`.", path.display());
        return Ok(());
    }
    let config = alerts::load(&dir)
        .map_err(anyhow::Error::msg)?
        .filter(|c| c.is_configured())
        .with_context(|| {
            format!(
                "not set up: run `ronda notify init`, then fill in {}",
                alerts::config_path(&dir).display()
            )
        })?;
    let lines: Vec<String> = match action {
        NotifyCmd::Test => vec!["Test message: Moonronda notifications are connected.".into()],
        _ => alerts::failed(&ronda_checks::scan(), config.min_severity)
            .map(|f| alerts::line(f.severity, &f.title))
            .collect(),
    };
    if lines.is_empty() {
        println!("No findings need to be sent.");
        return Ok(());
    }
    let mut failed = false;
    for (name, result) in config.send(&alerts::message(&lines)) {
        match result {
            Ok(()) => println!("{name}: sent"),
            Err(e) => {
                failed = true;
                println!("{name}: {e}");
            }
        }
    }
    if failed {
        bail!("some messages could not be sent");
    }
    Ok(())
}

fn main() -> Result<()> {
    // Dipanggil ssh untuk meminta sandi; argumennya bukan perintah ronda.
    if let Some(code) = ronda_checks::ownership::askpass() {
        std::process::exit(code);
    }
    let cli = Cli::parse();
    let json = cli.format == Format::Json;
    let store = || Store::open(&ronda_daemon::data_dir()).context("cannot open the store");
    match cli.cmd {
        Cmd::Scan => {
            if !ronda_daemon::is_elevated() {
                eprintln!("Note: without admin/root rights some checks will show ?");
            }
            print_findings(&ronda_checks::scan(), json)?;
        }
        Cmd::Fix { proposed: true, .. } => fix_proposed()?,
        Cmd::Fix { id, all, yes, .. } => fix(id, all, yes)?,
        Cmd::Proposals { clear } => list_proposals(clear, json)?,
        Cmd::Integrity => {
            let (first, changes) = ronda_daemon::integrity(&mut store()?)?;
            if first {
                eprintln!("Baseline saved. Run again later to see changes.");
            }
            print_events(&changes, json)?;
        }
        Cmd::Inventory => print_items(&ronda_daemon::inventory(), json)?,
        Cmd::Logs { hours } => {
            if !ronda_daemon::is_elevated() {
                eprintln!("Note: without admin/root rights logs may be incomplete or denied.");
            }
            print_events(&ronda_daemon::logs(hours)?, json)?
        }
        Cmd::Events { limit } => print_events(&store()?.recent(limit)?, json)?,
        Cmd::Agent { action } => agent(action)?,
        Cmd::Web { urls, ssh } => {
            let mut findings = Vec::new();
            let mut failed = Vec::new();
            let password = std::env::var(ronda_checks::ownership::PASSWORD).ok();
            for url in urls {
                let scanned =
                    ronda_checks::ownership::verify(&url, ssh.as_deref(), password.as_deref())
                        .and_then(|()| ronda_checks::webscan::scan(&url));
                match scanned {
                    Ok(f) => findings.extend(f),
                    Err(e) => failed.push(format!("{}: {}", clean(&url), clean(&e))),
                }
            }
            print_findings(&findings, json)?;
            if !failed.is_empty() {
                bail!("could not be checked: {}", failed.join("; "));
            }
        }
        Cmd::Tools => {
            let results = ronda_daemon::run_tools(&ronda_daemon::data_dir())?;
            if results.runs.is_empty() {
                eprintln!(
                    "No tool is enabled. Create {} (see docs/hub.md).",
                    ronda_daemon::data_dir().join("tools.json").display()
                );
            }
            print_findings(&results.findings, json)?;
            let failed: Vec<_> = results
                .runs
                .iter()
                .filter(|r| !r.error.is_empty())
                .map(|r| format!("{}: {}", r.tool, clean(&r.error)))
                .collect();
            if !failed.is_empty() {
                bail!(failed.join("; "));
            }
        }
        Cmd::Secrets { paths } => secrets(&paths, json)?,
        Cmd::Deps { dir } => dependencies(&dir, json)?,
        Cmd::Report { out } => {
            let report = ronda_checks::support::report();
            match out {
                Some(path) => {
                    // Tidak menimpa berkas yang sudah ada.
                    std::fs::File::create_new(&path)
                        .and_then(|mut f| f.write_all(report.as_bytes()))
                        .with_context(|| path.display().to_string())?;
                    println!(
                        "Report saved to {}. Read it before sending.",
                        path.display()
                    );
                }
                None => print!("{report}"),
            }
        }
        Cmd::Notify { action } => notify(action)?,
        Cmd::Dns { action } => dns(action)?,
        Cmd::Mcp => mcp::serve(
            std::io::stdin().lock(),
            std::io::stdout().lock(),
            &mcp::Device,
        )?,
        Cmd::Verify => match store()?.verify()? {
            Ok(n) => println!("Chain intact: {n} events."),
            Err(at) => bail!("chain broken from event {at}"),
        },
        Cmd::Daemon { query } => {
            let request = match query {
                Query::Ping => Request::Ping,
                Query::Findings => Request::Findings,
                Query::Events => Request::Events { limit: 50 },
                Query::Inventory => Request::Inventory,
                Query::Rescan => Request::Rescan,
            };
            match ronda_ipc::call(&request)? {
                Response::Pong { version } => println!("rondad {version} is running"),
                Response::Findings(f) => print_findings(&f, json)?,
                Response::Events(e) => print_events(&e, json)?,
                Response::Inventory(i) => print_items(&i, json)?,
                Response::Accepted => println!("Rescan scheduled."),
                Response::Error(e) => bail!(e),
            }
        }
    }
    Ok(())
}

fn dns(action: DnsCmd) -> Result<()> {
    use ronda_checks::blocklist;
    let path = blocklist::hosts_path();
    let backup = ronda_daemon::data_dir().join("hosts.backup");
    let write = |domains: &std::collections::BTreeSet<String>| {
        blocklist::apply(&path, &backup, domains)
            .map_err(|e| anyhow::anyhow!("{e} (run as admin/root)"))
    };
    match action {
        DnsCmd::Status => {
            let n = blocklist::blocked(&path).map_err(anyhow::Error::msg)?;
            println!("{n} names blocked in {}.", path.display());
        }
        DnsCmd::Block {
            source,
            ads,
            allow,
            yes,
        } => {
            let fetched = if ads {
                blocklist::fetch_with_ads(&source)
            } else {
                blocklist::fetch(&source)
            };
            let mut domains = fetched.map_err(anyhow::Error::msg)?;
            for name in allow {
                domains.remove(&name.to_ascii_lowercase());
            }
            println!(
                "{} names from {source}{} will be blocked in {}.",
                domains.len(),
                if ads { " and the ad list" } else { "" },
                path.display()
            );
            if !yes && !confirm()? {
                println!("Skipped.");
                return Ok(());
            }
            write(&domains)?;
            println!("Done. The previous file is saved as {}.", backup.display());
        }
        DnsCmd::Unblock => {
            write(&Default::default())?;
            println!("Moonronda's names were removed from {}.", path.display());
        }
    }
    Ok(())
}

fn secrets(paths: &[std::path::PathBuf], json: bool) -> Result<()> {
    let mut hits = Vec::new();
    let mut files = 0;
    for path in paths {
        let report = ronda_checks::secrets::scan(path).map_err(anyhow::Error::msg)?;
        if report.truncated {
            eprintln!(
                "Note: {} is too large, part of it was not checked.",
                path.display()
            );
        }
        files += report.files;
        hits.extend(report.hits);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&hits)?);
    } else {
        for h in &hits {
            println!(
                "{}:{}  {}  {}",
                clean(&h.file),
                h.line,
                h.kind,
                clean(&h.hint)
            );
        }
        println!("{} findings in {files} files.", hits.len());
    }
    if !hits.is_empty() {
        bail!(
            "hard-coded secrets found; move them to environment variables or mark the line with '{}'",
            ronda_checks::secrets::IGNORE
        );
    }
    Ok(())
}

fn dependencies(dir: &std::path::Path, json: bool) -> Result<()> {
    let dir = std::path::absolute(dir)?.display().to_string();
    let report = ronda_checks::deps::check(&dir).map_err(anyhow::Error::msg)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for v in &report.vulnerable {
            let p = &v.package;
            println!("{} {} ({})", clean(&p.name), clean(&p.version), p.ecosystem);
            for id in &v.ids {
                let summary = report.summaries.get(id).map_or("", String::as_str);
                println!("  {id}  {}", clean(summary));
            }
        }
        println!(
            "{} vulnerable packages out of {}.",
            report.vulnerable.len(),
            report.checked
        );
    }
    // Nol paket berarti tidak ada yang diperiksa: jangan dianggap lulus di CI.
    if report.checked == 0 {
        bail!("no dependencies could be read in {dir}");
    }
    if !report.vulnerable.is_empty() {
        bail!("vulnerable dependencies found");
    }
    Ok(())
}

fn agent(action: AgentCmd) -> Result<()> {
    let dir = ronda_daemon::data_dir();
    let elevated = ronda_daemon::is_elevated();
    if !elevated {
        eprintln!("Note: rondad uses root/Administrator data; run this command as admin.");
    }
    match action {
        AgentCmd::Join { bundle } => {
            let b = ronda_agent::join(&dir, &bundle, elevated)?;
            println!("Joined as '{}' to {}.", b.name, b.hub);
            println!(
                "Delete {} now: it contains a private key.",
                bundle.display()
            );
        }
        AgentCmd::Send => {
            let b = ronda_agent::load(&dir)?.context("not joined: ronda agent join <file>")?;
            let store = Store::open(&dir)?;
            store.put("findings", &ronda_checks::scan())?;
            store.put("inventory", &ronda_daemon::inventory())?;
            ronda_daemon::run_tools(&dir)?;
            ronda_agent::send(&b, &ronda_agent::report(&dir)?)?;
            println!("Report sent to {}.", b.hub);
        }
        AgentCmd::Leave => {
            ronda_agent::leave(&dir)?;
            println!("Device key deleted. Also revoke it on the Hub: ronda-hub revoke <name>.");
        }
    }
    Ok(())
}

fn fix(id: Option<String>, all: bool, yes: bool) -> Result<()> {
    let checks: Vec<_> = match id {
        Some(id) => {
            vec![ronda_checks::find(&id).with_context(|| format!("there is no check '{id}'"))?]
        }
        None if all => ronda_checks::catalog()
            .iter()
            .filter(|c| c.fix.is_some() && !c.disrupts_access)
            .collect(),
        None => bail!("give a check ID or --all"),
    };
    let mut failed = 0;
    for check in checks {
        let before = ronda_checks::run_check(check);
        if before.status != Status::Fail {
            // Status "?" tidak diperbaiki: keadaannya belum diketahui.
            if !all {
                println!(
                    "{}: status {}, nothing changed. {}",
                    check.id,
                    mark(before.status),
                    before.evidence
                );
            }
            continue;
        }
        println!("\n{} ({})\nRisk   : {}", check.title, check.id, check.risk);
        let Some(command) = check.fix else {
            println!("No automatic fix; handle it manually.");
            continue;
        };
        println!("Command: {command}");
        if check.disrupts_access {
            println!("WARNING: this can cut off access, especially on a remote server.");
        }
        if !yes && !confirm()? {
            println!("Skipped.");
            continue;
        }
        if let Err(e) = ronda_checks::apply_fix(check) {
            println!("Failed: {e}");
            failed += 1;
            continue;
        }
        let after = ronda_checks::run_check(check);
        println!("Checked again: {}", mark(after.status));
        failed += usize::from(after.status != Status::Pass);
    }
    if failed > 0 {
        bail!("{failed} fixes did not succeed");
    }
    Ok(())
}

fn show(p: &proposals::Proposal) {
    let title = ronda_checks::find(&p.id).map_or("unknown check", |c| c.title);
    println!("{}  {title}", clean(&p.id));
    println!("  agent's reason: {}", clean(&p.reason));
}

fn list_proposals(clear: bool, json: bool) -> Result<()> {
    let path = proposals::path();
    if clear {
        if cfg!(unix) && ronda_daemon::is_elevated() {
            bail!("run `ronda proposals --clear` as your normal user");
        }
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => println!("Proposals discarded."),
        }
        return Ok(());
    }
    let all = proposals::load(&path)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&all)?);
    } else if all.is_empty() {
        println!("No proposals.");
    } else {
        all.iter().for_each(show);
        println!("\nReview them with `ronda fix --proposed` (admin/root).");
    }
    Ok(())
}

/// The normal fix flow for each proposal; it asks every time and skips checks that now pass.
fn fix_proposed() -> Result<()> {
    let all = proposals::load(&proposals::path())?;
    if all.is_empty() {
        println!("No proposals.");
    }
    let mut failed = 0;
    for p in all {
        println!();
        show(&p);
        if let Err(e) = fix(Some(p.id.clone()), false, false) {
            println!("{e:#}");
            failed += 1;
        }
    }
    if failed > 0 {
        bail!("{failed} proposals could not be applied");
    }
    Ok(())
}

fn confirm() -> Result<bool> {
    print!("Run it? [y/N] ");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(s.trim().eq_ignore_ascii_case("y"))
}

fn mark(s: Status) -> &'static str {
    match s {
        Status::Pass => "PASS",
        Status::Fail => "FAIL",
        Status::Unknown => "?",
        Status::Skipped => "SKIP",
    }
}

fn color(s: Status) -> anstyle::Style {
    use anstyle::{AnsiColor, Style};
    let color = match s {
        Status::Pass => AnsiColor::Green,
        Status::Fail => AnsiColor::Red,
        Status::Unknown => AnsiColor::Yellow,
        Status::Skipped => AnsiColor::BrightBlack,
    };
    Style::new().fg_color(Some(color.into()))
}

/// Data dari sistem (nama paket, log) bisa berisi karakter kontrol terminal.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn print_findings(findings: &[Finding], json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(findings)?);
        return Ok(());
    }
    let mut sorted: Vec<_> = findings.iter().collect();
    // Gagal dulu, lalu yang paling berbahaya.
    sorted.sort_by_key(|f| {
        (
            f.status != Status::Fail,
            f.status != Status::Unknown,
            std::cmp::Reverse(f.severity),
        )
    });
    println!("{:<6} {:<8} {:<26} TITLE", "STATUS", "LEVEL", "ID");
    for f in &sorted {
        let style = color(f.status);
        // anstream membuang warna jika keluaran bukan terminal atau NO_COLOR diisi.
        anstream::println!(
            "{style}{:<6}{style:#} {:<8} {:<26} {}",
            mark(f.status),
            severity(f.severity),
            f.id,
            f.title
        );
    }
    let count = |s| findings.iter().filter(|f| f.status == s).count();
    println!(
        "\n{} passed, {} failed, {} unknown, {} skipped. Fix: ronda fix <ID>",
        count(Status::Pass),
        count(Status::Fail),
        count(Status::Unknown),
        count(Status::Skipped)
    );
    Ok(())
}

fn print_events(events: &[Event], json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(events)?);
        return Ok(());
    }
    if events.is_empty() {
        println!("No events.");
    }
    for e in events {
        println!(
            "{} {:<12} {:<10} {}",
            utc(e.ts),
            e.kind,
            e.attack.as_deref().unwrap_or("-"),
            clean(&e.message)
        );
    }
    Ok(())
}

fn print_items(items: &[Item], json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(items)?);
        return Ok(());
    }
    for i in items {
        println!(
            "{:<10} {} {}",
            i.category,
            clean(&i.name),
            clean(&i.version)
        );
    }
    println!("\n{} items.", items.len());
    Ok(())
}

/// Detik Unix menjadi `YYYY-MM-DD HH:MM:SSZ` (algoritma "civil from days").
fn utc(ts: u64) -> String {
    let (days, secs) = ((ts / 86400) as i64 + 719468, ts % 86400);
    let era = days / 146097;
    let doe = days - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc() {
        assert_eq!(utc(0), "1970-01-01 00:00:00Z");
        assert_eq!(utc(1_798_243_200 + 3661), "2026-12-26 01:01:01Z");
    }
}
