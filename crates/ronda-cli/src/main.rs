mod mcp;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use ronda_checks::alerts;
use ronda_core::{Event, Finding, Item, Severity, Status};
use ronda_ipc::{Request, Response};
use ronda_store::Store;
use std::io::Write;

#[derive(Parser)]
#[command(
    name = "ronda",
    version,
    about = "Moonronda: pemantau keamanan Linux, Windows, dan macOS"
)]
struct Cli {
    /// Format keluaran.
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
    /// Jalankan pemeriksaan keamanan.
    Scan,
    /// Tampilkan perbaikan, jalankan, lalu cek ulang.
    Fix {
        /// ID pemeriksaan (lihat `ronda scan`).
        id: Option<String>,
        /// Semua yang gagal, kecuali yang bisa memutus akses.
        #[arg(long, conflicts_with = "id")]
        all: bool,
        /// Jalankan tanpa bertanya.
        #[arg(long)]
        yes: bool,
    },
    /// Bandingkan berkas dan entri persistensi dengan baseline.
    Integrity,
    /// Paket, port terbuka, ekstensi, server MCP, dan hooks.
    Inventory,
    /// Log keamanan: sudo, SSH/RDP, gagal login, akun baru.
    Logs {
        #[arg(long, default_value_t = 24)]
        hours: u32,
    },
    /// Riwayat perubahan dan insiden.
    Events {
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Hubungkan perangkat ke Moonronda Hub.
    Agent {
        #[command(subcommand)]
        action: AgentCmd,
    },
    /// Periksa situs Anda sendiri secara pasif (header, HTTPS, cookie, berkas terbuka; OWASP Top 10).
    Web {
        /// Domain, IP (boleh dengan port), atau alamat lengkap. Hanya situs yang Anda berwenang memeriksanya.
        #[arg(required = true)]
        urls: Vec<String>,
    },
    /// Jalankan alat tambahan (Lynis, OSV-Scanner) yang diaktifkan di tools.json.
    Tools,
    /// Cari kunci, token, dan sandi yang tertulis di proyek. Keluar 1 jika ada.
    Secrets {
        /// Folder atau berkas.
        #[arg(default_value = ".")]
        paths: Vec<std::path::PathBuf>,
    },
    /// Cek dependensi proyek ke OSV.dev (nama dan versi dikirim). Keluar 1 jika ada yang rentan.
    Deps {
        #[arg(default_value = ".")]
        dir: std::path::PathBuf,
    },
    /// Laporan diagnosis (sistem, disk, jaringan, port, temuan) untuk tim IT.
    Report {
        /// Simpan ke berkas; tanpa ini ditampilkan di layar.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Kirim peringatan ke Telegram, Discord, dan email.
    Notify {
        #[command(subcommand)]
        action: NotifyCmd,
    },
    /// Server MCP (stdio) hanya-baca untuk agen AI.
    Mcp,
    /// Periksa keutuhan rantai hash.
    Verify,
    /// Tanya daemon rondad.
    Daemon {
        #[arg(value_enum)]
        query: Query,
    },
}

#[derive(Subcommand)]
enum NotifyCmd {
    /// Buat berkas pengaturan contoh (alerts.json) untuk diisi.
    Init,
    /// Kirim pesan uji ke semua saluran yang diisi.
    Test,
    /// Periksa sekarang dan kirim temuan yang gagal (untuk cron tanpa rondad).
    Send,
}

#[derive(Subcommand)]
enum AgentCmd {
    /// Simpan berkas pendaftaran dari `ronda-hub enroll`.
    Join { bundle: std::path::PathBuf },
    /// Periksa sekarang dan kirim laporan ke Hub.
    Send,
    /// Berhenti mengirim laporan dan hapus kunci perangkat.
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
        println!("Isi {} lalu jalankan `ronda notify test`.", path.display());
        return Ok(());
    }
    let config = alerts::load(&dir)
        .map_err(anyhow::Error::msg)?
        .filter(|c| c.is_configured())
        .with_context(|| {
            format!(
                "belum diatur: jalankan `ronda notify init`, lalu isi {}",
                alerts::config_path(&dir).display()
            )
        })?;
    let lines: Vec<String> = match action {
        NotifyCmd::Test => vec!["Pesan uji: notifikasi Moonronda sudah tersambung.".into()],
        _ => alerts::failed(&ronda_checks::scan(), config.min_severity)
            .map(|f| alerts::line(f.severity, &f.title))
            .collect(),
    };
    if lines.is_empty() {
        println!("Tidak ada temuan yang perlu dikirim.");
        return Ok(());
    }
    let mut failed = false;
    for (name, result) in config.send(&alerts::message(&lines)) {
        match result {
            Ok(()) => println!("{name}: terkirim"),
            Err(e) => {
                failed = true;
                println!("{name}: {e}");
            }
        }
    }
    if failed {
        bail!("sebagian pengiriman gagal");
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let json = cli.format == Format::Json;
    let store = || Store::open(&ronda_daemon::data_dir()).context("tidak bisa membuka penyimpanan");
    match cli.cmd {
        Cmd::Scan => {
            if !ronda_daemon::is_elevated() {
                eprintln!("Catatan: tanpa hak admin/root, sebagian pemeriksaan akan berstatus ?");
            }
            print_findings(&ronda_checks::scan(), json)?;
        }
        Cmd::Fix { id, all, yes } => fix(id, all, yes)?,
        Cmd::Integrity => {
            let (first, changes) = ronda_daemon::integrity(&mut store()?)?;
            if first {
                eprintln!("Baseline disimpan. Jalankan lagi nanti untuk melihat perubahan.");
            }
            print_events(&changes, json)?;
        }
        Cmd::Inventory => print_items(&ronda_daemon::inventory(), json)?,
        Cmd::Logs { hours } => {
            if !ronda_daemon::is_elevated() {
                eprintln!("Catatan: tanpa hak admin/root, log bisa tidak lengkap atau ditolak.");
            }
            print_events(&ronda_daemon::logs(hours)?, json)?
        }
        Cmd::Events { limit } => print_events(&store()?.recent(limit)?, json)?,
        Cmd::Agent { action } => agent(action)?,
        Cmd::Web { urls } => {
            let mut findings = Vec::new();
            let mut failed = Vec::new();
            for url in urls {
                match ronda_checks::webscan::scan(&url) {
                    Ok(f) => findings.extend(f),
                    Err(e) => failed.push(format!("{}: {}", clean(&url), clean(&e))),
                }
            }
            print_findings(&findings, json)?;
            if !failed.is_empty() {
                bail!("tidak bisa diperiksa: {}", failed.join("; "));
            }
        }
        Cmd::Tools => {
            let results = ronda_daemon::run_tools(&ronda_daemon::data_dir())?;
            if results.runs.is_empty() {
                eprintln!(
                    "Tidak ada alat yang aktif. Buat {} (lihat docs/hub.md).",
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
                        "Laporan disimpan di {}. Baca dulu sebelum dikirim.",
                        path.display()
                    );
                }
                None => print!("{report}"),
            }
        }
        Cmd::Notify { action } => notify(action)?,
        Cmd::Mcp => mcp::serve(
            std::io::stdin().lock(),
            std::io::stdout().lock(),
            &mcp::Device,
        )?,
        Cmd::Verify => match store()?.verify()? {
            Ok(n) => println!("Rantai utuh: {n} event."),
            Err(at) => bail!("rantai rusak mulai event ke-{at}"),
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
                Response::Pong { version } => println!("rondad {version} aktif"),
                Response::Findings(f) => print_findings(&f, json)?,
                Response::Events(e) => print_events(&e, json)?,
                Response::Inventory(i) => print_items(&i, json)?,
                Response::Accepted => println!("Pemeriksaan ulang dijadwalkan."),
                Response::Error(e) => bail!(e),
            }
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
                "Catatan: {} terlalu besar, sebagian tidak diperiksa.",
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
        println!("{} temuan di {files} berkas.", hits.len());
    }
    if !hits.is_empty() {
        bail!(
            "ada rahasia tertulis; pindahkan ke variabel lingkungan atau tandai barisnya dengan '{}'",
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
            "{} paket rentan dari {}.",
            report.vulnerable.len(),
            report.checked
        );
    }
    // Nol paket berarti tidak ada yang diperiksa: jangan dianggap lulus di CI.
    if report.checked == 0 {
        bail!("tidak ada dependensi yang terbaca di {dir}");
    }
    if !report.vulnerable.is_empty() {
        bail!("ada dependensi rentan");
    }
    Ok(())
}

fn agent(action: AgentCmd) -> Result<()> {
    let dir = ronda_daemon::data_dir();
    let elevated = ronda_daemon::is_elevated();
    if !elevated {
        eprintln!(
            "Catatan: rondad memakai data root/Administrator; jalankan perintah ini sebagai admin."
        );
    }
    match action {
        AgentCmd::Join { bundle } => {
            let b = ronda_agent::join(&dir, &bundle, elevated)?;
            println!("Bergabung sebagai '{}' ke {}.", b.name, b.hub);
            println!(
                "Hapus berkas {} setelah ini: isinya kunci pribadi.",
                bundle.display()
            );
        }
        AgentCmd::Send => {
            let b =
                ronda_agent::load(&dir)?.context("belum bergabung: ronda agent join <berkas>")?;
            let store = Store::open(&dir)?;
            store.put("findings", &ronda_checks::scan())?;
            store.put("inventory", &ronda_daemon::inventory())?;
            ronda_daemon::run_tools(&dir)?;
            ronda_agent::send(&b, &ronda_agent::report(&dir)?)?;
            println!("Laporan terkirim ke {}.", b.hub);
        }
        AgentCmd::Leave => {
            ronda_agent::leave(&dir)?;
            println!("Kunci perangkat dihapus. Cabut juga di Hub: ronda-hub revoke <nama>.");
        }
    }
    Ok(())
}

fn fix(id: Option<String>, all: bool, yes: bool) -> Result<()> {
    let checks: Vec<_> = match id {
        Some(id) => {
            vec![ronda_checks::find(&id).with_context(|| format!("tidak ada pemeriksaan '{id}'"))?]
        }
        None if all => ronda_checks::catalog()
            .iter()
            .filter(|c| c.fix.is_some() && !c.disrupts_access)
            .collect(),
        None => bail!("sebutkan ID pemeriksaan atau --all"),
    };
    let mut failed = 0;
    for check in checks {
        let before = ronda_checks::run_check(check);
        if before.status != Status::Fail {
            // Status "?" tidak diperbaiki: keadaannya belum diketahui.
            if !all {
                println!(
                    "{}: status {}, tidak ada yang diubah. {}",
                    check.id,
                    mark(before.status),
                    before.evidence
                );
            }
            continue;
        }
        println!("\n{} ({})\nRisiko : {}", check.title, check.id, check.risk);
        let Some(command) = check.fix else {
            println!("Tidak ada perbaikan otomatis; perlu ditangani manual.");
            continue;
        };
        println!("Perintah: {command}");
        if check.disrupts_access {
            println!("PERINGATAN: bisa memutus akses, terutama di server jarak jauh.");
        }
        if !yes && !confirm()? {
            println!("Dilewati.");
            continue;
        }
        if let Err(e) = ronda_checks::apply_fix(check) {
            println!("Gagal: {e}");
            failed += 1;
            continue;
        }
        let after = ronda_checks::run_check(check);
        println!("Cek ulang: {}", mark(after.status));
        failed += usize::from(after.status != Status::Pass);
    }
    if failed > 0 {
        bail!("{failed} perbaikan belum berhasil");
    }
    Ok(())
}

fn confirm() -> Result<bool> {
    print!("Jalankan? [y/N] ");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(s.trim().eq_ignore_ascii_case("y"))
}

fn mark(s: Status) -> &'static str {
    match s {
        Status::Pass => "LULUS",
        Status::Fail => "GAGAL",
        Status::Unknown => "?",
        Status::Skipped => "LEWAT",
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
        Severity::Low => "rendah",
        Severity::Medium => "sedang",
        Severity::High => "tinggi",
        Severity::Critical => "kritis",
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
    println!("{:<6} {:<7} {:<26} JUDUL", "STATUS", "BOBOT", "ID");
    for f in &sorted {
        let style = color(f.status);
        // anstream membuang warna jika keluaran bukan terminal atau NO_COLOR diisi.
        anstream::println!(
            "{style}{:<6}{style:#} {:<7} {:<26} {}",
            mark(f.status),
            severity(f.severity),
            f.id,
            f.title
        );
    }
    let count = |s| findings.iter().filter(|f| f.status == s).count();
    println!(
        "\n{} lulus, {} gagal, {} tidak diketahui, {} dilewati. Perbaiki: ronda fix <ID>",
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
        println!("Tidak ada event.");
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
    println!("\n{} item.", items.len());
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
