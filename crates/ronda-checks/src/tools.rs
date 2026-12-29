//! Adapter alat tambahan (Lynis, OSV-Scanner). Mati secara bawaan dan diatur lewat `tools.json`
//! di direktori data perangkat, bukan oleh Hub. Alatnya dipasang sendiri oleh admin.

use ronda_core::report::{ToolResults, ToolRun};
use ronda_core::{exec, now, snapshot, Finding, Severity, Status, ATTACK_VERSION};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub lynis: bool,
    pub osv_scanner: Option<OsvScanner>,
    /// Alamat situs milik sendiri yang diperiksa secara pasif.
    pub web: Vec<String>,
    /// `user@host` server situs itu, bila bukan komputer ini. Dipakai sebagai bukti kepemilikan.
    pub web_ssh: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsvScanner {
    pub path: PathBuf,
    /// Checksum biner. Versi lain ditolak sampai admin memperbaruinya.
    pub sha256: String,
    /// Direktori proyek yang dipindai.
    pub dirs: Vec<PathBuf>,
}

impl Config {
    /// Berkas yang tidak ada berarti semua alat mati.
    pub fn load(data_dir: &Path) -> Result<Config, String> {
        match std::fs::read_to_string(data_dir.join("tools.json")) {
            Ok(s) => serde_json::from_str(&s).map_err(|e| format!("tools.json: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("tools.json: {e}")),
        }
    }
}

fn finding(
    id: String,
    title: String,
    severity: Severity,
    evidence: String,
    attack: &[&str],
) -> Finding {
    Finding {
        id,
        title,
        status: Status::Fail,
        severity,
        risk: String::new(),
        evidence,
        attack: attack.iter().map(|s| s.to_string()).collect(),
        attack_version: ATTACK_VERSION.into(),
        fix: None,
        fix_disrupts_access: false,
    }
}

fn short(s: &str) -> String {
    s.chars().take(500).collect()
}

/// Baris `warning[]=ID|pesan|detail|saran|` dan `suggestion[]=...` di laporan Lynis.
pub fn parse_lynis(report: &str) -> Vec<Finding> {
    report
        .lines()
        .filter_map(|l| {
            let (severity, rest) = l
                .strip_prefix("warning[]=")
                .map(|r| (Severity::Medium, r))
                .or_else(|| l.strip_prefix("suggestion[]=").map(|r| (Severity::Low, r)))?;
            let mut f = rest.split('|');
            let id = f.next()?;
            let title = f.next()?;
            let detail: Vec<_> = f.filter(|s| !s.is_empty() && *s != "-").collect();
            let attack: &[&str] = match id.split('-').next() {
                Some("SSH") => &["T1021.004"],
                Some("AUTH") => &["T1078"],
                Some("KRNL") => &["T1068"],
                _ => &[],
            };
            Some(finding(
                format!("lynis:{id}"),
                short(title),
                severity,
                short(&detail.join("; ")),
                attack,
            ))
        })
        .collect()
}

/// Keluaran `osv-scanner scan source --format json`.
pub fn parse_osv_scanner(json: &str) -> Result<Vec<Finding>, String> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("unrecognized output: {e}"))?;
    let list = |v: &serde_json::Value| v.as_array().cloned().unwrap_or_default();
    let mut out = Vec::new();
    for result in list(&v["results"]) {
        let source = result["source"]["path"].as_str().unwrap_or("?");
        for p in list(&result["packages"]) {
            let name = p["package"]["name"].as_str().unwrap_or("?");
            let version = p["package"]["version"].as_str().unwrap_or("?");
            // Satu kelompok = satu kerentanan dengan beberapa nama (CVE, GHSA, ...).
            for g in list(&p["groups"]) {
                let ids: Vec<String> = list(&g["aliases"])
                    .iter()
                    .chain(list(&g["ids"]).iter())
                    .filter_map(|i| i.as_str().map(String::from))
                    .collect();
                let Some(id) = ids
                    .iter()
                    .find(|i| i.starts_with("CVE-"))
                    .or_else(|| ids.first())
                else {
                    continue;
                };
                let score: f32 = g["max_severity"]
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0.0);
                let severity = match score {
                    s if s >= 9.0 => Severity::Critical,
                    s if s >= 7.0 => Severity::High,
                    s if s > 0.0 && s < 4.0 => Severity::Low,
                    _ => Severity::Medium,
                };
                out.push(finding(
                    format!("osv-scanner:{id}"),
                    short(&format!("{name} {version} rentan ({id})")),
                    severity,
                    short(source),
                    &[],
                ));
            }
        }
    }
    Ok(out)
}

fn run_lynis(data_dir: &Path) -> Result<Vec<Finding>, String> {
    if !cfg!(target_os = "linux") {
        return Err("Lynis is only supported on Linux".into());
    }
    let report = data_dir.join("lynis-report.dat");
    let log = data_dir.join("lynis.log");
    let _ = std::fs::remove_file(&report);
    let program = exec::resolve("lynis").ok_or("lynis not found")?;
    let mut cmd = Command::new(program);
    cmd.args(["audit", "system", "--cronjob", "--report-file"])
        .arg(&report)
        .arg("--logfile")
        .arg(&log);
    let o = exec::run_command(cmd, "lynis", Duration::from_secs(900))?;
    // Lynis bisa keluar bukan nol saat ada peringatan; laporan yang menentukan.
    let text = std::fs::read_to_string(&report)
        .map_err(|_| format!("lynis exited {}: {}", o.code, exec::first_line(&o.stderr)))?;
    if !text.lines().any(|l| l.starts_with("report_datetime_end=")) {
        return Err("incomplete Lynis report".into());
    }
    Ok(parse_lynis(&text))
}

/// Pemindai juga bisa disusupi, jadi biner harus cocok dengan checksum yang dicatat admin,
/// dan di Unix harus milik root serta tidak bisa ditulis pengguna lain.
fn verify_binary(c: &OsvScanner) -> Result<(), String> {
    if !c.path.is_absolute() {
        return Err("the osv-scanner path must be absolute".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(&c.path).map_err(|e| e.to_string())?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err("the binary must be owned by root and writable only by root".into());
        }
    }
    let bytes = std::fs::read(&c.path).map_err(|e| format!("{}: {e}", c.path.display()))?;
    if !snapshot::hash(&bytes).eq_ignore_ascii_case(&c.sha256) {
        return Err("osv-scanner checksum does not match, not run".into());
    }
    Ok(())
}

fn run_osv_scanner(c: &OsvScanner) -> Result<Vec<Finding>, String> {
    verify_binary(c)?;
    let mut out = Vec::new();
    for dir in &c.dirs {
        let mut cmd = Command::new(&c.path);
        cmd.args(["scan", "source", "--format", "json", "--recursive"])
            .arg("--")
            .arg(dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            use std::os::unix::process::CommandExt;
            // Mengurai berkas proyek tidak perlu root: pakai pemilik direktori, atau nobody.
            let m = std::fs::metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            if crate::tools::running_as_root() {
                let (uid, gid) = if m.uid() == 0 {
                    (65534, 65534)
                } else {
                    (m.uid(), m.gid())
                };
                cmd.uid(uid).gid(gid).env("HOME", "/nonexistent");
            }
        }
        let o = exec::run_command(cmd, "osv-scanner", Duration::from_secs(600))?;
        match o.code {
            // 1 = ada kerentanan.
            0 | 1 => out.extend(parse_osv_scanner(&o.stdout)?),
            // 128 = tidak ada berkas dependensi.
            128 => {}
            code => {
                return Err(format!(
                    "osv-scanner exited {code}: {}",
                    exec::first_line(&o.stderr)
                ))
            }
        }
    }
    Ok(out)
}

#[cfg(unix)]
fn running_as_root() -> bool {
    exec::stdout("id", &["-u"]).is_ok_and(|o| o.trim() == "0")
}

/// Jalankan semua alat yang diaktifkan.
pub fn run(data_dir: &Path) -> ToolResults {
    let mut results = ToolResults::default();
    let mut record = |tool: &str, r: Result<Vec<Finding>, String>| {
        let error = match r {
            Ok(f) => {
                results.findings.extend(f);
                String::new()
            }
            Err(e) => e,
        };
        results.runs.push(ToolRun {
            tool: tool.into(),
            ts: now(),
            error,
        });
    };
    match Config::load(data_dir) {
        Err(e) => record("tools.json", Err(e)),
        Ok(c) => {
            if c.lynis {
                record("lynis", run_lynis(data_dir));
            }
            if let Some(o) = &c.osv_scanner {
                record("osv-scanner", run_osv_scanner(o));
            }
            for url in &c.web {
                // Hasil lulus tidak dikirim; yang gagal diperiksa tercatat sebagai galat.
                record(
                    &format!("web {url}"),
                    crate::ownership::verify(url, c.web_ssh.as_deref(), None)
                        .and_then(|()| crate::webscan::scan(url))
                        .map(|mut f| {
                            f.retain(|f| f.status == Status::Fail);
                            f
                        }),
                );
            }
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lynis_report() {
        let f = parse_lynis(
            "os=Linux\nwarning[]=SSH-7408|Root login|-|-|\nsuggestion[]=KRNL-6000|Tune sysctl|net.x|-|\n",
        );
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].id, "lynis:SSH-7408");
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[0].attack, ["T1021.004"]);
        assert_eq!(f[1].evidence, "net.x");
    }

    #[test]
    fn parses_osv_scanner_output() {
        let f = parse_osv_scanner(
            r#"{"results":[{"source":{"path":"/srv/app/Cargo.lock"},"packages":[{"package":{"name":"time","version":"0.1.0"},"groups":[{"ids":["RUSTSEC-2020-0071"],"aliases":["CVE-2020-26235","RUSTSEC-2020-0071"],"max_severity":"7.5"}]}]}]}"#,
        )
        .unwrap();
        assert_eq!(f[0].id, "osv-scanner:CVE-2020-26235");
        assert_eq!(f[0].severity, Severity::High);
        assert!(parse_osv_scanner("bukan json").is_err());
    }

    #[test]
    fn wrong_checksum_is_refused() {
        let c = OsvScanner {
            path: std::env::current_exe().unwrap(),
            sha256: "00".into(),
            dirs: Vec::new(),
        };
        assert!(verify_binary(&c).is_err());
    }
}
