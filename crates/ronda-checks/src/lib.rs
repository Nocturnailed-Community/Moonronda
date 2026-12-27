//! Pemeriksaan sebagai data: perintah tetap, penilaian, risiko, dan perbaikan.

pub mod alerts;
pub mod blocklist;
pub mod deps;
mod linux;
mod macos;
pub mod ownership;
pub mod secrets;
pub mod support;
pub mod tools;
pub mod webscan;
mod windows;

use ronda_core::{exec, Finding, Severity, Status, ATTACK_VERSION};
use std::time::Duration;

#[derive(Debug, Clone, Copy)]
pub enum Probe {
    /// Skrip /bin/sh tetap.
    Sh(&'static str),
    /// Skrip PowerShell tetap.
    Ps(&'static str),
}

/// Kondisi keluaran (sudah di-trim) yang dianggap aman.
#[derive(Debug, Clone, Copy)]
pub enum Expect {
    OneOf(&'static [&'static str]),
    Contains(&'static str),
    Empty,
    AtMost(i64),
}

pub struct Check {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub probe: Probe,
    pub expect: Expect,
    pub risk: &'static str,
    pub attack: &'static [&'static str],
    /// Perintah perbaikan, dijalankan oleh shell yang sama dengan probe.
    pub fix: Option<&'static str>,
    pub disrupts_access: bool,
}

/// Kode keluar probe untuk "tidak berlaku di perangkat ini".
const NOT_APPLICABLE: i32 = 3;

pub fn catalog() -> &'static [Check] {
    if cfg!(windows) {
        windows::CHECKS
    } else if cfg!(target_os = "macos") {
        macos::CHECKS
    } else {
        linux::CHECKS
    }
}

pub fn find(id: &str) -> Option<&'static Check> {
    catalog().iter().find(|c| c.id == id)
}

/// `Ok((kode, stdout, stderr))` atau pesan galat jika probe tidak bisa jalan.
pub type ProbeResult = Result<(i32, String, String), String>;

fn run_probe(p: Probe) -> ProbeResult {
    let t = Duration::from_secs(90);
    let o = match p {
        Probe::Sh(s) => exec::run("sh", &["-c", s], t),
        Probe::Ps(s) => exec::powershell(s, t),
    }?;
    Ok((o.code, o.stdout, o.stderr))
}

pub fn judge(c: &Check, result: ProbeResult) -> Finding {
    let (status, evidence) = match result {
        Err(e) => (Status::Unknown, e),
        Ok((NOT_APPLICABLE, out, _)) => (Status::Skipped, out.trim().to_string()),
        Ok((0, out, _)) => {
            let out = out.trim();
            let ok = match c.expect {
                Expect::OneOf(v) => Some(v.iter().any(|x| x.eq_ignore_ascii_case(out))),
                Expect::Contains(s) => Some(out.contains(s)),
                Expect::Empty => Some(out.is_empty()),
                Expect::AtMost(n) => out.parse::<i64>().ok().map(|v| v <= n),
            };
            let status = match ok {
                Some(true) => Status::Pass,
                Some(false) => Status::Fail,
                None => Status::Unknown,
            };
            (status, out.chars().take(500).collect())
        }
        // Probe gagal tidak pernah dianggap lulus.
        Ok((code, _, err)) => {
            let msg = exec::first_line(&err);
            (
                Status::Unknown,
                if msg.is_empty() {
                    format!("probe exited {code}")
                } else {
                    msg
                },
            )
        }
    };
    Finding {
        id: c.id.into(),
        title: c.title.into(),
        status,
        severity: c.severity,
        risk: c.risk.into(),
        evidence,
        attack: c.attack.iter().map(|s| s.to_string()).collect(),
        attack_version: ATTACK_VERSION.into(),
        fix: c.fix.map(Into::into),
        fix_disrupts_access: c.disrupts_access,
    }
}

pub fn run_check(c: &Check) -> Finding {
    judge(c, run_probe(c.probe))
}

/// Jalankan semua pemeriksaan, beberapa sekaligus.
pub fn scan() -> Vec<Finding> {
    let mut out = Vec::new();
    for group in catalog().chunks(6) {
        std::thread::scope(|s| {
            let handles: Vec<_> = group
                .iter()
                .map(|c| s.spawn(move || run_check(c)))
                .collect();
            out.extend(handles.into_iter().filter_map(|h| h.join().ok()));
        });
    }
    out
}

/// Jalankan perintah perbaikan bawaan katalog. Tidak pernah menerima perintah dari luar.
pub fn apply_fix(c: &Check) -> Result<(), String> {
    let fix = c.fix.ok_or("this check has no automatic fix")?;
    let probe = match c.probe {
        Probe::Sh(_) => Probe::Sh(fix),
        Probe::Ps(_) => Probe::Ps(fix),
    };
    match run_probe(probe)? {
        (0, _, _) => Ok(()),
        (code, _, err) => Err(format!("exited {code}: {}", exec::first_line(&err))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogs_are_well_formed() {
        for list in [linux::CHECKS, windows::CHECKS, macos::CHECKS] {
            assert!(list.len() >= 20, "only {}", list.len());
            let mut ids: Vec<_> = list.iter().map(|c| c.id).collect();
            ids.sort_unstable();
            ids.dedup();
            assert_eq!(ids.len(), list.len(), "id ganda");
        }
    }

    #[test]
    fn failed_probe_is_never_pass() {
        let c = &linux::CHECKS[0];
        assert_eq!(
            judge(c, Ok((1, String::new(), "ditolak".into()))).status,
            Status::Unknown
        );
        assert_eq!(judge(c, Err("x".into())).status, Status::Unknown);
        assert_eq!(
            judge(c, Ok((3, String::new(), String::new()))).status,
            Status::Skipped
        );
        assert_eq!(
            judge(c, Ok((0, "no\n".into(), String::new()))).status,
            Status::Pass
        );
        assert_eq!(
            judge(c, Ok((0, "yes\n".into(), String::new()))).status,
            Status::Fail
        );
    }
}
