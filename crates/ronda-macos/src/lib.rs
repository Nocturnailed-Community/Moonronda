//! Kolektor macOS. Endpoint Security menyusul setelah entitlement Apple disetujui.

use ronda_core::report::Distro;
use ronda_core::{exec, snapshot, userland, Event, Item};

pub fn snapshot() -> snapshot::Snapshot {
    let mut s = snapshot::Snapshot::new();
    let fixed = [
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
        "/etc/hosts",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/pam.d",
        "/etc/ssh/sshd_config",
        "/etc/ssh/sshd_config.d",
        "/usr/lib/cron/tabs",
    ];
    for p in fixed {
        // Di macOS /etc adalah symlink ke /private/etc.
        let p = p.replacen("/etc", "/private/etc", 1);
        snapshot::add_path(&mut s, p.as_ref());
    }
    for home in userland::homes() {
        for p in [
            "Library/LaunchAgents",
            "Library/Application Support/com.apple.backgroundtaskmanagementagent",
            ".ssh/authorized_keys",
        ] {
            snapshot::add_path(&mut s, &home.join(p));
        }
    }
    s
}

/// Baris `lsof -nP -iTCP -sTCP:LISTEN`: kolom ke-9 adalah alamat.
/// Version from `sw_vers -productVersion`, such as `15.7.1`.
pub fn parse_version(out: &str) -> Option<Distro> {
    let version = out.trim();
    let valid = !version.is_empty() && version.split('.').all(|p| p.parse::<u32>().is_ok());
    valid.then(|| Distro {
        id: "macos".into(),
        version_id: version.into(),
        name: format!("macOS {version}"),
    })
}

pub fn distro() -> Option<Distro> {
    parse_version(&ronda_core::exec::stdout("sw_vers", &["-productVersion"]).ok()?)
}

pub fn parse_lsof(out: &str) -> Vec<Item> {
    out.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<_> = l.split_whitespace().collect();
            Some(Item::new("port", format!("tcp {}", f.get(8)?), *f.first()?))
        })
        .collect()
}

pub fn inventory() -> Vec<Item> {
    let mut v = Vec::new();
    for e in std::fs::read_dir("/Applications")
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(n) = name.strip_suffix(".app") {
            v.push(Item::new("package", n, ""));
        }
    }
    // Direktori Cellar dibaca langsung: menjalankan brew sebagai root tidak aman.
    for root in ["/opt/homebrew/Cellar", "/usr/local/Cellar"] {
        for pkg in std::fs::read_dir(root).into_iter().flatten().flatten() {
            for ver in std::fs::read_dir(pkg.path())
                .into_iter()
                .flatten()
                .flatten()
            {
                v.push(Item::new(
                    "brew",
                    pkg.file_name().to_string_lossy(),
                    ver.file_name().to_string_lossy(),
                ));
            }
        }
    }
    if let Ok(o) = exec::stdout("lsof", &["-nP", "-iTCP", "-sTCP:LISTEN"]) {
        v.extend(parse_lsof(&o));
    }
    v
}

pub fn classify(process: &str, msg: &str) -> Option<(&'static str, String, Option<&'static str>)> {
    if process.starts_with("sshd") {
        if msg.starts_with("Failed ") || msg.starts_with("Invalid user") {
            return Some(("login_failed", msg.into(), Some("T1110")));
        }
        if msg.starts_with("Accepted ") {
            return Some(("login", msg.into(), Some("T1021.004")));
        }
    }
    if process == "sudo" {
        if msg.contains("incorrect password") {
            return Some(("login_failed", "sudo: wrong password".into(), Some("T1110")));
        }
        let user = msg.split(" : ").next()?.trim();
        let cmd = msg.split("COMMAND=").nth(1)?.split_whitespace().next()?;
        return Some(("sudo", format!("{user} ran sudo {cmd}"), Some("T1548.003")));
    }
    None
}

/// Keluaran `log show --style ndjson`.
pub fn parse_log(out: &str) -> Vec<Event> {
    out.lines()
        .filter_map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).ok()?;
            let process = v.get("processImagePath")?.as_str()?.rsplit('/').next()?;
            let (kind, msg, attack) = classify(process, v.get("eventMessage")?.as_str()?)?;
            let mut e = Event::new(kind, "unifiedlog", msg, attack);
            e.ts = parse_time(v.get("timestamp")?.as_str()?)?;
            Some(e)
        })
        .collect()
}

/// `2026-12-26 10:11:12.000000+0700` menjadi detik Unix.
pub fn parse_time(s: &str) -> Option<u64> {
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let secs = n(11..13)? * 3600 + n(14..16)? * 60 + n(17..19)?;
    let tz = s.get(s.len().checked_sub(5)?..)?;
    let offset = (tz.get(1..3)?.parse::<i64>().ok()? * 3600
        + tz.get(3..5)?.parse::<i64>().ok()? * 60)
        * if tz.starts_with('-') { -1 } else { 1 };
    // Hari sejak 1970-01-01 (algoritma "days from civil").
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    u64::try_from(days * 86400 + secs - offset).ok()
}

pub fn logs(hours: u32) -> Result<Vec<Event>, String> {
    let last = format!("{hours}h");
    let o = exec::stdout(
        "log",
        &[
            "show",
            "--style",
            "ndjson",
            "--last",
            &last,
            "--predicate",
            "process == \"sudo\" OR process == \"sshd\" OR process == \"sshd-session\"",
        ],
    )?;
    Ok(parse_log(&o))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_version() {
        assert_eq!(parse_version("15.7.1\n").unwrap().version_id, "15.7.1");
        assert!(parse_version("").is_none());
        assert!(parse_version("sw_vers: error").is_none());
    }

    #[test]
    fn parses_time_with_offset() {
        assert_eq!(parse_time("1970-01-02 07:00:00.000000+0700"), Some(86400));
        assert_eq!(
            parse_time("2026-12-26 00:00:00.000000+0000"),
            Some(1_798_243_200)
        );
    }
}
