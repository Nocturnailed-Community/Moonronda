//! Kolektor Linux: target integritas, inventaris, dan log keamanan.
//! Semua pengurai murni, jadi bisa diuji di OS apa pun.

use ronda_core::{exec, snapshot, userland, Event, Item};

pub fn snapshot() -> snapshot::Snapshot {
    let mut s = snapshot::Snapshot::new();
    let fixed = [
        "/etc/systemd/system",
        "/etc/crontab",
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/cron.hourly",
        "/etc/cron.weekly",
        "/var/spool/cron",
        "/etc/pam.d",
        "/etc/hosts",
        "/etc/passwd",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/ssh/sshd_config",
        "/etc/ssh/sshd_config.d",
    ];
    for p in fixed {
        snapshot::add_path(&mut s, p.as_ref());
    }
    for home in userland::homes() {
        for p in [
            ".ssh/authorized_keys",
            ".config/systemd/user",
            ".config/autostart",
        ] {
            snapshot::add_path(&mut s, &home.join(p));
        }
    }
    s
}

fn tabbed(category: &str, out: &str) -> Vec<Item> {
    out.lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(n, v)| Item::new(category, n.trim(), v.trim()))
        .collect()
}

/// Baris `ss -tulnH`: netid state recv send local peer.
pub fn parse_ss(out: &str) -> Vec<Item> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<_> = l.split_whitespace().collect();
            Some(Item::new(
                "port",
                format!("{} {}", f.first()?, f.get(4)?),
                "",
            ))
        })
        .collect()
}

pub fn inventory() -> Vec<Item> {
    let mut v = Vec::new();
    if let Ok(o) = exec::stdout("dpkg-query", &["-W", "-f=${Package}\t${Version}\n"]) {
        v.extend(tabbed("package", &o));
    } else if let Ok(o) = exec::stdout("rpm", &["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
    {
        v.extend(tabbed("package", &o));
    }
    if let Ok(o) = exec::stdout("flatpak", &["list", "--columns=application,version"]) {
        v.extend(tabbed("flatpak", &o));
    }
    if let Ok(o) = exec::stdout("ss", &["-tulnH"]) {
        v.extend(parse_ss(&o));
    }
    v
}

/// Ambil hanya nama program dari baris sudo; argumen bisa berisi rahasia.
fn sudo_message(msg: &str) -> Option<String> {
    let user = msg.split(" : ").next()?.trim();
    let cmd = msg.split("COMMAND=").nth(1)?.split_whitespace().next()?;
    Some(format!("{user} menjalankan sudo {cmd}"))
}

pub fn classify(ident: &str, msg: &str) -> Option<(&'static str, String, Option<&'static str>)> {
    if ident.starts_with("sshd") {
        if msg.starts_with("Failed password") || msg.starts_with("Invalid user") {
            return Some(("login_failed", msg.to_string(), Some("T1110")));
        }
        if msg.starts_with("Accepted ") {
            return Some(("login", msg.to_string(), Some("T1021.004")));
        }
    }
    if ident == "sudo" {
        if msg.contains("authentication failure") || msg.contains("incorrect password") {
            return Some((
                "login_failed",
                "sudo: kata sandi salah".into(),
                Some("T1110"),
            ));
        }
        return Some(("sudo", sudo_message(msg)?, Some("T1548.003")));
    }
    if ident == "useradd" && msg.starts_with("new user") {
        return Some(("account", msg.to_string(), Some("T1136.001")));
    }
    None
}

pub fn parse_journal(out: &str) -> Vec<Event> {
    out.lines()
        .filter_map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).ok()?;
            let ident = v.get("SYSLOG_IDENTIFIER")?.as_str()?;
            let (kind, message, attack) = classify(ident, v.get("MESSAGE")?.as_str()?)?;
            let mut e = Event::new(kind, "journald", message, attack);
            e.ts = v
                .get("__REALTIME_TIMESTAMP")?
                .as_str()?
                .parse::<u64>()
                .ok()?
                / 1_000_000;
            Some(e)
        })
        .collect()
}

pub fn logs(hours: u32) -> Result<Vec<Event>, String> {
    let since = format!("-{hours}h");
    let o = exec::stdout(
        "journalctl",
        &[
            "-q",
            "-o",
            "json",
            "--no-pager",
            "--since",
            &since,
            "-t",
            "sshd",
            "-t",
            "sshd-session",
            "-t",
            "sudo",
            "-t",
            "useradd",
        ],
    )?;
    Ok(parse_journal(&o))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sudo_arguments_are_dropped() {
        let line = r#"{"SYSLOG_IDENTIFIER":"sudo","__REALTIME_TIMESTAMP":"5000000","MESSAGE":"  budi : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/mysql -prahasia"}"#;
        let e = &parse_journal(line)[0];
        assert_eq!((e.ts, e.kind.as_str()), (5, "sudo"));
        assert_eq!(e.message, "budi menjalankan sudo /usr/bin/mysql");
    }

    #[test]
    fn parses_ports() {
        let p = parse_ss("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n");
        assert_eq!(p[0].name, "tcp 0.0.0.0:22");
    }
}
