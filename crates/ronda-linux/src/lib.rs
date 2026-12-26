//! Kolektor Linux: target integritas, inventaris, dan log keamanan.
//! Semua pengurai murni, jadi bisa diuji di OS apa pun.

use ronda_core::report::{Distro, Package};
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

pub fn parse_os_release(out: &str) -> Distro {
    let get = |key: &str| {
        out.lines()
            .filter_map(|l| l.split_once('='))
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.trim().trim_matches(['"', '\'']).to_string())
            .unwrap_or_default()
    };
    Distro {
        id: get("ID"),
        version_id: get("VERSION_ID"),
        name: get("PRETTY_NAME"),
    }
}

pub fn distro() -> Option<Distro> {
    let text = std::fs::read_to_string("/etc/os-release").ok()?;
    Some(parse_os_release(&text))
}

/// Baris `status<TAB>nama<TAB>versi<TAB>sumber<TAB>versi sumber`; hanya yang terpasang.
/// Kernel lama yang masih terpasang dilewati: yang berisiko adalah yang sedang berjalan.
pub fn parse_dpkg(out: &str, kernel: &str) -> Vec<Package> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<_> = l.split('\t').collect();
            let [status, name, version, source, source_version] = f[..] else {
                return None;
            };
            if status.as_bytes().get(1) != Some(&b'i') {
                return None;
            }
            let image =
                name.starts_with("linux-image-") && name.bytes().any(|b| b.is_ascii_digit());
            if image && !kernel.is_empty() && !name.ends_with(kernel) {
                return None;
            }
            // Paket kernel bertanda tangan memakai nama sumber lain dari advisory-nya.
            let source = match source.strip_prefix("linux-signed") {
                Some("-amd64" | "-arm64" | "-i386") => "linux".to_string(),
                Some(flavour) => format!("linux{flavour}"),
                None => source.to_string(),
            };
            Some(Package {
                name: name.into(),
                version: version.into(),
                source,
                source_version: source_version.into(),
            })
        })
        .collect()
}

/// Baris `nama<TAB>epoch:versi-rilis<TAB>nama-versi-rilis.src.rpm`.
pub fn parse_rpm(out: &str) -> Vec<Package> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<_> = l.split('\t').collect();
            let [name, version, source_rpm] = f[..] else {
                return None;
            };
            // "openssl-3.0.7-1.el9.src.rpm": buang versi dan rilis dari belakang.
            let source = source_rpm.rsplitn(3, '-').nth(2)?;
            Some(Package {
                name: name.into(),
                version: version.into(),
                source: source.into(),
                source_version: version.into(),
            })
        })
        .collect()
}

pub fn packages() -> Vec<Package> {
    let format =
        "${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n";
    let mut v = if let Ok(o) = exec::stdout("dpkg-query", &["-W", &format!("-f={format}")]) {
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        parse_dpkg(&o, kernel.trim())
    } else {
        let format = "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n";
        exec::stdout("rpm", &["-qa", "--qf", format])
            .map(|o| parse_rpm(&o))
            .unwrap_or_default()
    };
    v.sort();
    v.dedup();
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
    fn parses_packages() {
        let d =
            parse_os_release("PRETTY_NAME=\"Ubuntu 24.04 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n");
        assert_eq!((d.id.as_str(), d.version_id.as_str()), ("ubuntu", "24.04"));
        let out = "ii \tlibssl3\t3.0.2-1\topenssl\t3.0.2-1\n\
                   rc \told\t1\told\t1\n\
                   ii \tlinux-image-5.15.0-1-generic\t5.15.0-1.1\tlinux-signed\t5.15.0-1.1\n\
                   ii \tlinux-image-5.15.0-2-generic\t5.15.0-2.2\tlinux-signed\t5.15.0-2.2\n";
        let p = parse_dpkg(out, "5.15.0-2-generic");
        let got: Vec<_> = p
            .iter()
            .map(|p| (p.name.as_str(), p.source.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("libssl3", "openssl"),
                ("linux-image-5.15.0-2-generic", "linux")
            ]
        );
        let p = parse_rpm("openssl-libs\t1:3.0.7-24.el9\topenssl-3.0.7-24.el9.src.rpm\n");
        assert_eq!(p[0].source, "openssl");
    }

    #[test]
    fn parses_ports() {
        let p = parse_ss("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n");
        assert_eq!(p[0].name, "tcp 0.0.0.0:22");
    }
}
