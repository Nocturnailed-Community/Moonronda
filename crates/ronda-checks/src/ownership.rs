//! Bukti kepemilikan sebelum memindai: setiap alamat IP sasaran harus milik komputer ini,
//! atau milik server yang bisa dimasuki pengguna lewat SSH (kunci, agen SSH, atau sandi).
//! Sandi tidak disimpan dan tidak masuk ke baris perintah: ssh memintanya kembali ke program ini.
//! Ini pagar terhadap pemindaian situs orang lain, bukan jaminan kebal rekayasa: kodenya terbuka.

use ronda_core::exec;
use std::net::{IpAddr, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

/// Alamat antarmuka server. Perintah tetap; tidak ada masukan pengguna di dalamnya.
const ADDRESSES: &str = "ip -o addr show scope global 2>/dev/null; hostname -I 2>/dev/null; true";

/// Nama host saja dari `https://host:port/path`, `host:port`, `[ipv6]:port`, atau IPv6 polos.
fn host_of(target: &str) -> Result<&str, String> {
    let target = target.trim();
    let rest = target.split_once("://").map_or(target, |x| x.1);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or_default()
    } else if authority.matches(':').count() == 1 {
        authority.split(':').next().unwrap_or_default()
    } else {
        authority
    };
    let valid = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_:".contains(c));
    valid
        .then_some(host)
        .ok_or_else(|| "invalid host name".into())
}

fn resolve(host: &str) -> Result<Vec<IpAddr>, String> {
    let mut ips: Vec<IpAddr> = (host, 0)
        .to_socket_addrs()
        .map_err(|e| format!("{host}: {e}"))?
        .map(|a| a.ip().to_canonical())
        .collect();
    ips.sort();
    ips.dedup();
    if ips.is_empty() {
        return Err(format!("{host}: not found"));
    }
    Ok(ips)
}

/// Sistem hanya mengizinkan bind ke alamat milik komputer ini.
fn is_local(ip: IpAddr) -> bool {
    !ip.is_unspecified() && UdpSocket::bind((ip, 0)).is_ok()
}

/// Pisahkan `[user@]host[:port]`; ditolak bila bisa terbaca sebagai opsi ssh.
fn login(ssh: &str) -> Result<(&str, Option<u16>), String> {
    let bad = || "SSH login must look like user@host or user@host:port".to_string();
    let ssh = ssh.trim();
    let (destination, port) = match ssh.rsplit_once(':') {
        Some((d, p)) if d.matches(':').count() == 0 => (d, Some(p.parse().map_err(|_| bad())?)),
        _ => (ssh, None),
    };
    let (user, host) = destination
        .split_once('@')
        .map_or((None, destination), |(u, h)| (Some(u), h));
    let ok = |s: &str, extra: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
    };
    if !ok(host, ".-_:") || user.is_some_and(|u| !ok(u, "._-")) {
        return Err(bad());
    }
    Ok((destination, port))
}

fn ssh_program() -> Option<PathBuf> {
    if cfg!(windows) {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let path = PathBuf::from(root).join("System32\\OpenSSH\\ssh.exe");
        path.is_file().then_some(path)
    } else {
        exec::resolve("ssh")
    }
}

const ASKPASS: &str = "RONDA_ASKPASS";
/// Dibaca CLI dari lingkungan pengguna, dan diteruskan ke ssh.
pub const PASSWORD: &str = "RONDA_SSH_PASSWORD";

/// Hanya pertanyaan sandi yang dijawab, bukan konfirmasi host key atau frasa sandi kunci.
fn answer(prompt: &str, password: Option<String>) -> Option<String> {
    password.filter(|_| prompt.to_ascii_lowercase().contains("password"))
}

/// Panggil paling awal di `main`: `Some(kode)` bila program ini sedang dipanggil ssh untuk sandi.
pub fn askpass() -> Option<i32> {
    std::env::var_os(ASKPASS)?;
    let prompt = std::env::args().nth(1).unwrap_or_default();
    Some(match answer(&prompt, std::env::var(PASSWORD).ok()) {
        Some(password) => {
            println!("{password}");
            0
        }
        None => 1,
    })
}

fn ssh(
    destination: &str,
    port: Option<u16>,
    password: Option<&str>,
    extra: &[&str],
) -> Result<String, String> {
    let program = ssh_program().ok_or("ssh not found; install the OpenSSH client")?;
    let mut cmd = Command::new(program);
    if let Some(port) = port {
        cmd.arg("-p").arg(port.to_string());
    }
    // `-G` hanya mencetak pengaturan; selain itu perintah dijalankan di server.
    if extra == ["-G"] {
        cmd.arg("-G").arg(destination);
    } else {
        cmd.args(["-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10"]);
        if let Some(password) = password {
            // Lewat perantara, sandi bisa terkirim ke mesin lain.
            cmd.args(["-o", "ProxyJump=none", "-o", "ProxyCommand=none"])
                .args(["-o", "NumberOfPasswordPrompts=1"])
                .env(
                    "SSH_ASKPASS",
                    std::env::current_exe().map_err(|e| e.to_string())?,
                )
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env(ASKPASS, "1")
                .env(PASSWORD, password);
        } else {
            cmd.args(["-o", "BatchMode=yes"]);
        }
        cmd.arg(destination).args(extra);
    }
    let out = exec::run_command(cmd, "ssh", Duration::from_secs(30))?;
    if out.code == 0 {
        Ok(out.stdout)
    } else {
        Err(format!(
            "SSH to {destination} failed: {}. Log in once with `ssh {destination}` to accept the host key, then check the key or password.",
            exec::first_line(&out.stderr)
        ))
    }
}

/// IP dari keluaran `ip -o addr` dan `hostname -I`, tanpa loopback dan alamat broadcast.
fn parse_addresses(output: &str) -> Vec<IpAddr> {
    let mut found = Vec::new();
    for line in output.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let labelled = words.iter().any(|w| *w == "inet" || *w == "inet6");
        for (i, word) in words.iter().enumerate() {
            if labelled && !(i > 0 && matches!(words[i - 1], "inet" | "inet6")) {
                continue;
            }
            let address = word.split(['/', '%']).next().unwrap_or_default();
            if let Ok(ip) = address.parse::<IpAddr>() {
                if !ip.is_loopback() && !ip.is_unspecified() {
                    found.push(ip.to_canonical());
                }
            }
        }
    }
    found
}

/// Alamat yang terbukti milik server: antarmukanya, ditambah alamat yang dipakai SSH
/// (VM awan di balik NAT tidak melihat IP publiknya sendiri). Lewat proxy, alamat itu
/// bukan milik server sehingga tidak dihitung.
fn server_addresses(login_text: &str, password: Option<&str>) -> Result<Vec<IpAddr>, String> {
    let (destination, port) = login(login_text)?;
    let mut ips = parse_addresses(&ssh(destination, port, password, &[ADDRESSES])?);
    let settings = ssh(destination, port, None, &["-G"])?;
    let value = |key: &str| {
        settings
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(' '))
            .filter(|v| *v != "none")
    };
    if value("proxyjump").is_none() && value("proxycommand").is_none() {
        if let Some(host) = value("hostname") {
            ips.extend(resolve(host).unwrap_or_default());
        }
    }
    Ok(ips)
}

fn unproven<'a>(target: &'a [IpAddr], server: &[IpAddr]) -> Vec<&'a IpAddr> {
    target
        .iter()
        .filter(|ip| !is_local(**ip) && !server.contains(ip))
        .collect()
}

/// `Ok` bila sasaran terbukti milik pengguna. `ssh` adalah `[user@]host[:port]` server itu.
pub fn verify(target: &str, ssh: Option<&str>, password: Option<&str>) -> Result<(), String> {
    let host = host_of(target)?;
    let ips = resolve(host)?;
    if unproven(&ips, &[]).is_empty() {
        return Ok(());
    }
    let Some(ssh) = ssh.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(format!(
            "{host} is not this computer. Prove it is yours with the SSH login of its server (user@host)."
        ));
    };
    let server = server_addresses(ssh, password.filter(|p| !p.is_empty()))?;
    let missing = unproven(&ips, &server);
    if missing.is_empty() {
        return Ok(());
    }
    let missing: Vec<String> = missing.iter().map(|ip| ip.to_string()).collect();
    Err(format!(
        "not scanned: {host} points to {}, which is not an address of the server behind {ssh}. A CDN or load balancer in front also causes this; scan the server's own address instead.",
        missing.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mengambil_nama_host() {
        for (target, host) in [
            ("example.com", "example.com"),
            ("https://example.com:8443/a?b", "example.com"),
            ("203.0.113.10:8080", "203.0.113.10"),
            ("http://[2001:db8::1]:80/", "2001:db8::1"),
            ("2001:db8::1", "2001:db8::1"),
        ] {
            assert_eq!(host_of(target).unwrap(), host, "{target}");
        }
        for bad in ["", "https://a@b", "-oProxyCommand=x", "a b"] {
            assert!(host_of(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn login_ssh_tidak_bisa_menjadi_opsi() {
        assert_eq!(login("root@vps:2222").unwrap(), ("root@vps", Some(2222)));
        assert_eq!(login("vps").unwrap(), ("vps", None));
        for bad in [
            "",
            "-oProxyCommand=x",
            "root@-x",
            "a b",
            "x;y",
            "$(id)@h",
            "h:x",
        ] {
            assert!(login(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn hanya_alamat_milik_server_yang_lolos() {
        let server = parse_addresses(
            "2: eth0    inet 198.51.100.7/24 brd 198.51.100.255 scope global eth0\n\
             2: eth0    inet6 2001:db8::7/64 scope global\n\
             10.0.0.5 172.17.0.1 \n",
        );
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(server.len(), 4, "{server:?}");
        assert!(!server.contains(&ip("198.51.100.255")));
        assert!(unproven(&[ip("198.51.100.7"), ip("2001:db8::7")], &server).is_empty());
        // Satu alamat asing sudah cukup untuk menolak.
        assert_eq!(
            unproven(&[ip("198.51.100.7"), ip("203.0.113.9")], &server).len(),
            1
        );
    }

    #[test]
    fn hanya_pertanyaan_sandi_yang_dijawab() {
        let pw = || Some("rahasia".to_string());
        assert_eq!(answer("root@vps's password: ", pw()), pw());
        assert_eq!(answer("(root@vps) Password:", pw()), pw());
        assert_eq!(answer("Enter passphrase for key 'id':", pw()), None);
        assert_eq!(answer("Are you sure (yes/no)?", pw()), None);
    }

    #[test]
    fn komputer_sendiri_tanpa_ssh() {
        assert!(verify("127.0.0.1:8080", None, None).is_ok());
        assert!(verify("http://203.0.113.10", None, None).is_err());
        assert!(verify("0.0.0.0", None, None).is_err());
    }
}
