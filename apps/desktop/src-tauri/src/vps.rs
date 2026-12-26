//! Cek port server milik sendiri dari komputer ini: hanya mencoba tersambung, tanpa mengirim data.

use serde::Serialize;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// (port, layanan, berisiko bila terbuka ke internet)
const PORTS: [(u16, &str, bool); 12] = [
    (21, "FTP", true),
    (22, "SSH", false),
    (23, "Telnet", true),
    (80, "HTTP", false),
    (443, "HTTPS", false),
    (2375, "Docker API", true),
    (3306, "MySQL", true),
    (3389, "Remote Desktop", true),
    (5432, "PostgreSQL", true),
    (6379, "Redis", true),
    (8080, "HTTP alternatif", false),
    (27017, "MongoDB", true),
];

#[derive(Serialize)]
pub struct Port {
    port: u16,
    service: &'static str,
    open: bool,
    risky: bool,
}

fn resolve(host: &str) -> Result<SocketAddr, String> {
    let valid = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c));
    if !valid {
        return Err("Isi dengan domain atau alamat IP saja.".into());
    }
    (host, 0)
        .to_socket_addrs()
        .map_err(|e| format!("{host}: {e}"))?
        .next()
        .ok_or_else(|| format!("{host}: tidak ditemukan"))
}

fn probe(address: SocketAddr, port: u16) -> bool {
    let target = SocketAddr::new(address.ip(), port);
    TcpStream::connect_timeout(&target, Duration::from_secs(2)).is_ok()
}

pub fn check(host: &str) -> Result<Vec<Port>, String> {
    let address = resolve(host.trim())?;
    Ok(std::thread::scope(|scope| {
        let probes: Vec<_> = PORTS
            .iter()
            .map(|&(port, service, risky)| {
                scope.spawn(move || Port {
                    port,
                    service,
                    risky,
                    open: probe(address, port),
                })
            })
            .collect();
        probes.into_iter().filter_map(|p| p.join().ok()).collect()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_probes() {
        for bad in ["", "-oProxyCommand=x", "root@vps", "a b", "x;y", "http://a"] {
            assert!(resolve(bad).is_err(), "{bad}");
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap();
        assert!(probe(open, open.port()));
    }
}
