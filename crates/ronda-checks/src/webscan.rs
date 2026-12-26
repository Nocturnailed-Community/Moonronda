//! Pemeriksaan web pasif berdasarkan OWASP Top 10: hanya beberapa permintaan GET, tanpa
//! menebak sandi, menyuntik, atau membebani server. Ini bukan uji penetrasi.
//! Jalankan hanya terhadap situs milik sendiri atau yang Anda berwenang memeriksanya.

use ronda_core::{Finding, Severity, Status, ATTACK_VERSION};
use std::io::Read;
use std::time::Duration;

const FAKE_ORIGIN: &str = "https://moonronda.invalid";

struct Page {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Page {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .user_agent("moonronda-webscan")
        .build()
        .into()
}

fn get(url: &str) -> Result<Page, String> {
    let mut response = agent()
        .get(url)
        .header("Origin", FAKE_ORIGIN)
        .call()
        .map_err(|e| e.to_string())?;
    let headers = response
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_ascii_lowercase(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    let status = response.status().as_u16();
    // Cukup awal isi untuk mengenali berkas yang terbuka.
    let mut body = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(64 * 1024)
        .read_to_end(&mut body)
        .map_err(|e| e.to_string())?;
    Ok(Page {
        status,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

/// `https://host[:port]` dan path dari alamat yang diberikan pengguna.
fn split(url: &str) -> Result<(String, String), String> {
    let (scheme, rest) = url
        .split_once("://")
        .filter(|(s, _)| *s == "http" || *s == "https")
        .ok_or("the address must start with http:// or https://")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    if host.is_empty() || host.contains('@') || host.contains(char::is_whitespace) {
        return Err("invalid host name".into());
    }
    Ok((format!("{scheme}://{host}"), format!("/{path}")))
}

struct Scan {
    host: String,
    out: Vec<Finding>,
}

impl Scan {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        id: &str,
        owasp: &str,
        title: &str,
        severity: Severity,
        ok: bool,
        risk: &str,
        evidence: impl Into<String>,
    ) {
        self.out.push(Finding {
            id: format!("web:{id}:{}", self.host),
            title: format!("[{owasp}] {title} — {}", self.host),
            status: if ok { Status::Pass } else { Status::Fail },
            severity,
            risk: risk.into(),
            evidence: evidence.into().chars().take(300).collect(),
            attack: Vec::new(),
            attack_version: ATTACK_VERSION.into(),
            fix: None,
            fix_disrupts_access: false,
        });
    }
}

/// Berkas yang tidak boleh bisa diunduh, dengan ciri isi supaya halaman 404 ramah tidak terhitung.
type Signature = fn(&str) -> bool;
const EXPOSED: &[(&str, &str, Signature)] = &[
    ("/.env", ".env file", |b| {
        !b.trim_start().starts_with('<')
            && b.lines().any(|l| {
                l.split_once('=').is_some_and(|(k, _)| {
                    k.len() > 2
                        && k.chars()
                            .all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit())
                })
            })
    }),
    ("/.git/HEAD", "Repositori .git", |b| {
        b.starts_with("ref: refs/")
    }),
    ("/server-status", "server-status page", |b| {
        b.contains("Apache Server Status")
    }),
    ("/phpinfo.php", "phpinfo()", |b| {
        b.contains("PHP Version") && b.contains("php.ini")
    }),
];

/// Periksa satu situs: alamat lengkap, atau domain/IP saja (boleh dengan port).
/// Tanpa skema, HTTPS dicoba dulu lalu HTTP. `Err` berarti tidak bisa diperiksa, bukan aman.
pub fn scan(target: &str) -> Result<Vec<Finding>, String> {
    let target = target.trim();
    if target.contains("://") {
        return scan_url(target);
    }
    let host = match target.parse::<std::net::Ipv6Addr>() {
        Ok(ip) => format!("[{ip}]"),
        Err(_) => target.to_string(),
    };
    scan_url(&format!("https://{host}")).or_else(|secure| {
        // Sertifikat tidak sah atau tanpa TLS: tetap diperiksa lewat HTTP, sebabnya dicatat.
        let mut found = scan_url(&format!("http://{host}"))
            .map_err(|plain| format!("https: {secure}; http: {plain}"))?;
        if let Some(f) = found.iter_mut().find(|f| f.id.starts_with("web:https:")) {
            f.evidence = format!("HTTPS failed: {secure}")
                .chars()
                .take(300)
                .collect();
        }
        Ok(found)
    })
}

fn scan_url(url: &str) -> Result<Vec<Finding>, String> {
    let (origin, path) = split(url)?;
    let https = origin.starts_with("https://");
    let host = origin.split_once("://").map(|x| x.1).unwrap_or_default();
    let mut page = get(&format!("{origin}{path}"))?;
    // Ikuti pengalihan di host yang sama saja, supaya tidak memeriksa situs orang lain.
    for _ in 0..3 {
        let Some(next) = page
            .header("location")
            .filter(|_| (300..400).contains(&page.status))
        else {
            break;
        };
        let next = if next.starts_with('/') && !next.starts_with("//") {
            format!("{origin}{next}")
        } else if next == origin || next.starts_with(&format!("{origin}/")) {
            next.to_string()
        } else {
            break;
        };
        page = get(&next)?;
    }

    let mut s = Scan {
        host: host.to_string(),
        out: Vec::new(),
    };
    use Severity::{Critical, High, Low, Medium};

    let plain = if https {
        get(&format!("http://{host}{path}")).ok()
    } else {
        None
    };
    let redirected = plain.as_ref().is_none_or(|p| {
        p.header("location")
            .is_some_and(|l| l.starts_with("https://"))
    });
    s.add(
        "https",
        "A02",
        "Traffic is forced to HTTPS",
        High,
        https && redirected,
        "Passwords and sessions can be intercepted on the network.",
        match (&plain, https) {
            (_, false) => "the site was checked over http://".to_string(),
            (Some(p), _) => format!("http:// menjawab {}", p.status),
            (None, _) => "HTTP port is closed".to_string(),
        },
    );
    if https {
        s.add(
            "hsts",
            "A02",
            "HSTS is set",
            Medium,
            page.header("strict-transport-security").is_some(),
            "The first visit can be downgraded to HTTP.",
            "header Strict-Transport-Security",
        );
    }

    let csp = page
        .header("content-security-policy")
        .unwrap_or_default()
        .to_string();
    s.add(
        "csp",
        "A05",
        "Content-Security-Policy is set",
        Medium,
        !csp.is_empty(),
        "An XSS flaw does more damage without CSP.",
        "header Content-Security-Policy",
    );
    s.add(
        "nosniff",
        "A05",
        "X-Content-Type-Options: nosniff",
        Low,
        page.header("x-content-type-options")
            .is_some_and(|v| v.eq_ignore_ascii_case("nosniff")),
        "The browser may guess the file type and run it as a script.",
        "header X-Content-Type-Options",
    );
    s.add(
        "frame",
        "A05",
        "Other sites cannot frame the page",
        Medium,
        page.header("x-frame-options").is_some() || csp.contains("frame-ancestors"),
        "Users can be tricked into clicking through a hidden frame (clickjacking).",
        "X-Frame-Options header or CSP frame-ancestors",
    );
    s.add(
        "referrer",
        "A05",
        "Referrer-Policy is set",
        Low,
        page.header("referrer-policy").is_some(),
        "Internal page addresses can leak to other sites.",
        "header Referrer-Policy",
    );

    let version: Vec<String> = ["server", "x-powered-by", "x-aspnet-version"]
        .iter()
        .filter_map(|h| page.header(h).map(|v| format!("{h}: {v}")))
        .filter(|v| {
            v.split_once(':')
                .is_some_and(|x| x.1.chars().any(|c| c.is_ascii_digit()))
        })
        .collect();
    s.add(
        "version",
        "A05",
        "Server version is not advertised",
        Low,
        version.is_empty(),
        "Attackers can more easily find flaws for that version.",
        version.join("; "),
    );

    let weak: Vec<String> = page
        .headers
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .filter_map(|(_, v)| {
            let name = v.split('=').next().unwrap_or_default();
            let attributes: Vec<String> = v
                .split(';')
                .skip(1)
                .map(|a| a.trim().to_ascii_lowercase())
                .collect();
            let mut missing = Vec::new();
            if https && !attributes.iter().any(|a| a == "secure") {
                missing.push("Secure");
            }
            if !attributes.iter().any(|a| a == "httponly") {
                missing.push("HttpOnly");
            }
            if !attributes.iter().any(|a| a.starts_with("samesite")) {
                missing.push("SameSite");
            }
            // Hanya nama cookie; nilainya tidak pernah dicatat.
            (!missing.is_empty()).then(|| format!("{name} without {}", missing.join(", ")))
        })
        .collect();
    s.add(
        "cookie",
        "A07",
        "Cookie dilindungi",
        Medium,
        weak.is_empty(),
        "The session can be stolen by a script or on the network.",
        weak.join("; "),
    );

    let reflected = page.header("access-control-allow-origin") == Some(FAKE_ORIGIN);
    let credentials = page.header("access-control-allow-credentials") == Some("true");
    s.add(
        "cors",
        "A01",
        "CORS does not accept any origin",
        if credentials { High } else { Low },
        !reflected,
        "Other sites can read data on the user's behalf.",
        if reflected {
            "asal palsu dipantulkan kembali"
        } else {
            ""
        },
    );
    s.add(
        "listing",
        "A05",
        "Directory listing is off",
        Medium,
        !(page.status == 200 && page.body.contains("<title>Index of /")),
        "Files not meant to be public can be browsed.",
        "",
    );

    for (file, name, matches) in EXPOSED {
        let found = get(&format!("{origin}{file}"))?;
        s.add(
            &format!("exposed{}", file.replace('/', "-")),
            "A05",
            &format!("{name} cannot be downloaded"),
            if file.starts_with("/.") {
                Critical
            } else {
                High
            },
            !(found.status == 200 && matches(&found.body)),
            "Secrets, source code, or configuration can leak.",
            // Isi berkas tidak disalin ke laporan.
            format!("GET {file} menjawab {}", found.status),
        );
    }
    Ok(s.out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    fn serve(reply: fn(&str) -> String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut buf = [0; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("/");
                let _ = stream.write_all(reply(path).as_bytes());
            }
        });
        format!("http://{address}")
    }

    fn ok(headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn status(findings: &[Finding], id: &str) -> Status {
        let prefix = format!("web:{id}:");
        findings
            .iter()
            .find(|f| f.id.starts_with(&prefix))
            .unwrap()
            .status
    }

    #[test]
    fn menemukan_masalah() {
        let url = serve(|path| {
            match path {
            "/.env" => ok("", "DB_PASSWORD=rahasia\n"),
            "/.git/HEAD" => ok("", "ref: refs/heads/main\n"),
            _ => ok(
                "Server: nginx/1.18.0\r\nSet-Cookie: sid=abc123\r\nAccess-Control-Allow-Origin: https://moonronda.invalid\r\nAccess-Control-Allow-Credentials: true\r\n",
                "<html></html>",
            ),
        }
        });
        let f = scan(&url).unwrap();
        for id in [
            "https",
            "csp",
            "nosniff",
            "frame",
            "version",
            "cookie",
            "cors",
            "exposed-.env",
            "exposed-.git-HEAD",
        ] {
            assert_eq!(status(&f, id), Status::Fail, "{id}");
        }
        // Rahasia tidak boleh ikut tercatat.
        assert!(!format!("{f:?}").contains("rahasia"));
        assert!(!format!("{f:?}").contains("abc123"));
    }

    #[test]
    fn halaman_404_ramah_bukan_temuan() {
        let url = serve(|_| {
            ok(
                "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nServer: nginx\r\n",
                "<!doctype html><title>Aplikasi</title>",
            )
        });
        let f = scan(&url).unwrap();
        let failed: Vec<_> = f
            .iter()
            .filter(|f| f.status == Status::Fail)
            .map(|f| &f.id)
            .collect();
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert_eq!(status(&f, "https"), Status::Fail);
    }

    #[test]
    fn alamat_tidak_sah_ditolak() {
        assert!(scan("ftp://contoh").is_err());
        assert!(scan("https://a@contoh").is_err());
        assert!(scan("").is_err());
        assert!(scan("a@contoh").is_err());
    }

    #[test]
    fn menerima_ip_tanpa_skema() {
        let url = serve(|_| ok("", "halo"));
        let f = scan(url.strip_prefix("http://").unwrap()).unwrap();
        assert_eq!(status(&f, "https"), Status::Fail);
    }
}
