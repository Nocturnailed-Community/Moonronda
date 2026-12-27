//! Kirim peringatan ke Telegram, Discord, dan email (SMTP).
//!
//! Token, webhook, dan sandi adalah rahasia: jangan pernah dimasukkan ke pesan galat atau log.

use lettre::message::{header::ContentType, Mailbox, Message};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{SmtpTransport, Transport};
use ronda_core::{exec, Event, Finding, Severity, Status};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

const TELEGRAM: &str = "https://api.telegram.org";
const LIMIT: Duration = Duration::from_secs(30);
/// Discord menolak pesan di atas 2000 karakter.
const MAX_CHARS: usize = 1900;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Telegram {
    pub token: String,
    pub chat_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Email {
    pub server: String,
    /// 465 dan 2465 memakai TLS langsung, port lain STARTTLS. 0 berarti 587.
    pub port: u16,
    pub user: String,
    pub password: String,
    pub from: String,
    /// Boleh beberapa, dipisah koma.
    pub to: String,
}

fn high() -> Severity {
    Severity::High
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    #[serde(default = "high")]
    pub min_severity: Severity,
    pub telegram: Telegram,
    pub discord_webhook: String,
    pub email: Email,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            min_severity: high(),
            telegram: Telegram::default(),
            discord_webhook: String::new(),
            email: Email::default(),
        }
    }
}

impl Config {
    pub fn has_telegram(&self) -> bool {
        !self.telegram.token.is_empty() && !self.telegram.chat_id.is_empty()
    }

    pub fn has_discord(&self) -> bool {
        !self.discord_webhook.is_empty()
    }

    pub fn has_email(&self) -> bool {
        !self.email.server.is_empty() && !self.email.to.is_empty()
    }

    pub fn is_configured(&self) -> bool {
        self.has_telegram() || self.has_discord() || self.has_email()
    }

    /// Kirim ke semua saluran yang diisi.
    pub fn send(&self, text: &str) -> Vec<(&'static str, Result<(), String>)> {
        let text: String = text.chars().take(MAX_CHARS).collect();
        let mut out = Vec::new();
        if self.has_telegram() {
            out.push(("Telegram", telegram(TELEGRAM, &self.telegram, &text)));
        }
        if self.has_discord() {
            out.push(("Discord", discord(&self.discord_webhook, &text)));
        }
        if self.has_email() {
            out.push(("Email", email(&self.email, &text)));
        }
        out
    }
}

/// Berkas pengaturan untuk CLI dan rondad.
pub fn config_path(dir: &Path) -> PathBuf {
    dir.join("alerts.json")
}

/// `None` jika berkasnya belum ada.
pub fn load(dir: &Path) -> Result<Option<Config>, String> {
    let path = config_path(dir);
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            // Pesan serde bisa memuat isi berkas, jadi hanya posisinya.
            .map_err(|e| format!("{}: invalid JSON at line {}", path.display(), e.line())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Buat berkas contoh yang hanya bisa dibaca pemiliknya. Tidak menimpa.
/// `system`: berjalan sebagai administrator/root di Windows.
pub fn init(dir: &Path, system: bool) -> Result<PathBuf, String> {
    let path = config_path(dir);
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    std::fs::create_dir_all(dir).map_err(fail)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&path).map_err(fail)?;
    // Folder pengguna sudah pribadi; folder sistem dibatasi ke SYSTEM dan Administrators.
    if cfg!(windows) && system {
        let target = path.display().to_string();
        let acl = [
            target.as_str(),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:F",
            "*S-1-5-32-544:F",
        ];
        if let Err(e) = exec::stdout("icacls", &acl) {
            let _ = std::fs::remove_file(&path);
            return Err(format!("could not restrict access to {target}: {e}"));
        }
    }
    let template = serde_json::to_vec_pretty(&Config::default()).map_err(|e| e.to_string())?;
    std::io::Write::write_all(&mut file, &template).map_err(fail)?;
    Ok(path)
}

fn is_local(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

fn post(url: &str, body: serde_json::Value, secret: &str) -> Result<(), String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(LIMIT))
        // Rahasia hanya untuk alamat ini.
        .max_redirects(0)
        .build()
        .into();
    match agent.post(url).send_json(body) {
        Ok(r) if r.status().is_success() => Ok(()),
        Ok(r) => Err(format!("rejected: HTTP {}", r.status().as_u16())),
        Err(ureq::Error::StatusCode(code)) => Err(format!("rejected: HTTP {code}")),
        Err(e) => Err(format!("could not send: {e}").replace(secret, "***")),
    }
}

fn telegram(base: &str, t: &Telegram, text: &str) -> Result<(), String> {
    if !t
        .token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || ":_-".contains(c))
    {
        return Err("invalid bot token".into());
    }
    post(
        &format!("{base}/bot{}/sendMessage", t.token),
        serde_json::json!({ "chat_id": t.chat_id, "text": text }),
        &t.token,
    )
}

fn discord(webhook: &str, text: &str) -> Result<(), String> {
    let official = ["https://discord.com/", "https://discordapp.com/"]
        .iter()
        .any(|p| webhook.starts_with(&format!("{p}api/webhooks/")));
    let local = webhook.strip_prefix("http://").is_some_and(|rest| {
        let authority = rest.split('/').next().unwrap_or_default();
        is_local(authority.rsplit_once(':').map_or(authority, |a| a.0))
    });
    if !official && !local {
        return Err("the webhook address must be https://discord.com/api/webhooks/…".into());
    }
    post(
        webhook,
        // Nama berkas atau layanan tidak boleh menjadi mention.
        serde_json::json!({ "content": text, "allowed_mentions": { "parse": [] } }),
        webhook,
    )
}

fn mailbox(address: &str) -> Result<Mailbox, String> {
    address
        .trim()
        .parse()
        .map_err(|_| format!("invalid email address: {}", address.trim()))
}

fn email(e: &Email, text: &str) -> Result<(), String> {
    let from = if e.from.is_empty() { &e.user } else { &e.from };
    // Pengguna SMTP tidak selalu alamat; di Resend namanya "resend".
    if !from.contains('@') {
        return Err("set the sender (from) to an email address".into());
    }
    let mut message = Message::builder()
        .from(mailbox(from)?)
        .subject("Moonronda alert")
        .header(ContentType::TEXT_PLAIN);
    for to in e.to.split(',').filter(|t| !t.trim().is_empty()) {
        message = message.to(mailbox(to)?);
    }
    let message = message.body(text.to_string()).map_err(|e| e.to_string())?;

    let port = if e.port == 0 { 587 } else { e.port };
    // Tanpa TLS hanya untuk relay di komputer sendiri.
    let builder = if is_local(&e.server) {
        SmtpTransport::builder_dangerous(&e.server)
    } else if matches!(port, 465 | 2465) {
        SmtpTransport::relay(&e.server).map_err(|e| e.to_string())?
    } else {
        SmtpTransport::starttls_relay(&e.server).map_err(|e| e.to_string())?
    };
    let mut builder = builder.port(port).timeout(Some(LIMIT));
    if !e.user.is_empty() && !e.password.is_empty() {
        builder = builder.credentials(Credentials::new(e.user.clone(), e.password.clone()));
    }
    match builder.build().send(&message) {
        Ok(_) => Ok(()),
        Err(err) => {
            let mut why = format!("could not send: {err}");
            if !e.password.is_empty() {
                why = why.replace(&e.password, "***");
            }
            Err(why)
        }
    }
}

fn host() -> String {
    exec::stdout("hostname", &[])
        .map(|h| exec::first_line(&h))
        .unwrap_or_else(|_| "this device".into())
}

/// Judul pesan beserta barisnya.
pub fn message(lines: &[String]) -> String {
    format!("Moonronda on {}:\n{}", host(), lines.join("\n"))
}

pub fn line(severity: Severity, text: &str) -> String {
    let label = match severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    };
    format!("- [{label}] {text}")
}

/// Temuan gagal yang cukup parah.
pub fn failed(findings: &[Finding], min: Severity) -> impl Iterator<Item = &Finding> {
    findings
        .iter()
        .filter(move |f| f.status == Status::Fail && f.severity >= min)
}

/// Yang sudah pernah dikabarkan.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Seen {
    findings: BTreeSet<String>,
    events: BTreeSet<String>,
}

/// Baris yang belum pernah dikabarkan, dan catatan baru untuk disimpan jika terkirim.
/// Saat pertama (`seen` kosong) riwayat lama tidak dikirim.
pub fn pending(
    findings: &[Finding],
    events: &[Event],
    seen: Option<&Seen>,
    min: Severity,
) -> (Vec<String>, Seen) {
    let mut lines = Vec::new();
    let mut next = Seen::default();
    for f in failed(findings, min) {
        if !seen.is_some_and(|s| s.findings.contains(&f.id)) {
            lines.push(line(f.severity, &f.title));
        }
        next.findings.insert(f.id.clone());
    }
    for e in events {
        let severity = match (e.kind.as_str(), e.source.as_str()) {
            ("incident", _) => Severity::Critical,
            ("error", _) => continue,
            (_, "integritas") => Severity::High,
            _ => continue,
        };
        let key = format!("{}|{}", e.ts, e.message);
        if severity >= min && seen.is_some_and(|s| !s.events.contains(&key)) {
            lines.push(line(severity, &e.message));
        }
        next.events.insert(key);
    }
    (lines, next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Server HTTP sekali pakai; mengembalikan permintaan yang diterima.
    fn http(status: &'static str) -> (String, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut seen = Vec::new();
            let mut buffer = [0; 1024];
            loop {
                let n = socket.read(&mut buffer).unwrap();
                seen.extend_from_slice(&buffer[..n]);
                let text = String::from_utf8_lossy(&seen);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length = head
                        .to_lowercase()
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                        .unwrap_or(0);
                    if body.len() >= length || n == 0 {
                        break;
                    }
                }
            }
            write!(socket, "HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n").unwrap();
            String::from_utf8_lossy(&seen).into_owned()
        });
        (url, server)
    }

    fn body(request: &str) -> serde_json::Value {
        serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap()
    }

    #[test]
    fn telegram_and_discord_requests() {
        let (url, server) = http("200 OK");
        let t = Telegram {
            token: "123:abc".into(),
            chat_id: "42".into(),
        };
        telegram(&url, &t, "halo").unwrap();
        let request = server.join().unwrap();
        assert!(request.starts_with("POST /bot123:abc/sendMessage "));
        assert_eq!(body(&request)["chat_id"], "42");

        let (url, server) = http("401 Unauthorized");
        let error = discord(&format!("{url}/hook"), "@everyone").unwrap_err();
        assert_eq!(error, "rejected: HTTP 401");
        let request = server.join().unwrap();
        assert_eq!(
            body(&request)["allowed_mentions"]["parse"],
            serde_json::json!([])
        );

        assert!(discord("https://contoh.com/api/webhooks/1", "x").is_err());
    }

    #[test]
    fn email_over_local_relay() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            use std::io::BufRead;
            let (mut out, _) = listener.accept().unwrap();
            let mut lines = std::io::BufReader::new(out.try_clone().unwrap()).lines();
            let mut seen = String::new();
            write!(out, "220 uji\r\n").unwrap();
            let mut data = false;
            while let Some(Ok(l)) = lines.next() {
                seen.push_str(&l);
                seen.push('\n');
                let reply = match () {
                    _ if data && l == "." => {
                        data = false;
                        "250 OK"
                    }
                    _ if data => continue,
                    _ if l == "DATA" => {
                        data = true;
                        "354 lanjut"
                    }
                    _ if l == "QUIT" => "221 sampai jumpa",
                    _ => "250 OK",
                };
                write!(out, "{reply}\r\n").unwrap();
                if l == "QUIT" {
                    break;
                }
            }
            seen
        });
        let e = Email {
            server: "127.0.0.1".into(),
            port,
            from: "ronda@contoh.com".into(),
            to: "it@contoh.com, admin@contoh.com".into(),
            ..Email::default()
        };
        email(&e, "halo").unwrap();
        let seen = server.join().unwrap();
        assert!(seen.contains("RCPT TO:<admin@contoh.com>"));
        assert!(seen.contains("Subject: Moonronda alert"));
    }

    #[test]
    fn email_needs_a_sender_address() {
        let e = Email {
            server: "smtp.resend.com".into(),
            user: "resend".into(),
            to: "it@contoh.com".into(),
            ..Email::default()
        };
        assert!(email(&e, "halo").unwrap_err().contains("sender"));
    }

    #[test]
    fn pending_sends_each_thing_once() {
        let finding = Finding {
            id: "a".into(),
            title: "SSH root".into(),
            status: Status::Fail,
            severity: Severity::High,
            risk: String::new(),
            evidence: String::new(),
            attack: Vec::new(),
            attack_version: String::new(),
            fix: None,
            fix_disrupts_access: false,
        };
        let old = Event::new("changed", "integritas", "diubah: /etc/hosts", None);
        let (lines, seen) = pending(
            std::slice::from_ref(&finding),
            std::slice::from_ref(&old),
            None,
            Severity::High,
        );
        assert_eq!(lines, ["- [high] SSH root"]);
        let new = Event::new("incident", "log", "gagal login beruntun", None);
        let (lines, _) = pending(&[finding], &[old, new], Some(&seen), Severity::High);
        assert_eq!(lines, ["- [critical] gagal login beruntun"]);
    }
}
