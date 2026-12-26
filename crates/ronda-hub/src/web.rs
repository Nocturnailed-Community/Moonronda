//! Dashboard: HTML dari server tanpa JavaScript. Semua data dari perangkat di-escape.

use crate::db::{Db, Device};
use crate::http::{Request, Response};
use anyhow::Result;
use base64::Engine;
use ronda_core::report::Report;
use ronda_core::{now, snapshot::hash, Event, Finding, Severity, Status};
use std::fmt::Write;

/// Agen mengirim tiap 5 menit; lewat tiga kali berarti dianggap offline.
const OFFLINE_AFTER: u64 = 15 * 60;
const MAX_VULN_ROWS: usize = 500;

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn authorized(header: Option<&str>, token_hash: &str) -> bool {
    header
        .and_then(|h| h.strip_prefix("Basic "))
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| {
            s.split_once(':')
                .map(|(u, p)| (u.to_string(), p.to_string()))
        })
        // Token 128-bit acak, jadi hash biasa cukup.
        .is_some_and(|(user, token)| user == "admin" && hash(token.as_bytes()) == token_hash)
}

const STYLE: &str = include_str!("style.css");

/// Logo bulan sabit; SVG sebaris supaya tidak perlu memuat gambar.
const LOGO: &str = "<svg width=\"22\" height=\"22\" viewBox=\"0 0 24 24\" aria-hidden=\"true\">\
<path fill=\"currentColor\" d=\"M20.5 14.6A9 9 0 0 1 9.4 3.5a9 9 0 1 0 11.1 11.1Z\"/></svg>";

/// Ilustrasi ronda malam; juga dipakai README.
const BANNER: &str = include_str!("ronda.svg");

fn page(status: u16, title: &str, body: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"id\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<meta http-equiv=\"refresh\" content=\"60\"><title>{title} · Moonronda Hub</title>\
<style>{STYLE}</style></head><body>\
<header><a class=\"brand\" href=\"/\">{LOGO}<span>Moonronda <em>Hub</em></span></a>\
<span class=\"dim\">diperbarui tiap menit · hanya baca</span></header>\
<main><h1>{title}</h1>{body}</main></body></html>"
    );
    Response {
        status,
        content_type: "text/html; charset=utf-8",
        headers: vec![
            (
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            ),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Cache-Control", "no-store"),
        ],
        body: html.into_bytes(),
    }
}

fn badge(class: &str, text: &str) -> String {
    format!("<span class=\"badge {class}\">{text}</span>")
}

/// Kartu angka; nol tampil netral supaya yang perlu perhatian menonjol.
fn stat(label: &str, value: usize, class: &str) -> String {
    let class = if value == 0 { "" } else { class };
    format!("<div class=\"stat {class}\"><b>{value}</b><span>{label}</span></div>")
}

fn technique_links(ids: &[String]) -> String {
    ids.iter()
        .filter(|t| t.chars().all(|c| c.is_ascii_alphanumeric() || c == '.'))
        .map(|t| {
            format!(
                "<a href=\"https://attack.mitre.org/techniques/{}/\" rel=\"noreferrer\">{t}</a>",
                t.replace('.', "/")
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn ago(ts: u64) -> String {
    let s = now().saturating_sub(ts);
    match s {
        0..=119 => format!("{s} detik lalu"),
        120..=7199 => format!("{} menit lalu", s / 60),
        7200..=172_799 => format!("{} jam lalu", s / 3600),
        _ => format!("{} hari lalu", s / 86400),
    }
}

fn online(d: &Device) -> bool {
    d.last_seen
        .is_some_and(|t| now().saturating_sub(t) <= OFFLINE_AFTER)
}

/// Gagal per bobot: kritis, tinggi, sisanya.
fn failures(findings: &[Finding]) -> [usize; 3] {
    let mut n = [0; 3];
    for f in findings.iter().filter(|f| f.status == Status::Fail) {
        n[match f.severity {
            Severity::Critical => 0,
            Severity::High => 1,
            _ => 2,
        }] += 1;
    }
    n
}

fn all_findings(r: &Report) -> Vec<Finding> {
    let mut v = r.findings.clone().unwrap_or_default();
    v.extend(r.tools.findings.iter().cloned());
    v
}

fn kev_count(d: &Device) -> usize {
    d.vulns.iter().filter(|v| v.kev).count()
}

/// Nama sistem: distro jika ada, selain itu nama OS yang lazim.
fn system(r: &Report) -> &str {
    match &r.distro {
        Some(d) => &d.name,
        None => match r.os.as_str() {
            "linux" => "Linux",
            "windows" => "Windows",
            "macos" => "macOS",
            other => other,
        },
    }
}

fn vuln_cell(d: &Device) -> String {
    if d.report.as_ref().is_some_and(|r| r.os != "linux") {
        return "<span class=\"dim\">bukan Linux</span>".into();
    }
    if d.vuln_ts.is_none() {
        let why = if d.vuln_note.is_empty() {
            "belum diperiksa"
        } else {
            &d.vuln_note
        };
        return format!("<span class=\"warn\">{}</span>", esc(why));
    }
    // Catatan berarti daftarnya tidak lengkap atau basi; jangan terlihat aman.
    let note = if d.vuln_note.is_empty() {
        String::new()
    } else {
        format!("<br><span class=\"warn\">{}</span>", esc(&d.vuln_note))
    };
    if d.vulns.is_empty() && !d.vuln_note.is_empty() {
        return note.trim_start_matches("<br>").into();
    }
    let kev = kev_count(d);
    format!(
        "{} {} CVE <span class=\"dim\">({} ada perbaikan)</span>{note}",
        badge(if kev > 0 { "bad" } else { "mute" }, &format!("{kev} KEV")),
        d.vulns.len(),
        d.vulns.iter().filter(|v| v.fixed.is_some()).count()
    )
}

fn index(mut devices: Vec<Device>) -> Response {
    // Paling berbahaya di atas.
    devices.sort_by_cached_key(|d| {
        let f = d
            .report
            .as_ref()
            .map(|r| failures(&all_findings(r)))
            .unwrap_or_default();
        (
            std::cmp::Reverse((kev_count(d), f[0], f[1], f[2])),
            d.name.clone(),
        )
    });
    let up = devices.iter().filter(|d| online(d)).count();
    let (mut urgent, mut kev) = (0, 0);
    for d in &devices {
        if let Some(r) = &d.report {
            let [c, h, _] = failures(&all_findings(r));
            urgent += c + h;
        }
        kev += kev_count(d);
    }
    let mut b = format!(
        "<div class=\"banner\">{BANNER}</div><p class=\"dim\">{} perangkat, {up} online.</p><div class=\"stats\">{}{}{}{}</div>",
        devices.len(),
        stat("perangkat", devices.len(), ""),
        stat("offline", devices.len() - up, "warn"),
        stat("gagal kritis + tinggi", urgent, "bad"),
        stat("CVE dieksploitasi (KEV)", kev, "bad"),
    );
    if devices.is_empty() {
        b.push_str("<div class=\"card empty\">Belum ada perangkat. Daftarkan dengan <code>ronda-hub enroll &lt;nama&gt;</code>.</div>");
        return page(200, "Perangkat", &b);
    }
    b.push_str(
        "<div class=\"card scroll\"><table><tr><th>Perangkat</th><th>Sistem</th><th>Status</th>\
<th>Pemeriksaan gagal</th><th>Kerentanan paket</th></tr>",
    );
    for d in &devices {
        let os = d.report.as_ref().map_or("", system);
        let status = match d.last_seen {
            None => badge("warn", "belum pernah melapor"),
            Some(t) => {
                let state = if online(d) {
                    badge("ok", "online")
                } else {
                    badge("bad", "offline")
                };
                format!("{state}<div class=\"dim\">{}</div>", ago(t))
            }
        };
        let checks = match &d.report {
            Some(r) if r.findings.is_some() => {
                let [c, h, o] = failures(&all_findings(r));
                let tone = |n: usize, class| if n == 0 { "mute" } else { class };
                format!(
                    "{} {} {}",
                    badge(tone(c, "bad"), &format!("{c} kritis")),
                    badge(tone(h, "high"), &format!("{h} tinggi")),
                    badge("mute", &format!("{o} lain")),
                )
            }
            _ => badge("warn", "belum ada hasil"),
        };
        let label = if d.label.is_empty() {
            String::new()
        } else {
            format!(" {}", badge("tag", &esc(&d.label)))
        };
        let _ = write!(
            b,
            "<tr><td class=\"name\"><a href=\"/device/{n}\">{n}</a>{label}</td><td>{}</td><td>{status}</td><td>{checks}</td><td>{}</td></tr>",
            esc(os),
            vuln_cell(d),
            n = esc(&d.name),
        );
    }
    b.push_str("</table></div>");
    page(200, "Perangkat", &b)
}

fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Low => "rendah",
        Severity::Medium => "sedang",
        Severity::High => "tinggi",
        Severity::Critical => "kritis",
    }
}

fn findings_table(b: &mut String, findings: &[Finding]) {
    let mut rows: Vec<_> = findings
        .iter()
        .filter(|f| matches!(f.status, Status::Fail | Status::Unknown))
        .collect();
    rows.sort_by_key(|f| (f.status != Status::Fail, std::cmp::Reverse(f.severity)));
    if rows.is_empty() {
        b.push_str("<div class=\"card empty\">Tidak ada yang gagal.</div>");
        return;
    }
    b.push_str("<div class=\"card\">");
    for f in rows {
        let status = if f.status == Status::Fail {
            let class = match f.severity {
                Severity::Critical => "bad",
                Severity::High => "high",
                Severity::Medium => "warn",
                Severity::Low => "mute",
            };
            badge(class, severity(f.severity))
        } else {
            badge("mute", "? tidak diketahui")
        };
        let _ = write!(
            b,
            "<article><div class=\"side\">{status}</div><div><h3>{}</h3><div class=\"dim\">{} {}</div>",
            esc(&f.title),
            esc(&f.id),
            technique_links(&f.attack),
        );
        if !f.risk.is_empty() {
            let _ = write!(b, "<p>{}</p>", esc(&f.risk));
        }
        if !f.evidence.is_empty() {
            let _ = write!(b, "<p class=\"dim\">Bukti: {}</p>", esc(&f.evidence));
        }
        if let Some(fix) = &f.fix {
            let _ = write!(
                b,
                "<details><summary>Perintah perbaikan</summary><pre>{}</pre></details>",
                esc(fix)
            );
        }
        b.push_str("</div></article>");
    }
    b.push_str("</div>");
}

fn device(d: &Device, events: &[Event]) -> Response {
    let mut b = String::new();
    let Some(r) = &d.report else {
        return page(200, &esc(&d.name), "<p>Belum pernah melapor.</p>");
    };
    let _ = write!(
        b,
        "<p class=\"dim\">Host <b>{}</b> · {} · agen {} · laporan {} {}</p>",
        esc(&r.hostname),
        esc(system(r)),
        esc(&r.agent_version),
        d.last_seen.map(ago).unwrap_or_default(),
        if online(d) {
            badge("ok", "online")
        } else {
            badge("bad", "offline, data bisa basi")
        }
    );
    let [c, h, o] = failures(&all_findings(r));
    let _ = write!(
        b,
        "<div class=\"stats\">{}{}{}{}{}</div>\
<nav><a href=\"#periksa\">Pemeriksaan</a><a href=\"#cve\">Kerentanan</a><a href=\"#alat\">Alat</a>\
<a href=\"#event\">Event</a><a href=\"#inventaris\">Inventaris</a></nav>",
        stat("kritis", c, "bad"),
        stat("tinggi", h, "high"),
        stat("lain", o, "warn"),
        stat("CVE", d.vulns.len(), "warn"),
        stat("KEV", kev_count(d), "bad"),
    );
    b.push_str("<h2 id=\"periksa\">Pemeriksaan</h2>");
    match &r.findings {
        Some(f) => findings_table(&mut b, f),
        None => b.push_str("<p class=\"warn\">Pemeriksaan pertama belum selesai.</p>"),
    }

    b.push_str("<h2 id=\"cve\">Kerentanan paket</h2>");
    let _ = write!(b, "<p>{}</p>", vuln_cell(d));
    if !d.vulns.is_empty() {
        b.push_str("<div class=\"card scroll\"><table><tr><th>CVE</th><th>Paket sumber</th><th>Terpasang</th><th>Diperbaiki di</th><th>CVSS / distro</th><th>ATT&amp;CK</th></tr>");
        for v in d.vulns.iter().take(MAX_VULN_ROWS) {
            let _ = write!(
                b,
                "<tr><td title=\"{}\">{}{}</td><td>{}</td><td>{}</td><td>{}</td><td>{} {}</td><td>{}</td></tr>",
                esc(&v.summary),
                esc(&v.cve),
                if v.kev { " <span class=\"badge bad\">KEV</span>" } else { "" },
                esc(&v.package),
                esc(&v.installed),
                esc(v.fixed.as_deref().unwrap_or("belum ada")),
                v.cvss.map_or_else(|| "-".into(), |s| format!("{s:.1}")),
                esc(v.priority.as_deref().unwrap_or("")),
                technique_links(&v.attack),
            );
        }
        b.push_str("</table></div>");
        if d.vulns.len() > MAX_VULN_ROWS {
            let _ = write!(
                b,
                "<p>Ditampilkan {MAX_VULN_ROWS} dari {}.</p>",
                d.vulns.len()
            );
        }
    }

    b.push_str("<h2 id=\"alat\">Alat tambahan</h2>");
    if r.tools.runs.is_empty() {
        b.push_str("<p class=\"dim\">Tidak ada alat yang diaktifkan di perangkat ini.</p>");
    } else {
        for run in &r.tools.runs {
            let result = if run.error.is_empty() {
                "selesai".to_string()
            } else {
                format!("<span class=\"warn\">gagal: {}</span>", esc(&run.error))
            };
            let _ = write!(b, "<p>{} · {} · {result}</p>", esc(&run.tool), ago(run.ts));
        }
        findings_table(&mut b, &r.tools.findings);
    }

    b.push_str("<h2 id=\"event\">Event terbaru</h2><div class=\"card scroll\"><table><tr><th>Kapan</th><th>Jenis</th><th>ATT&amp;CK</th><th>Pesan</th></tr>");
    for e in events {
        let technique: Vec<_> = e.attack.clone().into_iter().collect();
        let _ = write!(
            b,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            ago(e.ts),
            esc(&e.kind),
            technique_links(&technique),
            esc(&e.message)
        );
    }
    b.push_str("</table></div><h2 id=\"inventaris\">Inventaris</h2>");
    let _ = write!(b, "<p class=\"dim\">{} paket distro.</p>", r.packages.len());
    let mut groups: std::collections::BTreeMap<&str, Vec<_>> = Default::default();
    for i in &r.inventory {
        groups.entry(&i.category).or_default().push(i);
    }
    for (category, items) in groups {
        let _ = write!(
            b,
            "<details class=\"card\"><summary>{} <span class=\"badge mute\">{}</span></summary><div class=\"scroll\"><table><tr><th>Nama</th><th>Versi</th></tr>",
            esc(category),
            items.len()
        );
        for i in items {
            let _ = write!(
                b,
                "<tr><td>{}</td><td>{}</td></tr>",
                esc(&i.name),
                esc(&i.version)
            );
        }
        b.push_str("</table></div></details>");
    }
    page(200, &esc(&d.name), &b)
}

pub fn handle(db: &Db, token_hash: &str, request: &Request) -> Result<Response> {
    if !authorized(request.authorization.as_deref(), token_hash) {
        let mut r = Response::text(401, "Perlu masuk.");
        r.headers.push((
            "WWW-Authenticate",
            "Basic realm=\"Moonronda Hub\", charset=\"UTF-8\"",
        ));
        return Ok(r);
    }
    if request.method != "GET" {
        return Ok(Response::text(405, "Dashboard hanya untuk membaca."));
    }
    let mut devices = db.devices()?;
    if request.path == "/" {
        return Ok(index(devices));
    }
    let found = request
        .path
        .strip_prefix("/device/")
        .and_then(|n| devices.iter().position(|d| d.name == n));
    Ok(match found {
        Some(i) => {
            let d = devices.swap_remove(i);
            device(&d, &db.events(d.id, 100)?)
        }
        None => page(404, "Tidak ditemukan", ""),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_data_is_escaped() {
        assert_eq!(esc("<a b='\"'>&\x1b"), "&lt;a b=&#39;&quot;&#39;&gt;&amp; ");
        assert!(technique_links(&["\"><script>".into()]).is_empty());
    }

    #[test]
    fn basic_auth() {
        let h = hash(b"rahasia");
        let header = |s: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(s)
            )
        };
        assert!(authorized(Some(&header("admin:rahasia")), &h));
        assert!(!authorized(Some(&header("admin:salah")), &h));
        assert!(!authorized(Some(&header("root:rahasia")), &h));
        assert!(!authorized(None, &h));
    }

    /// Tulis halaman contoh ke `target/preview` untuk melihat tampilan:
    /// `cargo test -p ronda-hub preview -- --ignored`
    #[test]
    #[ignore]
    fn preview() {
        use crate::vuln::DeviceVuln;
        let finding = |id: &str, title: &str, severity, status, fix: Option<&str>| Finding {
            id: id.into(),
            title: title.into(),
            status,
            severity,
            risk: "Contoh penjelasan risiko untuk pratinjau.".into(),
            evidence: "yes".into(),
            attack: vec!["T1110".into()],
            attack_version: "v20".into(),
            fix: fix.map(Into::into),
            fix_disrupts_access: false,
        };
        let device = |id, name: &str, label: &str, os: &str, age: u64, fails: bool| Device {
            id,
            name: name.into(),
            label: label.into(),
            last_seen: Some(now() - age),
            report: Some(Report {
                os: os.into(),
                hostname: name.into(),
                agent_version: env!("CARGO_PKG_VERSION").into(),
                findings: Some(if fails {
                    vec![
                        finding(
                            "ssh-root-login",
                            "Login root lewat SSH dibatasi",
                            Severity::Critical,
                            Status::Fail,
                            Some("echo 'PermitRootLogin no'"),
                        ),
                        finding(
                            "firewall",
                            "Firewall aktif",
                            Severity::High,
                            Status::Fail,
                            None,
                        ),
                        finding(
                            "x11",
                            "Penerusan X11 mati",
                            Severity::Low,
                            Status::Fail,
                            None,
                        ),
                        finding(
                            "bitlocker",
                            "Disk terenkripsi",
                            Severity::Medium,
                            Status::Unknown,
                            None,
                        ),
                    ]
                } else {
                    Vec::new()
                }),
                inventory: vec![
                    ronda_core::Item::new("port", "tcp 0.0.0.0:22", ""),
                    ronda_core::Item::new("mcp", "budi: moonronda", "ronda"),
                ],
                ..Report::default()
            }),
            vulns: if fails && os == "linux" {
                vec![DeviceVuln {
                    cve: "CVE-2024-6387".into(),
                    id: "x".into(),
                    package: "openssh".into(),
                    installed: "1:8.9p1-3".into(),
                    fixed: Some("1:8.9p1-3ubuntu0.10".into()),
                    cvss: Some(8.1),
                    priority: Some("high".into()),
                    kev: true,
                    attack: vec!["T1190".into()],
                    summary: String::new(),
                }]
            } else {
                Vec::new()
            },
            vuln_ts: (os == "linux").then(now),
            vuln_note: String::new(),
            vuln_input: String::new(),
        };
        let devices = || {
            vec![
                device(1, "server-web", "produksi", "linux", 40, true),
                device(2, "pc-kasir", "toko", "windows", 90, false),
                device(3, "mac-desain", "kantor", "macos", 7200, false),
                device(4, "db-utama", "produksi", "linux", 30, false),
            ]
        };
        let events = [Event::new(
            "login_failed",
            "journald",
            "Failed password for root from 10.0.0.5",
            Some("T1110"),
        )];
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/preview");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.html"), index(devices()).body).unwrap();
        std::fs::write(
            dir.join("device.html"),
            super::device(&devices()[0], &events).body,
        )
        .unwrap();
    }
}
