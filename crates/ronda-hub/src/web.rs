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

fn page(status: u16, title: &str, body: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"id\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<meta http-equiv=\"refresh\" content=\"60\"><title>{title} · Moonronda Hub</title><style>\
:root{{color-scheme:light dark}}body{{font:14px/1.5 system-ui,sans-serif;margin:24px auto;max-width:1100px;padding:0 16px}}\
table{{border-collapse:collapse;width:100%;margin:8px 0 24px}}th,td{{text-align:left;padding:4px 10px;border-bottom:1px solid #8884;vertical-align:top}}\
.bad{{color:#c62828;font-weight:600}}.warn{{color:#b26a00}}.ok{{color:#2e7d32}}.dim{{opacity:.65}}td{{overflow-wrap:anywhere}}td:first-child{{white-space:nowrap}}\
</style></head><body><p><a href=\"/\">Moonronda Hub</a></p><h1>{title}</h1>{body}</body></html>"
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
        "<span class=\"{}\">{kev} KEV</span> · {} CVE ({} ada perbaikan){note}",
        if kev > 0 { "bad" } else { "dim" },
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
    let mut b = format!(
        "<p>{} perangkat, {up} online.</p><table><tr><th>Perangkat</th><th>Label</th><th>Sistem</th>\
<th>Status</th><th>Gagal: kritis / tinggi / lain</th><th>Kerentanan paket</th></tr>",
        devices.len()
    );
    for d in &devices {
        let os = d.report.as_ref().map_or_else(String::new, |r| {
            r.distro
                .as_ref()
                .map_or_else(|| r.os.clone(), |d| d.name.clone())
        });
        let status = match d.last_seen {
            None => "<span class=\"warn\">belum pernah melapor</span>".into(),
            Some(t) if online(d) => format!("<span class=\"ok\">online</span> · {}", ago(t)),
            Some(t) => format!("<span class=\"bad\">offline</span> · {}", ago(t)),
        };
        let checks = match &d.report {
            Some(r) if r.findings.is_some() => {
                let [c, h, o] = failures(&all_findings(r));
                format!(
                    "<span class=\"{}\">{c} / {h}</span> / {o}",
                    if c + h > 0 { "bad" } else { "dim" }
                )
            }
            _ => "<span class=\"warn\">belum ada hasil</span>".into(),
        };
        let _ = write!(
            b,
            "<tr><td><a href=\"/device/{n}\">{n}</a></td><td>{}</td><td>{}</td><td>{status}</td><td>{checks}</td><td>{}</td></tr>",
            esc(&d.label),
            esc(&os),
            vuln_cell(d),
            n = esc(&d.name),
        );
    }
    b.push_str("</table>");
    if devices.is_empty() {
        b.push_str("<p>Belum ada perangkat. Daftarkan dengan <code>ronda-hub enroll &lt;nama&gt;</code>.</p>");
    }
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
        b.push_str("<p>Tidak ada yang gagal.</p>");
        return;
    }
    b.push_str("<table><tr><th>Status</th><th>Bobot</th><th>Temuan</th><th>Bukti</th><th>ATT&amp;CK</th><th>Perbaikan</th></tr>");
    for f in rows {
        let status = if f.status == Status::Fail {
            "<span class=\"bad\">GAGAL</span>"
        } else {
            "<span class=\"warn\">?</span>"
        };
        let _ = write!(
            b,
            "<tr><td>{status}</td><td>{}</td><td>{}<br><span class=\"dim\">{} {}</span></td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
            severity(f.severity),
            esc(&f.title),
            esc(&f.id),
            esc(&f.risk),
            esc(&f.evidence),
            technique_links(&f.attack),
            esc(f.fix.as_deref().unwrap_or("")),
        );
    }
    b.push_str("</table>");
}

fn device(d: &Device, events: &[Event]) -> Response {
    let mut b = String::new();
    let Some(r) = &d.report else {
        return page(200, &esc(&d.name), "<p>Belum pernah melapor.</p>");
    };
    let _ = write!(
        b,
        "<p>Host <b>{}</b> · {} · agen {} · laporan {}{}</p>",
        esc(&r.hostname),
        esc(r.distro.as_ref().map_or(&r.os, |d| &d.name)),
        esc(&r.agent_version),
        d.last_seen.map(ago).unwrap_or_default(),
        if online(d) {
            ""
        } else {
            " · <span class=\"bad\">offline, data bisa basi</span>"
        }
    );
    b.push_str("<h2>Pemeriksaan</h2>");
    match &r.findings {
        Some(f) => findings_table(&mut b, f),
        None => b.push_str("<p class=\"warn\">Pemeriksaan pertama belum selesai.</p>"),
    }

    b.push_str("<h2>Kerentanan paket</h2>");
    let _ = write!(b, "<p>{}</p>", vuln_cell(d));
    if !d.vulns.is_empty() {
        b.push_str("<table><tr><th>CVE</th><th>Paket sumber</th><th>Terpasang</th><th>Diperbaiki di</th><th>CVSS / distro</th><th>ATT&amp;CK</th></tr>");
        for v in d.vulns.iter().take(MAX_VULN_ROWS) {
            let _ = write!(
                b,
                "<tr><td title=\"{}\">{}{}</td><td>{}</td><td>{}</td><td>{}</td><td>{} {}</td><td>{}</td></tr>",
                esc(&v.summary),
                esc(&v.cve),
                if v.kev { " <span class=\"bad\">KEV</span>" } else { "" },
                esc(&v.package),
                esc(&v.installed),
                esc(v.fixed.as_deref().unwrap_or("belum ada")),
                v.cvss.map_or_else(|| "-".into(), |s| format!("{s:.1}")),
                esc(v.priority.as_deref().unwrap_or("")),
                technique_links(&v.attack),
            );
        }
        b.push_str("</table>");
        if d.vulns.len() > MAX_VULN_ROWS {
            let _ = write!(
                b,
                "<p>Ditampilkan {MAX_VULN_ROWS} dari {}.</p>",
                d.vulns.len()
            );
        }
    }

    b.push_str("<h2>Alat tambahan</h2>");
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

    b.push_str("<h2>Event terbaru</h2><table><tr><th>Kapan</th><th>Jenis</th><th>ATT&amp;CK</th><th>Pesan</th></tr>");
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
    b.push_str("</table><h2>Inventaris</h2>");
    let _ = write!(
        b,
        "<p>{} paket distro.</p><table><tr><th>Jenis</th><th>Nama</th><th>Versi</th></tr>",
        r.packages.len()
    );
    for i in &r.inventory {
        let _ = write!(
            b,
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&i.category),
            esc(&i.name),
            esc(&i.version)
        );
    }
    b.push_str("</table>");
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
}
