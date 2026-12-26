//! Uji ujung ke ujung: Hub sungguhan, agen sungguhan, sertifikat sungguhan, di localhost.

use crate::{server, vuln};
use base64::Engine;
use std::path::PathBuf;
use ureq::tls::{Certificate, RootCerts, TlsConfig};

pub fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ronda-hub-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn get(ca: &str, url: &str, token: Option<&str>) -> (u16, String) {
    let tls = TlsConfig::builder()
        .root_certs(RootCerts::new_with_certs(&[Certificate::from_pem(
            ca.as_bytes(),
        )
        .unwrap()]))
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .proxy(None)
        .http_status_as_error(false)
        .build()
        .into();
    let mut request = agent.get(url);
    if let Some(t) = token {
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("admin:{t}"));
        request = request.header("Authorization", format!("Basic {basic}"));
    }
    let mut r = request.call().unwrap();
    (r.status().as_u16(), r.body_mut().read_to_string().unwrap())
}

#[test]
fn ten_devices_report_to_one_dashboard() {
    let dir = temp("e2e");
    let hub_dir = dir.join("hub");
    let names = ["127.0.0.1".to_string()];
    // Port agen baru diketahui setelah Hub jalan, jadi alamat di bundle diganti di bawah.
    let token = server::init(&hub_dir, &names, 1).unwrap();
    let hub = server::start(&hub_dir, "127.0.0.1:0", "127.0.0.1:0").unwrap();

    let mut bundles = Vec::new();
    for i in 0..10 {
        let file = dir.join(format!("d{i}.json"));
        server::enroll(&hub_dir, &format!("server-{i}"), "uji", &file).unwrap();
        let mut b = ronda_agent::join(&dir.join(format!("agen{i}")), &file, false).unwrap();
        b.hub = format!("https://{}", hub.agents);
        bundles.push(b);
    }
    std::thread::scope(|s| {
        for b in &bundles {
            s.spawn(move || {
                let mut report = vuln::tests::report();
                report.hostname = "<script>x</script>".into();
                report.findings = Some(Vec::new());
                ronda_agent::send(b, &report).unwrap();
            });
        }
    });
    vuln::refresh(&server::open(&hub_dir).unwrap(), &vuln::tests::Fake).unwrap();

    let ca = &bundles[0].ca;
    let url = format!("https://{}", hub.web);
    assert_eq!(get(ca, &url, None).0, 401);
    assert_eq!(get(ca, &url, Some("salah")).0, 401);
    let (status, index) = get(ca, &url, Some(&token));
    assert_eq!(status, 200);
    assert!(index.contains("10 perangkat, 10 online"), "{index}");
    assert!(index.contains("1 KEV"));
    let (_, page) = get(ca, &format!("{url}/device/server-3"), Some(&token));
    assert!(page.contains("CVE-2024-6387") && page.contains("techniques/T1190/"));
    assert!(page.contains("&lt;script&gt;") && !page.contains("<script>"));

    // Port agen menolak klien tanpa sertifikat, dan sertifikat yang sudah dicabut.
    let agent_url = format!("https://{}/v1/report", hub.agents);
    // Sertifikat bernama sama dari CA lain ditolak.
    let other = dir.join("lain");
    server::init(&other, &names, 1).unwrap();
    let file = dir.join("palsu.json");
    server::enroll(&other, "server-1", "", &file).unwrap();
    let mut forged: ronda_agent::Bundle =
        serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    forged.hub.clone_from(&bundles[0].hub);
    forged.ca.clone_from(ca);
    assert!(ronda_agent::send(&forged, &Default::default()).is_err());
    let tls = TlsConfig::builder()
        .root_certs(RootCerts::new_with_certs(&[Certificate::from_pem(
            ca.as_bytes(),
        )
        .unwrap()]))
        .build();
    let no_cert: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .proxy(None)
        .build()
        .into();
    assert!(no_cert.post(&agent_url).send("{}").is_err());

    assert!(server::open(&hub_dir).unwrap().revoke("server-0").unwrap());
    assert!(ronda_agent::send(&bundles[0], &Default::default()).is_err());
    ronda_agent::send(&bundles[1], &vuln::tests::report()).unwrap();
    let (_, index) = get(ca, &url, Some(&token));
    assert!(index.contains("9 perangkat"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn enroll_rejects_unsafe_names() {
    let dir = temp("names");
    let hub = dir.join("hub");
    server::init(&hub, &["hub.internal".into()], 8444).unwrap();
    for name in ["", "../x", "a b", "<x>", ".tersembunyi"] {
        assert!(
            server::enroll(&hub, name, "", &dir.join("x.json")).is_err(),
            "{name}"
        );
    }
    assert!(server::init(&hub, &["lain".into()], 8444).is_err());
    let _ = std::fs::remove_dir_all(dir);
}
