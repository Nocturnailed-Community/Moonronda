//! Cek kerentanan: paket Linux ke OSV.dev (advisory distro), Windows dan macOS di [`crate::vendor`],
//! dan CISA KEV. Yang dikirim ke OSV.dev hanya nama paket sumber, versi, dan ekosistem distro.

use crate::db::Db;
use crate::vendor;
use anyhow::{bail, Context, Result};
use ronda_core::report::{Distro, Report};
use ronda_core::{now, snapshot::hash};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

/// Hasil pengecekan dianggap basi setelah ini.
const REFRESH: u64 = 12 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeviceVuln {
    /// CVE jika ada, selain itu ID OSV.
    pub cve: String,
    pub id: String,
    pub package: String,
    pub installed: String,
    /// `None`: distro belum merilis perbaikan.
    pub fixed: Option<String>,
    pub cvss: Option<f32>,
    /// Prioritas atau urgensi menurut distro.
    pub priority: Option<String>,
    pub kev: bool,
    pub attack: Vec<String>,
    pub summary: String,
}

/// Bagian catatan OSV yang dipakai; disimpan di cache.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VulnData {
    pub modified: String,
    pub withdrawn: bool,
    pub cves: Vec<String>,
    pub cvss: Option<f32>,
    pub priority: Option<String>,
    pub summary: String,
    /// (ekosistem, paket sumber, versi yang memperbaiki)
    pub affected: Vec<(String, String, String)>,
}

/// Ekosistem OSV untuk distro, atau `None` jika OSV tidak punya advisory-nya.
pub fn ecosystem(d: &Distro) -> Option<String> {
    let version = d.version_id.as_str();
    let major = version.split('.').next().unwrap_or_default();
    if major.is_empty() {
        return None;
    }
    Some(match d.id.as_str() {
        "debian" => format!("Debian:{major}"),
        "ubuntu" => {
            // Rilis April tahun genap adalah LTS.
            let lts = version.ends_with(".04") && major.parse::<u32>().is_ok_and(|y| y % 2 == 0);
            format!("Ubuntu:{version}{}", if lts { ":LTS" } else { "" })
        }
        "rocky" => format!("Rocky Linux:{major}"),
        "almalinux" => format!("AlmaLinux:{major}"),
        _ => return None,
    })
}

/// Skor dasar CVSS 3.x dari vektornya.
pub fn cvss3(vector: &str) -> Option<f32> {
    if !vector.starts_with("CVSS:3") {
        return None;
    }
    let m: HashMap<&str, &str> = vector
        .split('/')
        .filter_map(|p| p.split_once(':'))
        .collect();
    let changed = *m.get("S")? == "C";
    let pick = |key: &str, table: &[(&str, f64)]| {
        let v = m.get(key)?;
        table.iter().find(|(k, _)| k == v).map(|(_, n)| *n)
    };
    let cia = [("H", 0.56), ("L", 0.22), ("N", 0.0)];
    let iss = 1.0 - (1.0 - pick("C", &cia)?) * (1.0 - pick("I", &cia)?) * (1.0 - pick("A", &cia)?);
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02f64).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let privileges = if changed {
        [("N", 0.85), ("L", 0.68), ("H", 0.5)]
    } else {
        [("N", 0.85), ("L", 0.62), ("H", 0.27)]
    };
    let exploit = 8.22
        * pick("AV", &[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)])?
        * pick("AC", &[("L", 0.77), ("H", 0.44)])?
        * pick("PR", &privileges)?
        * pick("UI", &[("N", 0.85), ("R", 0.62)])?;
    let raw = if changed {
        1.08 * (impact + exploit)
    } else {
        impact + exploit
    };
    // "Roundup" satu desimal menurut spesifikasi.
    let scaled = (raw.min(10.0) * 100_000.0).round() as u64;
    Some(scaled.div_ceil(10_000) as f32 / 10.0)
}

pub fn array(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}

pub fn parse_vuln(v: &Value) -> VulnData {
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let mut cves: Vec<String> = std::iter::once(&v["id"])
        .chain(array(&v["aliases"]))
        .chain(array(&v["upstream"]))
        .filter_map(Value::as_str)
        .filter(|s| s.starts_with("CVE-"))
        .map(String::from)
        .collect();
    cves.sort();
    cves.dedup();
    let mut d = VulnData {
        modified: text(&v["modified"]),
        withdrawn: !v["withdrawn"].is_null(),
        cves,
        ..VulnData::default()
    };
    let summary = v["summary"].as_str().or(v["details"].as_str());
    d.summary = summary.unwrap_or_default().chars().take(200).collect();
    for s in array(&v["severity"]) {
        match s["type"].as_str() {
            Some("CVSS_V3") => d.cvss = s["score"].as_str().and_then(cvss3),
            Some("Ubuntu") => d.priority = s["score"].as_str().map(String::from),
            _ => {}
        }
    }
    for a in array(&v["affected"]) {
        let ecosystem = text(&a["package"]["ecosystem"]);
        let name = text(&a["package"]["name"]);
        if d.priority.is_none() {
            d.priority = a["ecosystem_specific"]["urgency"]
                .as_str()
                .filter(|u| *u != "not yet assigned")
                .map(String::from);
        }
        let fixed = array(&a["ranges"])
            .iter()
            .flat_map(|r| array(&r["events"]))
            .find_map(|e| e["fixed"].as_str())
            .unwrap_or_default();
        d.affected.push((ecosystem, name, fixed.to_string()));
    }
    d
}

/// Sumber data kerentanan; diganti tiruan saat diuji.
pub trait Source: Sync {
    /// Untuk tiap (paket, versi): daftar (id, modified) yang berlaku.
    fn query(
        &self,
        ecosystem: &str,
        packages: &[(String, String)],
    ) -> Result<Vec<Vec<(String, String)>>>;
    fn vuln(&self, id: &str) -> Result<Value>;
    /// CVE yang sudah dieksploitasi.
    fn kev(&self) -> Result<Vec<String>>;
    /// Dokumen CVRF Microsoft untuk satu bulan (`2026-Dec`); `None` jika belum terbit.
    fn msrc(&self, month: &str) -> Result<Option<Value>>;
    /// Feed SOFA: rilis keamanan macOS.
    fn sofa(&self) -> Result<Value>;
}

pub struct Online {
    agent: ureq::Agent,
}

const OSV: &str = "https://api.osv.dev/v1";
const KEV: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const MAX_BODY: u64 = 96 << 20;
const MSRC: &str = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf";
const SOFA: &str = "https://sofafeed.macadmins.io/v1/macos_data_feed.json";

impl Online {
    pub fn new() -> Self {
        let agent = ureq::Agent::config_builder()
            .https_only(true)
            .timeout_global(Some(Duration::from_secs(120)))
            .user_agent(concat!("moonronda-hub/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Online { agent }
    }

    fn get(&self, url: &str) -> Result<Value> {
        let mut r = self
            .agent
            .get(url)
            .call()
            .with_context(|| url.to_string())?;
        Ok(r.body_mut().with_config().limit(MAX_BODY).read_json()?)
    }
}

impl Source for Online {
    fn query(
        &self,
        ecosystem: &str,
        packages: &[(String, String)],
    ) -> Result<Vec<Vec<(String, String)>>> {
        let mut out = vec![Vec::new(); packages.len()];
        // (indeks paket, token halaman)
        let mut pending: Vec<(usize, Option<String>)> =
            (0..packages.len()).map(|i| (i, None)).collect();
        while !pending.is_empty() {
            let batch: Vec<_> = pending.drain(..pending.len().min(500)).collect();
            let queries: Vec<Value> = batch
                .iter()
                .map(|(i, token)| {
                    let (name, version) = &packages[*i];
                    let mut q = json!({
                        "package": {"ecosystem": ecosystem, "name": name},
                        "version": version,
                    });
                    if let Some(t) = token {
                        q["page_token"] = json!(t);
                    }
                    q
                })
                .collect();
            let mut r = self
                .agent
                .post(format!("{OSV}/querybatch"))
                .send_json(json!({ "queries": queries }))
                .context("OSV querybatch")?;
            let body: Value = r.body_mut().with_config().limit(MAX_BODY).read_json()?;
            let results = array(&body["results"]);
            if results.len() != batch.len() {
                bail!("incomplete OSV response");
            }
            for ((i, _), result) in batch.iter().zip(results) {
                out[*i].extend(array(&result["vulns"]).iter().filter_map(|v| {
                    Some((
                        v["id"].as_str()?.to_string(),
                        v["modified"].as_str().unwrap_or_default().to_string(),
                    ))
                }));
                if let Some(t) = result["next_page_token"].as_str() {
                    pending.push((*i, Some(t.to_string())));
                }
            }
        }
        Ok(out)
    }

    fn vuln(&self, id: &str) -> Result<Value> {
        // ID ikut ke URL, jadi hanya bentuk yang wajar.
        if !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c))
        {
            bail!("unexpected OSV ID");
        }
        self.get(&format!("{OSV}/vulns/{id}"))
    }

    fn kev(&self) -> Result<Vec<String>> {
        let v = self.get(KEV)?;
        let list: Vec<String> = array(&v["vulnerabilities"])
            .iter()
            .filter_map(|e| e["cveID"].as_str().map(String::from))
            .collect();
        if list.is_empty() {
            bail!("the KEV catalog is empty");
        }
        Ok(list)
    }

    fn msrc(&self, month: &str) -> Result<Option<Value>> {
        let url = format!("{MSRC}/{month}");
        let r = self
            .agent
            .get(&url)
            .header("Accept", "application/json")
            .call();
        match r {
            Ok(mut r) => Ok(Some(
                r.body_mut().with_config().limit(MAX_BODY).read_json()?,
            )),
            Err(ureq::Error::StatusCode(404)) => Ok(None),
            Err(e) => Err(e).context(url),
        }
    }

    fn sofa(&self) -> Result<Value> {
        self.get(SOFA)
    }
}

/// Katalog KEV dari cache, diperbarui harian. Galat unduh memakai salinan lama.
pub fn kev(db: &Db, source: &dyn Source) -> Result<(HashSet<String>, bool)> {
    let cached: Option<(u64, Vec<String>)> = db.get("kev")?;
    if let Some((ts, list)) = &cached {
        if now() - ts < 24 * 3600 {
            return Ok((list.iter().cloned().collect(), true));
        }
    }
    match source.kev() {
        Ok(list) => {
            db.put("kev", &(now(), &list))?;
            Ok((list.into_iter().collect(), true))
        }
        Err(e) => {
            eprintln!("KEV: {e:#}");
            Ok(match cached {
                Some((_, list)) => (list.into_iter().collect(), true),
                None => (HashSet::new(), false),
            })
        }
    }
}

/// Paket yang lazim menerima koneksi dari jaringan.
const NETWORK_SERVICES: &[&str] = &[
    "apache2",
    "bind9",
    "dovecot",
    "exim4",
    "haproxy",
    "httpd",
    "mariadb",
    "mysql",
    "nginx",
    "openssh",
    "openvpn",
    "php",
    "postfix",
    "postgresql",
    "redis",
    "samba",
    "squid",
    "vsftpd",
];

fn attack(package: &str, listening: bool) -> Vec<String> {
    let service = NETWORK_SERVICES.iter().any(|s| {
        package
            .strip_prefix(s)
            // "php8.3" dan "postgresql-16" ikut, "redisearch" tidak.
            .is_some_and(|r| !r.starts_with(|c: char| c.is_ascii_alphabetic()))
    });
    if service && listening {
        vec!["T1190".into()]
    } else if ["linux", "sudo", "policykit-1", "polkit"].contains(&package) {
        vec!["T1068".into()]
    } else {
        Vec::new()
    }
}

/// Ada port yang mendengarkan di luar loopback.
fn exposed(report: &Report) -> bool {
    report
        .inventory
        .iter()
        .any(|i| i.category == "port" && !i.name.contains(" 127.") && !i.name.contains("[::1]"))
}

/// Penanda masukan: hasil dihitung ulang jika paket, distro, atau port berubah.
pub fn input_key(report: &Report) -> String {
    let data = json!([report.distro, report.packages, exposed(report)]);
    hash(data.to_string().as_bytes())
}

pub fn needs_check(input: &str, saved_input: &str, checked: Option<u64>) -> bool {
    input != saved_input || checked.is_none_or(|t| now() - t > REFRESH)
}

/// Cocokkan paket satu perangkat. `kev` adalah CVE yang sudah dieksploitasi.
pub fn check(
    db: &Db,
    source: &dyn Source,
    ecosystem: &str,
    report: &Report,
    kev: &HashSet<String>,
) -> Result<Vec<DeviceVuln>> {
    // Paket sumber -> versi terpasang.
    let packages: Vec<(String, String)> = report
        .packages
        .iter()
        .map(|p| (p.source.clone(), p.source_version.clone()))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let matches = source.query(ecosystem, &packages)?;

    // Detail yang belum ada di cache diambil beberapa sekaligus.
    let mut known: HashMap<String, VulnData> = HashMap::new();
    let mut missing: BTreeMap<String, String> = BTreeMap::new();
    for (id, modified) in matches.iter().flatten() {
        match db.cached_vuln(id)? {
            Some(d) if d.modified == *modified => {
                known.insert(id.clone(), d);
            }
            _ => {
                missing.insert(id.clone(), modified.clone());
            }
        }
    }
    let missing: Vec<_> = missing.into_iter().collect();
    for group in missing.chunks(400) {
        let fetched: Vec<Result<(String, VulnData)>> = std::thread::scope(|s| {
            let handles: Vec<_> = group
                .chunks(group.len().div_ceil(8))
                .map(|part| {
                    s.spawn(move || {
                        part.iter()
                            .map(|(id, modified)| {
                                let mut d = parse_vuln(&source.vuln(id)?);
                                d.modified.clone_from(modified);
                                Ok((id.clone(), d))
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap_or_default())
                .collect()
        });
        for r in fetched {
            let (id, d) = r?;
            db.cache_vuln(&id, &d)?;
            known.insert(id, d);
        }
    }

    let listening = exposed(report);
    let mut out: BTreeMap<(String, String), DeviceVuln> = BTreeMap::new();
    for ((package, installed), ids) in packages.iter().zip(&matches) {
        for (id, _) in ids {
            // Detail yang hilang berarti hasil tidak lengkap, bukan "tidak rentan".
            let d = known.get(id).context("vulnerability details are missing")?;
            if d.withdrawn {
                continue;
            }
            let fixed = d
                .affected
                .iter()
                .filter(|(e, n, f)| e == ecosystem && n == package && !f.is_empty())
                .map(|(_, _, f)| f.clone())
                .next();
            // Satu USN/DSA bisa memuat beberapa CVE; masing-masing dicatat.
            let cves = if d.cves.is_empty() {
                std::slice::from_ref(id)
            } else {
                &d.cves
            };
            for cve in cves {
                let v = out
                    .entry((cve.clone(), package.clone()))
                    .or_insert_with(|| DeviceVuln {
                        cve: cve.clone(),
                        id: id.clone(),
                        package: package.clone(),
                        installed: installed.clone(),
                        fixed: None,
                        cvss: None,
                        priority: None,
                        kev: kev.contains(cve),
                        attack: attack(package, listening),
                        summary: d.summary.clone(),
                    });
                v.fixed = v.fixed.take().or_else(|| fixed.clone());
                v.cvss = v.cvss.or(d.cvss);
                v.priority = v.priority.take().or_else(|| d.priority.clone());
            }
        }
    }
    let mut out: Vec<_> = out.into_values().collect();
    sort(&mut out);
    Ok(out)
}

/// KEV dulu, lalu yang dianggap penting oleh distro, layanan terbuka, yang sudah ada
/// perbaikannya, dan CVSS.
pub fn sort(v: &mut [DeviceVuln]) {
    v.sort_by(|a, b| {
        let key = |x: &DeviceVuln| {
            (
                x.kev,
                // Debian menandai "unimportant" untuk yang bukan masalah keamanan nyata.
                x.priority.as_deref() != Some("unimportant"),
                x.attack.iter().any(|t| t == "T1190"),
                x.fixed.is_some(),
            )
        };
        key(b)
            .cmp(&key(a))
            .then(b.cvss.unwrap_or(0.0).total_cmp(&a.cvss.unwrap_or(0.0)))
            .then_with(|| a.cve.cmp(&b.cve))
    });
}

/// Periksa semua perangkat yang hasilnya basi atau masukannya berubah.
pub fn refresh(db: &Db, source: &dyn Source) -> Result<()> {
    for device in db.devices()? {
        let Some(report) = &device.report else {
            continue;
        };
        let input = input_key(report);
        if !needs_check(&input, &device.vuln_input, device.vuln_ts) {
            continue;
        }
        let distro = report.distro.clone().unwrap_or_default();
        if report.os != "linux" {
            check_vendor(db, source, device.id, &report.os, &distro, &input)?;
            continue;
        }
        let Some(ecosystem) = ecosystem(&distro) else {
            let note = format!(
                "not supported yet: OSV has no advisories for {}",
                distro.name
            );
            db.save_vulns(device.id, Some(&[]), &note, &input)?;
            continue;
        };
        if report.packages.is_empty() {
            db.save_vulns(
                device.id,
                None,
                "the agent did not report a package list",
                &input,
            )?;
            continue;
        }
        let (kev, has_kev) = kev(db, source)?;
        match check(db, source, &ecosystem, report, &kev) {
            Ok(v) => {
                let note = if has_kev {
                    ""
                } else {
                    "the KEV catalog could not be downloaded yet"
                };
                db.save_vulns(device.id, Some(&v), note, &input)?;
            }
            Err(e) => db.save_vulns(device.id, None, &format!("failed: {e:#}"), &input)?,
        }
    }
    Ok(())
}

/// Windows dan macOS: bandingkan versi sistem dengan rilis perbaikan dari vendor.
fn check_vendor(
    db: &Db,
    source: &dyn Source,
    device: i64,
    os: &str,
    distro: &Distro,
    input: &str,
) -> Result<()> {
    if distro.version_id.is_empty() {
        let note = "the agent did not report a system version; update the agent";
        return db.save_vulns(device, None, note, input);
    }
    let (kev, has_kev) = kev(db, source)?;
    let result = match os {
        "windows" => vendor::windows(db, source, distro, &kev),
        "macos" => vendor::macos(db, source, distro, &kev),
        _ => return Ok(()),
    };
    match result {
        Ok((mut vulns, mut note)) => {
            sort(&mut vulns);
            if note.is_empty() && !has_kev {
                note = "the KEV catalog could not be downloaded yet".into();
            }
            db.save_vulns(device, Some(&vulns), &note, input)
        }
        Err(e) => db.save_vulns(device, None, &format!("failed: {e:#}"), input),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use ronda_core::report::Package;
    use ronda_core::Item;

    /// Meniru bentuk jawaban OSV untuk paket "openssh".
    pub struct Fake;

    impl Source for Fake {
        fn query(
            &self,
            _: &str,
            packages: &[(String, String)],
        ) -> Result<Vec<Vec<(String, String)>>> {
            Ok(packages
                .iter()
                .map(|(n, _)| match n.as_str() {
                    "openssh" => vec![("UBUNTU-CVE-2024-6387".into(), "m1".into())],
                    "zlib1g" => vec![("UBUNTU-CVE-2000-0001".into(), "m1".into())],
                    _ => Vec::new(),
                })
                .collect())
        }

        fn vuln(&self, id: &str) -> Result<Value> {
            Ok(json!({
                "id": id,
                "upstream": [id.trim_start_matches("UBUNTU-")],
                "severity": [
                    {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                    {"type": "Ubuntu", "score": "high"}
                ],
                "affected": [
                    {"package": {"ecosystem": "Ubuntu:20.04:LTS", "name": "openssh"},
                     "ranges": [{"events": [{"introduced": "0"}, {"fixed": "salah"}]}]},
                    {"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "openssh"},
                     "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1:8.9p1-3ubuntu0.10"}]}]}
                ]
            }))
        }

        fn kev(&self) -> Result<Vec<String>> {
            Ok(vec!["CVE-2024-6387".into()])
        }

        fn msrc(&self, _: &str) -> Result<Option<Value>> {
            Ok(None)
        }

        fn sofa(&self) -> Result<Value> {
            bail!("offline")
        }
    }

    pub fn report() -> Report {
        let package = |name: &str, version: &str| Package {
            name: name.into(),
            version: version.into(),
            source: name.into(),
            source_version: version.into(),
        };
        Report {
            os: "linux".into(),
            distro: Some(Distro {
                id: "ubuntu".into(),
                version_id: "22.04".into(),
                name: "Ubuntu 22.04".into(),
            }),
            packages: vec![
                package("zlib1g", "1"),
                package("openssh", "1:8.9p1-3"),
                package("bash", "5"),
            ],
            inventory: vec![Item::new("port", "tcp 0.0.0.0:22", "")],
            ..Report::default()
        }
    }

    #[test]
    fn scores_match_published_vectors() {
        assert_eq!(
            cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Some(9.8)
        );
        assert_eq!(
            cvss3("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"),
            Some(9.9)
        );
        assert_eq!(
            cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
            Some(6.1)
        );
        assert_eq!(cvss3("CVSS:4.0/AV:N"), None);
    }

    #[test]
    fn distro_maps_to_osv_ecosystem() {
        let d = |id: &str, v: &str| Distro {
            id: id.into(),
            version_id: v.into(),
            name: String::new(),
        };
        assert_eq!(
            ecosystem(&d("ubuntu", "24.04")).unwrap(),
            "Ubuntu:24.04:LTS"
        );
        assert_eq!(ecosystem(&d("ubuntu", "25.04")).unwrap(), "Ubuntu:25.04");
        assert_eq!(ecosystem(&d("debian", "12")).unwrap(), "Debian:12");
        assert_eq!(ecosystem(&d("rocky", "9.5")).unwrap(), "Rocky Linux:9");
        assert_eq!(ecosystem(&d("fedora", "43")), None);
    }

    #[test]
    fn kev_and_exposed_services_come_first() {
        let dir = crate::tests::temp("vuln");
        let db = Db::open(&dir).unwrap();
        let (kev, ok) = kev(&db, &Fake).unwrap();
        assert!(ok);
        let v = check(&db, &Fake, "Ubuntu:22.04:LTS", &report(), &kev).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].cve, "CVE-2024-6387");
        assert!(v[0].kev);
        assert_eq!(v[0].attack, ["T1190"]);
        // Versi perbaikan diambil dari rilis distro perangkat, bukan rilis lain.
        assert_eq!(v[0].fixed.as_deref(), Some("1:8.9p1-3ubuntu0.10"));
        assert_eq!(v[0].cvss, Some(8.1));
        assert_eq!(v[1].fixed, None);
        assert!(attack("redisearch", true).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}
