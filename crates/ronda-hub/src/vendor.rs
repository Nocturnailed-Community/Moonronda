//! Windows and macOS vulnerabilities, by comparing the installed version with the fixed versions the
//! vendor publishes: Microsoft's Security Update Guide (CVRF) and the SOFA feed of Apple releases.
//! The Hub only downloads these feeds; nothing about your devices is sent.

use crate::db::Db;
use crate::vuln::{array, DeviceVuln, Source};
use anyhow::{Context, Result};
use ronda_core::now;
use ronda_core::report::Distro;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

/// How many months of Microsoft updates to look back.
const MONTHS: u64 = 12;

/// One fix for one Windows build in a monthly document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fix {
    cve: String,
    server: bool,
    build: u32,
    ubr: u32,
    cvss: Option<f32>,
    severity: Option<String>,
    exploited: bool,
    title: String,
}

/// `10.0.26100.4061` to (26100, 4061).
fn windows_build(version: &str) -> Option<(u32, u32)> {
    let (build, ubr) = version.strip_prefix("10.0.")?.split_once('.')?;
    Some((build.parse().ok()?, ubr.parse().ok()?))
}

/// The Windows operating system fixes in one CVRF document.
pub fn parse_msrc(doc: &Value) -> Vec<Fix> {
    // Product ID -> whether it is Server, for operating systems only.
    let products: HashMap<&str, bool> = array(&doc["ProductTree"]["FullProductName"])
        .iter()
        .filter_map(|p| {
            let name = p["Value"].as_str()?;
            let server = name.starts_with("Windows Server");
            let client = name.starts_with("Windows 10") || name.starts_with("Windows 11");
            (server || client).then_some((p["ProductID"].as_str()?, server))
        })
        .collect();
    let mut out = Vec::new();
    for v in array(&doc["Vulnerability"]) {
        let Some(cve) = v["CVE"].as_str() else {
            continue;
        };
        let threat = |kind: u64| {
            array(&v["Threats"])
                .iter()
                .filter(move |t| t["Type"].as_u64() == Some(kind))
                .filter_map(|t| t["Description"]["Value"].as_str())
        };
        let cvss = array(&v["CVSSScoreSets"])
            .iter()
            .filter_map(|s| s["BaseScore"].as_f64())
            .fold(None, |m: Option<f64>, s| Some(m.map_or(s, |m| m.max(s))))
            .map(|s| s as f32);
        let severity = threat(3).next().map(String::from);
        let exploited = threat(1).any(|t| t.contains("Exploited:Yes"));
        for r in array(&v["Remediations"]) {
            let Some((build, ubr)) = r["FixedBuild"].as_str().and_then(windows_build) else {
                continue;
            };
            let servers: HashSet<bool> = array(&r["ProductID"])
                .iter()
                .filter_map(|id| products.get(id.as_str()?).copied())
                .collect();
            for server in servers {
                out.push(Fix {
                    cve: cve.into(),
                    server,
                    build,
                    ubr,
                    cvss,
                    severity: severity.clone(),
                    exploited,
                    title: v["Title"]["Value"].as_str().unwrap_or_default().into(),
                });
            }
        }
    }
    out
}

/// `2026-Dec`, `back` months before the time `ts`.
fn month_id(ts: u64, back: u64) -> String {
    const NAMES: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    // Civil date from days since 1970 (Howard Hinnant's algorithm).
    let days = (ts / 86400) as i64 + 719468;
    let era = days / 146097;
    let doe = days - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let index = year * 12 + month - 1 - back as i64;
    format!("{}-{}", index / 12, NAMES[(index % 12) as usize])
}

/// One month from the cache, or downloaded. `None` if Microsoft has not published it.
fn month(db: &Db, source: &dyn Source, id: &str, recent: bool) -> Result<Option<Vec<Fix>>> {
    let key = format!("msrc:{id}");
    let cached: Option<(u64, Vec<Fix>)> = db.get(&key)?;
    // Recent documents are still being revised; older ones rarely change.
    let age = if recent { 1 } else { 30 } * 86400;
    if let Some((ts, fixes)) = &cached {
        if now().saturating_sub(*ts) < age {
            return Ok(Some(fixes.clone()));
        }
    }
    match source.msrc(id) {
        Ok(Some(doc)) => {
            let fixes = parse_msrc(&doc);
            db.put(&key, &(now(), &fixes))?;
            Ok(Some(fixes))
        }
        Ok(None) => Ok(None),
        Err(e) => cached.map(|(_, f)| Some(f)).ok_or(e),
    }
}

/// Vulnerabilities of a device and a note when the list may be incomplete.
pub type Outcome = (Vec<DeviceVuln>, String);

fn keep_lowest(fixes: &mut BTreeMap<String, Fix>, f: Fix) {
    if fixes.get(&f.cve).is_none_or(|old| f.ubr < old.ubr) {
        fixes.insert(f.cve.clone(), f);
    }
}

pub fn windows(
    db: &Db,
    source: &dyn Source,
    distro: &Distro,
    kev: &HashSet<String>,
) -> Result<Outcome> {
    let (build, ubr) = windows_build(&distro.version_id).context("unrecognized Windows version")?;
    let server = distro.id == "windows-server";
    // CVE -> the lowest build that fixes it (hotpatch builds are lower than full updates).
    let mut fixes: BTreeMap<String, Fix> = BTreeMap::new();
    let mut known_build = false;
    let mut covered = false;
    for back in 0..MONTHS {
        let Some(all) = month(db, source, &month_id(now(), back), back < 2)? else {
            continue;
        };
        let mine: Vec<Fix> = all
            .into_iter()
            .filter(|f| f.build == build && f.server == server)
            .collect();
        if mine.is_empty() {
            continue;
        }
        known_build = true;
        let mut month: BTreeMap<String, Fix> = BTreeMap::new();
        for f in mine {
            keep_lowest(&mut month, f);
        }
        // Updates are cumulative: once a whole month is installed, so is everything older.
        if month.values().all(|f| f.ubr <= ubr) {
            covered = true;
            break;
        }
        for f in month.into_values() {
            keep_lowest(&mut fixes, f);
        }
    }
    if !known_build {
        let note = format!(
            "not supported: Microsoft lists no updates for build {build} in {MONTHS} months"
        );
        return Ok((Vec::new(), note));
    }
    let out = fixes
        .into_values()
        .filter(|f| f.ubr > ubr)
        .map(|f| DeviceVuln {
            kev: f.exploited || kev.contains(&f.cve),
            id: f.cve.clone(),
            cve: f.cve,
            package: "Windows".into(),
            installed: distro.version_id.clone(),
            fixed: Some(format!("10.0.{build}.{}", f.ubr)),
            cvss: f.cvss,
            priority: f.severity,
            attack: Vec::new(),
            summary: f.title,
        })
        .collect();
    let note = if covered {
        String::new()
    } else {
        format!("older than {MONTHS} months of updates: the list may be incomplete")
    };
    Ok((out, note))
}

fn numbers(version: &str) -> Vec<u32> {
    let mut v: Vec<u32> = version.split('.').map_while(|p| p.parse().ok()).collect();
    // "15.7" and "15.7.0" are the same release.
    while v.last() == Some(&0) {
        v.pop();
    }
    v
}

pub fn macos(
    db: &Db,
    source: &dyn Source,
    distro: &Distro,
    kev: &HashSet<String>,
) -> Result<Outcome> {
    let cached: Option<(u64, Value)> = db.get("sofa")?;
    let feed = match cached {
        Some((ts, feed)) if now().saturating_sub(ts) < 12 * 3600 => feed,
        old => match source.sofa() {
            Ok(feed) => {
                db.put("sofa", &(now(), &feed))?;
                feed
            }
            Err(e) => old.map(|(_, f)| f).ok_or(e)?,
        },
    };
    let installed = numbers(&distro.version_id);
    let major = installed.first().context("unrecognized macOS version")?;
    // "Sequoia 15", "Golden Gate 27"
    let line = array(&feed["OSVersions"]).iter().find(|o| {
        let name = o["OSVersion"].as_str().unwrap_or_default();
        name.split_whitespace().last() == Some(&major.to_string())
    });
    let Some(line) = line else {
        let note = format!("not supported: no Apple release data for macOS {major}");
        return Ok((Vec::new(), note));
    };
    let mut newer: Vec<&Value> = array(&line["SecurityReleases"])
        .iter()
        .filter(|r| numbers(r["ProductVersion"].as_str().unwrap_or_default()) > installed)
        .collect();
    // Oldest first, so the first release naming a CVE is the one that fixes it.
    newer.sort_by_cached_key(|r| numbers(r["ProductVersion"].as_str().unwrap_or_default()));
    let mut out: BTreeMap<&str, DeviceVuln> = BTreeMap::new();
    for release in newer {
        for (cve, exploited) in release["CVEs"].as_object().into_iter().flatten() {
            out.entry(cve).or_insert_with(|| DeviceVuln {
                cve: cve.clone(),
                id: cve.clone(),
                package: "macOS".into(),
                installed: distro.version_id.clone(),
                fixed: release["ProductVersion"].as_str().map(String::from),
                cvss: None,
                priority: None,
                kev: exploited.as_bool() == Some(true) || kev.contains(cve),
                attack: Vec::new(),
                summary: release["UpdateName"].as_str().unwrap_or_default().into(),
            });
        }
    }
    // Apple publishes no end-of-life date, so say when a line has gone quiet.
    let latest = array(&line["SecurityReleases"])
        .iter()
        .filter_map(|r| r["ReleaseDate"].as_str())
        .max()
        .unwrap_or_default();
    let limit = now().saturating_sub(180 * 86400);
    let quiet = month_number(latest).is_some_and(|m| m < month_index(limit));
    let note = if quiet {
        format!("macOS {major} may no longer receive security updates")
    } else {
        String::new()
    };
    Ok((out.into_values().collect(), note))
}

/// `2025-08-20T00:00:00Z` as a month count, comparable with [`month_index`].
fn month_number(date: &str) -> Option<u32> {
    let year: u32 = date.get(0..4)?.parse().ok()?;
    let month: u32 = date.get(5..7)?.parse().ok()?;
    Some(year * 12 + month - 1)
}

fn month_index(ts: u64) -> u32 {
    let id = month_id(ts, 0);
    let (year, name) = id.split_once('-').unwrap_or_default();
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| *m == name)
    .unwrap_or_default();
    year.parse::<u32>().unwrap_or_default() * 12 + month as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct Fake;

    impl Source for Fake {
        fn query(&self, _: &str, _: &[(String, String)]) -> Result<Vec<Vec<(String, String)>>> {
            unreachable!("Windows and macOS send nothing to OSV")
        }
        fn vuln(&self, _: &str) -> Result<Value> {
            unreachable!()
        }
        fn kev(&self) -> Result<Vec<String>> {
            Ok(vec!["CVE-1".into()])
        }
        fn msrc(&self, month: &str) -> Result<Option<Value>> {
            if month != month_id(now(), 0) {
                return Ok(None);
            }
            let fix = |build: &str, id: &str| json!({"FixedBuild": build, "ProductID": [id]});
            Ok(Some(json!({
                "ProductTree": {"FullProductName": [
                    {"ProductID": "1", "Value": "Windows 11 Version 24H2 for x64-based Systems"},
                    {"ProductID": "2", "Value": "Windows Server 2025"},
                    {"ProductID": "3", "Value": "Microsoft Edge"},
                ]},
                "Vulnerability": [{
                    "CVE": "CVE-1",
                    "Title": {"Value": "Kernel elevation of privilege"},
                    "Threats": [{"Type": 3, "Description": {"Value": "Important"}}],
                    "CVSSScoreSets": [{"BaseScore": 7.8}],
                    "Remediations": [
                        fix("10.0.26100.200", "1"),
                        fix("10.0.26100.150", "1"),
                        fix("10.0.26100.900", "2"),
                        fix("150.0.1", "3"),
                    ],
                }],
            })))
        }
        fn sofa(&self) -> Result<Value> {
            let release = |v: &str, cves: Value| {
                json!({"ProductVersion": v, "UpdateName": format!("macOS {v}"),
                       "ReleaseDate": "2099-01-01T00:00:00Z", "CVEs": cves})
            };
            Ok(
                json!({"OSVersions": [{"OSVersion": "Sequoia 15", "SecurityReleases": [
                    release("15.8", json!({"CVE-2": true, "CVE-3": false})),
                    release("15.7.1", json!({"CVE-3": false})),
                    release("15.7", json!({"CVE-4": false})),
                ]}]}),
            )
        }
    }

    fn db(name: &str) -> Db {
        let dir = std::env::temp_dir().join(format!("ronda-vendor-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Db::open(&dir).unwrap()
    }

    fn distro(id: &str, version: &str) -> Distro {
        Distro {
            id: id.into(),
            version_id: version.into(),
            name: id.into(),
        }
    }

    #[test]
    fn compares_windows_builds_per_product() {
        let db = db("windows");
        let kev = HashSet::from(["CVE-1".to_string()]);
        let check = |id: &str, v: &str| windows(&db, &Fake, &distro(id, v), &kev).unwrap();

        let (vulns, _) = check("windows", "10.0.26100.100");
        assert_eq!(vulns.len(), 1);
        assert_eq!(vulns[0].fixed.as_deref(), Some("10.0.26100.150"));
        assert!(vulns[0].kev);
        // A hotpatched device at the lower build is fixed.
        assert_eq!(
            check("windows", "10.0.26100.150"),
            (Vec::new(), String::new())
        );
        // Server shares the build number but needs its own update.
        assert_eq!(check("windows-server", "10.0.26100.500").0.len(), 1);
        // An unknown build is not reported as safe.
        assert!(check("windows", "10.0.9999.1")
            .1
            .starts_with("not supported"));
    }

    #[test]
    fn compares_macos_releases() {
        let db = db("macos");
        let check = |v: &str| macos(&db, &Fake, &distro("macos", v), &HashSet::new()).unwrap();

        let (vulns, note) = check("15.7.0");
        assert_eq!(note, "");
        let fixed: Vec<_> = vulns
            .iter()
            .map(|v| (v.cve.as_str(), v.fixed.as_deref().unwrap(), v.kev))
            .collect();
        assert_eq!(fixed, [("CVE-2", "15.8", true), ("CVE-3", "15.7.1", false)]);
        assert!(check("15.8").0.is_empty());
        assert!(check("11.1").1.starts_with("not supported"));
    }

    #[test]
    fn names_months() {
        // 2026-01-15
        assert_eq!(month_id(1_768_435_200, 0), "2026-Jan");
        assert_eq!(month_id(1_768_435_200, 1), "2025-Dec");
    }
}
