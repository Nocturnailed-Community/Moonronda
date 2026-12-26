//! Kerentanan dependensi proyek: baca lockfile, lalu cocokkan dengan OSV.dev.
//! Yang dikirim hanya ekosistem, nama paket, dan versi; isi proyek tidak.

use serde::Serialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

const API: &str = "https://api.osv.dev/v1";
const MAX_FILES: usize = 50;
const MAX_PACKAGES: usize = 5000;
const MAX_DETAILS: usize = 60;
const MAX_FILE: u64 = 10 << 20;
const SKIP: [&str; 6] = ["node_modules", "target", "vendor", ".git", "dist", ".venv"];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Package {
    pub ecosystem: &'static str,
    pub name: String,
    pub version: String,
}

#[derive(Serialize)]
pub struct Project {
    pub files: Vec<String>,
    pub packages: usize,
    /// Daftar dipotong karena terlalu besar.
    pub truncated: bool,
}

#[derive(Serialize)]
pub struct Vulnerable {
    #[serde(flatten)]
    pub package: Package,
    pub ids: Vec<String>,
}

#[derive(Serialize)]
pub struct Report {
    pub checked: usize,
    pub vulnerable: Vec<Vulnerable>,
    /// Ringkasan sebagian ID (paling banyak `MAX_DETAILS`).
    pub summaries: std::collections::BTreeMap<String, String>,
}

fn parser(name: &str) -> Option<fn(&str) -> Vec<Package>> {
    match name {
        "Cargo.lock" => Some(cargo),
        "package-lock.json" => Some(npm),
        "requirements.txt" => Some(requirements),
        _ => None,
    }
}

fn package(ecosystem: &'static str, name: &str, version: &str) -> Package {
    Package {
        ecosystem,
        name: name.into(),
        version: version.into(),
    }
}

fn cargo(text: &str) -> Vec<Package> {
    text.split("[[package]]")
        .filter_map(|block| {
            let field = |key: &str| {
                block.lines().find_map(|l| {
                    l.strip_prefix(key)?
                        .strip_prefix(" = \"")?
                        .strip_suffix('"')
                })
            };
            // Hanya paket dari registry; crate lokal dan git tidak ada di OSV.
            field("source")?.starts_with("registry+").then_some(())?;
            Some(package("crates.io", field("name")?, field("version")?))
        })
        .collect()
}

fn npm(text: &str) -> Vec<Package> {
    let Ok(lock) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    // lockfileVersion 2 dan 3 memakai "packages" berkunci jalur.
    lock["packages"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(path, info)| {
            let name = info["name"]
                .as_str()
                .or_else(|| path.rsplit_once("node_modules/").map(|(_, n)| n))?;
            path.contains("node_modules/").then_some(())?;
            Some(package("npm", name, info["version"].as_str()?))
        })
        .collect()
}

fn requirements(text: &str) -> Vec<Package> {
    text.lines()
        .filter_map(|line| {
            let line = line.split(['#', ';']).next()?;
            let (name, version) = line.split_once("==")?;
            let name = name.split('[').next()?.trim();
            let version = version.split_whitespace().next()?;
            (!name.is_empty() && !name.starts_with('-')).then(|| package("PyPI", name, version))
        })
        .collect()
}

fn find(dir: &Path, depth: u8, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_FILES {
            return;
        }
        // Tautan simbolik tidak diikuti.
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if kind.is_dir() && depth > 0 && !SKIP.contains(&name.as_ref()) {
            find(&entry.path(), depth - 1, out);
        } else if kind.is_file()
            && parser(&name).is_some()
            && entry.metadata().is_ok_and(|m| m.len() <= MAX_FILE)
        {
            out.push(entry.path());
        }
    }
}

fn read(dir: &str) -> Result<(Vec<String>, Vec<Package>), String> {
    let root = Path::new(dir.trim());
    if !root.is_absolute() || !root.is_dir() {
        return Err("Isi dengan alamat lengkap sebuah folder proyek.".into());
    }
    let mut paths = Vec::new();
    find(root, 4, &mut paths);
    paths.sort();
    let mut files = Vec::new();
    let mut packages = BTreeSet::new();
    for path in paths {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
        let Some(parse) = name.as_deref().and_then(parser) else {
            continue;
        };
        if let Ok(text) = std::fs::read_to_string(&path) {
            packages.extend(parse(&text));
            let shown = path.strip_prefix(root).unwrap_or(&path);
            files.push(shown.display().to_string());
        }
    }
    Ok((files, packages.into_iter().collect()))
}

pub fn list(dir: &str) -> Result<Project, String> {
    let (files, packages) = read(dir)?;
    Ok(Project {
        files,
        packages: packages.len().min(MAX_PACKAGES),
        truncated: packages.len() > MAX_PACKAGES,
    })
}

/// ID dari basis data kerentanan masuk ke URL, jadi dibatasi karakternya.
fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn check(dir: &str) -> Result<Report, String> {
    let (_, mut packages) = read(dir)?;
    packages.truncate(MAX_PACKAGES);
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into();
    let fail = |e: ureq::Error| format!("OSV.dev tidak bisa dihubungi: {e}");
    let mut vulnerable = Vec::new();
    for chunk in packages.chunks(1000) {
        let queries: Vec<_> = chunk
            .iter()
            .map(|p| serde_json::json!({"package": {"ecosystem": p.ecosystem, "name": p.name}, "version": p.version}))
            .collect();
        let reply: serde_json::Value = agent
            .post(format!("{API}/querybatch"))
            .send_json(serde_json::json!({ "queries": queries }))
            .map_err(fail)?
            .body_mut()
            .read_json()
            .map_err(fail)?;
        let results = reply["results"]
            .as_array()
            .ok_or("jawaban OSV tidak dikenal")?;
        if results.len() != chunk.len() {
            return Err("jawaban OSV tidak lengkap".into());
        }
        for (p, result) in chunk.iter().zip(results) {
            let ids: Vec<String> = result["vulns"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v["id"].as_str())
                .filter(|id| safe_id(id))
                .map(String::from)
                .collect();
            if !ids.is_empty() {
                vulnerable.push(Vulnerable {
                    package: p.clone(),
                    ids,
                });
            }
        }
    }
    let ids: BTreeSet<&String> = vulnerable.iter().flat_map(|v| &v.ids).collect();
    let mut summaries = std::collections::BTreeMap::new();
    for id in ids.into_iter().take(MAX_DETAILS) {
        // Ringkasan hanya pelengkap: kegagalan di sini tidak membatalkan hasil.
        let Ok(mut reply) = agent.get(format!("{API}/vulns/{id}")).call() else {
            continue;
        };
        if let Ok(detail) = reply.body_mut().read_json::<serde_json::Value>() {
            if let Some(summary) = detail["summary"].as_str() {
                summaries.insert(id.clone(), summary.chars().take(200).collect());
            }
        }
    }
    Ok(Report {
        checked: packages.len(),
        vulnerable,
        summaries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_lockfiles() {
        let rust = "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://x\"\n\n[[package]]\nname = \"lokal\"\nversion = \"0.1.0\"\n";
        assert_eq!(cargo(rust), [package("crates.io", "serde", "1.0.0")]);
        let node = r#"{"packages":{"":{"name":"app","version":"1.0.0"},"node_modules/a/node_modules/@s/b":{"version":"2.0.0"}}}"#;
        assert_eq!(npm(node), [package("npm", "@s/b", "2.0.0")]);
        let python =
            "# komentar\nflask[async]==2.0.1 ; python_version > '3'\nrequests>=2\n-r lain.txt\n";
        assert_eq!(requirements(python), [package("PyPI", "flask", "2.0.1")]);
        assert!(safe_id("GHSA-aaaa-bbbb") && !safe_id("../x") && !safe_id(""));
        assert!(list("relatif").is_err());
    }

    /// Menghubungi OSV.dev sungguhan: `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn finds_known_vulnerability() {
        let dir = std::env::temp_dir().join(format!("osv-uji-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("requirements.txt"), "django==2.2.0\n").unwrap();
        let report = check(dir.to_str().unwrap()).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(report.vulnerable.len(), 1);
        assert!(!report.summaries.is_empty());
    }
}
