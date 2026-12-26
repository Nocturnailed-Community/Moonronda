//! Integritas: potret "kunci -> hash" lalu bandingkan dengan baseline.

use crate::Event;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

pub type Snapshot = BTreeMap<String, String>;

const MAX_FILE: u64 = 8 << 20;
const MAX_DEPTH: u8 = 4;

pub fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Tambahkan file atau isi direktori ke potret. Symlink direkam targetnya, tidak diikuti.
pub fn add_path(snap: &mut Snapshot, path: &Path) {
    walk(snap, path, 0);
}

fn walk(snap: &mut Snapshot, path: &Path, depth: u8) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    let key = path.display().to_string();
    if meta.is_symlink() {
        if let Ok(t) = std::fs::read_link(path) {
            snap.insert(key, format!("link:{}", t.display()));
        }
    } else if meta.is_dir() {
        if depth < MAX_DEPTH {
            for e in std::fs::read_dir(path).into_iter().flatten().flatten() {
                walk(snap, &e.path(), depth + 1);
            }
        }
    } else if meta.is_file() {
        let digest = match std::fs::read(path) {
            _ if meta.len() > MAX_FILE => format!("besar:{}", meta.len()),
            Ok(b) => hash(&b),
            Err(_) => "tidak-terbaca".into(),
        };
        snap.insert(key, digest);
    }
}

/// Teknik ATT&CK berdasarkan lokasi yang berubah.
pub fn technique(key: &str) -> Option<&'static str> {
    let k = key.replace('\\', "/").to_ascii_lowercase();
    let rules: &[(&str, &str)] = &[
        ("authorized_keys", "T1098.004"),
        ("sudoers", "T1548.003"),
        ("/etc/pam.d", "T1556.003"),
        ("systemd", "T1543.002"),
        ("cron", "T1053.003"),
        ("service:", "T1543.003"),
        ("task:", "T1053.005"),
        ("runkey:", "T1547.001"),
        ("/startup/", "T1547.001"),
        ("launchagents", "T1543.001"),
        ("launchdaemons", "T1543.004"),
        ("hosts", "T1565.001"),
    ];
    rules.iter().find(|(p, _)| k.contains(p)).map(|(_, t)| *t)
}

pub fn diff(old: &Snapshot, new: &Snapshot) -> Vec<Event> {
    let mut out = Vec::new();
    let mut push = |kind: &str, verb: &str, k: &str| {
        out.push(Event::new(
            kind,
            "integritas",
            format!("{verb}: {k}"),
            technique(k),
        ));
    };
    for (k, v) in new {
        match old.get(k) {
            None => push("added", "Added", k),
            Some(o) if o != v => push("modified", "Changed", k),
            _ => {}
        }
    }
    for k in old.keys().filter(|k| !new.contains_key(*k)) {
        push("removed", "Removed", k);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_reports_each_kind() {
        let old: Snapshot = [("/etc/hosts", "a"), ("/etc/cron.d/x", "b")]
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .into();
        let new: Snapshot = [("/etc/hosts", "z"), ("/root/.ssh/authorized_keys", "c")]
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .into();
        let got: Vec<_> = diff(&old, &new)
            .into_iter()
            .map(|e| (e.kind, e.attack.unwrap()))
            .collect();
        assert_eq!(
            got,
            [
                ("modified", "T1565.001"),
                ("added", "T1098.004"),
                ("removed", "T1053.003")
            ]
            .map(|(a, b)| (a.to_string(), b.to_string()))
        );
    }
}
