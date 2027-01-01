//! Model bersama: temuan, event, inventaris, dan trait kolektor.

pub mod brain;
pub mod exec;
pub mod mcp;
pub mod report;
pub mod snapshot;
pub mod userland;

use serde::{Deserialize, Serialize};
use std::sync::mpsc::Sender;

/// Versi matriks ATT&CK yang dipakai saat memetakan temuan.
pub const ATTACK_VERSION: &str = "v20";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Fail,
    /// Tidak bisa diperiksa (kurang hak, alat tidak ada). Bukan berarti aman.
    Unknown,
    /// Tidak berlaku di perangkat ini.
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub status: Status,
    pub severity: Severity,
    pub risk: String,
    pub evidence: String,
    pub attack: Vec<String>,
    pub attack_version: String,
    pub fix: Option<String>,
    /// Perbaikan bisa memutus akses (misalnya SSH di server jarak jauh).
    pub fix_disrupts_access: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Event {
    /// Detik sejak Unix epoch.
    pub ts: u64,
    pub kind: String,
    pub source: String,
    pub message: String,
    pub attack: Option<String>,
}

impl Event {
    pub fn new(kind: &str, source: &str, message: impl Into<String>, attack: Option<&str>) -> Self {
        Event {
            ts: now(),
            kind: kind.into(),
            source: source.into(),
            message: message.into(),
            attack: attack.map(Into::into),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Item {
    pub category: String,
    pub name: String,
    pub version: String,
}

impl Item {
    pub fn new(category: &str, name: impl Into<String>, version: impl Into<String>) -> Self {
        Item {
            category: category.into(),
            name: name.into(),
            version: version.into(),
        }
    }
}

/// Semua kolektor memenuhi satu trait, sehingga mesin aturan tidak perlu tahu OS-nya.
pub trait Collector: Send {
    fn name(&self) -> &'static str;
    fn run(self: Box<Self>, tx: Sender<Event>) -> anyhow::Result<()>;
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Korelasi sederhana: banyak gagal login dalam satu jendela waktu menjadi satu insiden.
pub fn correlate_bruteforce(events: &[Event], threshold: usize, window: u64) -> Option<Event> {
    let mut times: Vec<u64> = events
        .iter()
        .filter(|e| e.kind == "login_failed")
        .map(|e| e.ts)
        .collect();
    times.sort_unstable();
    let start = times
        .windows(threshold.max(1))
        .find(|w| w[w.len() - 1] - w[0] <= window)?;
    let mut e = Event::new(
        "incident",
        "korelasi",
        format!("{threshold}+ failed logins within {} minutes", window / 60),
        Some("T1110"),
    );
    // Waktu awal kejadian, supaya insiden yang sama tidak tercatat dua kali.
    // Dibulatkan per jam: serangan yang berlanjut cukup satu insiden per jam.
    e.ts = start[0] - start[0] % 3600;
    Some(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(ts: u64) -> Event {
        Event {
            ts,
            kind: "login_failed".into(),
            source: "t".into(),
            message: "x".into(),
            attack: None,
        }
    }

    #[test]
    fn bruteforce_needs_threshold_inside_window() {
        let spread: Vec<_> = (0..5).map(|i| failed(i * 1000)).collect();
        assert!(correlate_bruteforce(&spread, 5, 600).is_none());
        let burst: Vec<_> = (0..5).map(|i| failed(100 + i)).collect();
        assert_eq!(correlate_bruteforce(&burst, 5, 600).unwrap().ts, 0);
        assert!(correlate_bruteforce(&burst[..4], 5, 600).is_none());
    }
}
