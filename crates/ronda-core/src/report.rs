//! Laporan yang dikirim agen ke Hub. Isinya data saja; Hub tidak pernah mengirim perintah balik.

use crate::{Event, Finding, Item};
use serde::{Deserialize, Serialize};

/// Paket distro. `source` dan `source_version` dipakai untuk mencocokkan advisory distro.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub source: String,
    pub source_version: String,
}

/// Isi `/etc/os-release` yang menentukan sumber advisory.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Distro {
    pub id: String,
    pub version_id: String,
    pub name: String,
}

/// Hasil menjalankan satu alat tambahan.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolRun {
    pub tool: String,
    pub ts: u64,
    /// Kosong jika berhasil. Alat yang gagal tidak berarti "tidak ada temuan".
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolResults {
    pub runs: Vec<ToolRun>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub agent_version: String,
    pub hostname: String,
    pub os: String,
    pub distro: Option<Distro>,
    pub ts: u64,
    /// `None` jika pemeriksaan pertama belum selesai.
    pub findings: Option<Vec<Finding>>,
    pub tools: ToolResults,
    pub packages: Vec<Package>,
    pub inventory: Vec<Item>,
    pub events: Vec<Event>,
}
