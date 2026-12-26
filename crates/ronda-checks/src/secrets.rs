//! Cari kunci, token, dan sandi yang tertulis di berkas proyek, sebelum ikut ter-commit.
//! Nilai rahasia tidak pernah disimpan atau ditampilkan utuh.

use serde::Serialize;
use std::path::{Path, PathBuf};

const SKIP: [&str; 7] = [
    "node_modules",
    "target",
    "vendor",
    ".git",
    "dist",
    ".venv",
    "build",
];
const MAX_FILE: u64 = 1 << 20;
const MAX_FILES: usize = 20_000;
const MAX_HITS: usize = 500;
/// Tulis penanda ini di baris yang memang aman.
pub const IGNORE: &str = "ronda:abaikan";

/// (awalan, panjang sisa minimum, nama)
const TOKENS: [(&str, usize, &str); 8] = [
    ("AKIA", 16, "Kunci akses AWS"),
    ("ghp_", 30, "Token GitHub"),
    ("gho_", 30, "Token GitHub"),
    ("github_pat_", 30, "Token GitHub"),
    ("sk-", 20, "Kunci API (sk-)"),
    ("AIza", 35, "Kunci API Google"),
    ("xoxb-", 20, "Token Slack"),
    ("xoxp-", 20, "Token Slack"),
];

const NAMES: [&str; 6] = ["password", "passwd", "secret", "api_key", "apikey", "token"];

#[derive(Debug, Serialize)]
pub struct Hit {
    pub file: String,
    pub line: usize,
    pub kind: &'static str,
    /// Empat huruf pertama saja.
    pub hint: String,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub files: usize,
    pub hits: Vec<Hit>,
    /// Tidak semua diperiksa karena terlalu banyak.
    pub truncated: bool,
}

fn mask(value: &str) -> String {
    format!("{}…", value.chars().take(4).collect::<String>())
}

/// Nilai contoh atau rujukan ke variabel, bukan rahasia.
fn placeholder(value: &str) -> bool {
    let low = value.to_ascii_lowercase();
    value.contains(['$', '{', '<', '%', ' ', '(', '*'])
        || [
            "example",
            "contoh",
            "changeme",
            "xxxx",
            "your",
            "dummy",
            "placeholder",
        ]
        .iter()
        .any(|w| low.contains(w))
}

/// `password = "..."`, `API_KEY: '...'`, atau baris `.env` `TOKEN=...`.
fn assignment(line: &str, env_file: bool) -> Option<&str> {
    let split = line.find(['=', ':'])?;
    let (name, rest) = line.split_at(split);
    let name = name.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
    let last = name.rsplit([' ', '.']).next()?;
    if !NAMES.iter().any(|n| last.ends_with(n)) {
        return None;
    }
    let rest = rest[1..].trim().trim_end_matches([',', ';']);
    let quoted = ['"', '\'']
        .iter()
        .find_map(|q| rest.strip_prefix(*q)?.strip_suffix(*q));
    // Tanpa tanda kutip hanya dianggap nilai di berkas .env; di kode itu nama variabel.
    let value = quoted.or_else(|| env_file.then_some(rest))?;
    (value.len() >= 8 && !placeholder(value)).then_some(value)
}

fn inspect(line: &str, env_file: bool) -> Option<(&'static str, String)> {
    if line.contains(IGNORE) {
        return None;
    }
    // Dua baris terpisah supaya berkas ini sendiri tidak dianggap memuat kunci.
    let begin = "-----BEGIN";
    let end = "PRIVATE KEY-----";
    if line.contains(begin) && line.contains(end) {
        return Some(("Kunci privat", "----…".into()));
    }
    let words = line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    for word in words {
        for (prefix, rest, kind) in TOKENS {
            if let Some(tail) = word.strip_prefix(prefix) {
                // Angka wajib ada, supaya kata biasa seperti "sk-learn-..." tidak dihitung.
                if tail.len() >= rest && tail.bytes().any(|b| b.is_ascii_digit()) {
                    return Some((kind, mask(word)));
                }
            }
        }
    }
    assignment(line, env_file).map(|v| ("Sandi atau token tertulis", mask(v)))
}

fn walk(dir: &Path, depth: u8, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() > MAX_FILES {
            return;
        }
        // Tautan simbolik tidak diikuti.
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name();
        if kind.is_dir() && depth > 0 && !SKIP.iter().any(|s| name == *s) {
            walk(&entry.path(), depth - 1, out);
        } else if kind.is_file() && entry.metadata().is_ok_and(|m| m.len() <= MAX_FILE) {
            out.push(entry.path());
        }
    }
}

/// `target` boleh folder atau satu berkas.
pub fn scan(target: &Path) -> Result<Report, String> {
    let mut paths = Vec::new();
    if target.is_file() {
        paths.push(target.to_path_buf());
    } else if target.is_dir() {
        walk(target, 12, &mut paths);
    } else {
        return Err(format!("{}: tidak ditemukan", target.display()));
    }
    paths.sort();
    let mut report = Report {
        files: 0,
        hits: Vec::new(),
        truncated: paths.len() > MAX_FILES,
    };
    for path in paths.into_iter().take(MAX_FILES) {
        // Berkas biner (bukan UTF-8) dilewati.
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        report.files += 1;
        let env_file = path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with(".env"));
        let shown = path
            .strip_prefix(target)
            .ok()
            .filter(|p| !p.as_os_str().is_empty());
        for (number, line) in text.lines().enumerate() {
            let Some((kind, hint)) = inspect(line, env_file) else {
                continue;
            };
            if report.hits.len() == MAX_HITS {
                report.truncated = true;
                return Ok(report);
            }
            report.hits.push(Hit {
                file: shown.unwrap_or(&path).display().to_string(),
                line: number + 1,
                kind,
                hint,
            });
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_secrets_without_keeping_them() {
        // Dirakit saat jalan supaya berkas sumber ini tidak dianggap bocor.
        let aws = format!("AKIA{}", "1234567890ABCDEF");
        let pem = format!("-----BEGIN {} KEY-----", "PRIVATE");
        let password = format!("password = \"{}\"", "s3cretSekali!");
        for line in [aws.as_str(), pem.as_str(), password.as_str()] {
            let (_, hint) = inspect(line, false).unwrap_or_else(|| panic!("{line}"));
            assert!(hint.chars().count() <= 5);
        }
        assert!(inspect(&format!("DB_PASSWORD={}", "rahasia123"), true).is_some());
        for safe in [
            "password = \"${DB_PASSWORD}\"",
            "api_key: 'your-api-key-here'",
            "token = response.token",
            "sk-learn-is-a-library-name-here",
            &format!("{password} // {IGNORE}"),
        ] {
            assert!(inspect(safe, false).is_none(), "{safe}");
        }
    }
}
