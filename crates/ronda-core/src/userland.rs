//! Berkas per pengguna: ekstensi editor/browser, server MCP, dan hooks agen AI.
//! Hanya nama yang dicatat; argumen dan env bisa berisi rahasia.

use crate::Item;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub fn homes() -> Vec<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()) + "\\Users"
    } else if cfg!(target_os = "macos") {
        "/Users".into()
    } else {
        "/home".into()
    };
    let mut v: Vec<PathBuf> = std::fs::read_dir(base)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    if cfg!(all(unix, not(target_os = "macos"))) {
        v.push("/root".into());
    }
    v
}

/// Baca hanya file biasa berukuran wajar (hindari FIFO atau perangkat).
pub fn read_small(path: &Path) -> Option<String> {
    let m = std::fs::metadata(path).ok()?;
    if !m.is_file() || m.len() > 4 << 20 {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn json(path: &Path) -> Option<Value> {
    serde_json::from_str(&read_small(path)?).ok()
}

/// Server MCP dari berbagai bentuk konfigurasi klien.
pub fn mcp_names(v: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut tables: Vec<&Value> = ["mcpServers", "mcp", "servers"]
        .iter()
        .filter_map(|k| v.get(k))
        .collect();
    if let Some(projects) = v.get("projects").and_then(Value::as_object) {
        tables.extend(projects.values().filter_map(|p| p.get("mcpServers")));
    }
    for (name, cfg) in tables.iter().filter_map(|t| t.as_object()).flatten() {
        let program = cfg
            .get("command")
            .and_then(|c| c.as_str().or_else(|| c.get(0)?.as_str()))
            .and_then(|c| c.rsplit(['/', '\\']).next())
            .unwrap_or("remote");
        out.push((name.clone(), program.to_string()));
    }
    out
}

fn hook_events(v: &Value) -> Vec<String> {
    v.get("hooks")
        .and_then(Value::as_object)
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default()
}

fn codex_mcp(toml: &str) -> Vec<String> {
    toml.lines()
        .filter_map(|l| l.trim().strip_prefix("[mcp_servers.")?.strip_suffix(']'))
        .filter(|n| !n.contains('.'))
        .map(|n| n.trim_matches('"').to_string())
        .collect()
}

pub fn inventory() -> Vec<Item> {
    let mut out = Vec::new();
    for home in homes() {
        let user = home
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?")
            .to_string();
        let configs = [
            ".claude.json",
            ".claude/settings.json",
            ".cursor/mcp.json",
            ".qwen/settings.json",
            ".gemini/settings.json",
            ".config/opencode/opencode.json",
            ".config/Claude/claude_desktop_config.json",
            "AppData/Roaming/Claude/claude_desktop_config.json",
            "Library/Application Support/Claude/claude_desktop_config.json",
        ];
        for rel in configs {
            let Some(v) = json(&home.join(rel)) else {
                continue;
            };
            for (name, program) in mcp_names(&v) {
                out.push(Item::new("mcp", format!("{user}: {name} ({rel})"), program));
            }
            for ev in hook_events(&v) {
                out.push(Item::new("hook", format!("{user}: {ev} ({rel})"), ""));
            }
        }
        if let Some(t) = read_small(&home.join(".codex/config.toml")) {
            for n in codex_mcp(&t) {
                out.push(Item::new(
                    "mcp",
                    format!("{user}: {n} (.codex/config.toml)"),
                    "",
                ));
            }
        }
        for dir in [".vscode/extensions", ".vscode-server/extensions"] {
            for e in std::fs::read_dir(home.join(dir))
                .into_iter()
                .flatten()
                .flatten()
            {
                if let Some(p) = json(&e.path().join("package.json")) {
                    let s = |k: &str| p.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                    out.push(Item::new(
                        "extension",
                        format!("{user}: vscode {}.{}", s("publisher"), s("name")),
                        s("version"),
                    ));
                }
            }
        }
        browser_extensions(&home, &user, &mut out);
    }
    out
}

fn browser_extensions(home: &Path, user: &str, out: &mut Vec<Item>) {
    let roots = [
        ".config/google-chrome/Default",
        ".config/chromium/Default",
        "AppData/Local/Google/Chrome/User Data/Default",
        "AppData/Local/Microsoft/Edge/User Data/Default",
        "Library/Application Support/Google/Chrome/Default",
    ];
    for root in roots {
        let browser = if root.contains("Edge") {
            "edge"
        } else {
            "chrome"
        };
        for id in std::fs::read_dir(home.join(root).join("Extensions"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let Some(m) = std::fs::read_dir(id.path())
                .into_iter()
                .flatten()
                .flatten()
                .find_map(|v| json(&v.path().join("manifest.json")))
            else {
                continue;
            };
            let s = |k: &str| m.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            let mut name = s("name");
            if name.starts_with("__MSG_") {
                name = id.file_name().to_string_lossy().into_owned();
            }
            out.push(Item::new(
                "extension",
                format!("{user}: {browser} {name}"),
                s("version"),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_keeps_program_name_only() {
        let v = serde_json::json!({"mcpServers": {"a": {"command": "/usr/bin/npx", "args": ["--token", "rahasia"]}}});
        assert_eq!(mcp_names(&v), vec![("a".to_string(), "npx".to_string())]);
        assert_eq!(
            codex_mcp("[mcp_servers.x]\n[mcp_servers.x.env]\n"),
            vec!["x"]
        );
    }
}
