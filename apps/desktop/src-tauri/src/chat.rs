//! Percakapan dengan AI: lewat API yang kompatibel OpenAI, atau lewat CLI yang sudah dipasang dan
//! dimasuki pengguna sendiri (Claude Code atau Codex), sehingga memakai langganannya.
//!
//! CLI dijalankan di folder kosong, tanpa tool tulis: Claude Code tanpa tool sama sekali, Codex
//! dengan sandbox hanya-baca. Percakapan dikirim lewat stdin, bukan lewat argumen.

use crate::ai;
use serde::Deserialize;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const LIMIT: Duration = Duration::from_secs(180);
const MAX_BYTES: usize = 200 * 1024;

#[derive(Deserialize)]
pub struct Message {
    role: String,
    content: String,
}

/// Lokasi program di PATH pengguna dan folder pemasangan yang lazim.
fn find(name: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    // Aplikasi yang dibuka dari ikon di macOS dan Linux sering tidak mewarisi PATH terminal.
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join(".local/bin"));
    }
    if !cfg!(windows) {
        dirs.extend(["/usr/local/bin", "/opt/homebrew/bin"].map(PathBuf::from));
    }
    let extensions: &[&str] = if cfg!(windows) {
        &["exe", "cmd"]
    } else {
        &[""]
    };
    dirs.iter()
        .filter(|d| d.is_absolute())
        .flat_map(|d| {
            extensions
                .iter()
                .map(move |e| d.join(name).with_extension(e))
        })
        .find(|p| p.is_file())
}

pub fn installed() -> Vec<&'static str> {
    ["claude", "codex"]
        .into_iter()
        .filter(|name| find(name).is_some())
        .collect()
}

fn arguments(provider: &str) -> &'static [&'static str] {
    match provider {
        "claude" => &[
            "-p",
            "Answer the last message of the conversation given as input.",
            "--tools",
            "",
            "--strict-mcp-config",
            "--safe-mode",
            "--no-session-persistence",
        ],
        _ => &[
            "exec",
            "--sandbox",
            "read-only",
            "--skip-git-repo-check",
            "-",
        ],
    }
}

fn transcript(messages: &[Message]) -> String {
    messages
        .iter()
        .map(|m| format!("### {}\n{}\n", m.role, m.content))
        .collect()
}

fn run(provider: &str, input: String) -> Result<String, String> {
    let program = find(provider).ok_or_else(|| {
        format!("{provider} is not installed. Install it and sign in from a terminal first.")
    })?;
    let dir = std::env::temp_dir().join("moonronda-chat");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut command = Command::new(program);
    command
        .args(arguments(provider))
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
    let mut child = command.spawn().map_err(|e| format!("{provider}: {e}"))?;

    let mut stdin = child.stdin.take().ok_or("no input pipe")?;
    std::thread::spawn(move || {
        let _ = stdin.write_all(input.as_bytes());
    });
    fn drain(r: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = r {
                let _ = r.by_ref().take(4 << 20).read_to_end(&mut buf);
                let _ = std::io::copy(&mut r, &mut std::io::sink());
            }
            String::from_utf8_lossy(&buf).into_owned()
        })
    }
    let out = drain(child.stdout.take());
    let err = drain(child.stderr.take());

    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if start.elapsed() > LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{provider} did not answer within 3 minutes"));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let answer = out.join().unwrap_or_default().trim().to_string();
    if status.success() && !answer.is_empty() {
        return Ok(answer);
    }
    let error = err.join().unwrap_or_default();
    let detail = if error.trim().is_empty() {
        answer
    } else {
        error.trim().to_string()
    };
    let detail: String = detail.chars().take(500).collect();
    Err(format!("{provider} failed: {detail}"))
}

pub fn send(
    provider: &str,
    base: &str,
    model: &str,
    messages: Vec<Message>,
) -> Result<String, String> {
    if messages.is_empty()
        || messages
            .iter()
            .any(|m| !matches!(m.role.as_str(), "system" | "user" | "assistant"))
    {
        return Err("The conversation is empty or invalid.".into());
    }
    if messages.iter().map(|m| m.content.len()).sum::<usize>() > MAX_BYTES {
        return Err("Too much text. Start a new chat or attach fewer notes.".into());
    }
    match provider {
        "api" => ai::complete(
            base,
            model,
            messages
                .iter()
                .map(|m| serde_json::json!({"role": m.role, "content": m.content}))
                .collect(),
        ),
        "claude" | "codex" => run(provider, transcript(&messages)),
        _ => Err("unknown provider".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_tulis_dimatikan() {
        let claude = arguments("claude");
        let tools = claude.iter().position(|a| *a == "--tools").unwrap();
        assert_eq!(claude[tools + 1], "");
        assert!(claude.contains(&"--strict-mcp-config"));
        assert!(arguments("codex").contains(&"read-only"));
    }

    #[test]
    fn menolak_peran_lain() {
        let message = |role: &str| Message {
            role: role.into(),
            content: "x".into(),
        };
        assert!(send("api", "", "", vec![message("tool")]).is_err());
        assert!(send("sh", "", "", vec![message("user")]).is_err());
        assert_eq!(transcript(&[message("user")]), "### user\nx\n");
    }
}
