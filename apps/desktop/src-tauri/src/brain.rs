//! Perintah tampilan untuk second brain, chat, dan sambungan MCP.

use crate::{blocking, chat};
use ronda_core::brain::{Brain, Followup, Hit, Kind, Note};
use serde::Serialize;

#[derive(Serialize)]
pub struct Info {
    folder: String,
    /// Program yang dijalankan editor dengan argumen `mcp`.
    program: String,
}

fn text<T>(result: anyhow::Result<T>) -> Result<T, String> {
    result.map_err(|e| format!("{e:#}"))
}

async fn with<T: Send + 'static>(
    work: impl FnOnce(Brain) -> anyhow::Result<T> + Send + 'static,
) -> Result<T, String> {
    blocking(move || text(work(Brain::home()))).await
}

#[tauri::command]
pub async fn brain_info() -> Result<Info, String> {
    // AppImage berjalan dari folder sementara; yang tetap adalah berkas AppImage-nya.
    let program = std::env::var_os("APPIMAGE")
        .map(Into::into)
        .map_or_else(std::env::current_exe, Ok)
        .map_err(|e| e.to_string())?;
    Ok(Info {
        folder: Brain::home().root().display().to_string(),
        program: program.display().to_string(),
    })
}

/// Buka folder second brain di pengelola berkas.
#[tauri::command]
pub async fn brain_open() -> Result<(), String> {
    with(|brain| {
        std::fs::create_dir_all(brain.root())?;
        let opener = if cfg!(windows) {
            "explorer"
        } else if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        std::process::Command::new(opener)
            .arg(brain.root())
            .spawn()?;
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn brain_list() -> Result<Vec<Note>, String> {
    with(|brain| Ok(brain.list())).await
}

#[tauri::command]
pub async fn brain_search(query: String) -> Result<Vec<Hit>, String> {
    with(move |brain| Ok(brain.search(&query))).await
}

#[tauri::command]
pub async fn brain_read(path: String) -> Result<String, String> {
    with(move |brain| brain.read(&path)).await
}

#[tauri::command]
pub async fn brain_save(path: String, text: String) -> Result<(), String> {
    with(move |brain| brain.save(&path, &text)).await
}

#[tauri::command]
pub async fn brain_create(folder: String, title: String, text: String) -> Result<String, String> {
    with(move |brain| brain.create(&folder, &title, &text)).await
}

#[tauri::command]
pub async fn followups() -> Result<Vec<Followup>, String> {
    with(|brain| brain.followups()).await
}

#[tauri::command]
pub async fn followup_add(
    kind: Kind,
    text: String,
    who: String,
    due: String,
) -> Result<Followup, String> {
    with(move |brain| brain.add_followup(kind, &text, &who, &due)).await
}

#[tauri::command]
pub async fn followup_done(id: u64, done: bool) -> Result<(), String> {
    with(move |brain| brain.set_done(id, done)).await
}

#[tauri::command]
pub async fn followup_remove(id: u64) -> Result<(), String> {
    with(move |brain| brain.remove_followup(id)).await
}

#[tauri::command]
pub async fn chat_providers() -> Result<Vec<&'static str>, String> {
    blocking(|| Ok(chat::installed())).await
}

#[tauri::command]
pub async fn chat_send(
    provider: String,
    base: String,
    model: String,
    messages: Vec<chat::Message>,
) -> Result<String, String> {
    blocking(move || chat::send(&provider, &base, &model, messages)).await
}
