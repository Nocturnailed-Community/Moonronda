//! Aplikasi desktop Moonronda. Berjalan dengan hak pengguna biasa dan hanya membaca:
//! tidak ada perintah untuk menjalankan perbaikan atau apa pun yang dikirim dari tampilan.

// Tanpa jendela konsol di Windows pada build rilis.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use ronda_core::{Event, Finding, Item};
use ronda_store::Store;
use serde::Serialize;

#[derive(Serialize)]
struct Overview {
    elevated: bool,
    daemon: Option<String>,
    os: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct Integrity {
    first: bool,
    changes: Vec<Event>,
}

/// Pekerjaan lambat di luar thread tampilan.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|e| e.to_string())?
}

fn store() -> Result<Store, String> {
    Store::open(&ronda_daemon::data_dir()).map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn overview() -> Result<Overview, String> {
    blocking(|| {
        let daemon = match ronda_ipc::call(&ronda_ipc::Request::Ping) {
            Ok(ronda_ipc::Response::Pong { version }) => Some(version),
            _ => None,
        };
        Ok(Overview {
            elevated: ronda_daemon::is_elevated(),
            daemon,
            os: std::env::consts::OS,
            version: env!("CARGO_PKG_VERSION"),
        })
    })
    .await
}

#[tauri::command]
async fn scan() -> Result<Vec<Finding>, String> {
    blocking(|| Ok(ronda_checks::scan())).await
}

#[tauri::command]
async fn integrity() -> Result<Integrity, String> {
    blocking(|| {
        let (first, changes) =
            ronda_daemon::integrity(&mut store()?).map_err(|e| format!("{e:#}"))?;
        Ok(Integrity { first, changes })
    })
    .await
}

#[tauri::command]
async fn inventory() -> Result<Vec<Item>, String> {
    blocking(|| Ok(ronda_daemon::inventory())).await
}

#[tauri::command]
async fn events() -> Result<Vec<Event>, String> {
    blocking(|| store()?.recent(200).map_err(|e| format!("{e:#}"))).await
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .invoke_handler(tauri::generate_handler![
            overview, scan, integrity, inventory, events
        ])
        .run(tauri::generate_context!())
        .expect("gagal menjalankan Moonronda");
}
