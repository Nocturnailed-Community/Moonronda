//! Aplikasi desktop Moonronda. Berjalan dengan hak pengguna biasa dan tidak menjalankan perbaikan
//! temuan. Yang bisa diubah hanya atas klik pengguna: blokir iklan (lewat UAC) dan sambungan VPN.

// Tanpa jendela konsol di Windows pada build rilis.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ai;
mod brain;
mod chat;
mod gambar;
mod jaringan;
mod kirim;
mod vps;

use ronda_checks::{deps, ownership, secrets, support};
use ronda_core::{Event, Finding, Item};
use ronda_store::Store;
use serde::Serialize;
use tauri::Manager;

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

#[tauri::command]
async fn ai_has_key(base: String) -> Result<bool, String> {
    blocking(move || ai::has_key(&base)).await
}

#[tauri::command]
async fn ai_save_key(base: String, key: String) -> Result<(), String> {
    blocking(move || ai::save_key(&base, &key)).await
}

#[tauri::command]
async fn ai_delete_key(base: String) -> Result<(), String> {
    blocking(move || ai::delete_key(&base)).await
}

#[tauri::command]
async fn ai_models(base: String) -> Result<Vec<String>, String> {
    blocking(move || ai::models(&base)).await
}

/// Hanya permintaan GET ringan, setelah sasaran terbukti milik pengguna.
#[tauri::command]
async fn web_scan(
    target: String,
    ssh: Option<String>,
    password: Option<String>,
) -> Result<Vec<Finding>, String> {
    blocking(move || {
        ownership::verify(&target, ssh.as_deref(), password.as_deref())?;
        ronda_checks::webscan::scan(&target)
    })
    .await
}

#[tauri::command]
async fn deps_list(dir: String) -> Result<deps::Project, String> {
    blocking(move || deps::list(&dir)).await
}

/// Mengirim nama dan versi dependensi ke OSV.dev; tampilan memintanya setelah `deps_list`.
#[tauri::command]
async fn deps_check(dir: String) -> Result<deps::Report, String> {
    blocking(move || deps::check(&dir)).await
}

#[tauri::command]
async fn port_check(
    host: String,
    ssh: Option<String>,
    password: Option<String>,
) -> Result<Vec<vps::Port>, String> {
    blocking(move || {
        ownership::verify(&host, ssh.as_deref(), password.as_deref())?;
        vps::check(&host)
    })
    .await
}

/// Hanya membaca; nilai rahasia tidak dikirim utuh ke tampilan.
#[tauri::command]
async fn secret_scan(dir: String) -> Result<secrets::Report, String> {
    blocking(move || secrets::scan(std::path::Path::new(dir.trim()))).await
}

#[tauri::command]
async fn support_report() -> Result<String, String> {
    blocking(|| Ok(support::report())).await
}

#[tauri::command]
async fn notify_status() -> Result<kirim::State, String> {
    blocking(kirim::state).await
}

#[tauri::command]
async fn notify_save(config: ronda_checks::alerts::Config) -> Result<(), String> {
    blocking(move || kirim::save(config)).await
}

#[tauri::command]
async fn notify_clear() -> Result<(), String> {
    blocking(kirim::clear).await
}

#[tauri::command]
async fn notify_test() -> Result<String, String> {
    blocking(kirim::test).await
}

#[tauri::command]
async fn notify_send(items: Vec<kirim::Alert>) -> Result<(), String> {
    blocking(move || kirim::forward(items)).await
}

#[tauri::command]
async fn network_state() -> Result<jaringan::State, String> {
    blocking(jaringan::state).await
}

#[tauri::command]
async fn ad_blocking(on: bool) -> Result<(), String> {
    blocking(move || jaringan::set_blocking(on)).await
}

#[tauri::command]
async fn vpn_connect(name: String) -> Result<(), String> {
    blocking(move || jaringan::connect(&name)).await
}

#[tauri::command]
async fn vpn_disconnect(name: String) -> Result<(), String> {
    blocking(move || jaringan::disconnect(&name)).await
}

#[tauri::command]
async fn save_image(app: tauri::AppHandle, name: String, data: Vec<u8>) -> Result<String, String> {
    let dir = app.path().download_dir().map_err(|e| e.to_string())?;
    blocking(move || gambar::save(&dir, &name, &data).map(|p| p.display().to_string())).await
}

fn finding(id: &str) -> Result<ronda_core::Finding, String> {
    ronda_checks::find(id)
        .map(ronda_checks::run_check)
        .ok_or_else(|| "unknown check".into())
}

#[tauri::command]
async fn ai_preview(id: String) -> Result<String, String> {
    blocking(move || Ok(ai::prompt(&finding(&id)?))).await
}

/// Teks disusun di sini dari hasil pemeriksaan, bukan diterima dari tampilan.
#[tauri::command]
async fn ai_explain(base: String, model: String, id: String) -> Result<String, String> {
    blocking(move || ai::ask(&base, &model, &ai::prompt(&finding(&id)?))).await
}

fn main() {
    if let Some(code) = ownership::askpass() {
        std::process::exit(code);
    }
    // Dijalankan editor atau agen AI sebagai server MCP; tidak membuka jendela.
    if std::env::args().nth(1).as_deref() == Some("mcp") {
        let served = ronda_daemon::mcp::serve(
            std::io::stdin().lock(),
            std::io::stdout().lock(),
            &ronda_daemon::mcp::Device,
        );
        std::process::exit(i32::from(served.is_err()));
    }
    // Dipanggil oleh aplikasi ini sendiri lewat UAC; tidak membuka jendela.
    if let Some(code) = std::env::args()
        .nth(1)
        .and_then(|a| jaringan::run_elevated(&a))
    {
        std::process::exit(code);
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .invoke_handler(tauri::generate_handler![
            overview,
            scan,
            integrity,
            inventory,
            events,
            ai_has_key,
            ai_save_key,
            ai_delete_key,
            ai_models,
            ai_preview,
            ai_explain,
            web_scan,
            deps_list,
            deps_check,
            port_check,
            secret_scan,
            support_report,
            notify_status,
            notify_save,
            notify_clear,
            notify_test,
            notify_send,
            network_state,
            ad_blocking,
            vpn_connect,
            vpn_disconnect,
            save_image,
            brain::brain_info,
            brain::brain_open,
            brain::brain_list,
            brain::brain_search,
            brain::brain_read,
            brain::brain_save,
            brain::brain_create,
            brain::followups,
            brain::followup_add,
            brain::followup_done,
            brain::followup_remove,
            brain::chat_providers,
            brain::chat_send
        ])
        .run(tauri::generate_context!())
        .expect("failed to run Moonronda");
}
