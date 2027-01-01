//! Mesin bersama untuk `rondad` dan `ronda`: memilih kolektor OS, baseline, dan penjadwal.

pub mod mcp;
pub mod proposals;

use anyhow::{anyhow, Result};
use notify::{RecursiveMode, Watcher};
use ronda_checks::alerts;
use ronda_core::{correlate_bruteforce, snapshot, userland, Collector, Event, Finding, Item};
use ronda_ipc::{Request, Response};
use ronda_store::Store;
use std::path::PathBuf;
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub fn inventory() -> Vec<Item> {
    let mut v = if cfg!(windows) {
        ronda_windows::inventory()
    } else if cfg!(target_os = "macos") {
        ronda_macos::inventory()
    } else {
        ronda_linux::inventory()
    };
    v.extend(userland::inventory());
    v.sort();
    v.dedup();
    v
}

pub fn take_snapshot() -> Result<snapshot::Snapshot> {
    Ok(if cfg!(windows) {
        ronda_windows::snapshot().map_err(|e| anyhow!(e))?
    } else if cfg!(target_os = "macos") {
        ronda_macos::snapshot()
    } else {
        ronda_linux::snapshot()
    })
}

pub fn logs(hours: u32) -> Result<Vec<Event>> {
    let r = if cfg!(windows) {
        ronda_windows::logs(hours)
    } else if cfg!(target_os = "macos") {
        ronda_macos::logs(hours)
    } else {
        ronda_linux::logs(hours)
    };
    r.map_err(|e| anyhow!(e))
}

pub fn is_elevated() -> bool {
    if cfg!(windows) {
        // fltmc hanya berhasil dengan hak administrator.
        ronda_core::exec::stdout("fltmc", &[]).is_ok()
    } else {
        ronda_core::exec::stdout("id", &["-u"]).is_ok_and(|o| o.trim() == "0")
    }
}

/// Direktori data: milik sistem jika berhak tinggi, selain itu milik pengguna.
pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("MOONRONDA_DATA") {
        return d.into();
    }
    let env = |k: &str| std::env::var_os(k).map(PathBuf::from);
    if is_elevated() {
        if cfg!(windows) {
            env("ProgramData")
                .unwrap_or_else(|| "C:\\ProgramData".into())
                .join("Moonronda")
        } else {
            "/var/lib/moonronda".into()
        }
    } else if cfg!(windows) {
        env("LOCALAPPDATA")
            .unwrap_or_else(std::env::temp_dir)
            .join("Moonronda")
    } else {
        env("HOME")
            .unwrap_or_else(std::env::temp_dir)
            .join(".local/share/moonronda")
    }
}

const BASELINE: &str = "baseline";

/// Bandingkan dengan baseline. Pertama kali: simpan baseline tanpa melapor.
/// Perubahan dicatat sekali, lalu menjadi baseline baru.
pub fn integrity(store: &mut Store) -> Result<(bool, Vec<Event>)> {
    let now = take_snapshot()?;
    let Some(old) = store.get::<snapshot::Snapshot>(BASELINE)? else {
        store.put(BASELINE, &now)?;
        return Ok((true, Vec::new()));
    };
    let changes = snapshot::diff(&old, &now);
    for e in &changes {
        store.append(e, false)?;
    }
    if !changes.is_empty() {
        store.put(BASELINE, &now)?;
    }
    Ok((false, changes))
}

fn collect_logs(store: &mut Store, hours: u32) -> Result<()> {
    let events = logs(hours)?;
    for e in &events {
        store.append(e, true)?;
    }
    if let Some(incident) = correlate_bruteforce(&events, 5, 600) {
        store.append(&incident, true)?;
    }
    Ok(())
}

/// Pemeriksaan penuh berkala; hasil terakhir disimpan.
struct Scanner {
    dir: PathBuf,
    interval: Duration,
}

impl Scanner {
    fn scan(&self) -> Result<()> {
        let findings = ronda_checks::scan();
        let inventory = inventory();
        let store = Store::open(&self.dir)?;
        store.put("findings", &findings)?;
        store.put("inventory", &inventory)?;
        Ok(())
    }
}

impl Collector for Scanner {
    fn name(&self) -> &'static str {
        "check"
    }

    fn run(self: Box<Self>, tx: Sender<Event>) -> Result<()> {
        loop {
            if let Err(e) = self.scan() {
                tx.send(Event::new("error", self.name(), format!("{e:#}"), None))?;
            }
            std::thread::sleep(self.interval);
        }
    }
}

/// Integritas berkas dan log: dipicu perubahan berkas, atau tiap beberapa menit.
struct Watch {
    dir: PathBuf,
}

impl Collector for Watch {
    fn name(&self) -> &'static str {
        "integrity"
    }

    fn run(self: Box<Self>, tx: Sender<Event>) -> Result<()> {
        let (changed_tx, changed) = channel();
        let mut watcher = notify::recommended_watcher(move |r: notify::Result<notify::Event>| {
            if r.is_ok_and(|e| !e.kind.is_access()) {
                let _ = changed_tx.send(());
            }
        })?;
        let mut store = Store::open(&self.dir)?;
        let interval = Duration::from_secs(300);
        let mut watched = false;
        loop {
            let started = Instant::now();
            let result = integrity(&mut store)
                .map(|_| ())
                .and_then(|()| collect_logs(&mut store, 1));
            if let Err(e) = result {
                // Dedup: galat yang sama (misalnya kurang hak) cukup dicatat sekali.
                let ev = Event::new("error", self.name(), format!("{e:#}"), None);
                store.append(&ev, true)?;
            }
            if !watched {
                if let Some(base) = store.get::<snapshot::Snapshot>(BASELINE)? {
                    // Pantau berkas yang tercatat di baseline beserta direktorinya.
                    let mut dirs: Vec<PathBuf> = base
                        .keys()
                        .map(PathBuf::from)
                        .filter(|p| p.is_absolute())
                        .filter_map(|p| p.parent().map(Into::into))
                        .collect();
                    dirs.sort();
                    dirs.dedup();
                    for d in dirs {
                        if let Err(e) = watcher.watch(&d, RecursiveMode::NonRecursive) {
                            tx.send(Event::new(
                                "error",
                                self.name(),
                                format!("cannot watch {}: {e}", d.display()),
                                None,
                            ))?;
                        }
                    }
                    watched = true;
                }
            }
            // Jeda minimal supaya berkas yang sering berubah tidak memicu terus-menerus.
            std::thread::sleep(Duration::from_secs(10).saturating_sub(started.elapsed()));
            match changed.recv_timeout(interval) {
                Ok(()) => {
                    std::thread::sleep(Duration::from_secs(2));
                    while changed.try_recv().is_ok() {}
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// Jalankan alat tambahan yang diaktifkan di `tools.json` dan simpan hasilnya.
pub fn run_tools(dir: &std::path::Path) -> Result<ronda_core::report::ToolResults> {
    let results = ronda_checks::tools::run(dir);
    Store::open(dir)?.put("tools", &results)?;
    Ok(results)
}

/// Alat tambahan lambat, jadi cukup sekali sehari.
struct Tools {
    dir: PathBuf,
}

impl Collector for Tools {
    fn name(&self) -> &'static str {
        "tools"
    }

    fn run(self: Box<Self>, tx: Sender<Event>) -> Result<()> {
        loop {
            for run in run_tools(&self.dir)?.runs {
                if !run.error.is_empty() {
                    let message = format!("{}: {}", run.tool, run.error);
                    tx.send(Event::new("error", self.name(), message, None))?;
                }
            }
            std::thread::sleep(Duration::from_secs(24 * 3600));
        }
    }
}

/// Kirim laporan ke Hub jika perangkat sudah bergabung (`ronda agent join`).
struct Reporter {
    dir: PathBuf,
}

impl Collector for Reporter {
    fn name(&self) -> &'static str {
        "hub"
    }

    fn run(self: Box<Self>, _tx: Sender<Event>) -> Result<()> {
        let mut store = Store::open(&self.dir)?;
        let mut sent: Option<Instant> = None;
        loop {
            // Berkas dibaca tiap putaran supaya `join` berlaku tanpa memulai ulang daemon.
            if sent.is_none_or(|t| t.elapsed() >= Duration::from_secs(300)) {
                let result = ronda_agent::load(&self.dir).and_then(|bundle| match bundle {
                    Some(b) => {
                        // Dicatat sebelum mengirim: Hub yang mati dicoba lagi 5 menit kemudian.
                        sent = Some(Instant::now());
                        ronda_agent::send(&b, &ronda_agent::report(&self.dir)?)
                    }
                    None => Ok(()),
                });
                if let Err(e) = result {
                    // Galat yang sama cukup dicatat sekali.
                    let ev = Event::new("error", self.name(), format!("{e:#}"), None);
                    store.append(&ev, true)?;
                }
            }
            std::thread::sleep(Duration::from_secs(30));
        }
    }
}

/// Kabarkan temuan dan insiden baru jika `alerts.json` diisi.
struct Alerter {
    dir: PathBuf,
}

impl Alerter {
    fn check(&self, store: &Store) -> Result<()> {
        let Some(config) = alerts::load(&self.dir).map_err(|e| anyhow!(e))? else {
            return Ok(());
        };
        if !config.is_configured() {
            return Ok(());
        }
        let findings: Option<Vec<Finding>> = store.get("findings")?;
        // Tunggu pemeriksaan pertama selesai.
        let Some(findings) = findings else {
            return Ok(());
        };
        let seen: Option<alerts::Seen> = store.get("alerted")?;
        let (lines, next) = alerts::pending(
            &findings,
            &store.recent(200)?,
            seen.as_ref(),
            config.min_severity,
        );
        if !lines.is_empty() {
            let results = config.send(&alerts::message(&lines));
            let failed: Vec<String> = results
                .iter()
                .filter_map(|(name, r)| r.as_ref().err().map(|e| format!("{name}: {e}")))
                .collect();
            // Semua gagal: coba lagi nanti, jangan dianggap terkirim.
            if failed.len() == results.len() {
                return Err(anyhow!(failed.join("; ")));
            }
            store.put("alerted", &next)?;
            if !failed.is_empty() {
                return Err(anyhow!(failed.join("; ")));
            }
        } else {
            store.put("alerted", &next)?;
        }
        Ok(())
    }
}

impl Collector for Alerter {
    fn name(&self) -> &'static str {
        "notifications"
    }

    fn run(self: Box<Self>, _tx: Sender<Event>) -> Result<()> {
        let mut store = Store::open(&self.dir)?;
        loop {
            if let Err(e) = self.check(&store) {
                // Galat yang sama cukup dicatat sekali.
                let ev = Event::new("error", self.name(), format!("{e:#}"), None);
                store.append(&ev, true)?;
            }
            std::thread::sleep(Duration::from_secs(60));
        }
    }
}

/// Jalankan daemon sampai proses dihentikan.
pub fn run() -> Result<()> {
    let dir = data_dir();
    let mut store = Store::open(&dir)?;
    let (tx, rx) = channel::<Event>();
    let (rescan_tx, rescan) = channel::<()>();

    let collectors: Vec<Box<dyn Collector>> = vec![
        Box::new(Scanner {
            dir: dir.clone(),
            interval: Duration::from_secs(6 * 3600),
        }),
        Box::new(Watch { dir: dir.clone() }),
        Box::new(Tools { dir: dir.clone() }),
        Box::new(Reporter { dir: dir.clone() }),
        Box::new(Alerter { dir: dir.clone() }),
    ];
    for c in collectors {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let name = c.name();
            if let Err(e) = c.run(tx.clone()) {
                let _ = tx.send(Event::new(
                    "error",
                    name,
                    format!("collector stopped: {e:#}"),
                    None,
                ));
            }
        });
    }

    std::thread::spawn(move || {
        for e in rx {
            eprintln!("{}: {}", e.source, e.message);
            let _ = store.append(&e, false);
        }
    });

    let rescan_dir = dir.clone();
    std::thread::spawn(move || {
        while rescan.recv().is_ok() {
            let scanner = Scanner {
                dir: rescan_dir.clone(),
                interval: Duration::ZERO,
            };
            if let Err(e) = scanner.scan() {
                eprintln!("rescan failed: {e:#}");
            }
            // Gabungkan permintaan yang menumpuk.
            while rescan.try_recv().is_ok() {}
        }
    });

    let shared = Arc::new(Mutex::new((Store::open(&dir)?, rescan_tx)));
    eprintln!("rondad listening on {}", ronda_ipc::endpoint());
    ronda_ipc::serve(move |request| {
        let Ok(guard) = shared.lock() else {
            return Response::Error("storage is corrupted".into());
        };
        let (store, rescan) = &*guard;
        let result = (|| -> Result<Response> {
            Ok(match request {
                Request::Ping => Response::Pong {
                    version: env!("CARGO_PKG_VERSION").into(),
                },
                Request::Findings => Response::Findings(store.get("findings")?.unwrap_or_default()),
                Request::Inventory => {
                    Response::Inventory(store.get("inventory")?.unwrap_or_default())
                }
                Request::Events { limit } => Response::Events(store.recent(limit.min(10_000))?),
                Request::Rescan => {
                    rescan.send(())?;
                    Response::Accepted
                }
            })
        })();
        result.unwrap_or_else(|e| Response::Error(format!("{e:#}")))
    })
}
