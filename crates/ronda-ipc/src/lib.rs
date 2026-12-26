//! Protokol daemon dan klien: satu baris JSON minta, satu baris JSON jawab.
//! Daemon hanya mengenal permintaan dari daftar tetap ini; tidak ada perintah bebas.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use unix as sys;
#[cfg(windows)]
use windows as sys;

use anyhow::{Context, Result};
use ronda_core::{Event, Finding, Item};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "cmd")]
pub enum Request {
    Ping,
    Findings,
    Events { limit: u32 },
    Inventory,
    Rescan,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type", content = "data")]
pub enum Response {
    Pong { version: String },
    Findings(Vec<Finding>),
    Events(Vec<Event>),
    Inventory(Vec<Item>),
    Accepted,
    Error(String),
}

const MAX_REQUEST: u64 = 64 * 1024;
const MAX_RESPONSE: u64 = 64 << 20;

pub use sys::endpoint;

/// Layani selamanya. Identitas pemanggil diperiksa oleh lapisan OS.
pub fn serve<F>(handler: F) -> Result<()>
where
    F: Fn(Request) -> Response + Send + Sync + 'static,
{
    sys::serve(std::sync::Arc::new(move |stream: &mut dyn ReadWrite| {
        let mut line = String::new();
        if BufReader::new((&mut *stream).take(MAX_REQUEST))
            .read_line(&mut line)
            .is_err()
        {
            return;
        }
        let response = match serde_json::from_str(&line) {
            Ok(r) => handler(r),
            Err(_) => Response::Error("permintaan tidak dikenal".into()),
        };
        if let Ok(mut out) = serde_json::to_vec(&response) {
            out.push(b'\n');
            let _ = stream.write_all(&out);
            let _ = stream.flush();
        }
    }))
}

pub trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

pub(crate) type Handler = std::sync::Arc<dyn Fn(&mut dyn ReadWrite) + Send + Sync>;

pub fn call(request: &Request) -> Result<Response> {
    let mut stream =
        sys::connect().context("tidak bisa menghubungi rondad (jalan? punya hak akses?)")?;
    let mut out = serde_json::to_vec(request)?;
    out.push(b'\n');
    stream.write_all(&out)?;
    let mut line = String::new();
    BufReader::new(stream.take(MAX_RESPONSE)).read_line(&mut line)?;
    Ok(serde_json::from_str(&line)?)
}
