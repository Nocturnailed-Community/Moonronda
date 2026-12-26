//! HTTP/1.1 secukupnya di atas TLS: satu permintaan per koneksi, ukuran dan waktu dibatasi.

use anyhow::{bail, Context, Result};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_HEAD: usize = 16 * 1024;
const MAX_CONNECTIONS: usize = 64;
const DEADLINE: Duration = Duration::from_secs(60);
/// Lebih ketat untuk jabat tangan: klien tanpa sertifikat tidak boleh lama menahan slot.
const HANDSHAKE: Duration = Duration::from_secs(10);

pub struct Request {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub body: Vec<u8>,
}

pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub headers: Vec<(&'static str, &'static str)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn text(status: u16, body: &str) -> Self {
        Response {
            status,
            content_type: "text/plain; charset=utf-8",
            headers: Vec::new(),
            body: body.into(),
        }
    }
}

/// Soket dengan tenggat total, supaya klien yang menetes pelan tidak menahan thread.
struct Timed {
    stream: TcpStream,
    end: Instant,
}

impl Timed {
    fn remaining(&self) -> std::io::Result<Duration> {
        self.end
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| std::io::ErrorKind::TimedOut.into())
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// `max_body` 0 berarti permintaan berisi badan ditolak.
pub fn read_request(stream: &mut impl Read, max_body: usize) -> Result<Request> {
    let mut data = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            bail!("koneksi ditutup");
        }
        data.extend_from_slice(&chunk[..n]);
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut parsed = httparse::Request::new(&mut headers);
        let httparse::Status::Complete(head) = parsed.parse(&data)? else {
            if data.len() > MAX_HEAD {
                bail!("header terlalu besar");
            }
            continue;
        };
        let header = |name: &str| {
            parsed
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case(name))
                .and_then(|h| std::str::from_utf8(h.value).ok())
        };
        if header("transfer-encoding").is_some() {
            bail!("transfer-encoding tidak didukung");
        }
        let length: usize = header("content-length")
            .map(str::parse)
            .transpose()?
            .unwrap_or(0);
        if length > max_body {
            bail!("badan permintaan terlalu besar");
        }
        let mut request = Request {
            method: parsed.method.context("tanpa method")?.to_string(),
            path: parsed.path.context("tanpa path")?.to_string(),
            authorization: header("authorization").map(String::from),
            body: data.split_off(head),
        };
        let have = request.body.len().min(length);
        request.body.resize(length, 0);
        stream.read_exact(&mut request.body[have..])?;
        return Ok(request);
    }
}

fn write_response(stream: &mut impl Write, r: &Response) -> std::io::Result<()> {
    let reason = match r.status {
        200 => "OK",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        r.status,
        r.content_type,
        r.body.len()
    );
    for (name, value) in &r.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(&r.body)?;
    stream.flush()
}

/// Layani selamanya. `peer` adalah sertifikat klien (DER) jika TLS memintanya.
pub fn serve<F>(listener: TcpListener, tls: Arc<ServerConfig>, max_body: usize, handler: F)
where
    F: Fn(Option<&[u8]>, &Request) -> Response + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (tls, handler, active) = (tls.clone(), handler.clone(), active.clone());
        std::thread::spawn(move || {
            let result = (|| -> Result<()> {
                let timed = Timed {
                    stream,
                    end: Instant::now() + HANDSHAKE,
                };
                let mut tls = StreamOwned::new(ServerConnection::new(tls)?, timed);
                while tls.conn.is_handshaking() {
                    tls.conn.complete_io(&mut tls.sock)?;
                }
                tls.sock.end = Instant::now() + DEADLINE;
                let request = read_request(&mut tls, max_body)?;
                let peer = tls.conn.peer_certificates().and_then(|c| c.first());
                let response = handler(peer.map(|c| c.as_ref()), &request);
                write_response(&mut tls, &response)?;
                tls.conn.send_close_notify();
                tls.flush()?;
                Ok(())
            })();
            // Pemindai port dan browser yang menolak sertifikat tidak perlu dicatat panjang.
            drop(result);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}
