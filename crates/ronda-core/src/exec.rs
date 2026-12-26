//! Menjalankan alat sistem dengan lokasi tepercaya dan batas waktu.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Hanya cari di direktori sistem, bukan PATH pemanggil, karena daemon berhak tinggi.
pub fn resolve(program: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let root =
            PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()));
        let p = if program == "powershell" {
            root.join("System32\\WindowsPowerShell\\v1.0\\powershell.exe")
        } else {
            root.join("System32").join(format!("{program}.exe"))
        };
        p.is_file().then_some(p)
    }
    #[cfg(not(windows))]
    {
        [
            "/usr/sbin",
            "/usr/bin",
            "/sbin",
            "/bin",
            "/usr/libexec/ApplicationFirewall",
        ]
        .iter()
        .map(|d| PathBuf::from(d).join(program))
        .find(|p| p.is_file())
    }
}

pub fn run(program: &str, args: &[&str], timeout: Duration) -> Result<Output, String> {
    let path = resolve(program).ok_or_else(|| format!("{program} tidak ditemukan"))?;
    let mut cmd = Command::new(path);
    cmd.args(args);
    run_command(cmd, program, timeout)
}

/// Jalankan perintah yang sudah disiapkan, dengan lingkungan bersih dan batas waktu.
/// Pemanggil bertanggung jawab memastikan lokasi programnya tepercaya.
pub fn run_command(mut cmd: Command, program: &str, timeout: Duration) -> Result<Output, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Keluaran berbahasa Inggris supaya bisa diurai.
    cmd.env("LC_ALL", "C");
    if cfg!(windows) {
        // PSModulePath dari PowerShell 7 membuat Windows PowerShell gagal memuat modul.
        cmd.env_remove("PSModulePath");
    } else {
        cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    }
    // Aplikasi desktop memanggil alat sistem tanpa memunculkan jendela konsol.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);

    let mut child = cmd.spawn().map_err(|e| format!("{program}: {e}"))?;

    fn drain(r: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = r {
                // Batasi 16 MiB supaya keluaran liar tidak menghabiskan memori.
                let _ = r.by_ref().take(16 << 20).read_to_end(&mut buf);
                let _ = std::io::copy(&mut r, &mut std::io::sink());
            }
            String::from_utf8_lossy(&buf).into_owned()
        })
    }
    let out = drain(child.stdout.take());
    let err = drain(child.stderr.take());

    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
            break s;
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "{program} melewati batas waktu {} detik",
                timeout.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Ok(Output {
        code: status.code().unwrap_or(-1),
        stdout: out.join().unwrap_or_default(),
        stderr: err.join().unwrap_or_default(),
    })
}

/// Jalankan skrip PowerShell tetap. Galat membuat kode keluar bukan nol.
pub fn powershell(script: &str, timeout: Duration) -> Result<Output, String> {
    let full = format!(
        "$ProgressPreference='SilentlyContinue';$ErrorActionPreference='Stop';\
         [Console]::OutputEncoding=[Text.Encoding]::UTF8;{script}"
    );
    run(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &full],
        timeout,
    )
}

/// stdout jika perintah sukses, selain itu pesan galat.
pub fn stdout(program: &str, args: &[&str]) -> Result<String, String> {
    let o = run(program, args, Duration::from_secs(60))?;
    if o.code == 0 {
        Ok(o.stdout)
    } else {
        Err(format!(
            "{program} keluar {}: {}",
            o.code,
            first_line(&o.stderr)
        ))
    }
}

pub fn first_line(s: &str) -> String {
    s.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .chars()
        .take(200)
        .collect()
}
