//! Laporan diagnosis untuk tim IT: keadaan sistem, disk, jaringan, port, dan temuan keamanan.
//! Hanya membaca. Argumen proses tidak diambil karena bisa memuat sandi.

use ronda_core::{exec, Status};
use std::time::Duration;

/// (judul, perintah). Di Windows berisi satu skrip PowerShell tetap.
#[cfg(windows)]
const SECTIONS: [(&str, &str); 5] = [
    ("Sistem", "$o=Get-CimInstance Win32_OperatingSystem;$c=Get-CimInstance Win32_ComputerSystem;'Nama      : '+$c.Name;'OS        : '+$o.Caption+' '+$o.Version;'Perangkat : '+$c.Manufacturer+' '+$c.Model;'Menyala   : sejak '+$o.LastBootUpTime.ToString('yyyy-MM-dd HH:mm');'RAM       : {0:N1} GB, bebas {1:N1} GB' -f ($o.TotalVisibleMemorySize/1MB),($o.FreePhysicalMemory/1MB)"),
    ("Disk", "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { '{0} bebas {1:N1} GB dari {2:N1} GB' -f $_.DeviceID,($_.FreeSpace/1GB),($_.Size/1GB) }"),
    ("Jaringan", "Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | ForEach-Object { $_.Description; '  IP      : '+($_.IPAddress -join ', '); '  Gateway : '+($_.DefaultIPGateway -join ', '); '  DNS     : '+($_.DNSServerSearchOrder -join ', ') }"),
    ("Port yang mendengarkan", "Get-NetTCPConnection -State Listen | Sort-Object LocalPort -Unique | ForEach-Object { '{0,-6} {1,-16} {2}' -f $_.LocalPort,$_.LocalAddress,(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName }"),
    ("Program paling banyak memakai memori", "Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 8 | ForEach-Object { '{0,8:N0} MB  {1}' -f ($_.WorkingSet64/1MB),$_.ProcessName }"),
];

#[cfg(target_os = "linux")]
const SECTIONS: [(&str, &[&str]); 7] = [
    ("Sistem", &["uname", "-snrm"]),
    ("Menyala", &["uptime"]),
    ("Memori", &["free", "-h"]),
    ("Disk", &["df", "-h", "-x", "tmpfs", "-x", "devtmpfs"]),
    ("Jaringan", &["ip", "-brief", "address"]),
    ("Rute", &["ip", "route"]),
    ("Port yang mendengarkan", &["ss", "-tlnp"]),
];

#[cfg(target_os = "macos")]
const SECTIONS: [(&str, &[&str]); 6] = [
    ("Sistem", &["sw_vers"]),
    ("Menyala", &["uptime"]),
    ("Disk", &["df", "-h"]),
    ("Jaringan", &["ifconfig"]),
    ("Rute", &["netstat", "-rn"]),
    (
        "Port yang mendengarkan",
        &["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"],
    ),
];

const LIMIT: Duration = Duration::from_secs(60);

#[cfg(windows)]
fn sections() -> Vec<(&'static str, Result<String, String>)> {
    SECTIONS
        .iter()
        .map(|(title, script)| {
            let result = exec::powershell(script, LIMIT).and_then(|o| {
                if o.code == 0 {
                    Ok(o.stdout)
                } else {
                    Err(exec::first_line(&o.stderr))
                }
            });
            (*title, result)
        })
        .collect()
}

#[cfg(not(windows))]
fn sections() -> Vec<(&'static str, Result<String, String>)> {
    SECTIONS
        .iter()
        .map(|(title, command)| {
            let result = exec::run(command[0], &command[1..], LIMIT).map(|o| o.stdout);
            (*title, result)
        })
        .collect()
}

/// Laporan berbentuk Markdown.
pub fn report() -> String {
    let mut out = format!(
        "# Laporan diagnosis Moonronda {}\n\nBerisi nama perangkat, alamat IP, dan daftar program. Baca dulu sebelum dikirim.\n",
        env!("CARGO_PKG_VERSION")
    );
    for (title, result) in sections() {
        let body = result.unwrap_or_else(|e| format!("tidak bisa dibaca: {e}"));
        // Tiga tanda petik balik di dalam data tidak boleh menutup blok kode.
        let body = body.replace("```", "'''");
        out.push_str(&format!("\n## {title}\n\n```\n{}\n```\n", body.trim_end()));
    }
    out.push_str("\n## Temuan keamanan yang perlu perhatian\n\n");
    let findings = crate::scan();
    let mut count = 0;
    for f in findings
        .iter()
        .filter(|f| matches!(f.status, Status::Fail | Status::Unknown))
    {
        let mark = if f.status == Status::Fail {
            "gagal"
        } else {
            "tidak diketahui"
        };
        out.push_str(&format!("- [{mark}] {} (`{}`)\n", f.title, f.id));
        count += 1;
    }
    if count == 0 {
        out.push_str("Tidak ada.\n");
    }
    out
}
