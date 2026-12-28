//! Pemblokiran iklan (berkas hosts) dan profil VPN Windows.
//! VPN memakai dialog bawaan Windows, jadi aplikasi tidak pernah memegang sandi atau kunci.

use ronda_checks::blocklist;
use ronda_core::exec;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Vpn {
    name: String,
    tunnel_type: String,
    connection_status: String,
    split_tunneling: bool,
}

#[derive(Serialize)]
pub struct State {
    blocked: usize,
    windows: bool,
    vpns: Vec<Vpn>,
}

const LIST: &str = "@(@(Get-VpnConnection) + @(Get-VpnConnection -AllUserConnection) | \
    Select-Object Name,@{n='TunnelType';e={\"$($_.TunnelType)\"}},ConnectionStatus,SplitTunneling) | \
    ConvertTo-Json -Compress";

/// `ConvertTo-Json` menulis satu profil sebagai objek, bukan daftar.
fn parse(json: &str) -> Result<Vec<Vpn>, String> {
    let json = json.trim();
    let read = |e: serde_json::Error| format!("could not read the VPN list: {e}");
    if json.is_empty() {
        Ok(Vec::new())
    } else if json.starts_with('[') {
        serde_json::from_str(json).map_err(read)
    } else {
        serde_json::from_str(json).map(|v| vec![v]).map_err(read)
    }
}

fn vpns() -> Result<Vec<Vpn>, String> {
    if !cfg!(windows) {
        return Ok(Vec::new());
    }
    let out = exec::powershell(LIST, Duration::from_secs(30))?;
    if out.code != 0 {
        return Err(exec::first_line(&out.stderr));
    }
    parse(&out.stdout)
}

pub fn state() -> Result<State, String> {
    Ok(State {
        blocked: blocklist::blocked(&blocklist::hosts_path())?,
        windows: cfg!(windows),
        vpns: vpns()?,
    })
}

/// Hanya nama profil yang memang ada di Windows yang diteruskan ke alat sistem.
fn known(name: &str) -> Result<(), String> {
    vpns()?
        .iter()
        .any(|v| v.name == name)
        .then_some(())
        .ok_or_else(|| "unknown VPN profile".into())
}

/// Buka dialog sambung Windows; di sanalah sandi diminta bila perlu.
pub fn connect(name: &str) -> Result<(), String> {
    known(name)?;
    let program = exec::resolve("rasphone").ok_or("rasphone not found")?;
    std::process::Command::new(program)
        .args(["-d", name])
        .spawn()
        .map(drop)
        .map_err(|e| format!("rasphone: {e}"))
}

pub fn disconnect(name: &str) -> Result<(), String> {
    known(name)?;
    exec::stdout("rasdial", &[name, "/disconnect"]).map(drop)
}

/// Jalankan ulang aplikasi ini sebagai administrator (UAC) untuk mengubah berkas hosts.
pub fn set_blocking(on: bool) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("run `sudo ronda dns block --ads` in a terminal".into());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = exe.display().to_string().replace('\'', "''");
    let flag = if on { "--block-ads" } else { "--unblock-ads" };
    let script = format!(
        "exit (Start-Process -FilePath '{exe}' -ArgumentList '{flag}' -Verb RunAs -Wait -PassThru).ExitCode"
    );
    let out = exec::powershell(&script, Duration::from_secs(180))?;
    match out.code {
        0 => Ok(()),
        _ => Err("nothing was changed: the administrator prompt was declined, or the list could not be downloaded".into()),
    }
}

/// Bagian yang berjalan sebagai administrator, tanpa jendela. Kode keluar 0 berarti berhasil.
pub fn run_elevated(flag: &str) -> Option<i32> {
    let on = match flag {
        "--block-ads" => true,
        "--unblock-ads" => false,
        _ => return None,
    };
    let domains = if on {
        blocklist::fetch_with_ads(blocklist::DEFAULT_SOURCE)
    } else {
        Ok(Default::default())
    };
    let backup = ronda_daemon::data_dir().join("hosts.backup");
    let done = domains.and_then(|d| blocklist::apply(&blocklist::hosts_path(), &backup, &d));
    Some(i32::from(done.is_err()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn membaca_satu_atau_banyak_profil() {
        let one = r#"{"Name":"L2TP-A","TunnelType":"L2tp","ConnectionStatus":"Disconnected","SplitTunneling":false}"#;
        assert_eq!(parse(one).unwrap()[0].name, "L2TP-A");
        assert_eq!(parse(&format!("[{one},{one}]")).unwrap().len(), 2);
        assert!(parse("").unwrap().is_empty());
        assert!(run_elevated("--lain").is_none());
    }
}
