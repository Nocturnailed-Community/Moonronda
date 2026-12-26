//! Kolektor Windows: registry, layanan, tugas terjadwal, dan Event Log.

use ronda_core::report::Distro;
use ronda_core::{exec, snapshot, userland, Event, Item};
use std::time::Duration;

fn ps(script: &str) -> Result<String, String> {
    let o = exec::powershell(script, Duration::from_secs(120))?;
    if o.code == 0 {
        Ok(o.stdout)
    } else {
        Err(exec::first_line(&o.stderr))
    }
}

/// Entri persistensi sebagai baris `kunci<TAB>nilai`.
const PERSISTENCE: &str = r#"
$ErrorActionPreference='SilentlyContinue'
$keys='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
$keys += Get-ChildItem Registry::HKEY_USERS | Where-Object PSChildName -like 'S-1-5-21-*' | Where-Object PSChildName -notlike '*_Classes' |
 ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" }
foreach($k in $keys){ $i=Get-Item $k; foreach($n in $i.Property){ "runkey:$k\$n`t$($i.GetValue($n))" } }
Get-CimInstance Win32_Service | ForEach-Object {
 # Layanan per-pengguna mendapat akhiran acak tiap login.
 "service:$($_.Name -replace '_[0-9a-f]{4,}$','')`t$($_.PathName)|$($_.StartName)" }
Get-ScheduledTask | ForEach-Object {
 "task:$($_.TaskPath)$($_.TaskName)`t$(($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ';')" }
"#;

pub fn parse_entries(out: &str) -> snapshot::Snapshot {
    out.lines()
        .filter_map(|l| {
            l.trim_end()
                .split_once('\t')
                .or_else(|| Some((l.trim_end(), "")))
        })
        .filter(|(k, _)| k.contains(':'))
        .map(|(k, v)| (k.to_string(), snapshot::hash(v.as_bytes())))
        .collect()
}

pub fn snapshot() -> Result<snapshot::Snapshot, String> {
    let mut s = parse_entries(&ps(PERSISTENCE)?);
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    snapshot::add_path(
        &mut s,
        format!("{root}\\System32\\drivers\\etc\\hosts").as_ref(),
    );
    let data = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
    snapshot::add_path(
        &mut s,
        format!("{data}\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp").as_ref(),
    );
    snapshot::add_path(
        &mut s,
        format!("{data}\\ssh\\administrators_authorized_keys").as_ref(),
    );
    for home in userland::homes() {
        snapshot::add_path(
            &mut s,
            &home.join("AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
        );
        snapshot::add_path(&mut s, &home.join(".ssh\\authorized_keys"));
    }
    Ok(s)
}

const INVENTORY: &str = r#"
$ErrorActionPreference='SilentlyContinue'
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
 Where-Object DisplayName | ForEach-Object { "package`t$($_.DisplayName)`t$($_.DisplayVersion)" }
Get-NetTCPConnection -State Listen | ForEach-Object { "port`ttcp $($_.LocalAddress):$($_.LocalPort)`t" }
Get-NetUDPEndpoint | ForEach-Object { "port`tudp $($_.LocalAddress):$($_.LocalPort)`t" }
"#;

/// Version from the output of `reg query ...\Windows NT\CurrentVersion`, such as
/// `10.0.26100.4061`. Hub matches it against the fixed builds Microsoft publishes.
pub fn parse_version(out: &str) -> Option<Distro> {
    let value = |name: &str| {
        out.lines().find_map(|l| {
            let mut f = l.split_whitespace();
            (f.next()? == name).then_some(())?;
            f.next()?; // REG_SZ or REG_DWORD
            Some(f.collect::<Vec<_>>().join(" "))
        })
    };
    let build: u32 = value("CurrentBuild")?.parse().ok()?;
    let ubr = u32::from_str_radix(value("UBR")?.strip_prefix("0x")?, 16).ok()?;
    // Client and Server can share a build number but are patched separately.
    let server = value("InstallationType")?.starts_with("Server");
    let name = match (server, value("ProductName")) {
        (true, Some(name)) => name,
        (true, None) => "Windows Server".into(),
        // ProductName still says "Windows 10" on Windows 11.
        (false, _) if build >= 22000 => "Windows 11".into(),
        (false, _) => "Windows 10".into(),
    };
    Some(Distro {
        id: if server { "windows-server" } else { "windows" }.into(),
        version_id: format!("10.0.{build}.{ubr}"),
        name,
    })
}

pub fn distro() -> Option<Distro> {
    let key = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    parse_version(&ronda_core::exec::stdout("reg", &["query", key]).ok()?)
}

pub fn parse_inventory(out: &str) -> Vec<Item> {
    out.lines()
        .filter_map(|l| {
            let mut f = l.trim_end_matches('\r').split('\t');
            Some(Item::new(f.next()?, f.next()?, f.next()?))
        })
        .collect()
}

pub fn inventory() -> Vec<Item> {
    ps(INVENTORY)
        .map(|o| parse_inventory(&o))
        .unwrap_or_default()
}

/// Baris `epoch<TAB>id<TAB>akun<TAB>ip<TAB>tipe logon`.
pub fn parse_events(out: &str) -> Vec<Event> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<_> = l.trim_end_matches('\r').split('\t').collect();
            let [ts, id, user, ip, logon] = f[..] else {
                return None;
            };
            let (kind, msg, attack) = match id {
                "4625" => (
                    "login_failed",
                    format!("Failed login {user} from {ip}"),
                    "T1110",
                ),
                "4624" if logon == "10" => {
                    ("login", format!("RDP login {user} from {ip}"), "T1021.001")
                }
                "4720" => ("account", format!("New account {user}"), "T1136.001"),
                "4732" => ("account", format!("Member added to group {user}"), "T1098"),
                _ => return None,
            };
            let mut e = Event::new(kind, "eventlog", msg, Some(attack));
            e.ts = ts.parse().ok()?;
            Some(e)
        })
        .collect()
}

pub fn logs(hours: u32) -> Result<Vec<Event>, String> {
    // Log Security hanya bisa dibaca admin. "Tidak ada event" bukan galat.
    let script = format!(
        r#"$null = Get-WinEvent -LogName Security -MaxEvents 1
try {{ $ev = Get-WinEvent -FilterHashtable @{{LogName='Security';Id=4624,4625,4720,4732;StartTime=(Get-Date).AddHours(-{hours})}} -MaxEvents 5000 }}
catch {{ if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){{ exit 0 }}; throw }}
foreach($e in $ev){{ $d=@{{}}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object {{ $d[$_.Name]="$($_.'#text')" -replace '\s',' ' }}
 "$([DateTimeOffset]::new($e.TimeCreated).ToUnixTimeSeconds())`t$($e.Id)`t$($d.TargetUserName)`t$($d.IpAddress)`t$($d.LogonType)" }}"#
    );
    Ok(parse_events(&ps(&script)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_version_from_the_registry() {
        let out = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\r\n    CurrentBuild    REG_SZ    26100\r\n    \
            UBR    REG_DWORD    0x1061\r\n    InstallationType    REG_SZ    Client\r\n    \
            ProductName    REG_SZ    Windows 10 Pro\r\n";
        let d = parse_version(out).unwrap();
        assert_eq!(
            (d.id.as_str(), d.version_id.as_str()),
            ("windows", "10.0.26100.4193")
        );
        assert_eq!(d.name, "Windows 11");
        assert!(parse_version("").is_none());
    }

    #[test]
    fn parses_events_and_entries() {
        let e = parse_events("100\t4625\tbudi\t10.0.0.5\t3\r\n100\t4624\tSYSTEM\t-\t5\r\n");
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].message, "Failed login budi from 10.0.0.5");
        let s = parse_entries("service:x\tC:\\x.exe\r\nsampah\r\n");
        assert_eq!(s.len(), 1);
    }
}
