use crate::{Check, Expect, Probe};
use ronda_core::Severity::{self, *};

#[allow(clippy::too_many_arguments)]
const fn ps(
    id: &'static str,
    title: &'static str,
    severity: Severity,
    probe: &'static str,
    expect: Expect,
    risk: &'static str,
    attack: &'static [&'static str],
    fix: Option<&'static str>,
) -> Check {
    Check {
        id,
        title,
        severity,
        probe: Probe::Ps(probe),
        expect,
        risk,
        attack,
        fix,
        disrupts_access: false,
    }
}

const fn disruptive(mut c: Check) -> Check {
    c.disrupts_access = true;
    c
}

// Nilai registry yang tidak ada menghasilkan keluaran kosong.
macro_rules! reg {
    ($path:literal, $name:literal) => {
        concat!(
            "(Get-ItemProperty -Path '",
            $path,
            "' -ErrorAction SilentlyContinue).",
            $name
        )
    };
}

const YES: Expect = Expect::OneOf(&["True"]);

pub const CHECKS: &[Check] = &[
    ps("defender-realtime", "Perlindungan real-time Defender aktif", Critical,
        "(Get-MpComputerStatus).RealTimeProtectionEnabled", YES,
        "Malware tidak diperiksa saat dijalankan. Abaikan jika memakai antivirus lain.", &["T1562.001"],
        Some("Set-MpPreference -DisableRealtimeMonitoring $false")),
    ps("defender-signatures", "Definisi Defender berumur maksimal 7 hari", High,
        "(Get-MpComputerStatus).AntivirusSignatureAge", Expect::AtMost(7),
        "Ancaman baru tidak dikenali.", &["T1204"], Some("Update-MpSignature")),
    ps("defender-tamper", "Tamper Protection aktif", High,
        "(Get-MpComputerStatus).IsTamperProtected", YES,
        "Malware bisa mematikan Defender.", &["T1562.001"], None),
    ps("defender-pua", "Blokir aplikasi yang tidak diinginkan (PUA)", Low,
        "(Get-MpPreference).PUAProtection", Expect::OneOf(&["1"]),
        "Adware dan bundel installer lolos.", &["T1204.002"], Some("Set-MpPreference -PUAProtection Enabled")),
    disruptive(ps("firewall-domain", "Firewall profil Domain aktif", High,
        "(Get-NetFirewallProfile -Name Domain -PolicyStore ActiveStore).Enabled", YES,
        "Port terbuka bisa dijangkau dari jaringan.", &["T1562.004"],
        Some("Set-NetFirewallProfile -Name Domain -Enabled True"))),
    disruptive(ps("firewall-private", "Firewall profil Private aktif", High,
        "(Get-NetFirewallProfile -Name Private -PolicyStore ActiveStore).Enabled", YES,
        "Port terbuka bisa dijangkau dari jaringan.", &["T1562.004"],
        Some("Set-NetFirewallProfile -Name Private -Enabled True"))),
    disruptive(ps("firewall-public", "Firewall profil Public aktif", Critical,
        "(Get-NetFirewallProfile -Name Public -PolicyStore ActiveStore).Enabled", YES,
        "Port terbuka bisa dijangkau dari jaringan publik.", &["T1562.004"],
        Some("Set-NetFirewallProfile -Name Public -Enabled True"))),
    ps("bitlocker", "Drive sistem dilindungi BitLocker", Medium,
        "(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus", Expect::OneOf(&["On"]),
        "Data terbaca jika perangkat atau disk dicuri.", &["T1005"], None),
    ps("secure-boot", "Secure Boot aktif", Medium,
        reg!("HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", "UEFISecureBootEnabled"),
        Expect::OneOf(&["1"]), "Bootloader yang diubah bisa dijalankan.", &["T1542.003"], None),
    ps("uac", "UAC aktif", Critical,
        reg!("HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableLUA"),
        Expect::OneOf(&["1"]), "Program bisa mendapat hak admin tanpa diminta.", &["T1548.002"],
        Some("Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 1")),
    ps("uac-prompt", "UAC meminta persetujuan admin", High,
        reg!("HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "ConsentPromptBehaviorAdmin"),
        Expect::OneOf(&["1", "2", "3", "4", "5", ""]), "Kenaikan hak terjadi diam-diam.", &["T1548.002"],
        Some("Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name ConsentPromptBehaviorAdmin -Value 5")),
    disruptive(ps("rdp-disabled", "Remote Desktop mati", Medium,
        reg!("HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server", "fDenyTSConnections"),
        Expect::OneOf(&["1"]), "RDP sering diserang dengan tebak kata sandi.", &["T1021.001", "T1110"],
        Some("Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 1"))),
    disruptive(ps("rdp-nla", "RDP memakai Network Level Authentication", High,
        reg!("HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp", "UserAuthentication"),
        Expect::OneOf(&["1"]), "Layar login terbuka sebelum autentikasi.", &["T1021.001"],
        Some("Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1"))),
    disruptive(ps("smb1", "SMBv1 mati", High,
        "(Get-SmbServerConfiguration).EnableSMB1Protocol", Expect::OneOf(&["False"]),
        "SMBv1 dipakai worm seperti WannaCry.", &["T1210"],
        Some("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"))),
    ps("guest-account", "Akun Guest nonaktif", Medium,
        "(Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }).Enabled", Expect::OneOf(&["False"]),
        "Akses tanpa identitas.", &["T1078.001"],
        Some("Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Disable-LocalUser")),
    ps("windows-update-service", "Layanan Windows Update tidak dimatikan", High,
        "(Get-Service wuauserv).StartType", Expect::OneOf(&["Manual", "Automatic"]),
        "Patch keamanan tidak terpasang.", &["T1562.001"], Some("Set-Service wuauserv -StartupType Manual")),
    ps("recent-hotfix", "Ada pembaruan Windows dalam 45 hari", High,
        "$d=(Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn | Select-Object -Last 1).InstalledOn; \
         if($d){[int]((Get-Date)-$d).TotalDays}", Expect::AtMost(45),
        "Celah yang sudah ada patch-nya masih terbuka.", &["T1190", "T1068"], None),
    ps("autorun", "AutoRun mati untuk semua drive", Medium,
        reg!("HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoDriveTypeAutoRun"),
        Expect::OneOf(&["255"]), "USB bisa menjalankan program otomatis.", &["T1091"],
        Some("$p='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer'; if(-not(Test-Path $p)){New-Item $p|Out-Null}; Set-ItemProperty $p -Name NoDriveTypeAutoRun -Value 255")),
    ps("lsa-protection", "Perlindungan LSA aktif", Medium,
        reg!("HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "RunAsPPL"), Expect::OneOf(&["1", "2"]),
        "Kredensial bisa diambil dari memori LSASS.", &["T1003.001"], None),
    ps("script-block-logging", "Log PowerShell Script Block aktif", Low,
        reg!("HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging", "EnableScriptBlockLogging"),
        Expect::OneOf(&["1"]), "Skrip berbahaya tidak meninggalkan jejak.", &["T1059.001"],
        Some("$p='HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging'; if(-not(Test-Path $p)){New-Item $p -Force|Out-Null}; Set-ItemProperty $p -Name EnableScriptBlockLogging -Value 1")),
    ps("auto-logon", "Login otomatis mati", High,
        reg!("HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "AutoAdminLogon"),
        Expect::OneOf(&["0", ""]), "Siapa pun yang menyalakan perangkat langsung masuk.", &["T1552.002"],
        Some("Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name AutoAdminLogon -Value '0'")),
    ps("remote-registry", "Remote Registry nonaktif", Medium,
        "(Get-Service RemoteRegistry).StartType", Expect::OneOf(&["Disabled"]),
        "Registry bisa dibaca atau diubah dari jaringan.", &["T1112"],
        Some("Stop-Service RemoteRegistry; Set-Service RemoteRegistry -StartupType Disabled")),
];
