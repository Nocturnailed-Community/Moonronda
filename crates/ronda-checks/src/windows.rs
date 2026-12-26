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
    ps("defender-realtime", "Defender real-time protection is on", Critical,
        "(Get-MpComputerStatus).RealTimeProtectionEnabled", YES,
        "Malware is not checked when it runs. Ignore if you use another antivirus.", &["T1562.001"],
        Some("Set-MpPreference -DisableRealtimeMonitoring $false")),
    ps("defender-signatures", "Defender definitions are at most 7 days old", High,
        "(Get-MpComputerStatus).AntivirusSignatureAge", Expect::AtMost(7),
        "New threats are not recognized.", &["T1204"], Some("Update-MpSignature")),
    ps("defender-tamper", "Tamper Protection is on", High,
        "(Get-MpComputerStatus).IsTamperProtected", YES,
        "Malware can turn Defender off.", &["T1562.001"], None),
    ps("defender-pua", "Potentially unwanted apps (PUA) are blocked", Low,
        "(Get-MpPreference).PUAProtection", Expect::OneOf(&["1"]),
        "Adware and bundled installers get through.", &["T1204.002"], Some("Set-MpPreference -PUAProtection Enabled")),
    disruptive(ps("firewall-domain", "Domain firewall profile is on", High,
        "(Get-NetFirewallProfile -Name Domain -PolicyStore ActiveStore).Enabled", YES,
        "Open ports are reachable from the network.", &["T1562.004"],
        Some("Set-NetFirewallProfile -Name Domain -Enabled True"))),
    disruptive(ps("firewall-private", "Private firewall profile is on", High,
        "(Get-NetFirewallProfile -Name Private -PolicyStore ActiveStore).Enabled", YES,
        "Open ports are reachable from the network.", &["T1562.004"],
        Some("Set-NetFirewallProfile -Name Private -Enabled True"))),
    disruptive(ps("firewall-public", "Public firewall profile is on", Critical,
        "(Get-NetFirewallProfile -Name Public -PolicyStore ActiveStore).Enabled", YES,
        "Open ports are reachable from public networks.", &["T1562.004"],
        Some("Set-NetFirewallProfile -Name Public -Enabled True"))),
    ps("bitlocker", "System drive is protected by BitLocker", Medium,
        "(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus", Expect::OneOf(&["On"]),
        "Data can be read if the device or disk is stolen.", &["T1005"], None),
    ps("secure-boot", "Secure Boot is on", Medium,
        reg!("HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", "UEFISecureBootEnabled"),
        Expect::OneOf(&["1"]), "A modified bootloader can run.", &["T1542.003"], None),
    ps("uac", "UAC is on", Critical,
        reg!("HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableLUA"),
        Expect::OneOf(&["1"]), "Programs can get administrator rights without asking.", &["T1548.002"],
        Some("Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 1")),
    ps("uac-prompt", "UAC asks administrators for consent", High,
        reg!("HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "ConsentPromptBehaviorAdmin"),
        Expect::OneOf(&["1", "2", "3", "4", "5", ""]), "Privileges are raised silently.", &["T1548.002"],
        Some("Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name ConsentPromptBehaviorAdmin -Value 5")),
    disruptive(ps("rdp-disabled", "Remote Desktop is off", Medium,
        reg!("HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server", "fDenyTSConnections"),
        Expect::OneOf(&["1"]), "RDP is often attacked by password guessing.", &["T1021.001", "T1110"],
        Some("Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 1"))),
    disruptive(ps("rdp-nla", "RDP uses Network Level Authentication", High,
        reg!("HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp", "UserAuthentication"),
        Expect::OneOf(&["1"]), "The login screen is exposed before authentication.", &["T1021.001"],
        Some("Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1"))),
    disruptive(ps("smb1", "SMBv1 is off", High,
        "(Get-SmbServerConfiguration).EnableSMB1Protocol", Expect::OneOf(&["False"]),
        "SMBv1 is used by worms such as WannaCry.", &["T1210"],
        Some("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"))),
    ps("guest-account", "Guest account is disabled", Medium,
        "(Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }).Enabled", Expect::OneOf(&["False"]),
        "Access without an identity.", &["T1078.001"],
        Some("Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Disable-LocalUser")),
    ps("windows-update-service", "Windows Update service is not disabled", High,
        "(Get-Service wuauserv).StartType", Expect::OneOf(&["Manual", "Automatic"]),
        "Security patches are not installed.", &["T1562.001"], Some("Set-Service wuauserv -StartupType Manual")),
    ps("recent-hotfix", "A Windows update was installed in the last 45 days", High,
        "$d=(Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn | Select-Object -Last 1).InstalledOn; \
         if($d){[int]((Get-Date)-$d).TotalDays}", Expect::AtMost(45),
        "Flaws that already have patches are still open.", &["T1190", "T1068"], None),
    ps("autorun", "AutoRun is off for all drives", Medium,
        reg!("HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoDriveTypeAutoRun"),
        Expect::OneOf(&["255"]), "A USB drive can run programs automatically.", &["T1091"],
        Some("$p='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer'; if(-not(Test-Path $p)){New-Item $p|Out-Null}; Set-ItemProperty $p -Name NoDriveTypeAutoRun -Value 255")),
    ps("lsa-protection", "LSA protection is on", Medium,
        reg!("HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "RunAsPPL"), Expect::OneOf(&["1", "2"]),
        "Credentials can be taken from LSASS memory.", &["T1003.001"], None),
    ps("script-block-logging", "PowerShell Script Block logging is on", Low,
        reg!("HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging", "EnableScriptBlockLogging"),
        Expect::OneOf(&["1"]), "Malicious scripts leave no trace.", &["T1059.001"],
        Some("$p='HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging'; if(-not(Test-Path $p)){New-Item $p -Force|Out-Null}; Set-ItemProperty $p -Name EnableScriptBlockLogging -Value 1")),
    ps("auto-logon", "Automatic login is off", High,
        reg!("HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "AutoAdminLogon"),
        Expect::OneOf(&["0", ""]), "Anyone who powers on the device is logged straight in.", &["T1552.002"],
        Some("Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name AutoAdminLogon -Value '0'")),
    ps("remote-registry", "Remote Registry is off", Medium,
        "(Get-Service RemoteRegistry).StartType", Expect::OneOf(&["Disabled"]),
        "The registry can be read or changed over the network.", &["T1112"],
        Some("Stop-Service RemoteRegistry; Set-Service RemoteRegistry -StartupType Disabled")),
];
