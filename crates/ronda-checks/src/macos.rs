use crate::{Check, Expect, Probe};
use ronda_core::Severity::{self, *};

#[allow(clippy::too_many_arguments)]
const fn sh(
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
        probe: Probe::Sh(probe),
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

// `defaults read` gagal jika kunci tidak ada; itu dilaporkan sebagai "absent".
macro_rules! defaults {
    ($domain:literal, $key:literal) => {
        concat!(
            "defaults read ",
            $domain,
            " ",
            $key,
            " 2>/dev/null || echo absent"
        )
    };
}

macro_rules! sshd {
    ($key:literal) => {
        concat!(
            "c=$(sshd -T) || exit 1; printf '%s\\n' \"$c\" | awk '$1==\"",
            $key,
            "\"{print $2}'"
        )
    };
}

pub const CHECKS: &[Check] = &[
    sh("sip", "System Integrity Protection is on", Critical, "csrutil status",
        Expect::Contains("status: enabled"), "System files can be modified.", &["T1562.001"], None),
    sh("gatekeeper", "Gatekeeper is on", High, "spctl --status",
        Expect::Contains("assessments enabled"), "Unsigned apps can run.",
        &["T1553.001"], Some("spctl --master-enable")),
    sh("filevault", "FileVault is on", High, "fdesetup status", Expect::Contains("FileVault is On"),
        "Data can be read if the Mac is stolen.", &["T1005"], None),
    disruptive(sh("firewall", "Firewall is on", High, "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate",
        Expect::Contains("enabled"), "Services are reachable from the network.", &["T1190"],
        Some("/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on"))),
    disruptive(sh("stealth-mode", "Firewall stealth mode is on", Low, "/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode",
        Expect::OneOf(&["Firewall stealth mode is on", "Stealth mode enabled"]),
        "The Mac answers network scans.", &["T1046"],
        Some("/usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on"))),
    disruptive(sh("remote-login", "Remote Login (SSH) is off", Medium,
        "o=$(systemsetup -getremotelogin) || exit 1; case \"$o\" in *': Off') echo off;; *': On') echo on;; *) exit 1;; esac",
        Expect::OneOf(&["off"]), "SSH opens an entry point from the network.", &["T1021.004"],
        Some("systemsetup -f -setremotelogin off"))),
    disruptive(sh("remote-apple-events", "Remote Apple Events are off", Medium,
        "o=$(systemsetup -getremoteappleevents) || exit 1; case \"$o\" in *': Off') echo off;; *': On') echo on;; *) exit 1;; esac",
        Expect::OneOf(&["off"]), "Another Mac can control applications.", &["T1021"],
        Some("systemsetup -setremoteappleevents off"))),
    disruptive(sh("screen-sharing", "Screen Sharing is off", Medium,
        "launchctl print system/com.apple.screensharing >/dev/null 2>&1 && echo on || echo off",
        Expect::OneOf(&["off"]), "The screen can be controlled over the network.", &["T1021.005"],
        Some("launchctl disable system/com.apple.screensharing && launchctl bootout system/com.apple.screensharing"))),
    sh("auto-update-check", "Automatic update checks", Medium,
        defaults!("/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled"),
        Expect::OneOf(&["1", "absent"]), "Updates go unnoticed.", &["T1068"],
        Some("defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool true")),
    sh("auto-update-download", "Updates download automatically", Low,
        defaults!("/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticDownload"),
        Expect::OneOf(&["1", "absent"]), "Patches are installed late.", &["T1068"],
        Some("defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload -bool true")),
    sh("security-responses", "Critical security updates install automatically", High,
        defaults!("/Library/Preferences/com.apple.SoftwareUpdate", "CriticalUpdateInstall"),
        Expect::OneOf(&["1", "absent"]), "Urgent fixes are not installed.", &["T1068"],
        Some("defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool true")),
    sh("xprotect-data", "XProtect data updates automatically", High,
        defaults!("/Library/Preferences/com.apple.SoftwareUpdate", "ConfigDataInstall"),
        Expect::OneOf(&["1", "absent"]), "Malware definitions go stale.", &["T1204"],
        Some("defaults write /Library/Preferences/com.apple.SoftwareUpdate ConfigDataInstall -bool true")),
    sh("guest-account", "Guest account is disabled", Medium,
        defaults!("/Library/Preferences/com.apple.loginwindow", "GuestEnabled"),
        Expect::OneOf(&["0", "absent"]), "Access without an identity.", &["T1078.001"],
        Some("defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false")),
    sh("auto-login", "Automatic login is off", High,
        defaults!("/Library/Preferences/com.apple.loginwindow", "autoLoginUser"),
        Expect::OneOf(&["absent"]), "Anyone who powers on the Mac is logged straight in.", &["T1078.003"],
        Some("defaults delete /Library/Preferences/com.apple.loginwindow autoLoginUser")),
    sh("smb-guest", "SMB guest access is off", Medium,
        defaults!("/Library/Preferences/SystemConfiguration/com.apple.smb.server", "AllowGuestAccess"),
        Expect::OneOf(&["0", "absent"]), "Shared folders are open without a password.", &["T1135"],
        Some("defaults write /Library/Preferences/SystemConfiguration/com.apple.smb.server AllowGuestAccess -bool false")),
    sh("ssh-root-login", "Root login over SSH is restricted", High, sshd!("permitrootlogin"),
        Expect::OneOf(&["no", "prohibit-password", "without-password", "forced-commands-only"]),
        "The root password can be guessed from the network.", &["T1110"], None),
    sh("ssh-password-auth", "SSH accepts keys only", Medium, sshd!("passwordauthentication"),
        Expect::OneOf(&["no"]), "Passwords can be guessed.", &["T1110"], None),
    sh("sudo-nopasswd", "Sudo always asks for a password", Medium,
        "[ -r /etc/sudoers ] || { echo 'root is required' >&2; exit 1; }; grep -rhE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null || true",
        Expect::Empty, "A user process can become root.", &["T1548.003"], None),
    sh("hosts-permissions", "Only root can write /etc/hosts", Medium,
        "m=$(stat -L -f %Lp /etc/hosts) || exit 1; [ $((0$m & 0022)) = 0 ] && echo safe || echo \"$m\"",
        Expect::OneOf(&["safe"]), "Domain names can be redirected.", &["T1565.001"], Some("chmod go-w /etc/hosts")),
    sh("extra-uid0", "Only root has UID 0", Critical,
        "o=$(dscl . -list /Users UniqueID) || exit 1; printf '%s\\n' \"$o\" | awk '$2==0 && $1!=\"root\"{print $1}'",
        Expect::Empty, "An extra UID 0 account is a backdoor.", &["T1136.001"], None),
    sh("network-time", "Network time is on", Low,
        "o=$(systemsetup -getusingnetworktime) || exit 1; case \"$o\" in *': On') echo on;; *': Off') echo off;; *) exit 1;; esac",
        Expect::OneOf(&["on"]), "Log timestamps are inaccurate.", &["T1070.006"],
        Some("systemsetup -setusingnetworktime on")),
];
