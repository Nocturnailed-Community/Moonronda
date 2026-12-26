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
    sh("sip", "System Integrity Protection aktif", Critical, "csrutil status",
        Expect::Contains("status: enabled"), "Berkas sistem bisa diubah.", &["T1562.001"], None),
    sh("gatekeeper", "Gatekeeper aktif", High, "spctl --status",
        Expect::Contains("assessments enabled"), "Aplikasi tak bertanda tangan bisa dijalankan.",
        &["T1553.001"], Some("spctl --master-enable")),
    sh("filevault", "FileVault aktif", High, "fdesetup status", Expect::Contains("FileVault is On"),
        "Data terbaca jika Mac dicuri.", &["T1005"], None),
    disruptive(sh("firewall", "Firewall aktif", High, "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate",
        Expect::Contains("enabled"), "Layanan bisa dijangkau dari jaringan.", &["T1190"],
        Some("/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on"))),
    disruptive(sh("stealth-mode", "Stealth mode firewall aktif", Low, "/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode",
        Expect::OneOf(&["Firewall stealth mode is on", "Stealth mode enabled"]),
        "Mac menjawab pemindaian jaringan.", &["T1046"],
        Some("/usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on"))),
    disruptive(sh("remote-login", "Remote Login (SSH) mati", Medium,
        "o=$(systemsetup -getremotelogin) || exit 1; case \"$o\" in *': Off') echo off;; *': On') echo on;; *) exit 1;; esac",
        Expect::OneOf(&["off"]), "SSH membuka pintu masuk dari jaringan.", &["T1021.004"],
        Some("systemsetup -f -setremotelogin off"))),
    disruptive(sh("remote-apple-events", "Remote Apple Events mati", Medium,
        "o=$(systemsetup -getremoteappleevents) || exit 1; case \"$o\" in *': Off') echo off;; *': On') echo on;; *) exit 1;; esac",
        Expect::OneOf(&["off"]), "Mac lain bisa mengendalikan aplikasi.", &["T1021"],
        Some("systemsetup -setremoteappleevents off"))),
    disruptive(sh("screen-sharing", "Berbagi Layar mati", Medium,
        "launchctl print system/com.apple.screensharing >/dev/null 2>&1 && echo on || echo off",
        Expect::OneOf(&["off"]), "Layar bisa dikendalikan dari jaringan.", &["T1021.005"],
        Some("launchctl disable system/com.apple.screensharing && launchctl bootout system/com.apple.screensharing"))),
    sh("auto-update-check", "Cek pembaruan otomatis", Medium,
        defaults!("/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled"),
        Expect::OneOf(&["1", "absent"]), "Pembaruan tidak diketahui.", &["T1068"],
        Some("defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool true")),
    sh("auto-update-download", "Unduh pembaruan otomatis", Low,
        defaults!("/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticDownload"),
        Expect::OneOf(&["1", "absent"]), "Patch terlambat dipasang.", &["T1068"],
        Some("defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload -bool true")),
    sh("security-responses", "Pembaruan keamanan penting otomatis", High,
        defaults!("/Library/Preferences/com.apple.SoftwareUpdate", "CriticalUpdateInstall"),
        Expect::OneOf(&["1", "absent"]), "Perbaikan darurat tidak terpasang.", &["T1068"],
        Some("defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool true")),
    sh("xprotect-data", "Data XProtect diperbarui otomatis", High,
        defaults!("/Library/Preferences/com.apple.SoftwareUpdate", "ConfigDataInstall"),
        Expect::OneOf(&["1", "absent"]), "Definisi malware usang.", &["T1204"],
        Some("defaults write /Library/Preferences/com.apple.SoftwareUpdate ConfigDataInstall -bool true")),
    sh("guest-account", "Akun Guest nonaktif", Medium,
        defaults!("/Library/Preferences/com.apple.loginwindow", "GuestEnabled"),
        Expect::OneOf(&["0", "absent"]), "Akses tanpa identitas.", &["T1078.001"],
        Some("defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false")),
    sh("auto-login", "Login otomatis mati", High,
        defaults!("/Library/Preferences/com.apple.loginwindow", "autoLoginUser"),
        Expect::OneOf(&["absent"]), "Siapa pun yang menyalakan Mac langsung masuk.", &["T1078.003"],
        Some("defaults delete /Library/Preferences/com.apple.loginwindow autoLoginUser")),
    sh("smb-guest", "Akses SMB tamu mati", Medium,
        defaults!("/Library/Preferences/SystemConfiguration/com.apple.smb.server", "AllowGuestAccess"),
        Expect::OneOf(&["0", "absent"]), "Folder bersama terbuka tanpa kata sandi.", &["T1135"],
        Some("defaults write /Library/Preferences/SystemConfiguration/com.apple.smb.server AllowGuestAccess -bool false")),
    sh("ssh-root-login", "Login root lewat SSH dibatasi", High, sshd!("permitrootlogin"),
        Expect::OneOf(&["no", "prohibit-password", "without-password", "forced-commands-only"]),
        "Akun root bisa ditebak dari jaringan.", &["T1110"], None),
    sh("ssh-password-auth", "SSH hanya memakai kunci", Medium, sshd!("passwordauthentication"),
        Expect::OneOf(&["no"]), "Kata sandi bisa ditebak.", &["T1110"], None),
    sh("sudo-nopasswd", "Sudo selalu meminta kata sandi", Medium,
        "[ -r /etc/sudoers ] || { echo 'butuh root' >&2; exit 1; }; grep -rhE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null || true",
        Expect::Empty, "Proses pengguna bisa menjadi root.", &["T1548.003"], None),
    sh("hosts-permissions", "/etc/hosts hanya bisa ditulis root", Medium,
        "m=$(stat -L -f %Lp /etc/hosts) || exit 1; [ $((0$m & 0022)) = 0 ] && echo aman || echo \"$m\"",
        Expect::OneOf(&["aman"]), "Nama domain bisa dibelokkan.", &["T1565.001"], Some("chmod go-w /etc/hosts")),
    sh("extra-uid0", "Hanya root yang ber-UID 0", Critical,
        "o=$(dscl . -list /Users UniqueID) || exit 1; printf '%s\\n' \"$o\" | awk '$2==0 && $1!=\"root\"{print $1}'",
        Expect::Empty, "Akun tambahan ber-UID 0 adalah pintu belakang.", &["T1136.001"], None),
    sh("network-time", "Waktu jaringan aktif", Low,
        "o=$(systemsetup -getusingnetworktime) || exit 1; case \"$o\" in *': On') echo on;; *': Off') echo off;; *) exit 1;; esac",
        Expect::OneOf(&["on"]), "Waktu log tidak akurat.", &["T1070.006"],
        Some("systemsetup -setusingnetworktime on")),
];
