use crate::{Check, Expect, Probe};
use ronda_core::Severity::*;

// `sshd -T` butuh root; kode 3 berarti sshd tidak terpasang.
macro_rules! sshd {
    ($key:literal) => {
        Probe::Sh(concat!(
            "command -v sshd >/dev/null || exit 3; c=$(sshd -T) || exit 1; ",
            "printf '%s\\n' \"$c\" | awk '$1==\"",
            $key,
            "\"{print $2}'"
        ))
    };
}

// Konfigurasi diuji dengan `sshd -t` sebelum dimuat ulang; jika gagal, berkas dibuang.
macro_rules! sshd_fix {
    ($name:literal, $line:literal) => {
        Some(concat!(
            "f=/etc/ssh/sshd_config.d/00-moonronda-", $name, ".conf; ",
            "grep -Eq '^[[:space:]]*Include[[:space:]].*sshd_config\\.d' /etc/ssh/sshd_config || exit 1; ",
            "echo '", $line, "' > $f && { sshd -t || { rm -f $f; exit 1; }; } && ",
            "{ systemctl reload ssh || systemctl reload sshd; }"
        ))
    };
}

macro_rules! sysctl {
    ($id:literal, $title:literal, $path:literal, $key:literal, $want:literal, $risk:literal) => {
        Check {
            id: $id,
            title: $title,
            severity: Medium,
            probe: Probe::Sh(concat!("cat /proc/sys/", $path)),
            expect: Expect::OneOf(&[$want]),
            risk: $risk,
            attack: &[],
            fix: Some(concat!(
                "echo '",
                $key,
                " = ",
                $want,
                "' > /etc/sysctl.d/60-moonronda-",
                $id,
                ".conf && sysctl -w ",
                $key,
                "=",
                $want
            )),
            disrupts_access: false,
        }
    };
}

pub const CHECKS: &[Check] = &[
    Check {
        id: "ssh-root-login",
        title: "Root login over SSH is restricted",
        severity: High,
        probe: sshd!("permitrootlogin"),
        expect: Expect::OneOf(&["no", "prohibit-password", "without-password", "forced-commands-only"]),
        risk: "An attacker can guess the root password directly from the network.",
        attack: &["T1110", "T1021.004"],
        fix: sshd_fix!("root", "PermitRootLogin prohibit-password"),
        disrupts_access: true,
    },
    Check {
        id: "ssh-password-auth",
        title: "SSH accepts keys only",
        severity: High,
        probe: sshd!("passwordauthentication"),
        expect: Expect::OneOf(&["no"]),
        risk: "Passwords can be guessed repeatedly.",
        attack: &["T1110"],
        fix: sshd_fix!("password", "PasswordAuthentication no"),
        disrupts_access: true,
    },
    Check {
        id: "ssh-empty-password",
        title: "SSH rejects empty passwords",
        severity: Critical,
        probe: sshd!("permitemptypasswords"),
        expect: Expect::OneOf(&["no"]),
        risk: "Accounts without a password can log in over the network.",
        attack: &["T1021.004"],
        fix: sshd_fix!("empty", "PermitEmptyPasswords no"),
        disrupts_access: true,
    },
    Check {
        id: "ssh-x11",
        title: "SSH X11 forwarding is off",
        severity: Low,
        probe: sshd!("x11forwarding"),
        expect: Expect::OneOf(&["no"]),
        risk: "A compromised server can read the X11 client's input.",
        attack: &["T1021.004"],
        fix: sshd_fix!("x11", "X11Forwarding no"),
        disrupts_access: true,
    },
    Check {
        id: "ssh-max-auth-tries",
        title: "SSH login attempts are limited (max 4)",
        severity: Low,
        probe: sshd!("maxauthtries"),
        expect: Expect::AtMost(4),
        risk: "More attempts per connection make guessing easier.",
        attack: &["T1110"],
        fix: sshd_fix!("tries", "MaxAuthTries 4"),
        disrupts_access: true,
    },
    Check {
        id: "firewall",
        title: "Firewall is active",
        severity: High,
        probe: Probe::Sh(
            "if systemctl is-active --quiet firewalld 2>/dev/null; then echo active; \
             elif grep -qs '^ENABLED=yes' /etc/ufw/ufw.conf; then echo active; \
             else r=$(nft list ruleset) || exit 1; \
             printf '%s' \"$r\" | grep -q 'hook input' && echo active || echo inactive; fi",
        ),
        expect: Expect::OneOf(&["active"]),
        risk: "Every open port is reachable from the network.",
        attack: &["T1190"],
        fix: None,
        disrupts_access: true,
    },
    Check {
        id: "sudo-nopasswd",
        title: "Sudo always asks for a password",
        severity: Medium,
        probe: Probe::Sh(
            "[ -e /etc/sudoers ] || exit 3; [ -r /etc/sudoers ] || { echo 'root is required' >&2; exit 1; }; \
             grep -rhE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null || true",
        ),
        expect: Expect::Empty,
        risk: "A user's process can become root without a password.",
        attack: &["T1548.003"],
        fix: None,
        disrupts_access: false,
    },
    Check {
        id: "disk-encryption",
        title: "Disk is encrypted (LUKS)",
        severity: Medium,
        probe: Probe::Sh(
            "systemd-detect-virt --quiet --container 2>/dev/null && exit 3; t=$(lsblk -rno TYPE) || exit 1; \
             printf '%s\\n' \"$t\" | grep -qx crypt && echo yes || echo no",
        ),
        expect: Expect::OneOf(&["yes"]),
        risk: "Data can be read if the device or disk is stolen.",
        attack: &["T1005"],
        fix: None,
        disrupts_access: false,
    },
    Check {
        id: "secure-boot",
        title: "Secure Boot is on",
        severity: Medium,
        probe: Probe::Sh(
            "[ -d /sys/firmware/efi ] || exit 3; f=$(ls /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null | head -n1); \
             [ -n \"$f\" ] || exit 3; od -An -tu1 -j4 -N1 \"$f\" | tr -d ' '",
        ),
        expect: Expect::OneOf(&["1"]),
        risk: "A modified bootloader or kernel can run.",
        attack: &["T1542.003"],
        fix: None,
        disrupts_access: false,
    },
    Check {
        id: "updates-pending",
        title: "No package updates are pending",
        severity: High,
        // Memakai indeks paket yang sudah ada; tidak mengunduh apa pun di apt.
        probe: Probe::Sh(
            "if command -v apt-get >/dev/null; then \
             ls /var/lib/apt/lists/*Packages* >/dev/null 2>&1 || { echo 'the apt index is empty, run apt update' >&2; exit 1; }; o=$(apt-get -s -o Debug::NoLocking=true upgrade) || exit 1; \
             printf '%s\\n' \"$o\" | grep -c '^Inst ' || true; \
             elif command -v dnf >/dev/null; then o=$(dnf -q check-update); r=$?; \
             [ $r = 0 ] && { echo 0; exit 0; }; [ $r = 100 ] || exit 1; \
             printf '%s\\n' \"$o\" | awk 'NF==3' | wc -l | tr -d ' '; else exit 3; fi",
        ),
        expect: Expect::AtMost(0),
        risk: "Flaws that already have patches are still open.",
        attack: &["T1190", "T1068"],
        fix: None,
        disrupts_access: false,
    },
    Check {
        id: "auto-updates",
        title: "Automatic security updates are on",
        severity: Medium,
        probe: Probe::Sh(
            "if command -v apt-config >/dev/null; then \
             apt-config dump | grep -q 'APT::Periodic::Unattended-Upgrade \"1\"' && command -v unattended-upgrade >/dev/null && echo yes || echo no; \
             elif command -v dnf >/dev/null; then \
             for u in dnf-automatic-install.timer dnf-automatic.timer dnf5-automatic.timer; do \
             systemctl is-enabled --quiet $u 2>/dev/null && { echo yes; exit 0; }; done; echo no; else exit 3; fi",
        ),
        expect: Expect::OneOf(&["yes"]),
        risk: "Security patches wait for manual action.",
        attack: &["T1068"],
        fix: None,
        disrupts_access: false,
    },
    Check {
        id: "shadow-permissions",
        title: "Other users cannot read /etc/shadow",
        severity: Critical,
        probe: Probe::Sh("m=$(stat -c %a /etc/shadow) || exit 1; [ $((0$m & 0027)) = 0 ] && echo safe || echo \"$m\""),
        expect: Expect::OneOf(&["safe"]),
        risk: "Password hashes can be copied and cracked.",
        attack: &["T1003.008"],
        fix: Some("chmod o-rwx,g-wx /etc/shadow"),
        disrupts_access: false,
    },
    Check {
        id: "passwd-permissions",
        title: "Only root can write /etc/passwd",
        severity: Critical,
        probe: Probe::Sh("m=$(stat -c %a /etc/passwd) || exit 1; [ $((0$m & 0022)) = 0 ] && echo safe || echo \"$m\""),
        expect: Expect::OneOf(&["safe"]),
        risk: "A standard user can add a root account.",
        attack: &["T1136.001"],
        fix: Some("chmod go-w /etc/passwd"),
        disrupts_access: false,
    },
    Check {
        id: "extra-uid0",
        title: "Only root has UID 0",
        severity: Critical,
        probe: Probe::Sh("awk -F: '$3==0 && $1!=\"root\"{print $1}' /etc/passwd"),
        expect: Expect::Empty,
        risk: "An extra UID 0 account is a common backdoor.",
        attack: &["T1136.001"],
        fix: None,
        disrupts_access: false,
    },
    Check {
        id: "empty-password-accounts",
        title: "No account has an empty password",
        severity: Critical,
        probe: Probe::Sh("[ -r /etc/shadow ] || { echo 'root is required' >&2; exit 1; }; awk -F: '$2==\"\"{print $1}' /etc/shadow"),
        expect: Expect::Empty,
        risk: "Anyone can use the account.",
        attack: &["T1078.003"],
        fix: None,
        disrupts_access: false,
    },
    Check {
        id: "mandatory-access-control",
        title: "AppArmor or SELinux is active",
        severity: Medium,
        probe: Probe::Sh(
            "systemd-detect-virt --quiet --container 2>/dev/null && exit 3; \
             if [ \"$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)\" = Y ]; then echo active; \
             elif [ \"$(cat /sys/fs/selinux/enforce 2>/dev/null)\" = 1 ]; then echo active; else echo inactive; fi",
        ),
        expect: Expect::OneOf(&["active"]),
        risk: "A compromised service is not confined.",
        attack: &["T1068"],
        fix: None,
        disrupts_access: false,
    },
    sysctl!("aslr", "ASLR is fully on", "kernel/randomize_va_space", "kernel.randomize_va_space", "2",
        "Memory exploitation becomes easier."),
    sysctl!("syncookies", "TCP SYN cookies are on", "net/ipv4/tcp_syncookies", "net.ipv4.tcp_syncookies", "1",
        "Vulnerable to SYN floods."),
    sysctl!("protected-symlinks", "Symlink protection is on", "fs/protected_symlinks", "fs.protected_symlinks", "1",
        "A symlink attack in a shared directory can raise privileges."),
    sysctl!("protected-hardlinks", "Hardlink protection is on", "fs/protected_hardlinks", "fs.protected_hardlinks", "1",
        "A hardlink to someone else's file can be used to raise privileges."),
    sysctl!("accept-redirects", "ICMP redirects are rejected", "net/ipv4/conf/all/accept_redirects",
        "net.ipv4.conf.all.accept_redirects", "0", "An attacker on the local network can redirect traffic."),
    Check {
        id: "kptr-restrict",
        title: "Kernel addresses are hidden",
        severity: Low,
        probe: Probe::Sh("cat /proc/sys/kernel/kptr_restrict"),
        expect: Expect::OneOf(&["1", "2"]),
        risk: "Kernel addresses help exploitation.",
        attack: &["T1068"],
        fix: Some("echo 'kernel.kptr_restrict = 1' > /etc/sysctl.d/60-moonronda-kptr.conf && sysctl -w kernel.kptr_restrict=1"),
        disrupts_access: false,
    },
];
