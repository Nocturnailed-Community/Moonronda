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
        title: "Login root lewat SSH dibatasi",
        severity: High,
        probe: sshd!("permitrootlogin"),
        expect: Expect::OneOf(&["no", "prohibit-password", "without-password", "forced-commands-only"]),
        risk: "Penyerang bisa menebak kata sandi akun root langsung dari jaringan.",
        attack: &["T1110", "T1021.004"],
        fix: sshd_fix!("root", "PermitRootLogin prohibit-password"),
        disrupts_access: true,
    },
    Check {
        id: "ssh-password-auth",
        title: "SSH hanya memakai kunci",
        severity: High,
        probe: sshd!("passwordauthentication"),
        expect: Expect::OneOf(&["no"]),
        risk: "Kata sandi bisa ditebak berulang kali.",
        attack: &["T1110"],
        fix: sshd_fix!("password", "PasswordAuthentication no"),
        disrupts_access: true,
    },
    Check {
        id: "ssh-empty-password",
        title: "SSH menolak kata sandi kosong",
        severity: Critical,
        probe: sshd!("permitemptypasswords"),
        expect: Expect::OneOf(&["no"]),
        risk: "Akun tanpa kata sandi bisa masuk dari jaringan.",
        attack: &["T1021.004"],
        fix: sshd_fix!("empty", "PermitEmptyPasswords no"),
        disrupts_access: true,
    },
    Check {
        id: "ssh-x11",
        title: "Penerusan X11 lewat SSH mati",
        severity: Low,
        probe: sshd!("x11forwarding"),
        expect: Expect::OneOf(&["no"]),
        risk: "Server yang disusupi bisa membaca input klien X11.",
        attack: &["T1021.004"],
        fix: sshd_fix!("x11", "X11Forwarding no"),
        disrupts_access: true,
    },
    Check {
        id: "ssh-max-auth-tries",
        title: "Percobaan login SSH dibatasi (maks 4)",
        severity: Low,
        probe: sshd!("maxauthtries"),
        expect: Expect::AtMost(4),
        risk: "Makin banyak percobaan per koneksi, makin mudah menebak.",
        attack: &["T1110"],
        fix: sshd_fix!("tries", "MaxAuthTries 4"),
        disrupts_access: true,
    },
    Check {
        id: "firewall",
        title: "Firewall aktif",
        severity: High,
        probe: Probe::Sh(
            "if systemctl is-active --quiet firewalld 2>/dev/null; then echo aktif; \
             elif grep -qs '^ENABLED=yes' /etc/ufw/ufw.conf; then echo aktif; \
             else r=$(nft list ruleset) || exit 1; \
             printf '%s' \"$r\" | grep -q 'hook input' && echo aktif || echo mati; fi",
        ),
        expect: Expect::OneOf(&["aktif"]),
        risk: "Semua port yang terbuka bisa dijangkau dari jaringan.",
        attack: &["T1190"],
        fix: None,
        disrupts_access: true,
    },
    Check {
        id: "sudo-nopasswd",
        title: "Sudo selalu meminta kata sandi",
        severity: Medium,
        probe: Probe::Sh(
            "[ -e /etc/sudoers ] || exit 3; [ -r /etc/sudoers ] || { echo 'butuh root' >&2; exit 1; }; \
             grep -rhE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null || true",
        ),
        expect: Expect::Empty,
        risk: "Proses milik pengguna bisa menjadi root tanpa kata sandi.",
        attack: &["T1548.003"],
        fix: None,
        disrupts_access: false,
    },
    Check {
        id: "disk-encryption",
        title: "Disk terenkripsi (LUKS)",
        severity: Medium,
        probe: Probe::Sh(
            "systemd-detect-virt --quiet --container 2>/dev/null && exit 3; t=$(lsblk -rno TYPE) || exit 1; \
             printf '%s\\n' \"$t\" | grep -qx crypt && echo ada || echo tidak",
        ),
        expect: Expect::OneOf(&["ada"]),
        risk: "Data terbaca jika perangkat atau disk dicuri.",
        attack: &["T1005"],
        fix: None,
        disrupts_access: false,
    },
    Check {
        id: "secure-boot",
        title: "Secure Boot aktif",
        severity: Medium,
        probe: Probe::Sh(
            "[ -d /sys/firmware/efi ] || exit 3; f=$(ls /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null | head -n1); \
             [ -n \"$f\" ] || exit 3; od -An -tu1 -j4 -N1 \"$f\" | tr -d ' '",
        ),
        expect: Expect::OneOf(&["1"]),
        risk: "Bootloader atau kernel yang diubah bisa dijalankan.",
        attack: &["T1542.003"],
        fix: None,
        disrupts_access: false,
    },
    Check {
        id: "updates-pending",
        title: "Tidak ada pembaruan paket tertunda",
        severity: High,
        // Memakai indeks paket yang sudah ada; tidak mengunduh apa pun di apt.
        probe: Probe::Sh(
            "if command -v apt-get >/dev/null; then \
             ls /var/lib/apt/lists/*Packages* >/dev/null 2>&1 || { echo 'indeks apt kosong, jalankan apt update' >&2; exit 1; }; o=$(apt-get -s -o Debug::NoLocking=true upgrade) || exit 1; \
             printf '%s\\n' \"$o\" | grep -c '^Inst ' || true; \
             elif command -v dnf >/dev/null; then o=$(dnf -q check-update); r=$?; \
             [ $r = 0 ] && { echo 0; exit 0; }; [ $r = 100 ] || exit 1; \
             printf '%s\\n' \"$o\" | awk 'NF==3' | wc -l | tr -d ' '; else exit 3; fi",
        ),
        expect: Expect::AtMost(0),
        risk: "Celah yang sudah ada patch-nya masih terbuka.",
        attack: &["T1190", "T1068"],
        fix: None,
        disrupts_access: false,
    },
    Check {
        id: "auto-updates",
        title: "Pembaruan keamanan otomatis",
        severity: Medium,
        probe: Probe::Sh(
            "if command -v apt-config >/dev/null; then \
             apt-config dump | grep -q 'APT::Periodic::Unattended-Upgrade \"1\"' && command -v unattended-upgrade >/dev/null && echo ya || echo tidak; \
             elif command -v dnf >/dev/null; then \
             for u in dnf-automatic-install.timer dnf-automatic.timer dnf5-automatic.timer; do \
             systemctl is-enabled --quiet $u 2>/dev/null && { echo ya; exit 0; }; done; echo tidak; else exit 3; fi",
        ),
        expect: Expect::OneOf(&["ya"]),
        risk: "Patch keamanan menunggu tindakan manual.",
        attack: &["T1068"],
        fix: None,
        disrupts_access: false,
    },
    Check {
        id: "shadow-permissions",
        title: "/etc/shadow tidak terbaca pengguna lain",
        severity: Critical,
        probe: Probe::Sh("m=$(stat -c %a /etc/shadow) || exit 1; [ $((0$m & 0027)) = 0 ] && echo aman || echo \"$m\""),
        expect: Expect::OneOf(&["aman"]),
        risk: "Hash kata sandi bisa disalin lalu dipecahkan.",
        attack: &["T1003.008"],
        fix: Some("chmod o-rwx,g-wx /etc/shadow"),
        disrupts_access: false,
    },
    Check {
        id: "passwd-permissions",
        title: "/etc/passwd hanya bisa ditulis root",
        severity: Critical,
        probe: Probe::Sh("m=$(stat -c %a /etc/passwd) || exit 1; [ $((0$m & 0022)) = 0 ] && echo aman || echo \"$m\""),
        expect: Expect::OneOf(&["aman"]),
        risk: "Pengguna biasa bisa menambah akun root.",
        attack: &["T1136.001"],
        fix: Some("chmod go-w /etc/passwd"),
        disrupts_access: false,
    },
    Check {
        id: "extra-uid0",
        title: "Hanya root yang ber-UID 0",
        severity: Critical,
        probe: Probe::Sh("awk -F: '$3==0 && $1!=\"root\"{print $1}' /etc/passwd"),
        expect: Expect::Empty,
        risk: "Akun tambahan ber-UID 0 adalah pintu belakang yang umum.",
        attack: &["T1136.001"],
        fix: None,
        disrupts_access: false,
    },
    Check {
        id: "empty-password-accounts",
        title: "Tidak ada akun berkata sandi kosong",
        severity: Critical,
        probe: Probe::Sh("[ -r /etc/shadow ] || { echo 'butuh root' >&2; exit 1; }; awk -F: '$2==\"\"{print $1}' /etc/shadow"),
        expect: Expect::Empty,
        risk: "Akun bisa dipakai siapa saja.",
        attack: &["T1078.003"],
        fix: None,
        disrupts_access: false,
    },
    Check {
        id: "mandatory-access-control",
        title: "AppArmor atau SELinux aktif",
        severity: Medium,
        probe: Probe::Sh(
            "systemd-detect-virt --quiet --container 2>/dev/null && exit 3; \
             if [ \"$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)\" = Y ]; then echo aktif; \
             elif [ \"$(cat /sys/fs/selinux/enforce 2>/dev/null)\" = 1 ]; then echo aktif; else echo mati; fi",
        ),
        expect: Expect::OneOf(&["aktif"]),
        risk: "Layanan yang diretas tidak dibatasi aksesnya.",
        attack: &["T1068"],
        fix: None,
        disrupts_access: false,
    },
    sysctl!("aslr", "ASLR penuh", "kernel/randomize_va_space", "kernel.randomize_va_space", "2",
        "Eksploitasi memori jadi lebih mudah."),
    sysctl!("syncookies", "TCP SYN cookies aktif", "net/ipv4/tcp_syncookies", "net.ipv4.tcp_syncookies", "1",
        "Rentan terhadap banjir SYN."),
    sysctl!("protected-symlinks", "Perlindungan symlink aktif", "fs/protected_symlinks", "fs.protected_symlinks", "1",
        "Serangan symlink di direktori bersama bisa menaikkan hak."),
    sysctl!("protected-hardlinks", "Perlindungan hardlink aktif", "fs/protected_hardlinks", "fs.protected_hardlinks", "1",
        "Hardlink ke berkas orang lain bisa dipakai menaikkan hak."),
    sysctl!("accept-redirects", "ICMP redirect ditolak", "net/ipv4/conf/all/accept_redirects",
        "net.ipv4.conf.all.accept_redirects", "0", "Lalu lintas bisa dibelokkan penyerang di jaringan lokal."),
    Check {
        id: "kptr-restrict",
        title: "Alamat kernel disembunyikan",
        severity: Low,
        probe: Probe::Sh("cat /proc/sys/kernel/kptr_restrict"),
        expect: Expect::OneOf(&["1", "2"]),
        risk: "Alamat kernel membantu eksploitasi.",
        attack: &["T1068"],
        fix: Some("echo 'kernel.kptr_restrict = 1' > /etc/sysctl.d/60-moonronda-kptr.conf && sysctl -w kernel.kptr_restrict=1"),
        disrupts_access: false,
    },
];
