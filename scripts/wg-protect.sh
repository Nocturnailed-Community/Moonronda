#!/bin/sh
# Batasi SSH, panel, dan database server Linux agar hanya bisa diakses lewat WireGuard.
# Jalankan sebagai root di server. Butuh wireguard-tools dan nftables.
#   sh wg-protect.sh setup <kunci-publik-klien> <alamat-publik-server>
#   sh wg-protect.sh lock 22,5432      # berlaku 5 menit, batal sendiri jika tidak dikonfirmasi
#   sh wg-protect.sh confirm           # dari sesi SSH yang lewat VPN
#   sh wg-protect.sh unlock
#   sh wg-protect.sh status
set -eu
iface=wg-ronda
net=10.77.0
udp=${RONDA_WG_PORT:-51820}
conf=/etc/wireguard/$iface.conf
dir=/etc/moonronda
rules=$dir/wg-lock.nft
pid=/run/moonronda-wg-rollback.pid
unit=/etc/systemd/system/moonronda-wg-lock.service
rollback=${RONDA_WG_ROLLBACK:-300}

usage() { sed -n '2,9s/^# \{0,1\}//p' "$0" >&2; exit 2; }
die() { echo "$1" >&2; exit 1; }
has_systemd() { [ -d /run/systemd/system ]; }

cancel_rollback() {
    [ -f "$pid" ] || return 0
    kill "$(cat "$pid")" 2>/dev/null || true
    rm -f "$pid"
}

remove_rules() { nft delete table inet moonronda 2>/dev/null || true; }

setup() {
    key=${1:-} host=${2:-}
    printf '%s' "$key" | grep -Eq '^[A-Za-z0-9+/]{43}=$' || die "Kunci publik klien tidak valid."
    case $host in "" | *[!A-Za-z0-9.:-]*) die "Alamat publik server tidak valid." ;; esac
    [ ! -e "$conf" ] || die "$conf sudah ada; hapus dulu jika ingin membuat ulang."
    command -v wg-quick >/dev/null || die "Pasang dulu wireguard-tools."
    umask 077
    mkdir -p /etc/wireguard
    private=$(wg genkey)
    cat >"$conf" <<CONF
[Interface]
Address = $net.1/24
ListenPort = $udp
PrivateKey = $private

[Peer]
PublicKey = $key
AllowedIPs = $net.2/32
CONF
    if has_systemd; then
        systemctl enable --now "wg-quick@$iface"
    else
        wg-quick up "$iface"
    fi
    if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
        ufw allow "$udp/udp"
    fi
    cat <<CLIENT

WireGuard aktif. Pastikan UDP $udp juga dibuka di firewall penyedia VPS.
Impor konfigurasi ini di komputer Anda, lalu isi PrivateKey milik Anda:

[Interface]
PrivateKey = <kunci-pribadi-klien>
Address = $net.2/32

[Peer]
PublicKey = $(printf '%s' "$private" | wg pubkey)
Endpoint = $host:$udp
# Hanya lalu lintas ke server ini yang lewat VPN.
AllowedIPs = $net.1/32
PersistentKeepalive = 25

Setelah tersambung, masuk lewat $net.1 lalu jalankan: sh wg-protect.sh lock <port>
CLIENT
}

lock() {
    ports=${1:-}
    printf '%s' "$ports" | grep -Eq '^[0-9]{1,5}(,[0-9]{1,5})*$' || die "Contoh: lock 22,5432"
    for p in $(echo "$ports" | tr , ' '); do
        [ "$p" -ge 1 ] && [ "$p" -le 65535 ] || die "Port tidak valid: $p"
    done
    [ -f "$conf" ] || die "Jalankan 'setup' dulu."
    # Tanpa handshake berarti klien belum pernah tersambung: mengunci sekarang akan mengunci Anda.
    wg show "$iface" latest-handshakes | awk '$2 > 0 { ok = 1 } END { exit !ok }' ||
        die "Klien belum tersambung ke VPN. Sambungkan dulu, baru kunci."
    mkdir -p "$dir"
    # Rantai forward menutup port yang diterbitkan Docker, yang tidak melewati rantai input.
    cat >"$rules" <<NFT
table inet moonronda
delete table inet moonronda
table inet moonronda {
    chain input {
        type filter hook input priority -10; policy accept;
        iifname != { "lo", "$iface" } tcp dport { $ports } drop
    }
    chain forward {
        type filter hook forward priority -10; policy accept;
        iifname "docker*" accept
        iifname "br-*" accept
        meta l4proto tcp iifname != "$iface" ct status dnat ct original proto-dst { $ports } drop
    }
}
NFT
    cancel_rollback
    nft -f "$rules"
    # Koneksi yang sudah terbuka ikut terputus kecuali lewat VPN; rollback tetap jalan sendiri.
    nohup sh -c "sleep $rollback; nft delete table inet moonronda" >/dev/null 2>&1 &
    echo $! >"$pid"
    cat <<MSG
Port $ports sekarang hanya lewat VPN, sementara $rollback detik.
Buka sesi SSH BARU ke $net.1, lalu jalankan: sh wg-protect.sh confirm
Jika tidak dikonfirmasi, aturan dibatalkan otomatis.
MSG
}

confirm() {
    [ -f "$rules" ] && nft list table inet moonronda >/dev/null 2>&1 ||
        die "Tidak ada kunci yang menunggu konfirmasi (mungkin sudah batal otomatis)."
    # Bukti akses: ada koneksi TCP aktif yang datang dari alamat VPN klien.
    ss -Htn state established | awk '{ print $NF }' | grep -q "^\[\{0,1\}\(::ffff:\)\{0,1\}$net\.2" ||
        die "Belum ada sesi lewat VPN. Masuk dulu ke $net.1, baru konfirmasi."
    cancel_rollback
    if has_systemd; then
        cat >"$unit" <<UNIT
[Unit]
Description=Moonronda: layanan server hanya lewat WireGuard
After=nftables.service ufw.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$(command -v nft) -f $rules
ExecStop=$(command -v nft) delete table inet moonronda

[Install]
WantedBy=multi-user.target
UNIT
        systemctl daemon-reload
        systemctl enable moonronda-wg-lock.service
        echo "Dikonfirmasi dan berlaku setelah reboot."
    else
        echo "Dikonfirmasi. Tanpa systemd, muat $rules sendiri setelah reboot."
    fi
}

unlock() {
    cancel_rollback
    if has_systemd && [ -f "$unit" ]; then
        systemctl disable moonronda-wg-lock.service
        rm -f "$unit"
        systemctl daemon-reload
    fi
    remove_rules
    rm -f "$rules"
    echo "Kunci dilepas. WireGuard tetap aktif."
}

[ "${1:-}" ] || usage
[ "$(id -u)" = 0 ] || die "Jalankan sebagai root."
case $1 in
    setup) shift; setup "$@" ;;
    lock) shift; lock "$@" ;;
    confirm) confirm ;;
    unlock) unlock ;;
    status)
        wg show "$iface" 2>/dev/null || echo "WireGuard belum aktif."
        nft list table inet moonronda 2>/dev/null || echo "Tidak ada port yang dikunci."
        ;;
    *) usage ;;
esac
