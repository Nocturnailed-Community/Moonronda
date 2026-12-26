#!/bin/sh
# Pasang (atau copot dengan --uninstall) Moonronda di Linux atau macOS.
# Jalankan sebagai root dari paket rilis, atau setelah `cargo build --release`.
set -eu
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "Jalankan dengan sudo." >&2; exit 1; }
os=$(uname -s)
unit=/etc/systemd/system/rondad.service
plist=/Library/LaunchDaemons/id.moonronda.rondad.plist

if [ "${1:-}" = "--uninstall" ]; then
    if [ "$os" = Darwin ]; then
        launchctl bootout system "$plist" 2>/dev/null || true
        rm -f "$plist"
    else
        systemctl disable --now rondad 2>/dev/null || true
        rm -f "$unit"
    fi
    rm -f /usr/local/bin/ronda /usr/local/bin/rondad
    echo "Dicopot. Data di /var/lib/moonronda tidak dihapus."
    exit 0
fi

mkdir -p /usr/local/bin
# Paket rilis menaruh biner di akar; hasil build sendiri ada di target/release.
bin=.
[ -f ./rondad ] || bin=target/release
install -m 755 "$bin/ronda" "$bin/rondad" /usr/local/bin/

if [ "$os" = Darwin ]; then
    install -m 644 packaging/id.moonronda.rondad.plist "$plist"
    launchctl bootout system "$plist" 2>/dev/null || true
    launchctl bootstrap system "$plist"
elif [ -d /run/systemd/system ]; then
    install -m 644 packaging/rondad.service "$unit"
    systemctl daemon-reload
    systemctl enable rondad
    systemctl restart rondad
else
    echo "systemd tidak aktif: biner terpasang, jalankan rondad sendiri."
fi
echo "Selesai. Coba: sudo ronda scan"
