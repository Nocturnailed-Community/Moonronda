#!/bin/sh
# Uji Hub, agen di bawah systemd, Lynis, dan OSV-Scanner sungguhan. Untuk CI (Ubuntu), jalankan
# sebagai root setelah `cargo build --release`. Memasang paket dan mengubah sistem.
set -eu
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "Jalankan dengan sudo." >&2; exit 1; }

version=v2.8.1
sum=57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f
apt-get update -q && apt-get install -qy lynis
curl -fsSL -o /usr/local/bin/osv-scanner \
    "https://github.com/google/osv-scanner/releases/download/$version/osv-scanner_linux_amd64"
echo "$sum  /usr/local/bin/osv-scanner" | sha256sum -c -
chmod 755 /usr/local/bin/osv-scanner

# Bukan di /tmp: rondad memakai PrivateTmp.
work=$(mktemp -d /srv/ronda-e2e.XXXXXX)
chmod 755 "$work"
mkdir "$work/proyek"
echo "django==2.0.0" >"$work/proyek/requirements.txt"

./scripts/install.sh
hub=target/release/ronda-hub
token=$($hub --data "$work/hub" init --name 127.0.0.1 | sed -n 's/.*kata sandi: //p')
$hub --data "$work/hub" serve --no-vuln &
hub_pid=$!
trap 'kill $hub_pid; ./scripts/install.sh --uninstall; rm -rf "$work"' EXIT
sleep 2
$hub --data "$work/hub" enroll ci --label uji --out "$work/ci.json"
ronda agent join "$work/ci.json"

cat >/var/lib/moonronda/tools.json <<JSON
{"lynis": true,
 "osv_scanner": {"path": "/usr/local/bin/osv-scanner", "sha256": "$sum", "dirs": ["$work/proyek"]}}
JSON

page() {
    curl -fsS --cacert "$work/hub/ca.pem" -u "admin:$token" https://127.0.0.1:8443/device/ci
}

# Lewat rondad, supaya pembatasan systemd ikut teruji. Lynis butuh beberapa menit,
# lalu laporan berikutnya terkirim paling lambat 5 menit kemudian.
systemctl restart rondad
i=0
until page 2>/dev/null | grep -q 'osv-scanner:'; do
    i=$((i + 1))
    if [ $i -gt 72 ]; then
        ronda daemon events
        page
        echo "Hasil alat tidak sampai ke Hub" >&2
        exit 1
    fi
    sleep 10
done
page >"$work/page.html"
grep -q 'lynis:' "$work/page.html"
if grep -q 'gagal: ' "$work/page.html"; then
    cat "$work/page.html"
    echo "Ada alat yang gagal" >&2
    exit 1
fi
echo "Uji Hub lulus."
