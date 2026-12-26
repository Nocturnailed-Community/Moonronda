#!/bin/sh
# Uji wg-protect.sh dengan klien dan server di dua network namespace. Butuh root/--privileged.
#   docker run --rm --privileged -v "$PWD/scripts:/s:ro" debian:bookworm sh /s/test-wg-protect.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
command -v wg >/dev/null || {
    apt-get update -qq >/dev/null
    apt-get install -y -qq wireguard-tools nftables iproute2 netcat-openbsd >/dev/null
}
ip netns add klien
ip link add v0 type veth peer name v1
ip link set v1 netns klien
ip addr add 192.0.2.1/24 dev v0 && ip link set v0 up
ip netns exec klien sh -c 'ip addr add 192.0.2.2/24 dev v1; ip link set v1 up; ip link set lo up'
# Kunci klien ditaruh di /etc/wireguard: AppArmor Ubuntu baru melarang wg membaca /tmp.
klien_key=/etc/wireguard/uji-klien.key
(while :; do nc -l -p 2222 </dev/null || nc -l 2222; done) >/dev/null 2>&1 &
server=$!
# Proses latar dimatikan saat selesai; kalau tidak, pemanggil menunggu selamanya.
cleanup() {
    kill "$server" 2>/dev/null || true
    pkill -f "nc -l" 2>/dev/null || true
    pkill -f "nc 10.77.0.1" 2>/dev/null || true
    ip netns del klien 2>/dev/null || true
    ip link del wg-ronda 2>/dev/null || true
    rm -f "$klien_key"
}
trap cleanup EXIT
sleep 1

k=$(wg genkey)
pub=$(echo "$k" | wg pubkey)
run() { RONDA_WG_ROLLBACK=${R:-300} sh "$here/wg-protect.sh" "$@"; }
reach() { ip netns exec klien nc -z -w 2 "$1" 2222; }
pass() { echo "ok: $1"; }
fail() { echo "GAGAL: $1"; exit 1; }

run setup "$pub" 192.0.2.1 >/tmp/out
run lock 2222 2>/dev/null && fail "mengunci sebelum klien tersambung" || pass "tolak kunci tanpa handshake"

server_pub=$(sed -n 's/^PublicKey = //p' /tmp/out)
ip netns exec klien sh -c "ip link add wg0 type wireguard && (umask 077; echo '$k' >$klien_key) &&
  wg set wg0 private-key $klien_key peer '$server_pub' endpoint 192.0.2.1:51820 allowed-ips 10.77.0.1/32 persistent-keepalive 1 &&
  ip addr add 10.77.0.2/32 dev wg0 && ip link set wg0 up && ip route add 10.77.0.1/32 dev wg0"
sleep 3
reach 192.0.2.1 && pass "sebelum dikunci, alamat publik terbuka" || fail "server uji tidak terjangkau"

R=3 run lock 2222 >/dev/null
reach 192.0.2.1 && fail "alamat publik masih terbuka" || pass "alamat publik ditutup"
reach 10.77.0.1 && pass "lewat VPN terbuka" || fail "VPN tidak bisa mengakses"
sleep 5
reach 192.0.2.1 && pass "batal otomatis tanpa konfirmasi" || fail "rollback tidak jalan"

R=8 run lock 2222 >/dev/null
run confirm 2>/dev/null && fail "konfirmasi tanpa sesi VPN diterima" || pass "tolak konfirmasi tanpa sesi VPN"
# Sesi yang tetap terbuka lewat VPN, seperti SSH.
ip netns exec klien sh -c 'sleep 20 | nc 10.77.0.1 2222' >/dev/null 2>&1 &
sleep 2
run confirm >/dev/null && pass "konfirmasi lewat VPN" || fail "konfirmasi gagal"
sleep 9
reach 192.0.2.1 && fail "kunci hilang setelah konfirmasi" || pass "kunci bertahan"
run unlock >/dev/null
sleep 12
reach 192.0.2.1 && pass "unlock membuka kembali" || fail "unlock tidak membuka"
echo SEMUA LULUS
