#!/bin/sh
# Uji vpn-server.sh: klien dan "internet" di network namespace, server di host. Butuh root.
#   docker run --rm --privileged -v "$PWD/scripts:/s:ro" debian:bookworm sh /s/test-vpn-server.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
command -v wg >/dev/null || {
    apt-get update -qq >/dev/null
    apt-get install -y -qq wireguard-tools iptables iproute2 netcat-openbsd procps >/dev/null
}
klien_key=/etc/wireguard/uji-vpn.key
cleanup() {
    pkill -f "nc -l 2233" 2>/dev/null || true
    sh "$here/vpn-server.sh" uninstall >/dev/null 2>&1 || true
    ip netns del vklien 2>/dev/null || true
    ip netns del vnet 2>/dev/null || true
    rm -f "$klien_key"
}
trap cleanup EXIT
for ns in "vklien a 192.0.2" "vnet b 198.51.100"; do
    set -- $ns
    ip netns add "$1"
    ip link add "v$2" type veth peer name "p$2"
    ip link set "p$2" netns "$1"
    ip addr add "$3.1/24" dev "v$2" && ip link set "v$2" up
    ip netns exec "$1" sh -c "ip addr add $3.2/24 dev p$2; ip link set p$2 up; ip link set lo up"
done
# "Internet" tidak punya rute ke alamat VPN: balasan hanya sampai bila server melakukan NAT.
ip netns exec vnet sh -c 'while :; do nc -l 2233 </dev/null; done' >/dev/null 2>&1 &
sleep 1

pass() { echo "ok: $1"; }
fail() { echo "GAGAL: $1"; exit 1; }
run() { sh "$here/vpn-server.sh" "$@"; }
reach() { ip netns exec vklien nc -z -w 3 198.51.100.2 2233; }

k=$(wg genkey)
pub=$(echo "$k" | wg pubkey)
other=$(wg genkey | wg pubkey)
run setup 'salah' 192.0.2.1 2>/dev/null && fail "kunci ngawur diterima" || pass "tolak kunci ngawur"
run setup "$pub" 192.0.2.1 >/tmp/vpn-out
server_pub=$(sed -n 's/^PublicKey = //p' /tmp/vpn-out)
reach 2>/dev/null && fail "internet terjangkau tanpa VPN" || pass "tanpa VPN tidak terjangkau"

ip netns exec vklien sh -c "ip link add wg0 type wireguard && (umask 077; echo '$k' >$klien_key) &&
  wg set wg0 private-key $klien_key peer '$server_pub' endpoint 192.0.2.1:51821 allowed-ips 0.0.0.0/0 persistent-keepalive 1 &&
  ip addr add 10.78.0.2/32 dev wg0 && ip link set wg0 up && ip route add default dev wg0"
sleep 3
reach && pass "internet lewat VPN" || fail "tidak tembus lewat VPN"

run add "$other" >/tmp/vpn-add
grep -q '^Address = 10.78.0.3/32' /tmp/vpn-add && pass "perangkat kedua dapat alamat baru" || fail "alamat perangkat kedua"
run add "$other" 2>/dev/null && fail "kunci ganda diterima" || pass "tolak kunci ganda"
run remove "$pub" >/dev/null
sleep 2
reach 2>/dev/null && fail "perangkat yang dicabut masih tembus" || pass "akses dicabut"
grep -qxF "PublicKey = $other" /etc/wireguard/wg-vpn.conf || fail "perangkat lain ikut terhapus"
grep -q '^PostUp' /etc/wireguard/wg-vpn.conf && pass "konfigurasi lain utuh" || fail "konfigurasi rusak"

run uninstall >/dev/null
iptables -t nat -S | grep -q 10.78.0 && fail "aturan NAT tertinggal" || pass "uninstall bersih"
echo SEMUA LULUS
