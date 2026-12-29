#!/bin/sh
# Turn your own Linux VPS into a WireGuard VPN server: all traffic of your devices leaves from the VPS.
# Run as root on the server. Needs wireguard-tools and iptables.
#   sh vpn-server.sh setup <device-public-key> <server-public-address>
#   sh vpn-server.sh add <device-public-key>       # give one more device access
#   sh vpn-server.sh remove <device-public-key>    # take access away
#   sh vpn-server.sh status
#   sh vpn-server.sh uninstall
# Private keys stay on your devices; only public keys are typed here.
set -eu
iface=wg-vpn
net=10.78.0
udp=${RONDA_VPN_PORT:-51821}
conf=/etc/wireguard/$iface.conf

usage() { sed -n '2,10s/^# \{0,1\}//p' "$0" >&2; exit 2; }
die() { echo "$1" >&2; exit 1; }
has_systemd() { [ -d /run/systemd/system ]; }
valid_key() { printf '%s' "$1" | grep -Eq '^[A-Za-z0-9+/]{43}=$' || die "That is not a WireGuard public key."; }
installed() { [ -f "$conf" ] || die "Run 'setup' first."; }

# Print the configuration to import on the device with address $net.$1.
client() {
    endpoint=$(sed -n 's/^# Endpoint = //p' "$conf")
    server=$(sed -n 's/^PrivateKey = //p' "$conf" | wg pubkey)
    cat <<CLIENT

Import this on the device and put its own private key in the first line:

[Interface]
PrivateKey = <private-key-of-this-device>
Address = $net.$1/32, fd78::$1/128
DNS = 9.9.9.9

[Peer]
PublicKey = $server
Endpoint = $endpoint
# Everything goes through the VPN. IPv6 is captured too, so it cannot go around it.
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
CLIENT
}

setup() {
    key=${1:-} host=${2:-}
    valid_key "$key"
    case $host in "" | *[!A-Za-z0-9.:-]*) die "That is not a valid server address." ;; esac
    case $host in *:*) host="[$host]" ;; esac
    [ ! -e "$conf" ] || die "$conf exists. Use 'add' for another device, or 'uninstall' first."
    command -v wg-quick >/dev/null || die "Install wireguard-tools first."
    command -v iptables >/dev/null || die "Install iptables first."
    umask 077
    mkdir -p /etc/wireguard
    # Inserted at the top so Docker's or ufw's forward policy does not block the VPN.
    # Devices cannot reach each other.
    cat >"$conf" <<CONF
# Endpoint = $host:$udp
[Interface]
Address = $net.1/24
ListenPort = $udp
PrivateKey = $(wg genkey)
PostUp = sysctl -qw net.ipv4.ip_forward=1
PostUp = iptables -I FORWARD -i %i -j ACCEPT; iptables -I FORWARD -o %i -j ACCEPT; iptables -I FORWARD -i %i -o %i -j DROP
PostUp = iptables -t nat -A POSTROUTING -s $net.0/24 ! -o %i -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -o %i -j DROP; iptables -D FORWARD -o %i -j ACCEPT; iptables -D FORWARD -i %i -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -s $net.0/24 ! -o %i -j MASQUERADE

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
    echo "VPN server is running. Also open UDP $udp in your VPS provider's firewall."
    client 2
}

add() {
    key=${1:-}
    valid_key "$key"
    installed
    ! grep -qxF "PublicKey = $key" "$conf" || die "This device already has access."
    n=2
    while grep -qxF "AllowedIPs = $net.$n/32" "$conf"; do n=$((n + 1)); done
    [ "$n" -le 254 ] || die "No free addresses."
    wg set "$iface" peer "$key" allowed-ips "$net.$n/32"
    printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = %s.%s/32\n' "$key" "$net" "$n" >>"$conf"
    client "$n"
}

remove() {
    key=${1:-}
    valid_key "$key"
    installed
    grep -qxF "PublicKey = $key" "$conf" || die "No device has that key."
    wg set "$iface" peer "$key" remove
    umask 077
    awk -v line="PublicKey = $key" 'BEGIN { RS = ""; FS = "\n" }
        { for (i = 1; i <= NF; i++) if ($i == line) next; printf "%s%s\n", (n++ ? "\n" : ""), $0 }' \
        "$conf" >"$conf.new"
    mv "$conf.new" "$conf"
    echo "Access removed."
}

uninstall() {
    installed
    if has_systemd; then
        systemctl disable --now "wg-quick@$iface"
    else
        wg-quick down "$iface"
    fi
    rm -f "$conf"
    echo "VPN server removed. IP forwarding stays on until the next reboot."
}

[ "${1:-}" ] || usage
[ "$(id -u)" = 0 ] || die "Run as root."
case $1 in
    setup) shift; setup "$@" ;;
    add) shift; add "$@" ;;
    remove) shift; remove "$@" ;;
    status) wg show "$iface" 2>/dev/null || echo "The VPN server is not running." ;;
    uninstall) uninstall ;;
    *) usage ;;
esac
