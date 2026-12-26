#!/bin/sh
# Install the Moonronda agent on several Linux VPSs and connect them to the Hub, over your own SSH.
# Run on the Hub machine:
#   sh scripts/add-vps.sh <linux-package.tar.gz> <hub-data-dir> user@host [user@host ...]
# SSH keys and passwords are not stored. The user on each VPS must be root or have sudo.
set -eu
[ $# -ge 3 ] || { sed -n '2,5s/^# //p' "$0" >&2; exit 2; }
package=$1 data=$2
shift 2
[ -f "$package" ] || { echo "Package not found: $package" >&2; exit 2; }
hub=${RONDA_HUB:-ronda-hub}
work=$(mktemp -d)
# Berkas pendaftaran berisi kunci pribadi perangkat: selalu dihapus.
trap 'rm -rf "$work"' EXIT INT TERM

failed=""
for target in "$@"; do
    case $target in
        -* | *[!A-Za-z0-9@._:-]*) echo "Address rejected: $target" >&2; failed="$failed $target"; continue ;;
    esac
    name=$(printf '%s' "${target#*@}" | tr -c 'A-Za-z0-9-' '-')
    echo "== $target (device: $name)"
    if remote=$(ssh "$target" 'mktemp -d') &&
        "$hub" --data "$data" enroll "$name" --label vps --out "$work/$name.ronda.json" &&
        scp -q "$package" "$target:$remote/paket.tar.gz" &&
        scp -q "$work/$name.ronda.json" "$target:$remote/daftar.json" &&
        ssh -t "$target" "cd '$remote' && tar xzf paket.tar.gz && s=\$(command -v sudo || true) &&
            \$s sh moonronda-*/scripts/install.sh && \$s ronda agent join daftar.json"; then
        echo "   done"
    else
        echo "   FAILED. If the device is already enrolled, revoke it: ronda-hub revoke $name" >&2
        failed="$failed $target"
    fi
    [ -n "${remote:-}" ] && ssh "$target" "rm -rf '$remote'" || true
    remote=""
done
[ -z "$failed" ] || { echo "Failed:$failed" >&2; exit 1; }
