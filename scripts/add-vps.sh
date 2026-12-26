#!/bin/sh
# Pasang agen Moonronda di beberapa VPS Linux dan hubungkan ke Hub, lewat SSH Anda sendiri.
# Jalankan di mesin Hub:
#   sh scripts/add-vps.sh <paket-linux.tar.gz> <direktori-data-hub> pengguna@host [pengguna@host ...]
# Kunci SSH dan sandi tidak disimpan. Pengguna di VPS harus root atau punya sudo.
set -eu
[ $# -ge 3 ] || { sed -n '2,5s/^# //p' "$0" >&2; exit 2; }
package=$1 data=$2
shift 2
[ -f "$package" ] || { echo "Paket tidak ditemukan: $package" >&2; exit 2; }
hub=${RONDA_HUB:-ronda-hub}
work=$(mktemp -d)
# Berkas pendaftaran berisi kunci pribadi perangkat: selalu dihapus.
trap 'rm -rf "$work"' EXIT INT TERM

failed=""
for target in "$@"; do
    case $target in
        -* | *[!A-Za-z0-9@._:-]*) echo "Alamat ditolak: $target" >&2; failed="$failed $target"; continue ;;
    esac
    name=$(printf '%s' "${target#*@}" | tr -c 'A-Za-z0-9-' '-')
    echo "== $target (perangkat: $name)"
    if remote=$(ssh "$target" 'mktemp -d') &&
        "$hub" --data "$data" enroll "$name" --label vps --out "$work/$name.ronda.json" &&
        scp -q "$package" "$target:$remote/paket.tar.gz" &&
        scp -q "$work/$name.ronda.json" "$target:$remote/daftar.json" &&
        ssh -t "$target" "cd '$remote' && tar xzf paket.tar.gz && s=\$(command -v sudo || true) &&
            \$s sh moonronda-*/scripts/install.sh && \$s ronda agent join daftar.json"; then
        echo "   berhasil"
    else
        echo "   GAGAL. Jika perangkat sudah terdaftar, cabut: ronda-hub revoke $name" >&2
        failed="$failed $target"
    fi
    [ -n "${remote:-}" ] && ssh "$target" "rm -rf '$remote'" || true
    remote=""
done
[ -z "$failed" ] || { echo "Gagal:$failed" >&2; exit 1; }
