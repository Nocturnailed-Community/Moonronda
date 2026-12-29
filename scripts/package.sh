#!/bin/sh
# Susun paket rilis: scripts/package.sh <target-triple>. Hasilnya di dist/.
set -eu
cd "$(dirname "$0")/.."
target=$1
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
name="moonronda-$version-$target"
exe=""
case $target in *windows*) exe=.exe ;; esac

mkdir -p "dist/$name/scripts" "dist/$name/docs"
for b in ronda rondad ronda-hub; do
    cp "target/$target/release/$b$exe" "dist/$name/"
done
cp -r packaging "dist/$name/"
cp scripts/install.sh scripts/install.ps1 scripts/add-vps.sh scripts/wg-protect.sh scripts/vpn-server.sh "dist/$name/scripts/"
cp README.md CHANGELOG.md "dist/$name/"
cp docs/hub.md "dist/$name/docs/"
[ -f LICENSE ] && cp LICENSE "dist/$name/"

cd dist
if [ -n "$exe" ]; then
    7z a -tzip "$name.zip" "$name" >/dev/null
else
    tar czf "$name.tar.gz" "$name"
fi
rm -rf "$name"
