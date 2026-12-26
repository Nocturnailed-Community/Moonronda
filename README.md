# Moonronda

Pemantau keamanan dan kondisi sistem untuk Linux, Windows, dan macOS, ditulis dengan Rust.
Data tetap di perangkat sendiri, tanpa telemetri. Moonronda **bukan antivirus**.

Status: **v0.1 (MVP)**. Konsep lengkap ada di [docs/konsep.md](docs/konsep.md).

## Yang sudah ada

- Sekitar 22 pemeriksaan keamanan per OS, dengan risiko, ID MITRE ATT&CK, dan perintah perbaikan jika tersedia
- Integritas file dan persistensi (systemd, cron, PAM, `~/.ssh`, Run keys, Services, Scheduled Tasks, LaunchAgents, hosts)
- Inventaris: paket, port terbuka, ekstensi VS Code/Chrome/Edge, server MCP, dan hooks agen AI
- Log keamanan (journald, Event Log, Unified Log) dan deteksi gagal login berulang
- Daemon `rondad` (systemd, Windows Service, launchd), penyimpanan SQLite berantai hash, CLI `ronda`

## Pasang dari sumber

Butuh Rust stabil dan compiler C (Build Tools Visual Studio di Windows).

Linux dan macOS:

```sh
cargo build --release
sudo ./scripts/install.sh
```

Windows (PowerShell administrator):

```powershell
cargo build --release
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

Copot dengan `--uninstall` (Linux/macOS) atau `-Uninstall` (Windows).

## Pemakaian

```sh
ronda scan                    # pemeriksaan keamanan (--format json untuk mesin)
ronda fix <ID>                # tampilkan perintah, minta konfirmasi, jalankan, cek ulang
ronda fix --all               # tidak termasuk yang bisa memutus akses
ronda integrity               # pertama kali menyimpan baseline, lalu melaporkan perubahan
ronda inventory
ronda logs --hours 24
ronda events                  # riwayat; ronda verify memeriksa rantai hash
ronda daemon findings         # hasil dari rondad (ping, events, inventory, rescan)
```

`ronda` bisa dipakai tanpa daemon. Jalankan dengan `sudo` atau sebagai Administrator agar semua
pemeriksaan bisa dibaca; yang tidak bisa diperiksa berstatus `?`, bukan lulus.
Daemon hanya melayani root/Administrator (dan pengguna yang menjalankannya).

## Keamanan dan batasannya

- IPC lewat Unix socket (identitas pemanggil diperiksa) atau named pipe ber-ACL, tanpa port jaringan.
- Daemon tidak menerima perintah bebas dan tidak menjalankan perbaikan; `ronda fix` hanya menjalankan perintah dari katalog bawaan.
- Log sudo hanya mencatat nama program, bukan argumennya. Inventaris MCP tidak menyimpan argumen atau env.
- Rantai hash membantu mendeteksi catatan yang diubah, tetapi penyerang berhak root bisa menulis ulang seluruhnya,
  dan penghapusan event paling akhir tidak terdeteksi.
- Perubahan yang dilaporkan sekali menjadi baseline baru.
- Belum ada binary rilis bertanda tangan.

## Struktur

| Crate | Isi |
| --- | --- |
| `ronda-core` | model temuan dan event, potret integritas, trait `Collector` |
| `ronda-store` | SQLite dengan rantai hash |
| `ronda-ipc` | protokol daemon dan klien |
| `ronda-checks` | katalog pemeriksaan sebagai data |
| `ronda-linux`, `ronda-windows`, `ronda-macos` | kolektor per OS |
| `ronda-daemon` | biner `rondad` |
| `ronda-cli` | biner `ronda` |

## Belum ada (roadmap)

Hub dan agen mTLS, cek kerentanan (OSV, MSRC, KEV), adapter alat scan, server MCP, blocklist DNS,
usulan perbaikan dan persetujuan, GUI Tauri, eBPF/ETW/Endpoint Security, firewall per aplikasi.

## Lisensi

Belum ditentukan.
