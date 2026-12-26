<div align="center">

<img src="apps/desktop/public/logo.svg" alt="Logo Moonronda" width="104">

# moonronda

**Ronda malam untuk komputer dan server Anda.**<br>
Pemantau keamanan untuk Linux, Windows, dan macOS, ditulis dengan Rust.

[![CI](https://github.com/Nocturnailed-Community/Moonronda/actions/workflows/ci.yml/badge.svg)](https://github.com/Nocturnailed-Community/Moonronda/actions/workflows/ci.yml)
[![Lisensi](https://img.shields.io/badge/lisensi-Apache--2.0-blue)](LICENSE)
![Status](https://img.shields.io/badge/status-pratinjau-orange)

[Pasang](#pasang-dari-sumber) · [Pemakaian](#pemakaian) · [VPS](#banyak-vps) · [OWASP](#scan-web-owasp) · [OSV](#kerentanan-osv) · [Hub](docs/hub.md) · [Konsep](docs/konsep.md)

<img src="docs/images/desktop.png" alt="Moonronda Desktop: halaman Ringkasan dengan data contoh" width="900">

</div>

Data tetap di perangkat atau Hub milik sendiri, tanpa telemetri. Moonronda **bukan antivirus**.

| Bagian | Untuk |
| --- | --- |
| **Desktop** | Ringkasan dan rincian temuan, dengan kentongan saat ada temuan baru |
| **CLI `ronda`** | Pemeriksaan, perbaikan dengan konfirmasi, integritas, inventaris, log |
| **Daemon `rondad`** | Meronda di latar, mencatat ke riwayat berantai hash |
| **Hub** | Dashboard banyak perangkat yang Anda host sendiri |
| **`ronda mcp`** | Agen AI membaca temuan, hanya baca |
| **[Banyak VPS](#banyak-vps)** | Pasang agen di beberapa server lewat SSH, pantau dari satu Hub |
| **[Scan web](#scan-web-owasp)** | Pemeriksaan pasif bergaya OWASP untuk domain atau IP Anda |
| **[Kerentanan](#kerentanan-osv)** | Paket Linux dicocokkan dengan OSV.dev; dependensi proyek dengan OSV-Scanner |

## Banyak VPS

Jalankan di mesin Hub, dengan paket rilis Linux yang sesuai arsitektur VPS:

```sh
sh scripts/add-vps.sh <paket-linux.tar.gz> <direktori-data-hub> root@vps1 root@vps2
```

Tiap VPS dipasang lewat SSH Anda sendiri dan didaftarkan ke Hub. Kunci SSH dan sandi tidak disimpan. Agen hanya
membuka koneksi keluar, dan Hub tidak bisa mengirim perintah ke server. SSH, panel, dan database bisa dibatasi hanya
lewat WireGuard. Skrip ini belum diuji di VPS sungguhan. Panduan: [docs/hub.md](docs/hub.md).

## Scan web (OWASP)

```sh
ronda web contoh.com 203.0.113.10:8080
```

Memeriksa HTTPS, HSTS, CSP dan header lain, cookie, CORS, versi server, daftar direktori, serta berkas terbuka
(`.env`, `.git`, `server-status`, `phpinfo`). Tersedia juga di aplikasi desktop, menu **Scan web**.

Ini sebagian kecil OWASP Top 10, **bukan uji penetrasi**: injeksi, autentikasi, dan logika aplikasi tidak diuji.
Pakai hanya untuk situs milik sendiri atau yang Anda berwenang memeriksanya.

## Kerentanan (OSV)

- **Paket Linux:** Hub mencocokkan paket dengan [OSV.dev](https://osv.dev) memakai advisory distro, dan menandai CVE
  di katalog CISA KEV. Didukung: Ubuntu, Debian, Rocky Linux, AlmaLinux. Matikan dengan `ronda-hub serve --no-vuln`.
- **Dependensi proyek:** [OSV-Scanner](https://github.com/google/osv-scanner) lewat `ronda tools`, mati secara bawaan
  dan hanya dijalankan jika checksum binernya cocok.
- Nama dan versi paket atau dependensi dikirim ke OSV.dev. Windows dan macOS belum dicek kerentanannya.

## Aplikasi desktop

Tauri + Vue, tampilan gelap dan terang: ringkasan, rincian tiap pemeriksaan, integritas, inventaris, riwayat, dan
scan web. Selama terbuka, aplikasi meronda berkala dan membunyikan kentongan untuk temuan baru, iramanya berbeda
tiap tingkat (kritis, tinggi, sedang, rendah). Bisa disenyapkan.

**Asisten AI (opsional):** penyedia kompatibel OpenAI (bawaan `ai.nocturnailed.com`, juga OpenAI, Anthropic,
Gemini, OpenCode, Ollama lokal, atau alamat sendiri). API key disimpan di brankas kredensial OS; data temuan
ditampilkan dulu dan hanya dikirim saat Anda menekan Kirim.

Aplikasi hanya membaca; perbaikan tetap dijalankan lewat `ronda fix`. Di Linux dibutuhkan WebKitGTK 4.1.

```sh
cd apps/desktop
npm ci
npm run tauri dev      # mode pengembangan
npm run tauri build    # installer untuk OS yang sedang dipakai
```

## Yang sudah ada

- Sekitar 22 pemeriksaan keamanan per OS, dengan risiko, ID MITRE ATT&CK, dan perintah perbaikan jika tersedia
- Integritas file dan persistensi (systemd, cron, PAM, `~/.ssh`, Run keys, Services, Scheduled Tasks, LaunchAgents, hosts)
- Inventaris: paket, port terbuka, ekstensi VS Code/Chrome/Edge, server MCP, dan hooks agen AI
- Log keamanan (journald, Event Log, Unified Log) dan deteksi gagal login berulang
- Daemon `rondad` (systemd, Windows Service, launchd), penyimpanan SQLite berantai hash, CLI `ronda`
- Moonronda Hub yang di-host sendiri: agen keluar-saja dengan mTLS dan dashboard web untuk banyak perangkat
- Cek kerentanan paket Linux (OSV.dev), scan web OWASP pasif, dan pemasangan banyak VPS (lihat di atas)
- `scripts/wg-protect.sh`: SSH, panel, dan database server hanya lewat WireGuard (lihat docs/hub.md)
- Adapter Lynis dan OSV-Scanner (mati secara bawaan)

Cara memakai Hub ada di [docs/hub.md](docs/hub.md).

![Dashboard Moonronda Hub dengan data contoh](docs/images/dashboard.jpg)

## Unduh

Ambil dari halaman [Releases](https://github.com/Nocturnailed-Community/Moonronda/releases) dan cocokkan dengan
`SHA256SUMS`. Semua berkas **belum ditandatangani**, jadi sistem akan memperingatkan.

| Aplikasi desktop | Berkas | Saat diperingatkan |
| --- | --- | --- |
| Windows | `moonronda-desktop-…-windows-x64.exe` atau `.msi` | SmartScreen: **More info** → **Run anyway** |
| macOS | `…-macos-apple-silicon.dmg` atau `…-macos-intel.dmg` | **System Settings** → **Privacy & Security** → **Open Anyway** |
| Linux | `…-linux-x64.AppImage`, `.deb`, atau `.rpm` | AppImage: `chmod +x` dulu |

Program baris perintah (`ronda`, `rondad`, `ronda-hub`) ada di paket `.zip` dan `.tar.gz`: ekstrak, lalu jalankan
`sudo sh scripts/install.sh` (Linux, macOS) atau `scripts\install.ps1` (PowerShell administrator).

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

## Panduan

[docs/panduan.md](docs/panduan.md): pasang, pemakaian, untuk developer (`ronda secrets`, `ronda deps`), untuk IT support
(`ronda report`), server, dan pemecahan masalah.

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
ronda agent join <berkas>     # hubungkan ke Hub (lihat docs/hub.md)
ronda web contoh.com          # periksa situs sendiri (header, HTTPS, berkas terbuka; OWASP)
ronda tools                   # jalankan alat tambahan yang diaktifkan
```

`ronda` bisa dipakai tanpa daemon. Jalankan dengan `sudo` atau sebagai Administrator agar semua
pemeriksaan bisa dibaca; yang tidak bisa diperiksa berstatus `?`, bukan lulus.
Daemon hanya melayani root/Administrator (dan pengguna yang menjalankannya).

## Keamanan dan batasannya

- IPC lewat Unix socket (identitas pemanggil diperiksa) atau named pipe ber-ACL. `rondad` tidak membuka port jaringan;
  ke Hub ia hanya membuka koneksi keluar dan mengabaikan isi jawabannya.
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
| `ronda-agent` | pengiriman laporan ke Hub |
| `ronda-daemon` | biner `rondad` |
| `ronda-cli` | biner `ronda` |
| `ronda-hub` | biner `ronda-hub`: penerima laporan, cek kerentanan, dashboard |

## Agen AI (MCP)

`ronda mcp` adalah server MCP lokal hanya-baca (temuan, inventaris, riwayat perangkat ini). Contoh di Claude Code:

```sh
claude mcp add --transport stdio moonronda -- ronda mcp
```

Data yang dibaca agen ikut terkirim ke penyedia model yang dipakainya, dan belum disamarkan. Tidak ada tool untuk
memperbaiki atau menjalankan perintah.

## Belum ada (roadmap)

Kerentanan Windows dan macOS (MSRC, Apple), MCP lewat Hub, blocklist DNS, notifikasi ke Telegram,
usulan perbaikan dan persetujuan, eBPF/ETW/Endpoint Security, firewall per aplikasi.

## Lisensi

[Apache-2.0](LICENSE).
