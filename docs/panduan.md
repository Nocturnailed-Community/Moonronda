# Panduan Moonronda

Moonronda memeriksa keamanan dan kondisi komputer atau server. Ia **bukan antivirus**, dan hasil "lulus" hanya
berarti pemeriksaan itu lolos.

- [Pasang](#pasang)
- [Pemakaian sehari-hari](#pemakaian-sehari-hari)
- [Untuk developer](#untuk-developer)
- [Untuk IT support](#untuk-it-support)
- [Notifikasi](#notifikasi)
- [Server](#server)
- [Kalau ada masalah](#kalau-ada-masalah)

## Pasang

Aplikasi desktop dan paket siap pakai ada di halaman
[Releases](https://github.com/Nocturnailed-Community/Moonronda/releases); lihat [README](../README.md#unduh).

Atau pasang dari sumber (butuh Rust stabil dan compiler C):

```sh
git clone https://github.com/Nocturnailed-Community/Moonronda
cd Moonronda
cargo install --path crates/ronda-cli --locked     # perintah "ronda" saja
```

Untuk layanan latar (`rondad`) dan aplikasi desktop, lihat [README](../README.md).

## Pemakaian sehari-hari

```sh
ronda scan               # periksa keamanan
ronda fix <ID>           # tampilkan perintah, minta persetujuan, jalankan, cek ulang
ronda integrity          # pertama kali menyimpan keadaan awal, lalu melaporkan perubahan
ronda inventory          # paket, port, ekstensi, server MCP, hooks
ronda logs --hours 24    # log keamanan
```

| Status | Artinya |
| --- | --- |
| LULUS | Pemeriksaan itu lolos |
| GAGAL | Perlu ditangani; lihat risiko dan perintah perbaikannya |
| ? | Tidak bisa dibaca, sering karena bukan administrator/root |
| LEWAT | Tidak berlaku di perangkat ini |

Di aplikasi desktop, tekan **▶ Ronda**, lalu klik temuan untuk rinciannya. Aplikasi hanya membaca.

## Untuk developer

### Cegah kunci ikut ter-commit

```sh
ronda secrets              # folder saat ini
ronda secrets src .env     # folder atau berkas tertentu
```

Yang dicari: kunci privat, kunci AWS, token GitHub dan Slack, kunci API berawalan `sk-` dan Google, serta sandi
atau token yang ditulis langsung. Nilai tidak ditampilkan utuh. Keluar dengan kode 1 jika ada temuan.

Sebagai hook, simpan sebagai `.git/hooks/pre-commit` lalu `chmod +x`:

```sh
#!/bin/sh
git diff --cached --name-only --diff-filter=ACM -z | xargs -0 -r ronda secrets --
```

Hook ini membaca isi berkas di disk, bukan persis yang di-*stage*.

- Baris yang memang aman: tambahkan komentar `ronda:abaikan`.
- Kunci yang sudah pernah ter-commit harus **diganti**; menghapus barisnya tidak menghapus riwayat.
- Pencocokan pola bisa meleset. Tidak ada temuan bukan jaminan.
- Folder `node_modules`, `target`, `vendor`, `dist`, `build`, `.venv`, `.git` dan berkas di atas 1 MB dilewati.

### Cek dependensi

```sh
ronda deps                 # folder saat ini
ronda deps ../api --format json
```

Membaca `Cargo.lock`, `package-lock.json`, dan `requirements.txt` (`nama==versi`), lalu **mengirim nama dan versi
paket** ke [OSV.dev](https://osv.dev). Keluar dengan kode 1 jika ada yang rentan atau tidak ada yang terbaca.
Advisory "tidak dipelihara" juga dihitung; belum ada daftar pengecualian.

### Di CI

```yaml
- run: cargo install --git https://github.com/Nocturnailed-Community/Moonronda ronda-cli --locked
- run: ronda secrets
- run: ronda deps
```

### Periksa situs dan agen AI

```sh
ronda web staging.contoh.com     # header, HTTPS, cookie, berkas terbuka (pasif, bukan uji penetrasi)
claude mcp add --transport stdio moonronda -- ronda mcp
```

Periksa hanya situs milik sendiri atau yang Anda berwenang memeriksanya. Data yang dibaca agen AI lewat MCP ikut
terkirim ke penyedia modelnya.

## Untuk IT support

```sh
ronda report                      # tampilkan
ronda report --out laporan.md     # simpan (tidak menimpa berkas lama)
```

Atau menu **Bantuan IT** di aplikasi desktop. Isinya sistem, memori, disk, jaringan, port beserta programnya, dan
temuan keamanan yang gagal atau tidak diketahui. **Tidak ada yang dikirim otomatis.** Laporan memuat nama
perangkat, alamat IP, dan daftar program, jadi minta pengguna membacanya sebelum mengirim.

Untuk memantau banyak perangkat sekaligus, pakai [Hub](hub.md).

## Notifikasi

Temuan baru bisa dikirim ke Telegram, Discord, atau email.

- **Telegram:** buat bot lewat @BotFather, salin tokennya, kirim satu pesan ke bot itu, lalu ambil `chat.id` dari
  `https://api.telegram.org/bot<token>/getUpdates`.
- **Discord:** pengaturan channel → Integrations → Webhooks → salin URL.
- **Email:** server SMTP dan sandi aplikasi (bukan sandi utama). Port 465 memakai TLS langsung, lainnya STARTTLS.

Di desktop, isi lewat menu **Notifikasi**; rahasia disimpan di brankas kredensial OS. Di server, jalankan
`sudo ronda notify init`, isi `alerts.json`, lalu `sudo ronda notify test`. `rondad` memeriksa tiap menit.
Contoh isi berkas ada di [README](../README.md#notifikasi-telegram-discord-dan-email). Jika desktop dan daemon
sama-sama diatur, pesan bisa terkirim dua kali.

## Server

[docs/hub.md](hub.md) menjelaskan Hub, pemasangan banyak VPS, dan membatasi SSH serta database hanya lewat
WireGuard. Menu **Server** di desktop mengecek port dan menyiapkan perintahnya.

| Jenis | Cek port dan scan web | Agen dan WireGuard |
| --- | --- | --- |
| VPS, VM cloud, server fisik (Linux dengan SSH) | ya | ya |
| Server Windows atau macOS | ya | pasang manual dari sumber; skrip VPS dan WireGuard hanya Linux |
| Layanan terkelola tanpa SSH (hosting, PaaS, database terkelola) | ya | tidak |

Di cloud, periksa juga security group atau firewall di panel penyedia.

## Kalau ada masalah

| Gejala | Yang dicoba |
| --- | --- |
| Banyak status `?` | Jalankan sebagai Administrator atau dengan `sudo` |
| Aplikasi menulis "rondad tidak terhubung" | Layanan belum dipasang; aplikasi tetap bisa dipakai tanpanya |
| Aplikasi desktop tidak terbuka di Linux | Pasang WebKitGTK 4.1 |
| Windows atau macOS memperingatkan program tak dikenal | Binary belum ditandatangani; bangun sendiri dari sumber |
| "Address already in use" | Cari pemakai portnya lewat `ronda report` |
