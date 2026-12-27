# Moonronda Hub

Satu Hub yang di-host sendiri mengumpulkan laporan dari server dan PC. Agen (`rondad`) hanya
membuka koneksi **keluar** ke Hub dengan mTLS, jadi tidak perlu port masuk baru di perangkat.
Hub tidak bisa mengirim perintah ke agen.

## Menyiapkan Hub

```sh
cargo build --release
sudo install -m 755 target/release/ronda-hub /usr/local/bin/
sudo ronda-hub --data /var/lib/moonronda-hub init --name hub.contoh.internal
sudo ronda-hub --data /var/lib/moonronda-hub serve
```

- `--name` adalah nama host atau IP yang dipakai agen untuk menghubungi Hub. Boleh lebih dari satu.
- `init` menampilkan kata sandi dashboard sekali saja (pengguna `admin`). Ganti dengan `ronda-hub token`.
- Port agen `8444` (mTLS) harus bisa dijangkau perangkat.
- Dashboard `8443` bawaan hanya mendengarkan di `127.0.0.1`. Buka lewat SSH tunnel
  (`ssh -L 8443:127.0.0.1:8443 hub`), atau ubah dengan `--web 0.0.0.0:8443` di jaringan tepercaya.
- Sertifikatnya dari CA milik Hub. Impor `ca.pem` ke browser, atau terima peringatannya.

Untuk menjalankannya sebagai layanan systemd dengan pengguna terbatas:

```sh
sudo useradd --system ronda-hub
sudo install -d -m 700 -o ronda-hub /var/lib/moonronda-hub
sudo -u ronda-hub ronda-hub --data /var/lib/moonronda-hub init --name hub.contoh.internal
sudo install -m 644 packaging/ronda-hub.service /etc/systemd/system/
sudo systemctl enable --now ronda-hub
```

Setelah itu jalankan semua perintah `ronda-hub` sebagai `sudo -u ronda-hub`, supaya berkas data
tidak berpindah milik ke root.

## Mendaftarkan perangkat

Di Hub:

```sh
sudo -u ronda-hub ronda-hub --data /var/lib/moonronda-hub enroll server-web --label produksi \
  --out /var/lib/moonronda-hub/server-web.ronda.json
```

Salin `server-web.ronda.json` ke perangkat dengan aman (berkas ini berisi kunci pribadi), lalu di
perangkat yang sudah dipasangi `rondad`:

```sh
sudo ronda agent join server-web.ronda.json
rm server-web.ronda.json
```

`rondad` mengirim laporan tiap 5 menit. `ronda agent send` memeriksa dan mengirim saat itu juga.
Perangkat yang tidak melapor lebih dari 15 menit ditandai offline.
Cabut akses dengan `ronda-hub revoke server-web`; `ronda agent leave` menghapus kunci di perangkat.

## Apa yang dikirim

Hasil pemeriksaan, inventaris (termasuk daftar paket), hasil alat tambahan, dan 500 event terakhir
(termasuk nama pengguna dan alamat IP dari log masuk). Semuanya hanya ke Hub milik Anda.

## Agen AI (MCP)

`ronda-hub mcp` adalah server MCP hanya-baca (stdio): daftar perangkat, temuan, kerentanan, dan event. Ia tidak
membuka port jaringan; dari komputer Anda, jalankan lewat SSH:

```sh
claude mcp add --transport stdio moonronda-hub -- ssh root@hub ronda-hub --data /var/lib/moonronda-hub mcp
```

Data yang dibaca agen (nama perangkat, temuan, event dengan nama pengguna dan alamat IP) dikirim ke penyedia
modelnya dan belum disensor.

## Kerentanan Windows dan macOS

- **Windows:** Hub membandingkan build perangkat (misalnya `10.0.26100.4061`) dengan build perbaikan di
  [Security Update Guide Microsoft](https://msrc.microsoft.com/update-guide) untuk 12 bulan terakhir.
- **macOS:** Hub membandingkan versi dengan rilis keamanan Apple dari [SOFA](https://sofa.macadmins.io),
  feed komunitas Mac Admins, dalam versi mayor yang sama.
- Hanya sistem operasinya; aplikasi tidak dicocokkan. Hub cuma mengunduh data, tidak mengirim apa pun
  tentang perangkat. Unduhan pertama dari Microsoft besar (puluhan MB per bulan data) dan bisa beberapa menit.
- Agen lama tidak melaporkan versi sistem: perbarui agennya.

## Kerentanan paket Linux

Hub mencocokkan paket sumber dan versinya dengan [OSV.dev](https://osv.dev), yang untuk distro
memakai advisory distro itu sendiri, sehingga backport tidak dianggap rentan. CVE yang ada di
katalog [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) ditandai dan
diurutkan paling atas.

| Distro | Status |
| --- | --- |
| Ubuntu, Debian, Rocky Linux, AlmaLinux | Didukung |
| Fedora dan lainnya | Belum: ditampilkan "belum didukung", bukan dianggap aman |

- Hub mengirim nama paket sumber, versi, dan rilis distro ke OSV.dev. Matikan dengan
  `ronda-hub serve --no-vuln`.
- Hasil diperiksa ulang jika paket berubah, atau tiap 12 jam. Pemeriksaan pertama bisa beberapa
  menit, terutama karena CVE kernel.
- Banyak CVE di daftar belum punya perbaikan dari distro; kolom "Diperbaiki di" menunjukkannya.
- ID ATT&CK pada kerentanan hanya perkiraan kasar: `T1190` untuk paket layanan jaringan pada
  perangkat yang punya port terbuka, `T1068` untuk kernel, sudo, dan polkit.
- Windows dan macOS belum dicek kerentanannya.

## Alat tambahan

Mati secara bawaan, dan hanya diatur di perangkat (Hub tidak bisa menyalakannya). Pasang alatnya
sendiri, lalu buat `tools.json` di direktori data perangkat (`/var/lib/moonronda` di Linux,
`C:\ProgramData\Moonronda` di Windows):

```json
{
  "lynis": true,
  "osv_scanner": {
    "path": "/usr/local/bin/osv-scanner",
    "sha256": "<hasil sha256sum dari biner yang sudah Anda verifikasi>",
    "dirs": ["/srv/aplikasi"]
  }
}
```

- Jalan sekali sehari lewat `rondad`, atau kapan saja dengan `sudo ronda tools`.
- **Lynis** (Linux) dicari hanya di direktori sistem, misalnya dari paket distro.
- **OSV-Scanner** hanya dijalankan jika checksum-nya cocok. Di Linux dan macOS binernya harus milik
  root, dan ia berjalan sebagai pemilik direktori (atau `nobody`), bukan root. Di Windows ia berjalan
  dengan hak daemon (SYSTEM), jadi pertimbangkan sebelum menyalakannya. OSV-Scanner mengirim daftar
  dependensi proyek ke OSV.dev.

## Batasan

- Dashboard hanya untuk membaca, dengan satu akun. Belum ada peran, MFA, atau jejak audit.
- Siapa pun yang menguasai direktori data Hub bisa mendaftarkan perangkat palsu dan membaca semua
  laporan. Simpan `ca-key.pem` baik-baik.
- Perangkat yang sudah diretas bisa melaporkan data palsu tentang dirinya sendiri, bukan tentang
  perangkat lain.
- Sertifikat server dan agen berlaku 2 tahun; belum ada pembaruan otomatis.

## Banyak VPS sekaligus

Di mesin Hub, setelah `ronda-hub init`, dengan paket rilis Linux yang sesuai arsitektur VPS:

```sh
sh scripts/add-vps.sh moonronda-<versi>-x86_64-unknown-linux-musl.tar.gz <direktori-data-hub> root@vps1 root@vps2
```

Tiap VPS dipasang lewat SSH Anda sendiri, didaftarkan ke Hub, lalu berkas pendaftarannya dihapus.

## Scan web (OWASP)

```sh
ronda web contoh.com 203.0.113.10:8080 --ssh root@203.0.113.10
```

Sebelum memindai, kepemilikan dibuktikan: semua alamat IP sasaran harus milik komputer ini, atau milik server
yang dimasuki lewat `--ssh` (kunci atau agen SSH; masuk sekali dulu untuk menerima host key). Bila tidak, tidak ada
yang dikirim ke sasaran. Domain di belakang CDN atau load balancer tidak bisa dibuktikan dengan cara ini.

Hanya beberapa permintaan GET: paksaan HTTPS, HSTS, CSP dan header lain, cookie, CORS, versi server, daftar
direktori, serta berkas terbuka (`.env`, `.git`, `server-status`, `phpinfo`). Ini sebagian kecil OWASP Top 10,
bukan uji penetrasi: injeksi, autentikasi, dan logika aplikasi tidak diuji. Pakai hanya untuk situs milik sendiri
atau yang Anda berwenang memeriksanya.

Agar diperiksa berkala dan tampil di dashboard Hub, tambahkan ke `tools.json` di salah satu perangkat:

```json
{ "web": ["contoh.com"], "web_ssh": "root@203.0.113.10" }
```

`web_ssh` tidak perlu bila situsnya ada di perangkat itu sendiri dengan IP publik terpasang di antarmukanya.
Kunci SSH-nya harus tersedia bagi akun yang menjalankan `rondad` (root atau SYSTEM).

## SSH, panel, dan database hanya lewat WireGuard

Untuk server Linux dengan `wireguard-tools` dan `nftables`. Koneksi aplikasi di komputer Anda tidak diubah:
hanya lalu lintas ke server itu yang masuk VPN. Siapkan dulu akses konsol dari penyedia VPS sebagai cadangan.

1. Di komputer Anda, pasang aplikasi WireGuard, buat tunnel kosong, lalu salin kunci publiknya.
2. Di server: `sudo sh wg-protect.sh setup <kunci-publik> <ip-publik-server>`, lalu impor konfigurasi yang
   dicetak dan sambungkan.
3. Masuk lewat `10.77.0.1`, lalu `sudo sh wg-protect.sh lock 22,5432` (port yang ingin ditutup dari internet).
4. Buka sesi SSH baru ke `10.77.0.1`, jalankan `sudo sh wg-protect.sh confirm`.

Tanpa konfirmasi, kunci batal sendiri dalam 5 menit. `unlock` melepasnya, `status` menampilkan keadaan.
Port yang diterbitkan Docker ikut ditutup. Layanan yang hanya perlu diakses lokal tetap sebaiknya
didengarkan di `127.0.0.1`.
