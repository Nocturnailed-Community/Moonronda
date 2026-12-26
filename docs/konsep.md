# Konsep Moonronda: pemantau keamanan Linux, Windows, dan macOS

Dec 26, 2026 · @Muhammad Ikhwan Fathulloh

## Ringkasan

Moonronda adalah platform pemantau keamanan dan kondisi sistem Linux, Windows, dan macOS yang ditulis dengan Rust. Ia bisa dipakai di satu perangkat atau mengelola banyak sistem, memeriksa kerentanan, dan membantu perbaikan lewat agen AI seperti Claude Code, OpenCode, Codex, atau Qwen Code. Ia bukan antivirus.

Inspirasinya [SumoGuard](https://sumoguard.app/), alat serupa untuk macOS. Yang diambil hanya idenya: nama, tampilan, dan teks dibuat sendiri. Di macOS, Moonronda menjadi pesaing langsungnya, dengan pembeda pada dukungan lintas OS dan Hub.

- **Pengguna awal:** developer, tim IT dan DevOps perusahaan, UMKM, penyedia jasa IT, pemilik VPS, sekolah dan kampus.
- **Janji utama:** data tetap di perangkat atau Hub milik sendiri, tanpa telemetri. Integrasi agen AI bersifat opsional dan mengirim data temuan ke penyedia model.
- **Pembeda:** satu produk untuk tiga OS, Bahasa Indonesia sejak awal, dan inventaris alat AI (server MCP, hooks).
- **Pesaing terdekat:** [Portmaster](https://www.helpnetsecurity.com/2025/12/03/portmaster-open-source-application-firewall/) dan OpenSnitch kuat di firewall aplikasi. Moonronda sebaiknya unggul di pemeriksaan konfigurasi dan pelacakan perubahan lebih dulu.

## Fitur dan padanan per OS

Sebagian besar fitur bisa dibuat di kedua OS, tetapi izin aplikasi tidak setara dengan macOS.

| Fitur | Linux | Windows | macOS | Tahap |
| --- | --- | --- | --- | --- |
| Pemeriksaan keamanan | SSH, firewall, sudoers, LUKS, Secure Boot, update paket | Defender, Firewall, BitLocker, UAC, RDP, Windows Update | SIP, Gatekeeper, FileVault, Firewall, Remote Login, update | MVP |
| Integritas file | systemd unit, cron, `~/.ssh`, PAM, `/etc/hosts` | Run keys, Scheduled Tasks, Services, Startup, hosts | LaunchAgents, LaunchDaemons, Login Items, `~/.ssh`, hosts | MVP |
| Inventaris | dpkg/rpm, Flatpak, port terbuka, ekstensi, MCP | Program terpasang, winget, port, ekstensi, MCP | Aplikasi, Homebrew, port, ekstensi, MCP | MVP |
| Log keamanan | journald: sudo, SSH, gagal login | Event Log: logon, RDP, akun baru | Unified Log: sudo, SSH, gagal login | MVP |
| Monitor jaringan | eBPF, cadangan `/proc` | ETW | Network Extension | v0.2 |
| Cek unduhan | SHA-256, tipe file, asal jika tersedia | SHA-256, Authenticode, Mark-of-the-Web | SHA-256, tanda tangan kode, notarization, atribut quarantine | v0.2 |
| Kamera dan mikrofon | PipeWire dan `/dev/video*`, cakupan terbatas | Registry CapabilityAccessManager | Cakupan terbatas, perlu diuji | v0.3 |
| Izin aplikasi | Hanya Flatpak dan Snap | Kamera, mikrofon, lokasi | Terbatas karena TCC dilindungi sistem | v0.3 |
| Firewall per aplikasi | nftables dan eBPF | WFP | Network Extension content filter | v1.0 |
| Insiden dan notifikasi | Gabungan event, Telegram opsional | Sama | Sama | v0.2 |

Setiap pemeriksaan yang gagal menampilkan risiko, perintah perbaikan persis, tombol jalankan, lalu cek ulang. Perbaikan yang bisa memutus akses, misalnya SSH di server jarak jauh, tidak masuk “Perbaiki semua”.

## Arsitektur

Satu inti Rust dipakai bersama, dan hanya lapisan kolektor yang berbeda per OS.

![Diagram: Hanya daemon yang berjalan dengan hak tinggi (arsitektur Moonronda)](images/chart-ce3048d24a3c441c.png)

+ Aplikasi desktop (Tauri + Vue) · hak pengguna biasa
+ CLI ronda · untuk server tanpa GUI
+ Unix socket atau named pipe
+ rondad (systemd, Windows Service, atau launchd) (highlighted) · penjadwal, mesin aturan, korelasi insiden · penyimpanan lokal SQLite dengan rantai hash
+ Kolektor Linux · eBPF (Aya), fanotify · journald, nftables
+ Kolektor Windows · ETW, Event Log, Registry · WFP lewat windows-rs
+ Kolektor macOS · Endpoint Security · Unified Log, pf
+ Aplikasi desktop (Tauri + Vue) ↔ rondad (systemd, Windows Service, atau launchd)
+ CLI ronda ↔ rondad (systemd, Windows Service, atau launchd)
+ rondad (systemd, Windows Service, atau launchd) → Kolektor Linux
+ rondad (systemd, Windows Service, atau launchd) → Kolektor Windows
+ rondad (systemd, Windows Service, atau launchd) → Kolektor macOS

```text
moonronda/
  crates/
    ronda-core        # model event, aturan, insiden
    ronda-store       # SQLite (rusqlite)
    ronda-ipc         # protokol daemon dan klien
    ronda-checks      # pemeriksaan sebagai data + kode
    ronda-linux       # kolektor Linux
    ronda-linux-ebpf  # program eBPF
    ronda-windows     # kolektor Windows
    ronda-macos       # kolektor macOS
    ronda-daemon      # biner rondad
    ronda-cli         # biner ronda
  apps/desktop        # Tauri 2 + Vue
```

Semua kolektor memenuhi satu trait, sehingga mesin aturan tidak perlu tahu OS-nya:

```rust
trait Collector: Send {
    fn name(&self) -> &'static str;
    fn run(self: Box<Self>, tx: Sender<Event>) -> anyhow::Result<()>;
}
```

- **Linux:** [Aya](https://github.com/aya-rs/aya) memungkinkan program eBPF ditulis penuh dengan Rust. fanotify dapat menunjukkan proses yang mengubah file.
- **Windows:** ETW bisa dibaca lewat [ferrisetw](https://github.com/daladim/ferrisetw). Versi awal tidak memakai driver kernel sendiri.
- **macOS:** pemantauan proses dan file memakai Endpoint Security, yang [entitlement-nya harus diminta ke Apple](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client). Binding Rust tersedia di [endpoint-sec](https://docs.rs/crate/endpoint-sec/0.4.3/source/README.md) (Apache-2.0 atau MIT). Daemon berjalan lewat launchd.
- **Lisensi:** crate [windows-wfp](https://docs.rs/crate/windows-wfp/0.1.0/source/README.md) berlisensi GPL-2.0. Kalau Moonronda memakai Apache-2.0, panggil WFP langsung lewat windows-rs.

## Manajemen banyak sistem

Satu Hub yang di-host sendiri mengumpulkan kondisi semua server dan PC. Agen hanya membuka koneksi keluar ke Hub dengan mTLS, jadi tidak perlu port masuk baru di tiap mesin.

![Diagram: Agen AI mengusulkan, admin yang menyetujui (manajemen banyak sistem dan alur perbaikan)](images/chart-f085915613baa3d8.png)

+ Agen AI (Claude Code, Codex, dll.) · di laptop admin, lewat MCP
+ Admin · menyetujui di dashboard web
+ Moonronda Hub (di server sendiri) (highlighted) · daftar perangkat, temuan, basis data kerentanan, jejak audit
+ Server Linux · agen rondad
+ PC Windows · agen
+ Mac · agen rondad
+ Agen AI (Claude Code, Codex, dll.) ↔ Moonronda Hub (di server sendiri): baca temuan, usulkan perbaikan
+ Admin → Moonronda Hub (di server sendiri): setuju atau tolak
+ Moonronda Hub (di server sendiri) ↔ Server Linux
+ Moonronda Hub (di server sendiri) ↔ PC Windows
+ Moonronda Hub (di server sendiri) ↔ Mac

- **Inventaris armada:** OS, paket, port, dan layanan, dikelompokkan dengan label seperti produksi, kantor, atau klien.
- **Kondisi:** online atau tidak, disk, CPU, memori, service gagal, update tertunda, dan sertifikat TLS yang hampir habis.
- **Skor dan prioritas:** perangkat diurutkan menurut temuan paling berbahaya.
- **Hak akses:** peran pembaca, operator, dan penyetuju, dengan jejak audit.
- **Organisasi terpisah:** tiap klien punya data sendiri, berguna untuk penyedia jasa IT.

## Cek kerentanan

Hub mencocokkan inventaris paket dengan basis data kerentanan, tanpa memindai atau menyerang jaringan.

| Sumber | Dipakai untuk |
| --- | --- |
| [OSV.dev](https://osv.dev/blog) | Paket distro Linux yang didukung dan pustaka open source |
| Microsoft Security Update Guide (MSRC) | Patch Windows dan produk Microsoft |
| Katalog CISA KEV | Menandai CVE yang sudah dieksploitasi |
| Catatan rilis keamanan Apple | Patch macOS dan aplikasi Apple |

- **Prioritas:** KEV lebih dulu, lalu layanan yang terbuka ke jaringan, lalu skor CVSS.
- **Backport distro:** versi dibandingkan dengan advisory distro, bukan versi upstream, agar tidak salah alarm.
- **Aplikasi pihak ketiga di Windows:** pencocokan nama dan versi kurang pasti, jadi hasilnya diberi label tingkat keyakinan.

## Blokir tracker, iklan, judol, dan situs berbahaya

Seperti fitur blocklist di [SumoGuard](https://sumoguard.app/), Moonronda memblokir domain dan IP secara otomatis setelah kategorinya diaktifkan. Versi awal memakai DNS filter lokal, tanpa menunggu firewall per aplikasi.

| Kategori | Calon sumber | Bawaan |
| --- | --- | --- |
| Malware dan phishing | [HaGeZi](https://github.com/hagezi/dns-blocklists) Threat Intelligence, [URLhaus](https://urlhaus.abuse.ch/api/) | Aktif |
| Tracker | HaGeZi | Dipilih pengguna |
| Iklan | HaGeZi, StevenBlack | Dipilih pengguna |
| Judol | [TrustPositif (kompilasi komunitas)](https://github.com/alsyundawy/TrustPositif-archive1), HaGeZi Gambling | Dipilih pengguna atau kebijakan organisasi |
| Daftar sendiri | Domain, IP, atau CIDR dari admin | Kosong |

Cara kerjanya:

1. Daftar diunduh utuh dan dicocokkan di perangkat, sehingga riwayat browsing tidak dikirim ke mana pun.
2. Domain diperiksa di resolver lokal. IP diblokir lewat nftables di Linux, WFP di Windows, dan pf di macOS.
3. Daftar disimpan dalam struktur ringkas seperti FST (crate `fst`), karena daftar judol bisa berisi jutaan domain.
4. Hub mengatur kebijakan per grup, misalnya kantor, sekolah, atau server.

Pengaman:

- Allowlist selalu menang, dan tersedia “izinkan 10 menit”.
- Tiap blokir mencatat domain, kategori, dan daftar asalnya, serta bisa dilaporkan sebagai salah blokir.
- Pembaruan daftar yang rusak atau tiba-tiba membengkak ditolak, lalu versi sebelumnya dipakai.
- Jika resolver mati, DNS kembali ke pengaturan semula agar internet tidak putus.

Batasannya:

- Aplikasi yang memakai DNS over HTTPS atau VPN bisa melewati filter. Kebijakan organisasi dapat memblokir resolver DoH yang dikenal.
- Iklan yang satu domain dengan kontennya, seperti di YouTube, tidak tertangkap.
- Blokir IP bisa ikut memutus situs lain yang berbagi CDN.
- HaGeZi berlisensi GPL-3.0, dan URLhaus memerlukan Auth-Key serta bisa berbayar untuk pemakaian komersial. Unduh dari sumbernya, jangan dibundel, dan cek syaratnya sebelum menjual Hub.

## MITRE ATT&CK dan threat modelling

Setiap temuan diberi ID teknik [ATT&CK](https://attack.mitre.org/resources/updates/), sehingga admin tahu serangan apa yang dimungkinkan. Pemetaan mengacu ke v20 (Oktober 2026), dan versi datanya disimpan di tiap temuan.

| Temuan | Teknik ATT&CK |
| --- | --- |
| Service systemd atau Windows Service baru | T1543.002, T1543.003 |
| Cron atau Scheduled Task baru | T1053.003, T1053.005 |
| Run key baru | T1547.001 |
| Kunci SSH baru di `authorized_keys` | T1098.004 |
| Gagal login berulang | T1110 |
| Aturan sudo berubah | T1548.003 |
| Layanan publik dengan CVE | T1190 |

Threat model dibuat per grup aset, misalnya server web:

1. Ambil aset, port terbuka, akun, dan alur data dari inventaris.
2. Admin menandai aset penting dan batas kepercayaan.
3. Ancaman disusun dengan STRIDE, lalu dikaitkan ke teknik ATT&CK.
4. Tiap ancaman diberi mitigasi, pemilik, dan status.
5. Perubahan inventaris, misalnya port baru, menandai model untuk ditinjau ulang.

Agen AI dapat membuat draf, tetapi admin yang memvalidasi. Hasilnya bisa diekspor sebagai layer ATT&CK Navigator. Peta yang penuh warna bukan bukti bahwa semua teknik terdeteksi.

## Alat scan tambahan

Moonronda tidak menulis ulang semua pemindai. Ia menjalankan alat yang sudah ada lewat adapter, lalu menyatukan hasilnya dalam satu format temuan.

| Alat | Kegunaan | OS | Tahap |
| --- | --- | --- | --- |
| Lynis | Audit hardening | Linux | v0.2 |
| OSV-Scanner | Kerentanan dependensi proyek | Linux, Windows | v0.2 |
| OpenSCAP | Kepatuhan profil CIS atau STIG | Linux | v0.4 |
| HardeningKitty | Audit hardening | Windows | v0.4 |
| osquery | Kueri inventaris | Linux, Windows | v0.4 |
| Trivy | Container, image, dan IaC | Linux, Windows | v0.4 |
| Gitleaks | Rahasia yang bocor di repo | Linux, Windows | v0.4 |
| YARA-X dan ClamAV | Pencocokan pola malware | Linux, Windows | v0.5 |
| Sigma | Aturan deteksi untuk log | Linux, Windows | v0.5 |
| Nmap dan Nuclei | Scan jaringan dan web aktif | Linux, Windows | v1.0 |

- **Rantai pasok:** pemindai juga bisa disusupi, seperti [Trivy pada Maret 2026](https://www.aquasec.com/blog/trivy-supply-chain-attack/). Kunci versinya, verifikasi checksum atau tanda tangan, dan jalankan dengan hak sekecil mungkin.
- **Lisensi:** Nmap membatasi redistribusi dalam [produk proprietary](https://nmap.org/npsl/), jadi biarkan pengguna memasangnya sendiri. Lisensi alat lain juga dicek sebelum dibundel.
- **Scan aktif:** mati secara bawaan, hanya untuk target dalam daftar yang diizinkan pemiliknya, dan tidak bisa dipicu agen AI tanpa persetujuan.

## Integrasi agen AI (MCP)

Perintah `ronda mcp` menjadi server MCP lokal yang menghubungkan agen AI ke Hub. Karena memakai standar MCP, Claude Code, OpenCode, Codex CLI, Qwen Code, dan klien MCP lain bisa memakainya. Di Claude Code, pendaftarannya memakai [`claude mcp add`](https://code.claude.com/docs/en/mcp):

```bash
claude mcp add --transport stdio moonronda -- ronda mcp --hub https://hub.contoh.internal
```

[OpenCode](https://opencode.ai/docs/mcp-servers/) dan [Codex CLI](https://developers.openai.com/codex/mcp) punya perintah serupa:

```bash
opencode mcp add moonronda -- ronda mcp --hub https://hub.contoh.internal
codex mcp add moonronda -- ronda mcp --hub https://hub.contoh.internal
```

[Qwen Code](https://qwenlm.github.io/qwen-code-docs/en/users/features/mcp/) membacanya dari `.qwen/settings.json`. Klien MCP lain umumnya memakai bentuk serupa, dengan nama file yang berbeda:

```json
{
  "mcpServers": {
    "moonronda": {
      "command": "ronda",
      "args": ["mcp", "--hub", "https://hub.contoh.internal"]
    }
  }
}
```

| Tool MCP | Fungsi | Mengubah sistem? |
| --- | --- | --- |
| `list_hosts` | Daftar perangkat dan kondisinya | Tidak |
| `list_findings` | Temuan dan CVE, bisa disaring | Tidak |
| `get_finding` | Bukti, risiko, dan saran perbaikan | Tidak |
| `propose_fix` | Membuat usulan perbaikan di Hub | Tidak, menunggu persetujuan |
| `request_rescan` | Cek ulang satu perangkat | Tidak |

Alurnya: admin meminta “bereskan temuan kritis di server web”, agen AI membaca temuan lalu membuat usulan. Admin menyetujui di dashboard, agen moonronda menjalankan, lalu memindai ulang. Perbaikan yang rumit dibuat sebagai skrip atau playbook Ansible di repo untuk direview.

Batas pengaman:

- Tidak ada tool untuk menjalankan perintah bebas, dan persetujuan tidak bisa diberikan lewat MCP.
- Nama host, log, dan nama paket diperlakukan sebagai data tak tepercaya, karena bisa disisipi instruksi ([prompt injection](https://code.claude.com/docs/en/mcp)).
- Admin jangan memberi sesi ini akses SSH langsung ke produksi, karena itu melewati persetujuan.
- Data temuan yang dibaca agen AI dikirim ke penyedia model yang dipakainya, kecuali modelnya berjalan lokal. Integrasi ini mati secara bawaan, dan rahasia serta IP bisa disamarkan. Pengaturan izin tiap klien berbeda, jadi batas pengaman ditegakkan di server dan Hub.

## Keamanan dan privasi aplikasi ini

Daemon berjalan sebagai root atau SYSTEM, jadi ia sendiri target serangan.

- GUI tidak pernah berjalan dengan hak tinggi.
- IPC memeriksa identitas pemanggil, lewat `SO_PEERCRED` di Linux, ACL named pipe di Windows, dan kredensial peer di macOS.
- Daemon hanya menjalankan aksi dari daftar tetap, bukan perintah bebas dari klien.
- Parser untuk data tak tepercaya diuji dengan fuzzing.
- Rilis ditandatangani, dan pembaruan otomatis mati secara bawaan.
- Log hanya mencatat nama perintah, bukan argumen yang bisa berisi rahasia.
- Rantai hash membantu mendeteksi catatan yang diubah. Penyerang dengan hak root tetap bisa mengakalinya, dan ini perlu ditulis terbuka.

## MVP dan roadmap

MVP cukup mencakup pemeriksaan keamanan, integritas file, dan inventaris, karena armada dan cek kerentanan bergantung padanya. Firewall ditunda karena paling rawan memutus jaringan pengguna.

| Tahap | Isi | Selesai jika |
| --- | --- | --- |
| MVP (v0.1) | CLI dan daemon, sekitar 20 pemeriksaan per OS, integritas file, inventaris, log keamanan | Terpasang bersih di Ubuntu LTS, Fedora, dan Windows 11 |
| v0.2 | Hub dasar, agen mTLS, dashboard web, cek kerentanan paket Linux, ID ATT&CK, adapter Lynis dan OSV-Scanner | 5 sampai 10 perangkat terpantau dari satu dashboard |
| v0.3 | Server MCP hanya baca untuk agen AI, kerentanan Windows, notifikasi, blocklist lewat DNS filter | Claude Code, OpenCode, Codex, dan Qwen Code bisa merangkum temuan kritis dengan benar |
| v0.4 | Usulan perbaikan, persetujuan, jejak audit, peran pengguna, threat model, adapter OpenSCAP, Trivy, dan lainnya | Tidak ada perubahan sistem tanpa persetujuan tercatat |
| v0.5 | GUI Tauri, monitor jaringan, cek unduhan, kamera/mikrofon | Batasan tiap OS tertulis di aplikasi |
| v0.6 | Agen macOS: pemeriksaan, integritas file, inventaris, log. Endpoint Security dan Network Extension menyusul setelah entitlement siap | Aplikasi ternotarisasi terpasang bersih dan Mac muncul di Hub |
| v1.0 | Firewall per aplikasi, multi-organisasi | Mati total tidak membuat jaringan terkunci |

## Model bisnis, risiko, dan langkah awal

Pemakaian pribadi gratis dan open source, sedangkan pendapatan datang dari Hub untuk organisasi: dashboard armada, laporan kepatuhan, dan dukungan.

| Risiko | Penanganan |
| --- | --- |
| Variasi distro Linux | Dukung Ubuntu LTS dan Fedora dulu |
| Windows SmartScreen memperingatkan installer | Siapkan sertifikat code signing sebelum rilis publik |
| Terlalu banyak notifikasi palsu | Baseline pada hari pertama, lalu hanya laporkan perubahan |
| Cakupan terlalu lebar | Tahan fitur di luar MVP sampai v0.1 stabil |
| Awalan Moon dekat dengan [Moonlock](https://macpaw.com/support/moonlock), produk keamanan MacPaw | Cek merek dan domain, siapkan nama cadangan |
| Hub diretas sehingga seluruh armada terdampak | MFA, mTLS, aksi dari daftar tetap, dan perintah ditandatangani penyetuju yang diverifikasi agen |
| Usulan perbaikan dari agen AI keliru | Wajib disetujui manusia, coba di satu perangkat dulu, siapkan cara membatalkan |
| Entitlement Apple lama disetujui atau ditolak | Ajukan sejak awal, dan rilis macOS pertama tidak bergantung padanya |

Langkah awal:

- [ ] Tentukan lisensi, lalu cek domain dan merek Moonronda
- [ ] Daftar Apple Developer Program dan ajukan entitlement Endpoint Security
- [ ] Buat workspace Cargo dan model event di `ronda-core`
- [ ] Tulis 5 pemeriksaan pertama per OS
- [ ] Buat CLI `ronda scan` dengan output tabel dan JSON
- [ ] Tambahkan pemantauan file dengan crate `notify`, lalu fanotify dan ETW
