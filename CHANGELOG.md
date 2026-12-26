# Catatan rilis

## 0.2.0

- Lisensi **Apache-2.0**.
- **Moonronda Hub**: dashboard web, agen mTLS yang hanya membuka koneksi keluar, pendaftaran dan pencabutan perangkat.
- **Kerentanan paket Linux** lewat OSV.dev dan CISA KEV (Ubuntu, Debian, Rocky Linux, AlmaLinux).
- **Adapter Lynis dan OSV-Scanner**, mati secara bawaan.
- **Dashboard baru**: ringkasan angka, lencana status, mode gelap, inventaris yang bisa dilipat.
- **CLI berwarna** (mati otomatis jika bukan terminal atau `NO_COLOR` diisi).
- Pengerasan Hub: tenggat jabat tangan TLS 10 detik, batas ukuran data per perangkat, ACL direktori data di Windows.

## 0.1.0

- CLI `ronda` dan daemon `rondad` untuk Linux, Windows, dan macOS.
- Pemeriksaan keamanan, integritas berkas, inventaris, dan log keamanan.

## Yang perlu diketahui

- Biner belum ditandatangani; Windows SmartScreen dan macOS Gatekeeper akan memperingatkan.
  Cocokkan unduhan dengan `SHA256SUMS`.
- Dashboard Hub masih satu akun tanpa MFA. Jangan dibuka ke internet.
