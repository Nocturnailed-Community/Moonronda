<script setup>
const topics = [
  ['Mulai', 'Tekan ▶ Ronda untuk memeriksa. Klik temuan untuk melihat risiko dan perintah perbaikan. Aplikasi hanya membaca; perbaikan dijalankan sendiri, misalnya dengan ronda fix <ID>.'],
  ['Arti status', 'Gagal: perlu ditangani. Tidak diketahui: tidak bisa dibaca, sering karena bukan administrator. Lulus hanya berarti pemeriksaan itu lolos, bukan berarti komputer pasti aman.'],
  ['Integritas dan Riwayat', 'Pemeriksaan integritas pertama menyimpan keadaan awal. Setelah itu yang dilaporkan hanya perubahan.'],
  ['Scan web', 'Isi domain atau IP milik sendiri atau yang Anda berwenang periksa. Ini pemeriksaan pasif, bukan uji penetrasi.'],
  ['Kerentanan', 'Pilih folder proyek, baca dependensinya, lalu setujui pengiriman nama dan versi paket ke OSV.dev.'],
  ['Rahasia di kode', 'Jalankan sebelum commit. Dari terminal: ronda secrets <folder>.'],
  ['Server', 'Catat VPS, VM cloud, server fisik, atau layanan terkelola, lalu cek port yang terbuka. Server Linux dengan SSH juga bisa dipasangi agen; layanan terkelola hanya bisa diperiksa dari luar.'],
  ['Notifikasi', 'Di menu Notifikasi, isi bot Telegram, webhook Discord, atau server email. Temuan baru diteruskan selama aplikasi terbuka. Untuk server tanpa layar: ronda notify init, lalu rondad yang mengirim.'],
  ['Bantuan IT', 'Buat laporan diagnosis, baca, lalu kirim sendiri ke tim IT. Dari terminal: ronda report --out laporan.md.'],
]
</script>

<template>
  <section>
    <h1>Panduan</h1>
    <details v-for="([title, text], i) in topics" :key="title" class="tile group" :open="i === 0">
      <summary>{{ title }}</summary>
      <p>{{ text }}</p>
    </details>
    <p class="note">Panduan lengkap: <code>docs/panduan.md</code> di repositori Moonronda.</p>
  </section>
</template>

<style scoped>
details p { margin: 0; padding: 0 14px 12px; }
</style>
