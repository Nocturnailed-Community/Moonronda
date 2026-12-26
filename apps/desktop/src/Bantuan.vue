<script setup>
import { ref } from 'vue'
import { call } from './api.js'

const report = ref('')
const busy = ref(false)
const error = ref('')
const copied = ref(false)

async function make() {
  busy.value = true
  error.value = ''
  copied.value = false
  try {
    report.value = (await call('support_report')) ?? ''
  } catch (e) {
    error.value = String(e)
  } finally {
    busy.value = false
  }
}
async function copy() {
  await navigator.clipboard.writeText(report.value)
  copied.value = true
}
</script>

<template>
  <section>
    <h1>Bantuan IT</h1>
    <div class="tile">
      <label>Laporan diagnosis</label>
      <p>Sistem, memori, disk, jaringan, port beserta programnya, dan temuan keamanan. Tidak ada yang dikirim otomatis.</p>
      <div>
        <button class="solid" :disabled="busy" @click="make">{{ busy ? 'Mengumpulkan…' : 'Buat laporan' }}</button>
        <button v-if="report" @click="copy">{{ copied ? 'Tersalin' : 'Salin laporan' }}</button>
      </div>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <template v-if="report">
      <p class="note">Baca dulu sebelum dikirim: laporan memuat nama perangkat, alamat IP, dan daftar program. Anda boleh menghapus bagian yang tidak perlu.</p>
      <textarea v-model="report" aria-label="Isi laporan" spellcheck="false"></textarea>
    </template>
  </section>
</template>

<style scoped>
textarea { width: 100%; min-height: 420px; font: 12px var(--mono); color: inherit; background: var(--tile); border: 1px solid var(--line); border-radius: 12px; padding: 12px; }
</style>
