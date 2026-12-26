<script setup>
import { ref } from 'vue'
import { call } from './api.js'

const dir = ref(localStorage.getItem('folderRahasia') ?? '')
const report = ref(null)
const busy = ref(false)
const error = ref('')

async function scan() {
  busy.value = true
  error.value = ''
  report.value = null
  try {
    report.value = await call('secret_scan', { dir: dir.value.trim() })
    localStorage.setItem('folderRahasia', dir.value.trim())
  } catch (e) {
    error.value = String(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <section>
    <h1>Rahasia di kode</h1>
    <div class="tile form">
      <label for="folder-rahasia">Folder atau berkas</label>
      <form class="actions" @submit.prevent="scan">
        <input id="folder-rahasia" v-model="dir" placeholder="C:\proyek\aplikasi atau /srv/aplikasi" />
        <button class="solid" :disabled="busy || !dir.trim()">{{ busy ? 'Mencari…' : 'Cari rahasia' }}</button>
      </form>
      <p class="dim">Mencari kunci privat, token, dan sandi yang tertulis. Diperiksa di komputer ini saja; nilainya tidak ditampilkan utuh.</p>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>

    <template v-if="report">
      <h2>{{ report.hits.length }} temuan di {{ report.files }} berkas{{ report.truncated ? ' (tidak semua diperiksa)' : '' }}</h2>
      <div v-if="!report.hits.length" class="tile calm"><p>Tidak ada yang cocok dengan pola. Ini bukan jaminan proyek bebas rahasia.</p></div>
      <div v-else class="tile group">
        <table>
          <tr v-for="h in report.hits" :key="h.file + h.line">
            <td>{{ h.file }}:{{ h.line }}</td><td>{{ h.kind }}</td><td>{{ h.hint }}</td>
          </tr>
        </table>
      </div>
      <p v-if="report.hits.length" class="note">Ganti kunci yang sudah pernah ter-commit; menghapus barisnya saja tidak cukup. Baris yang memang aman bisa ditandai <code>ronda:abaikan</code>.</p>
    </template>
  </section>
</template>
