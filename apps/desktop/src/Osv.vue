<script setup>
import { ref } from 'vue'
import { call } from './api.js'

const dir = ref(localStorage.getItem('folderOsv') ?? '')
const project = ref(null)
const report = ref(null)
const busy = ref('')
const error = ref('')

// Ref dipilih di sini: di template, ref sudah terbuka menjadi nilainya.
async function run(command) {
  const target = command === 'deps_list' ? project : report
  busy.value = command
  error.value = ''
  try {
    target.value = await call(command, { dir: dir.value.trim() })
    localStorage.setItem('folderOsv', dir.value.trim())
  } catch (e) {
    error.value = String(e)
  } finally {
    busy.value = ''
  }
}
function read() {
  project.value = report.value = null
  run('deps_list')
}
</script>

<template>
  <section>
    <h1>Kerentanan proyek</h1>
    <div class="tile form">
      <label for="folder">Folder proyek</label>
      <form class="actions" @submit.prevent="read">
        <input id="folder" v-model="dir" placeholder="C:\proyek\aplikasi atau /srv/aplikasi" @input="project = report = null" />
        <button :disabled="!!busy || !dir.trim()">Baca dependensi</button>
      </form>
      <p class="dim">Membaca Cargo.lock, package-lock.json, dan requirements.txt. Belum ada yang dikirim.</p>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>

    <div v-if="project" class="tile">
      <label>Ditemukan</label>
      <p>{{ project.packages }} paket dari {{ project.files.length }} berkas{{ project.truncated ? ' (dipotong)' : '' }}</p>
      <p class="dim">{{ project.files.join(', ') }}</p>
      <div v-if="project.packages">
        <button class="solid" :disabled="!!busy" @click="run('deps_check')">
          {{ busy === 'deps_check' ? 'Memeriksa…' : 'Kirim nama dan versi ke OSV.dev' }}
        </button>
      </div>
    </div>

    <template v-if="report">
      <h2>{{ report.vulnerable.length }} paket rentan dari {{ report.checked }}</h2>
      <div v-if="!report.vulnerable.length" class="tile calm"><p>OSV.dev tidak mencatat kerentanan untuk versi ini.</p></div>
      <details v-for="v in report.vulnerable" :key="v.ecosystem + v.name + v.version" class="tile group">
        <summary><i class="high"></i>{{ v.name }} {{ v.version }} · {{ v.ecosystem }}<em>{{ v.ids.length }}</em></summary>
        <table>
          <tr v-for="id in v.ids" :key="id"><td>{{ id }}</td><td>{{ report.summaries[id] ?? 'Lihat osv.dev' }}</td></tr>
        </table>
      </details>
    </template>
  </section>
</template>
