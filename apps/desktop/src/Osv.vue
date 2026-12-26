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
    <h1>Project vulnerabilities</h1>
    <div class="tile form">
      <label for="folder">Project folder</label>
      <form class="actions" @submit.prevent="read">
        <input id="folder" v-model="dir" placeholder="C:\projects\app or /srv/app" @input="project = report = null" />
        <button :disabled="!!busy || !dir.trim()">Read dependencies</button>
      </form>
      <p class="dim">Reads Cargo.lock, package-lock.json, and requirements.txt. Nothing is sent yet.</p>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>

    <div v-if="project" class="tile">
      <label>Found</label>
      <p>{{ project.packages }} packages from {{ project.files.length }} files{{ project.truncated ? ' (truncated)' : '' }}</p>
      <p class="dim">{{ project.files.join(', ') }}</p>
      <div v-if="project.packages">
        <button class="solid" :disabled="!!busy" @click="run('deps_check')">
          {{ busy === 'deps_check' ? 'Checking…' : 'Send names and versions to OSV.dev' }}
        </button>
      </div>
    </div>

    <template v-if="report">
      <h2>{{ report.vulnerable.length }} vulnerable packages out of {{ report.checked }}</h2>
      <div v-if="!report.vulnerable.length" class="tile calm"><p>OSV.dev lists no vulnerabilities for these versions.</p></div>
      <details v-for="v in report.vulnerable" :key="v.ecosystem + v.name + v.version" class="tile group">
        <summary><i class="high"></i>{{ v.name }} {{ v.version }} · {{ v.ecosystem }}<em>{{ v.ids.length }}</em></summary>
        <table>
          <tr v-for="id in v.ids" :key="id"><td>{{ id }}</td><td>{{ report.summaries[id] ?? 'See osv.dev' }}</td></tr>
        </table>
      </details>
    </template>
  </section>
</template>
