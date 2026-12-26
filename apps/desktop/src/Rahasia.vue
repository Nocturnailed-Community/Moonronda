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
    <h1>Secrets in code</h1>
    <div class="tile form">
      <label for="folder-rahasia">Folder or file</label>
      <form class="actions" @submit.prevent="scan">
        <input id="folder-rahasia" v-model="dir" placeholder="C:\projects\app or /srv/app" />
        <button class="solid" :disabled="busy || !dir.trim()">{{ busy ? 'Searching…' : 'Find secrets' }}</button>
      </form>
      <p class="dim">Looks for private keys, tokens, and hard-coded passwords. Checked on this computer only; values are never shown in full.</p>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>

    <template v-if="report">
      <h2>{{ report.hits.length }} findings in {{ report.files }} files{{ report.truncated ? ' (not everything was checked)' : '' }}</h2>
      <div v-if="!report.hits.length" class="tile calm"><p>Nothing matched the patterns. This does not guarantee the project has no secrets.</p></div>
      <div v-else class="tile group">
        <table>
          <tr v-for="h in report.hits" :key="h.file + h.line">
            <td>{{ h.file }}:{{ h.line }}</td><td>{{ h.kind }}</td><td>{{ h.hint }}</td>
          </tr>
        </table>
      </div>
      <p v-if="report.hits.length" class="note">Rotate any key that was ever committed; deleting the line is not enough. Mark a line that is safe with <code>ronda:abaikan</code>.</p>
    </template>
  </section>
</template>
