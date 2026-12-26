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
    <h1>IT support</h1>
    <div class="tile">
      <label>Diagnostic report</label>
      <p>System, memory, disks, network, ports with their programs, and security findings. Nothing is sent automatically.</p>
      <div>
        <button class="solid" :disabled="busy" @click="make">{{ busy ? 'Collecting…' : 'Create report' }}</button>
        <button v-if="report" @click="copy">{{ copied ? 'Copied' : 'Copy report' }}</button>
      </div>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <template v-if="report">
      <p class="note">Read it before sending: the report contains the device name, IP addresses, and a list of programs. You may delete anything that is not needed.</p>
      <textarea v-model="report" aria-label="Report text" spellcheck="false"></textarea>
    </template>
  </section>
</template>

<style scoped>
textarea { width: 100%; min-height: 420px; font: 12px var(--mono); color: inherit; background: var(--tile); border: 1px solid var(--line); border-radius: 12px; padding: 12px; }
</style>
