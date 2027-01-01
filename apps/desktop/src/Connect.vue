<script setup>
import { computed, onMounted, ref } from 'vue'
import { call } from './api.js'
import { clients } from './connect.js'

const info = ref(null)
const error = ref('')
const chosen = ref('vscode')
const copied = ref(false)
const client = computed(() => clients.find((c) => c.id === chosen.value))
const snippet = computed(() => (info.value ? client.value.snippet(info.value.program) : ''))

async function copy() {
  await navigator.clipboard.writeText(snippet.value)
  copied.value = true
}

onMounted(async () => {
  try {
    info.value = await call('brain_info')
  } catch (e) {
    error.value = String(e)
  }
})
</script>

<template>
  <section>
    <h1>Connect</h1>
    <p class="dim">
      Use Moonronda from your editor or AI agent over MCP. It can read this device's security findings and your second brain, add
      new notes and follow-ups, and propose fixes. It cannot run fixes or commands, or change or delete notes.
    </p>
    <p class="dim">Whatever the connected agent reads goes to that agent's AI provider, so connect only tools you trust with your notes.</p>
    <p v-if="error" class="bad" role="alert">{{ error }}</p>
    <div class="actions">
      <button v-for="c in clients" :key="c.id" :class="{ solid: chosen === c.id }" @click="((chosen = c.id), (copied = false))">{{ c.name }}</button>
    </div>
    <div class="tile">
      <label>{{ client.name }}</label>
      <p>{{ client.how }}</p>
      <div class="log"><p>{{ snippet }}</p></div>
      <div><button class="solid" :disabled="!snippet" @click="copy">{{ copied ? 'Copied' : 'Copy' }}</button></div>
    </div>
    <p class="dim">Moonronda changes no editor settings. Restart the editor or agent after adding it.</p>
  </section>
</template>
