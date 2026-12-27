<script setup>
import { onMounted, reactive, ref } from 'vue'
import { call } from './api.js'

const blank = () => ({
  min_severity: 'high',
  telegram: { token: '', chat_id: '' },
  discord_webhook: '',
  email: { server: '', port: '', user: '', password: '', from: '', to: '' },
})
const form = reactive(blank())
const state = ref(null)
const busy = ref(false)
const result = ref('')
const error = ref('')

async function refresh() {
  state.value = await call('notify_status')
  if (state.value) form.min_severity = state.value.min_severity
}
async function run(command, args, done) {
  busy.value = true
  result.value = error.value = ''
  try {
    const answer = await call(command, args)
    result.value = done ?? answer ?? ''
    await refresh()
  } catch (e) {
    error.value = String(e)
  } finally {
    busy.value = false
  }
}
async function save() {
  const config = JSON.parse(JSON.stringify(form))
  config.email.port = Number(config.email.port) || 0
  await run('notify_save', { config }, 'Saved.')
  // Rahasia tidak disimpan di tampilan.
  if (!error.value) Object.assign(form, blank(), { min_severity: form.min_severity })
}
onMounted(() => refresh().catch((e) => (error.value = String(e))))

const on = (ok) => (ok ? 'on' : 'not set')
</script>

<template>
  <h2>Send to Telegram, Discord, or email</h2>
  <p class="dim">Finding titles and the computer name are sent to the services you choose. An empty field is left unchanged.</p>
  <form class="kirim" @submit.prevent="save">
    <div class="tile form">
      <label>Telegram · {{ on(state?.telegram) }}</label>
      <input v-model="form.telegram.token" type="password" autocomplete="off" aria-label="Telegram bot token" placeholder="Bot token from @BotFather" />
      <input v-model="form.telegram.chat_id" aria-label="Telegram chat ID" placeholder="Chat ID" />
    </div>
    <div class="tile form">
      <label>Discord · {{ on(state?.discord) }}</label>
      <input v-model="form.discord_webhook" type="password" autocomplete="off" aria-label="Discord webhook" placeholder="https://discord.com/api/webhooks/…" />
    </div>
    <div class="tile form">
      <label>Email (SMTP) · {{ on(state?.email) }}</label>
      <div class="actions">
        <input v-model="form.email.server" aria-label="SMTP server" placeholder="smtp.example.com" />
        <input v-model="form.email.port" inputmode="numeric" aria-label="SMTP port" placeholder="587" />
      </div>
      <input v-model="form.email.user" autocomplete="off" aria-label="SMTP user" placeholder="User" />
      <input v-model="form.email.password" type="password" autocomplete="new-password" aria-label="SMTP password" placeholder="App password" />
      <input v-model="form.email.from" aria-label="Sender" placeholder="Sender (empty: same as user)" />
      <p class="dim">Resend: server smtp.resend.com, user resend, your API key as the password, and a sender on your verified domain.</p>
      <input v-model="form.email.to" aria-label="Recipients" placeholder="Recipients, comma separated" />
    </div>
    <div class="actions">
      <label for="min-level">Send from severity</label>
      <select id="min-level" v-model="form.min_severity">
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
      </select>
      <button class="solid" :disabled="busy">Save</button>
      <button type="button" :disabled="busy" @click="run('notify_test')">Send test</button>
      <button type="button" :disabled="busy" @click="run('notify_clear', undefined, 'Settings deleted.')">Delete all</button>
    </div>
    <p v-if="result" class="dim" role="status">{{ result }}</p>
    <p v-if="error" class="bad" role="alert">{{ error }}</p>
  </form>
</template>

<style scoped>
.kirim { display: grid; gap: 10px; }
</style>
