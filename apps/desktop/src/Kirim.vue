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
  await run('notify_save', { config }, 'Tersimpan.')
  // Rahasia tidak disimpan di tampilan.
  if (!error.value) Object.assign(form, blank(), { min_severity: form.min_severity })
}
onMounted(() => refresh().catch((e) => (error.value = String(e))))

const on = (ok) => (ok ? 'aktif' : 'belum diisi')
</script>

<template>
  <h2>Kirim ke Telegram, Discord, atau email</h2>
  <p class="dim">Judul temuan dan nama komputer ikut terkirim ke layanan yang Anda pilih. Isian kosong berarti tidak diubah.</p>
  <form class="kirim" @submit.prevent="save">
    <div class="tile form">
      <label>Telegram · {{ on(state?.telegram) }}</label>
      <input v-model="form.telegram.token" type="password" autocomplete="off" aria-label="Token bot Telegram" placeholder="Token bot dari @BotFather" />
      <input v-model="form.telegram.chat_id" aria-label="Chat ID Telegram" placeholder="Chat ID" />
    </div>
    <div class="tile form">
      <label>Discord · {{ on(state?.discord) }}</label>
      <input v-model="form.discord_webhook" type="password" autocomplete="off" aria-label="Webhook Discord" placeholder="https://discord.com/api/webhooks/…" />
    </div>
    <div class="tile form">
      <label>Email (SMTP) · {{ on(state?.email) }}</label>
      <div class="actions">
        <input v-model="form.email.server" aria-label="Server SMTP" placeholder="smtp.contoh.com" />
        <input v-model="form.email.port" inputmode="numeric" aria-label="Port SMTP" placeholder="587" />
      </div>
      <input v-model="form.email.user" autocomplete="off" aria-label="Pengguna SMTP" placeholder="Pengguna" />
      <input v-model="form.email.password" type="password" autocomplete="new-password" aria-label="Sandi SMTP" placeholder="Sandi aplikasi" />
      <input v-model="form.email.from" aria-label="Pengirim" placeholder="Pengirim (kosong: sama dengan pengguna)" />
      <input v-model="form.email.to" aria-label="Penerima" placeholder="Penerima, boleh beberapa dipisah koma" />
    </div>
    <div class="actions">
      <label for="min-level">Kirim mulai tingkat</label>
      <select id="min-level" v-model="form.min_severity">
        <option value="critical">Kritis</option>
        <option value="high">Tinggi</option>
        <option value="medium">Sedang</option>
        <option value="low">Rendah</option>
      </select>
      <button class="solid" :disabled="busy">Simpan</button>
      <button type="button" :disabled="busy" @click="run('notify_test')">Kirim uji</button>
      <button type="button" :disabled="busy" @click="run('notify_clear', undefined, 'Pengaturan dihapus.')">Hapus semua</button>
    </div>
    <p v-if="result" class="dim" role="status">{{ result }}</p>
    <p v-if="error" class="bad" role="alert">{{ error }}</p>
  </form>
</template>

<style scoped>
.kirim { display: grid; gap: 10px; }
</style>
