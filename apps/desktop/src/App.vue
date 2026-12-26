<script setup>
import { computed, onMounted, onUnmounted, reactive, ref, watch, watchEffect } from 'vue'
import { call, inApp } from './api.js'
import { providers, settings } from './ai.js'
import { dismiss, levels, muted, notify, toasts } from './notify.js'
import Bantuan from './Bantuan.vue'
import Kirim from './Kirim.vue'
import Osv from './Osv.vue'
import Panduan from './Panduan.vue'
import Rahasia from './Rahasia.vue'
import Vps from './Vps.vue'
import banner from '../../../crates/ronda-hub/src/ronda.svg'

const pages = [
  ['ringkasan', 'Ringkasan', 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z'],
  ['integritas', 'Integritas', 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM8.5 12l2.5 2.5 4.5-5'],
  ['inventaris', 'Inventaris', 'M4 7l8-4 8 4v10l-8 4-8-4zM4 7l8 4 8-4M12 11v10'],
  ['event', 'Riwayat', 'M3 12h4l3-8 4 16 3-8h4'],
  ['web', 'Scan web', 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18'],
  ['osv', 'Kerentanan', 'M12 9v4M12 17h0M10.3 4l-8 14a2 2 0 0 0 1.7 3h16a2 2 0 0 0 1.7-3l-8-14a2 2 0 0 0-3.4 0z'],
  ['vps', 'Server', 'M4 4h16v6H4zM4 14h16v6H4zM7 7h0M7 17h0'],
  ['rahasia', 'Rahasia di kode', 'M15 7a4 4 0 1 1-3.5 6L8 16.500V19H5v-3l5.500-5.500A4 4 0 0 1 15 7zM15.500 10.500h0'],
  ['bantuan', 'Bantuan IT', 'M4 14v-2a8 8 0 0 1 16 0v2M4 14h3v5H4zM17 14h3v5h-3z'],
  ['panduan', 'Panduan', 'M4 5a2 2 0 0 1 2-2h14v15H6a2 2 0 0 0-2 2zM4 20a2 2 0 0 0 2 1h14'],
  ['asisten', 'Asisten AI', 'M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8zM18 15l.8 2.2L21 18l-2.2.8L18 21l-.8-2.2L15 18l2.2-.8z'],
  ['notifikasi', 'Notifikasi', 'M6 9a6 6 0 0 1 12 0c0 6 2 7 2 7H4s2-1 2-7M10 20a2 2 0 0 0 4 0'],
]
const page = ref('ringkasan')
const info = ref(null)
const data = reactive({ scan: null, integrity: null, inventory: null, events: null })
const busy = reactive({})
const errors = reactive({})
const search = ref('')
const itemSearch = ref('')
const selected = ref(null)
const theme = ref(localStorage.getItem('tema') ?? 'dark')
const copied = ref('')

async function load(name, key = name) {
  if (busy[key]) return
  busy[key] = true
  errors[key] = ''
  try {
    data[key] = await call(name)
  } catch (e) {
    errors[key] = String(e)
  } finally {
    busy[key] = false
  }
}

onMounted(async () => {
  try {
    info.value = await call('overview')
  } catch (e) {
    errors.overview = String(e)
  }
  await load('events')
  await patrol()
  timers.push(setInterval(watchChanges, 2 * 60_000), setInterval(patrol, 10 * 60_000))
})
onUnmounted(() => timers.forEach(clearInterval))

const timers = []
// Temuan yang sudah dibunyikan diingat supaya tidak berulang tiap membuka aplikasi.
const known = new Set(JSON.parse(localStorage.getItem('diketahui') ?? '[]'))
let seenUntil = Math.floor(Date.now() / 1000)

// Teruskan ke Telegram, Discord, atau email jika diatur.
const sendError = ref('')
async function forward(items) {
  if (!items.length) return
  try {
    await call('notify_send', { items })
    sendError.value = ''
  } catch (e) {
    sendError.value = String(e)
  }
}

async function patrol() {
  await load('scan')
  if (!data.scan) return
  const failed = data.scan.filter((f) => f.status === 'fail')
  const fresh = failed.filter((f) => !known.has(f.id))
  known.clear()
  failed.forEach((f) => known.add(f.id))
  localStorage.setItem('diketahui', JSON.stringify([...known]))
  const items = fresh.map((f) => ({ level: f.severity, text: f.title }))
  forward(items)
  await notify(items)
}

// Perubahan berkas/layanan bernada tinggi, korelasi serangan kritis, gagal login sedang.
async function watchChanges() {
  await load('integrity')
  await load('events')
  const items = (data.integrity?.changes ?? []).map((e) => ({ level: 'high', text: e.message }))
  for (const e of data.events ?? []) {
    if (e.ts <= seenUntil) continue
    if (e.kind === 'incident') items.push({ level: 'critical', text: e.message })
    else if (e.kind === 'login_failed') items.push({ level: 'medium', text: e.message })
  }
  seenUntil = Math.floor(Date.now() / 1000)
  forward(items)
  await notify(items)
}

const rank = { critical: 3, high: 2, medium: 1, low: 0 }
const label = { critical: 'kritis', high: 'tinggi', medium: 'sedang', low: 'rendah' }
const order = { fail: 0, unknown: 1, pass: 2, skipped: 3 }
const findings = computed(() =>
  [...(data.scan ?? [])].sort((a, b) => order[a.status] - order[b.status] || rank[b.severity] - rank[a.severity]),
)
const count = (status) => findings.value.filter((f) => f.status === status).length
const urgent = computed(() => findings.value.filter((f) => f.status === 'fail' && rank[f.severity] >= 2).length)
const verdict = computed(() => {
  if (errors.scan) return ['bad', 'Pemeriksaan gagal dijalankan']
  if (!data.scan) return ['mute', 'Sedang berkeliling…']
  if (urgent.value) return ['bad', `${urgent.value} hal mendesak perlu ditangani`]
  if (count('fail')) return ['warn', `${count('fail')} hal bisa diperbaiki`]
  if (count('unknown')) return ['warn', 'Sebagian belum bisa diperiksa']
  return ['ok', 'Ronda aman, tidak ada yang gagal']
})

const groups = computed(() => {
  const q = itemSearch.value.toLowerCase()
  const out = {}
  for (const i of data.inventory ?? []) {
    if (!`${i.name} ${i.version}`.toLowerCase().includes(q)) continue
    ;(out[i.category] ??= []).push(i)
  }
  return out
})

const when = (ts) => new Date(ts * 1000).toLocaleString('id-ID')

watchEffect(() => {
  document.documentElement.dataset.theme = theme.value
  localStorage.setItem('tema', theme.value)
})

const matches = (f) => `${f.title} ${f.id}`.toLowerCase().includes(search.value.toLowerCase())
const sections = computed(() =>
  [
    ['Perlu ditangani', findings.value.filter((f) => f.status === 'fail' && matches(f))],
    ['Belum diketahui', findings.value.filter((f) => f.status === 'unknown' && matches(f))],
    ['Lulus', findings.value.filter((f) => f.status === 'pass' && matches(f))],
  ].filter(([, list]) => list.length),
)
const current = computed(() => findings.value.find((f) => f.id === selected.value))
const worst = computed(() => findings.value.find((f) => f.status === 'fail'))
const applicable = computed(() => findings.value.filter((f) => f.status !== 'skipped').length)
// Cincin 24 ruas: ruas menyala sebanding dengan pemeriksaan yang lulus.
const lit = computed(() => (applicable.value ? Math.round((count('pass') / applicable.value) * 24) : 0))

const tone = (f) => (f.status === 'fail' ? f.severity : f.status)
const statusText = (f) =>
  ({ fail: `Gagal · ${label[f.severity]}`, pass: 'Lulus', unknown: 'Tidak diketahui', skipped: 'Dilewati' })[f.status]
const time = (ts) => new Date(ts * 1000).toLocaleTimeString('id-ID')

const target = ref('')
const authorized = ref(false)
const web = ref(null)
const webBusy = ref(false)
const webError = ref('')
function webFor(host) {
  target.value = host.includes(':') ? `[${host}]` : host
  authorized.value = false
  web.value = null
  page.value = 'web'
}
async function scanWeb() {
  if (!authorized.value || !target.value.trim() || webBusy.value) return
  webBusy.value = true
  webError.value = ''
  web.value = null
  try {
    const found = (await call('web_scan', { target: target.value.trim() })) ?? []
    web.value = found.sort((a, b) => order[a.status] - order[b.status] || rank[b.severity] - rank[a.severity])
  } catch (e) {
    webError.value = String(e)
  } finally {
    webBusy.value = false
  }
}

const keyInput = ref('')
const hasKey = ref(false)
const models = ref([])
const aiError = ref('')
const aiBusy = ref(false)
const answer = ref('')
const preview = ref('')

const model = computed({
  get: () => settings.models[settings.base] ?? '',
  set: (v) => (settings.models[settings.base] = v.trim()),
})

async function guarded(work) {
  aiBusy.value = true
  aiError.value = ''
  try {
    await work()
  } catch (e) {
    aiError.value = String(e)
  } finally {
    aiBusy.value = false
  }
}
const refreshKey = () => guarded(async () => (hasKey.value = !!(await call('ai_has_key', { base: settings.base }))))
watch(
  () => settings.base,
  () => {
    models.value = []
    keyInput.value = ''
    refreshKey()
  },
  { immediate: true },
)
const saveKey = () =>
  guarded(async () => {
    await call('ai_save_key', { base: settings.base, key: keyInput.value })
    keyInput.value = ''
    hasKey.value = true
  })
const deleteKey = () =>
  guarded(async () => {
    await call('ai_delete_key', { base: settings.base })
    hasKey.value = false
  })
const loadModels = () => guarded(async () => (models.value = (await call('ai_models', { base: settings.base })) ?? []))
const prepare = (id) => guarded(async () => (preview.value = await call('ai_preview', { id })))
const explain = (id) => guarded(async () => (answer.value = await call('ai_explain', { base: settings.base, model: model.value, id })))
async function copyQuestion() {
  await navigator.clipboard.writeText(`Jelaskan temuan keamanan ini dan cara memperbaikinya dengan aman.\n\n${preview.value}`)
  copied.value = 'tanya'
}

function show(f) {
  answer.value = ''
  preview.value = ''
  aiError.value = ''
  selected.value = f.id
  page.value = 'detail'
}

function open(name) {
  page.value = name
  if (name === 'inventaris' && !data.inventory) load('inventory')
  if (name === 'event') load('events')
}

async function copy(f) {
  await navigator.clipboard.writeText(f.fix)
  copied.value = f.id
}
</script>

<template>
  <aside>
    <div class="brand">
      <img src="/logo.svg" alt="" /><span>moon<b>ronda</b></span>
      <button class="icon" :title="theme === 'dark' ? 'Tema terang' : 'Tema gelap'" @click="theme = theme === 'dark' ? 'light' : 'dark'">
        {{ theme === 'dark' ? '☀' : '☾' }}
      </button>
    </div>

    <button v-for="[id, name, path] in pages" :key="id" class="nav" :class="{ active: page === id }" @click="open(id)">
      <svg viewBox="0 0 24 24" aria-hidden="true"><path :d="path" /></svg>{{ name }}
      <em v-if="id === 'ringkasan' && count('fail')">{{ count('fail') }}</em>
    </button>

    <input v-model="search" type="search" placeholder="Cari pemeriksaan" aria-label="Cari pemeriksaan" />

    <div class="list">
      <template v-for="[title, list] in sections" :key="title">
        <h4>{{ title }} ({{ list.length }})</h4>
        <button v-for="f in list" :key="f.id" class="row" :class="{ active: page === 'detail' && selected === f.id }" :title="f.title" @click="show(f)">
          <i :class="tone(f)"></i><span>{{ f.title }}</span>
        </button>
      </template>
    </div>

    <footer>
      <div class="ring" role="img" :aria-label="`${count('pass')} dari ${applicable} pemeriksaan lulus`">
        <svg viewBox="0 0 64 64">
          <line v-for="n in 24" :key="n" x1="32" y1="4" x2="32" y2="12" :class="{ on: n <= lit }" :transform="`rotate(${(n - 1) * 15} 32 32)`" />
        </svg>
        <b>{{ count('pass') }}/{{ applicable }}</b>
      </div>
      <dl>
        <dt>Gagal</dt><dd>{{ count('fail') }}</dd>
        <dt>Tak diketahui</dt><dd>{{ count('unknown') }}</dd>
        <dt>rondad</dt><dd>{{ info?.daemon ? 'aktif' : 'mati' }}</dd>
      </dl>
    </footer>
  </aside>

  <main>
    <div class="topline">
      <span><i :class="verdict[0]"></i>{{ verdict[1] }}</span>
      <span class="dim">
        <template v-if="!inApp">data contoh · </template>{{ info ? `${info.os} · v${info.version}` : '' }}
      </span>
      <button class="solid" :disabled="busy.scan" @click="patrol">{{ busy.scan ? 'Meronda…' : '▶ Ronda' }}</button>
    </div>
    <p v-if="errors.scan" class="bad">{{ errors.scan }}</p>

    <div v-if="page === 'ringkasan'" class="split">
      <section>
        <h1>Ringkasan</h1>
        <img class="banner" :src="banner" alt="Ronda malam" />
        <div class="tiles">
          <div class="tile score">
            <label>Lulus</label>
            <strong>{{ count('pass') }}<small>/{{ applicable }}</small></strong>
          </div>
          <div v-if="worst" class="tile alert">
            <label>{{ statusText(worst) }}</label>
            <p>{{ worst.title }}</p>
            <div>
              <button class="solid" @click="show(worst)">Lihat detail</button>
              <button v-if="worst.fix" @click="copy(worst)">{{ copied === worst.id ? 'Tersalin' : 'Salin perbaikan' }}</button>
            </div>
          </div>
          <div v-else class="tile calm"><label>Keadaan</label><p>{{ verdict[1] }}</p></div>
        </div>
        <div class="tiles three">
          <div class="tile"><label>Mendesak</label><strong>{{ urgent }}</strong></div>
          <div class="tile"><label>Gagal</label><strong>{{ count('fail') }}</strong></div>
          <div class="tile"><label>Tak diketahui</label><strong>{{ count('unknown') }}</strong></div>
        </div>

        <header><h2>Catatan ronda</h2><button @click="open('event')">Semua</button></header>
        <div class="log">
          <p v-if="!data.events?.length" class="dim">Belum ada catatan.</p>
          <div v-for="(e, i) in data.events?.slice(0, 8)" :key="i"><time>[{{ time(e.ts) }}]</time><b>{{ e.kind }}</b><span>{{ e.message }}</span></div>
        </div>
      </section>
      <section class="info">
        <dl>
          <dt>Sistem</dt><dd>{{ info?.os }}</dd>
          <dt>Hak akses</dt><dd>{{ info?.elevated ? 'administrator' : 'pengguna biasa' }}</dd>
          <dt>Layanan rondad</dt><dd>{{ info?.daemon ?? 'tidak terhubung' }}</dd>
        </dl>
        <p v-if="info && !info.elevated" class="note">
          Sebagian pemeriksaan bisa berstatus tidak diketahui. Untuk hasil lengkap jalankan <code>ronda scan</code> di terminal administrator.
        </p>
      </section>
    </div>

    <div v-if="page === 'detail' && current" class="split">
      <section>
        <p class="status"><i :class="tone(current)"></i>{{ statusText(current) }}</p>
        <h1>{{ current.title }}</h1>
        <div class="tiles">
          <div class="tile"><label>Keparahan</label><strong class="word">{{ label[current.severity] }}</strong></div>
          <div class="tile" :class="current.status === 'fail' ? 'alert' : current.status === 'pass' ? 'calm' : ''">
            <label>{{ current.status === 'pass' ? 'Aman' : 'Risiko' }}</label>
            <p>{{ current.risk }}</p>
            <div v-if="current.status === 'fail' && current.fix">
              <button class="solid" @click="copy(current)">{{ copied === current.id ? 'Tersalin' : 'Salin perbaikan' }}</button>
            </div>
          </div>
        </div>
        <h2>Bukti</h2>
        <div class="log"><p>{{ current.evidence || '—' }}</p></div>
        <template v-if="current.status === 'fail' && current.fix">
          <h2>Perintah perbaikan</h2>
          <p v-if="current.fix_disrupts_access" class="bad">Bisa memutus akses, terutama di perangkat jarak jauh.</p>
          <div class="log"><p>{{ current.fix }}</p></div>
          <p class="dim">Moonronda Desktop tidak mengubah apa pun. Tinjau lalu jalankan <code>ronda fix {{ current.id }}</code> sebagai administrator.</p>
        </template>
        <h2>Tanya asisten AI</h2>
        <div v-if="!preview">
          <button :disabled="aiBusy" @click="prepare(current.id)">{{ aiBusy ? 'Menyiapkan…' : 'Lihat data yang akan dikirim' }}</button>
        </div>
        <template v-else>
          <div class="log"><p>{{ preview }}</p></div>
          <p class="dim">Data di atas dikirim ke {{ settings.base }} hanya bila Anda menekan Kirim.</p>
          <div class="actions">
            <button class="solid" :disabled="aiBusy || !model" @click="explain(current.id)">{{ aiBusy ? 'Menunggu…' : 'Kirim' }}</button>
            <button @click="copyQuestion">{{ copied === 'tanya' ? 'Tersalin' : 'Salin pertanyaan' }}</button>
            <span v-if="!model" class="dim">Pilih model di menu Asisten AI.</span>
          </div>
        </template>
        <p v-if="aiError" class="bad">{{ aiError }}</p>
        <div v-if="answer" class="log answer"><p>{{ answer }}</p></div>
      </section>
      <section class="info">
        <dl>
          <dt>ID</dt><dd>{{ current.id }}</dd>
          <dt>ATT&amp;CK</dt><dd>{{ current.attack.join(', ') || '—' }}</dd>
          <dt>Status</dt><dd>{{ statusText(current) }}</dd>
          <dt>Perbaikan</dt><dd>{{ current.fix ? 'tersedia' : 'manual' }}</dd>
        </dl>
      </section>
    </div>

    <section v-if="page === 'integritas'">
      <header><h1>Integritas</h1><button class="solid" :disabled="busy.integrity" @click="watchChanges">{{ busy.integrity ? 'Membandingkan…' : 'Bandingkan' }}</button></header>
      <p class="dim">Membandingkan berkas penting, layanan, dan tugas otomatis dengan potret sebelumnya.</p>
      <p v-if="errors.integrity" class="bad">{{ errors.integrity }}</p>
      <div v-if="data.integrity" class="log">
        <p v-if="data.integrity.first">Potret awal disimpan. Bandingkan lagi nanti untuk melihat perubahan.</p>
        <p v-else-if="!data.integrity.changes.length">Tidak ada perubahan.</p>
        <div v-for="(e, i) in data.integrity.changes" :key="i"><time>[{{ time(e.ts) }}]</time><b>{{ e.kind }}</b><span>{{ e.message }} {{ e.attack }}</span></div>
      </div>
    </section>

    <section v-if="page === 'inventaris'">
      <header><h1>Inventaris</h1><input v-model="itemSearch" type="search" placeholder="Cari…" aria-label="Cari inventaris" /></header>
      <p v-if="busy.inventory" class="dim">Mendata…</p>
      <p v-if="errors.inventory" class="bad">{{ errors.inventory }}</p>
      <details v-for="(items, category) in groups" :key="category" class="tile group" :open="!!itemSearch">
        <summary>{{ category }} <em>{{ items.length }}</em></summary>
        <table><tbody><tr v-for="(i, n) in items" :key="n"><td>{{ i.name }}</td><td class="dim">{{ i.version }}</td></tr></tbody></table>
      </details>
    </section>

    <Osv v-if="page === 'osv'" />
    <Rahasia v-if="page === 'rahasia'" />
    <Bantuan v-if="page === 'bantuan'" />
    <Panduan v-if="page === 'panduan'" />
    <Vps v-if="page === 'vps'" @web="webFor" />

    <section v-if="page === 'web'">
      <header><h1>Scan web</h1></header>
      <p class="dim">Pemeriksaan pasif berdasarkan OWASP Top 10: HTTPS, header keamanan, cookie, CORS, dan berkas yang terbuka. Ini bukan uji penetrasi.</p>
      <form class="tile form" @submit.prevent="scanWeb">
        <label for="sasaran">Domain atau IP</label>
        <div class="actions">
          <input id="sasaran" v-model="target" placeholder="contoh.com atau 203.0.113.10:8080" spellcheck="false" />
          <button class="solid" :disabled="!authorized || !target.trim() || webBusy">{{ webBusy ? 'Memindai…' : 'Pindai' }}</button>
        </div>
        <label class="actions check"><input v-model="authorized" type="checkbox" />Situs ini milik saya atau saya berwenang memeriksanya</label>
      </form>
      <p v-if="webError" class="bad">{{ webError }}</p>
      <template v-if="web">
        <h2>{{ web.filter((f) => f.status === 'fail').length }} temuan, {{ web.filter((f) => f.status === 'pass').length }} lulus</h2>
        <div v-for="f in web" :key="f.id" class="tile result">
          <i :class="tone(f)"></i>
          <div>
            <b>{{ f.title }}</b>
            <p v-if="f.status === 'fail'" class="dim">{{ f.risk }} {{ f.evidence }}</p>
          </div>
          <em>{{ f.status === 'fail' ? label[f.severity] : 'lulus' }}</em>
        </div>
      </template>
    </section>

    <section v-if="page === 'asisten'">
      <header><h1>Asisten AI</h1></header>
      <p class="dim">Opsional. Dipakai untuk menjelaskan temuan. API key disimpan di brankas kredensial sistem, bukan di berkas aplikasi.</p>
      <div class="tile form">
        <label for="penyedia">Penyedia</label>
        <select id="penyedia" v-model="settings.base">
          <option v-for="p in providers" :key="p.base" :value="p.base">{{ p.name }}</option>
          <option v-if="!providers.some((p) => p.base === settings.base)" :value="settings.base">Kustom</option>
        </select>
        <label for="alamat">Alamat API (kompatibel OpenAI)</label>
        <input id="alamat" :value="settings.base" spellcheck="false" @change="settings.base = $event.target.value.trim()" />
        <label for="kunci">API key {{ hasKey ? '(tersimpan)' : '' }}</label>
        <div class="actions">
          <input id="kunci" v-model="keyInput" type="password" autocomplete="off" :placeholder="hasKey ? 'Isi untuk mengganti' : 'sk-…'" />
          <button class="solid" :disabled="!keyInput || aiBusy" @click="saveKey">Simpan</button>
          <button v-if="hasKey" :disabled="aiBusy" @click="deleteKey">Hapus</button>
        </div>
        <label for="model">Model</label>
        <div class="actions">
          <input id="model" v-model="model" list="daftar-model" placeholder="nama model" spellcheck="false" />
          <datalist id="daftar-model"><option v-for="m in models" :key="m" :value="m" /></datalist>
          <button :disabled="aiBusy" @click="loadModels">{{ aiBusy ? 'Memuat…' : 'Muat daftar model' }}</button>
          <span v-if="models.length" class="dim">{{ models.length }} model</span>
        </div>
        <p v-if="aiError" class="bad">{{ aiError }}</p>
      </div>
      <p class="dim">Model gratis OpenCode hanya bisa dipakai di OpenCode. Gunakan tombol “Salin pertanyaan” pada temuan, lalu tempel di sana.</p>
    </section>

    <section v-if="page === 'notifikasi'">
      <header><h1>Notifikasi</h1><button :class="{ solid: muted }" @click="muted = !muted">{{ muted ? 'Senyap: aktif' : 'Bunyi: aktif' }}</button></header>
      <p class="dim">Selama aplikasi terbuka, integritas diperiksa tiap 2 menit dan seluruh sistem tiap 10 menit. Hanya temuan baru yang dibunyikan.</p>
      <div v-for="(l, key) in levels" :key="key" class="tile level">
        <i :class="key"></i><b>{{ l.title }}</b><span class="dim">{{ l.pattern }}</span>
        <button @click="notify([{ level: key, text: 'Contoh notifikasi ' + l.title.toLowerCase() }])">Coba</button>
      </div>
      <p v-if="sendError" class="bad">Gagal meneruskan: {{ sendError }}</p>
      <Kirim />
    </section>

    <section v-if="page === 'event'">
      <header><h1>Riwayat</h1><button :disabled="busy.events" @click="load('events')">Muat ulang</button></header>
      <p v-if="errors.events" class="bad">{{ errors.events }}</p>
      <div class="log">
        <p v-if="data.events && !data.events.length">Belum ada catatan.</p>
        <div v-for="(e, i) in data.events" :key="i"><time>{{ when(e.ts) }}</time><b>{{ e.kind }}</b><span>{{ e.message }} {{ e.attack }}</span></div>
      </div>
    </section>
  </main>

  <TransitionGroup tag="div" name="toast" class="toasts" aria-live="assertive">
    <div v-for="t in toasts" :key="t.id" class="toast" :class="t.level" role="alert">
      <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 3h6a3 3 0 0 1 3 3v12a3 3 0 0 1-3 3H9a3 3 0 0 1-3-3V6a3 3 0 0 1 3-3zM12 7v10" /></svg>
      <div><b>{{ t.title }}</b><p>{{ t.text }}</p></div>
      <button aria-label="Tutup" @click="dismiss(t.id)">×</button>
    </div>
  </TransitionGroup>
</template>
