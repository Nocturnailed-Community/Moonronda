<script setup>
import { computed, onMounted, onUnmounted, reactive, ref, watchEffect } from 'vue'
import { call, inApp } from './api.js'
import { dismiss, levels, muted, notify, toasts } from './notify.js'
import banner from '../../../crates/ronda-hub/src/ronda.svg'

const pages = [
  ['ringkasan', 'Ringkasan', 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z'],
  ['integritas', 'Integritas', 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM8.5 12l2.5 2.5 4.5-5'],
  ['inventaris', 'Inventaris', 'M4 7l8-4 8 4v10l-8 4-8-4zM4 7l8 4 8-4M12 11v10'],
  ['event', 'Riwayat', 'M3 12h4l3-8 4 16 3-8h4'],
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

async function patrol() {
  await load('scan')
  if (!data.scan) return
  const failed = data.scan.filter((f) => f.status === 'fail')
  const fresh = failed.filter((f) => !known.has(f.id))
  known.clear()
  failed.forEach((f) => known.add(f.id))
  localStorage.setItem('diketahui', JSON.stringify([...known]))
  await notify(fresh.map((f) => ({ level: f.severity, text: f.title })))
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

function show(f) {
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

    <section v-if="page === 'notifikasi'">
      <header><h1>Notifikasi</h1><button :class="{ solid: muted }" @click="muted = !muted">{{ muted ? 'Senyap: aktif' : 'Bunyi: aktif' }}</button></header>
      <p class="dim">Selama aplikasi terbuka, integritas diperiksa tiap 2 menit dan seluruh sistem tiap 10 menit. Hanya temuan baru yang dibunyikan.</p>
      <div v-for="(l, key) in levels" :key="key" class="tile level">
        <i :class="key"></i><b>{{ l.title }}</b><span class="dim">{{ l.pattern }}</span>
        <button @click="notify([{ level: key, text: 'Contoh notifikasi ' + l.title.toLowerCase() }])">Coba</button>
      </div>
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
