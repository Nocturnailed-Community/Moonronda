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
import Jaringan from './Jaringan.vue'
import Watermark from './Watermark.vue'
import Brain from './Brain.vue'
import Chat from './Chat.vue'
import Connect from './Connect.vue'
import banner from '../../../crates/ronda-hub/src/ronda.svg'

const pages = [
  ['ringkasan', 'Overview', 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z'],
  ['brain', 'Second brain', 'M9 4a3 3 0 0 0-3 3 3 3 0 0 0-2 5 3 3 0 0 0 2 5 3 3 0 0 0 6 1V5a2.500 2.500 0 0 0-3-1zM15 4a3 3 0 0 1 3 3 3 3 0 0 1 2 5 3 3 0 0 1-2 5 3 3 0 0 1-6 1'],
  ['chat', 'Chat', 'M4 5h16v11H9l-5 4z'],
  ['sambung', 'Connect', 'M10 14a4 4 0 0 0 6 0l3-3a4 4 0 0 0-6-6l-1 1M14 10a4 4 0 0 0-6 0l-3 3a4 4 0 0 0 6 6l1-1'],
  ['integritas', 'Integrity', 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM8.5 12l2.5 2.5 4.5-5'],
  ['inventaris', 'Inventory', 'M4 7l8-4 8 4v10l-8 4-8-4zM4 7l8 4 8-4M12 11v10'],
  ['event', 'History', 'M3 12h4l3-8 4 16 3-8h4'],
  ['jaringan', 'Network', 'M4 7h16M4 12h16M4 17h16M8 5v4M16 10v4M10 15v4'],
  ['cap', 'Watermark', 'M12 3l6 7a8 8 0 1 1-12 0zM8 15h8'],
  ['web', 'Web scan', 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18'],
  ['osv', 'Vulnerabilities', 'M12 9v4M12 17h0M10.3 4l-8 14a2 2 0 0 0 1.7 3h16a2 2 0 0 0 1.7-3l-8-14a2 2 0 0 0-3.4 0z'],
  ['vps', 'Server', 'M4 4h16v6H4zM4 14h16v6H4zM7 7h0M7 17h0'],
  ['rahasia', 'Secrets in code', 'M15 7a4 4 0 1 1-3.5 6L8 16.500V19H5v-3l5.500-5.500A4 4 0 0 1 15 7zM15.500 10.500h0'],
  ['bantuan', 'IT support', 'M4 14v-2a8 8 0 0 1 16 0v2M4 14h3v5H4zM17 14h3v5h-3z'],
  ['panduan', 'Guide', 'M4 5a2 2 0 0 1 2-2h14v15H6a2 2 0 0 0-2 2zM4 20a2 2 0 0 0 2 1h14'],
  ['asisten', 'AI assistant', 'M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8zM18 15l.8 2.2L21 18l-2.2.8L18 21l-.8-2.2L15 18l2.2-.8z'],
  ['notifikasi', 'Notifications', 'M6 9a6 6 0 0 1 12 0c0 6 2 7 2 7H4s2-1 2-7M10 20a2 2 0 0 0 4 0'],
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
const label = { critical: 'critical', high: 'high', medium: 'medium', low: 'low' }
const order = { fail: 0, unknown: 1, pass: 2, skipped: 3 }
const findings = computed(() =>
  [...(data.scan ?? [])].sort((a, b) => order[a.status] - order[b.status] || rank[b.severity] - rank[a.severity]),
)
const count = (status) => findings.value.filter((f) => f.status === status).length
const urgent = computed(() => findings.value.filter((f) => f.status === 'fail' && rank[f.severity] >= 2).length)
const verdict = computed(() => {
  if (errors.scan) return ['bad', 'The check could not run']
  if (!data.scan) return ['mute', 'Patrolling…']
  if (urgent.value) return ['bad', `${urgent.value} urgent ${urgent.value === 1 ? 'item needs' : 'items need'} attention`]
  if (count('fail')) return ['warn', `${count('fail')} ${count('fail') === 1 ? 'item' : 'items'} can be improved`]
  if (count('unknown')) return ['warn', 'Some checks could not run']
  return ['ok', 'All clear, nothing failed']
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

const when = (ts) => new Date(ts * 1000).toLocaleString('en-US')

watchEffect(() => {
  document.documentElement.dataset.theme = theme.value
  localStorage.setItem('tema', theme.value)
})

const matches = (f) => `${f.title} ${f.id}`.toLowerCase().includes(search.value.toLowerCase())
const sections = computed(() =>
  [
    ['Needs attention', findings.value.filter((f) => f.status === 'fail' && matches(f))],
    ['Unknown', findings.value.filter((f) => f.status === 'unknown' && matches(f))],
    ['Passed', findings.value.filter((f) => f.status === 'pass' && matches(f))],
  ].filter(([, list]) => list.length),
)
const current = computed(() => findings.value.find((f) => f.id === selected.value))
const worst = computed(() => findings.value.find((f) => f.status === 'fail'))
const applicable = computed(() => findings.value.filter((f) => f.status !== 'skipped').length)
// Cincin 24 ruas: ruas menyala sebanding dengan pemeriksaan yang lulus.
const lit = computed(() => (applicable.value ? Math.round((count('pass') / applicable.value) * 24) : 0))

const tone = (f) => (f.status === 'fail' ? f.severity : f.status)
const statusText = (f) =>
  ({ fail: `Failed · ${label[f.severity]}`, pass: 'Passed', unknown: 'Unknown', skipped: 'Skipped' })[f.status]
const time = (ts) => new Date(ts * 1000).toLocaleTimeString('en-US')

const target = ref('')
const authorized = ref(false)
const serverSsh = ref('')
// Hanya selama aplikasi terbuka; tidak disimpan.
const serverPassword = ref('')
const web = ref(null)
const webBusy = ref(false)
const webError = ref('')
function webFor(host, ssh, password) {
  serverSsh.value = ssh
  serverPassword.value = password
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
    const found = (await call('web_scan', { target: target.value.trim(), ssh: serverSsh.value.trim(), password: serverPassword.value })) ?? []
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
  await navigator.clipboard.writeText(`Explain this security finding and how to fix it safely.\n\n${preview.value}`)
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
      <button class="icon" :title="theme === 'dark' ? 'Light theme' : 'Dark theme'" @click="theme = theme === 'dark' ? 'light' : 'dark'">
        {{ theme === 'dark' ? '☀' : '☾' }}
      </button>
    </div>

    <button v-for="[id, name, path] in pages" :key="id" class="nav" :class="{ active: page === id }" @click="open(id)">
      <svg viewBox="0 0 24 24" aria-hidden="true"><path :d="path" /></svg>{{ name }}
      <em v-if="id === 'ringkasan' && count('fail')">{{ count('fail') }}</em>
    </button>

    <input v-model="search" type="search" placeholder="Search checks" aria-label="Search checks" />

    <div class="list">
      <template v-for="[title, list] in sections" :key="title">
        <h4>{{ title }} ({{ list.length }})</h4>
        <button v-for="f in list" :key="f.id" class="row" :class="{ active: page === 'detail' && selected === f.id }" :title="f.title" @click="show(f)">
          <i :class="tone(f)"></i><span>{{ f.title }}</span>
        </button>
      </template>
    </div>

    <footer>
      <div class="ring" role="img" :aria-label="`${count('pass')} of ${applicable} checks passed`">
        <svg viewBox="0 0 64 64">
          <line v-for="n in 24" :key="n" x1="32" y1="4" x2="32" y2="12" :class="{ on: n <= lit }" :transform="`rotate(${(n - 1) * 15} 32 32)`" />
        </svg>
        <b>{{ count('pass') }}/{{ applicable }}</b>
      </div>
      <dl>
        <dt>Failed</dt><dd>{{ count('fail') }}</dd>
        <dt>Unknown</dt><dd>{{ count('unknown') }}</dd>
        <dt>rondad</dt><dd>{{ info?.daemon ? 'on' : 'off' }}</dd>
      </dl>
    </footer>
  </aside>

  <main>
    <div class="topline">
      <span><i :class="verdict[0]"></i>{{ verdict[1] }}</span>
      <span class="dim">
        <template v-if="!inApp">sample data · </template>{{ info ? `${info.os} · v${info.version}` : '' }}
      </span>
      <button class="solid" :disabled="busy.scan" @click="patrol">{{ busy.scan ? 'Checking…' : '▶ Check' }}</button>
    </div>
    <p v-if="errors.scan" class="bad">{{ errors.scan }}</p>

    <div v-if="page === 'ringkasan'" class="split">
      <section>
        <h1>Overview</h1>
        <img class="banner" :src="banner" alt="Night patrol" />
        <div class="tiles">
          <div class="tile score">
            <label>Passed</label>
            <strong>{{ count('pass') }}<small>/{{ applicable }}</small></strong>
          </div>
          <div v-if="worst" class="tile alert">
            <label>{{ statusText(worst) }}</label>
            <p>{{ worst.title }}</p>
            <div>
              <button class="solid" @click="show(worst)">View details</button>
              <button v-if="worst.fix" @click="copy(worst)">{{ copied === worst.id ? 'Copied' : 'Copy fix' }}</button>
            </div>
          </div>
          <div v-else class="tile calm"><label>Status</label><p>{{ verdict[1] }}</p></div>
        </div>
        <div class="tiles three">
          <div class="tile"><label>Urgent</label><strong>{{ urgent }}</strong></div>
          <div class="tile"><label>Failed</label><strong>{{ count('fail') }}</strong></div>
          <div class="tile"><label>Unknown</label><strong>{{ count('unknown') }}</strong></div>
        </div>

        <header><h2>Patrol log</h2><button @click="open('event')">All</button></header>
        <div class="log">
          <p v-if="!data.events?.length" class="dim">Nothing recorded yet.</p>
          <div v-for="(e, i) in data.events?.slice(0, 8)" :key="i"><time>[{{ time(e.ts) }}]</time><b>{{ e.kind }}</b><span>{{ e.message }}</span></div>
        </div>
      </section>
      <section class="info">
        <dl>
          <dt>System</dt><dd>{{ info?.os }}</dd>
          <dt>Privileges</dt><dd>{{ info?.elevated ? 'administrator' : 'standard user' }}</dd>
          <dt>rondad service</dt><dd>{{ info?.daemon ?? 'not connected' }}</dd>
        </dl>
        <p v-if="info && !info.elevated" class="note">
          Some checks may show as unknown. For full results run <code>ronda scan</code> in an administrator terminal.
        </p>
      </section>
    </div>

    <div v-if="page === 'detail' && current" class="split">
      <section>
        <p class="status"><i :class="tone(current)"></i>{{ statusText(current) }}</p>
        <h1>{{ current.title }}</h1>
        <div class="tiles">
          <div class="tile"><label>Severity</label><strong class="word">{{ label[current.severity] }}</strong></div>
          <div class="tile" :class="current.status === 'fail' ? 'alert' : current.status === 'pass' ? 'calm' : ''">
            <label>{{ current.status === 'pass' ? 'Safe' : 'Risk' }}</label>
            <p>{{ current.risk }}</p>
            <div v-if="current.status === 'fail' && current.fix">
              <button class="solid" @click="copy(current)">{{ copied === current.id ? 'Copied' : 'Copy fix' }}</button>
            </div>
          </div>
        </div>
        <h2>Evidence</h2>
        <div class="log"><p>{{ current.evidence || '—' }}</p></div>
        <template v-if="current.status === 'fail' && current.fix">
          <h2>Fix command</h2>
          <p v-if="current.fix_disrupts_access" class="bad">This can cut off access, especially on a remote machine.</p>
          <div class="log"><p>{{ current.fix }}</p></div>
          <p class="dim">Moonronda Desktop changes nothing. Review it, then run <code>ronda fix {{ current.id }}</code> as administrator.</p>
        </template>
        <h2>Ask the AI assistant</h2>
        <div v-if="!preview">
          <button :disabled="aiBusy" @click="prepare(current.id)">{{ aiBusy ? 'Preparing…' : 'See the data that will be sent' }}</button>
        </div>
        <template v-else>
          <div class="log"><p>{{ preview }}</p></div>
          <p class="dim">The data above is sent to {{ settings.base }} only when you press Send.</p>
          <div class="actions">
            <button class="solid" :disabled="aiBusy || !model" @click="explain(current.id)">{{ aiBusy ? 'Waiting…' : 'Send' }}</button>
            <button @click="copyQuestion">{{ copied === 'tanya' ? 'Copied' : 'Copy question' }}</button>
            <span v-if="!model" class="dim">Choose a model in the AI assistant menu.</span>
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
          <dt>Fix</dt><dd>{{ current.fix ? 'available' : 'manual' }}</dd>
        </dl>
      </section>
    </div>

    <section v-if="page === 'integritas'">
      <header><h1>Integrity</h1><button class="solid" :disabled="busy.integrity" @click="watchChanges">{{ busy.integrity ? 'Comparing…' : 'Compare' }}</button></header>
      <p class="dim">Compares important files, services, and scheduled tasks with the previous snapshot.</p>
      <p v-if="errors.integrity" class="bad">{{ errors.integrity }}</p>
      <div v-if="data.integrity" class="log">
        <p v-if="data.integrity.first">First snapshot saved. Compare again later to see changes.</p>
        <p v-else-if="!data.integrity.changes.length">No changes.</p>
        <div v-for="(e, i) in data.integrity.changes" :key="i"><time>[{{ time(e.ts) }}]</time><b>{{ e.kind }}</b><span>{{ e.message }} {{ e.attack }}</span></div>
      </div>
    </section>

    <section v-if="page === 'inventaris'">
      <header><h1>Inventory</h1><input v-model="itemSearch" type="search" placeholder="Search…" aria-label="Search inventory" /></header>
      <p v-if="busy.inventory" class="dim">Listing…</p>
      <p v-if="errors.inventory" class="bad">{{ errors.inventory }}</p>
      <details v-for="(items, category) in groups" :key="category" class="tile group" :open="!!itemSearch">
        <summary>{{ category }} <em>{{ items.length }}</em></summary>
        <table><tbody><tr v-for="(i, n) in items" :key="n"><td>{{ i.name }}</td><td class="dim">{{ i.version }}</td></tr></tbody></table>
      </details>
    </section>

    <Brain v-if="page === 'brain'" />
    <Chat v-if="page === 'chat'" :findings="findings" />
    <Connect v-if="page === 'sambung'" />
    <Watermark v-if="page === 'cap'" />
    <Jaringan v-if="page === 'jaringan'" />
    <Osv v-if="page === 'osv'" />
    <Rahasia v-if="page === 'rahasia'" />
    <Bantuan v-if="page === 'bantuan'" />
    <Panduan v-if="page === 'panduan'" />
    <Vps v-if="page === 'vps'" @web="webFor" />

    <section v-if="page === 'web'">
      <header><h1>Web scan</h1></header>
      <p class="dim">Passive checks based on the OWASP Top 10: HTTPS, security headers, cookies, CORS, and exposed files. This is not a penetration test.</p>
      <form class="tile form" @submit.prevent="scanWeb">
        <label for="sasaran">Domain or IP</label>
        <div class="actions">
          <input id="sasaran" v-model="target" placeholder="example.com or 203.0.113.10:8080" spellcheck="false" />
          <button class="solid" :disabled="!authorized || !target.trim() || webBusy">{{ webBusy ? 'Verifying and scanning…' : 'Scan' }}</button>
        </div>
        <label for="bukti">SSH login of its server</label>
        <input id="bukti" v-model="serverSsh" placeholder="user@203.0.113.10" spellcheck="false" />
        <input v-model="serverPassword" type="password" autocomplete="off" aria-label="SSH password" placeholder="Password (empty: use your SSH key)" />
        <p class="dim">Proves the site is yours: every address of the domain or IP must belong to that server. Log in once in a terminal first to accept the host key. The password is not stored. Not needed for this computer.</p>
        <label class="actions check"><input v-model="authorized" type="checkbox" />I own this site or am authorized to test it</label>
      </form>
      <p v-if="webError" class="bad">{{ webError }}</p>
      <template v-if="web">
        <h2>{{ web.filter((f) => f.status === 'fail').length }} findings, {{ web.filter((f) => f.status === 'pass').length }} passed</h2>
        <div v-for="f in web" :key="f.id" class="tile result">
          <i :class="tone(f)"></i>
          <div>
            <b>{{ f.title }}</b>
            <p v-if="f.status === 'fail'" class="dim">{{ f.risk }} {{ f.evidence }}</p>
          </div>
          <em>{{ f.status === 'fail' ? label[f.severity] : 'passed' }}</em>
        </div>
      </template>
    </section>

    <section v-if="page === 'asisten'">
      <header><h1>AI assistant</h1></header>
      <p class="dim">Optional. Used to explain findings. The API key is kept in the system credential store, not in an app file.</p>
      <div class="tile form">
        <label for="penyedia">Provider</label>
        <select id="penyedia" v-model="settings.base">
          <option v-for="p in providers" :key="p.base" :value="p.base">{{ p.name }}</option>
          <option v-if="!providers.some((p) => p.base === settings.base)" :value="settings.base">Custom</option>
        </select>
        <label for="alamat">API address (OpenAI compatible)</label>
        <input id="alamat" :value="settings.base" spellcheck="false" @change="settings.base = $event.target.value.trim()" />
        <label for="kunci">API key {{ hasKey ? '(saved)' : '' }}</label>
        <div class="actions">
          <input id="kunci" v-model="keyInput" type="password" autocomplete="off" :placeholder="hasKey ? 'Type to replace' : 'sk-…'" />
          <button class="solid" :disabled="!keyInput || aiBusy" @click="saveKey">Save</button>
          <button v-if="hasKey" :disabled="aiBusy" @click="deleteKey">Delete</button>
        </div>
        <label for="model">Model</label>
        <div class="actions">
          <input id="model" v-model="model" list="daftar-model" placeholder="model name" spellcheck="false" />
          <datalist id="daftar-model"><option v-for="m in models" :key="m" :value="m" /></datalist>
          <button :disabled="aiBusy" @click="loadModels">{{ aiBusy ? 'Loading…' : 'Load model list' }}</button>
          <span v-if="models.length" class="dim">{{ models.length }} models</span>
        </div>
        <p v-if="aiError" class="bad">{{ aiError }}</p>
      </div>
      <p class="dim">OpenCode free models only work inside OpenCode. Use “Copy question” on a finding and paste it there.</p>
    </section>

    <section v-if="page === 'notifikasi'">
      <header><h1>Notifications</h1><button :class="{ solid: muted }" @click="muted = !muted">{{ muted ? 'Muted' : 'Sound on' }}</button></header>
      <p class="dim">While the app is open, integrity is checked every 2 minutes and the whole system every 10 minutes. Only new findings make a sound.</p>
      <div v-for="(l, key) in levels" :key="key" class="tile level">
        <i :class="key"></i><b>{{ l.title }}</b><span class="dim">{{ l.pattern }}</span>
        <button @click="notify([{ level: key, text: 'Sample ' + l.title.toLowerCase() + ' notification' }])">Try</button>
      </div>
      <p v-if="sendError" class="bad">Could not forward: {{ sendError }}</p>
      <Kirim />
    </section>

    <section v-if="page === 'event'">
      <header><h1>History</h1><button :disabled="busy.events" @click="load('events')">Reload</button></header>
      <p v-if="errors.events" class="bad">{{ errors.events }}</p>
      <div class="log">
        <p v-if="data.events && !data.events.length">Nothing recorded yet.</p>
        <div v-for="(e, i) in data.events" :key="i"><time>{{ when(e.ts) }}</time><b>{{ e.kind }}</b><span>{{ e.message }} {{ e.attack }}</span></div>
      </div>
    </section>
  </main>

  <TransitionGroup tag="div" name="toast" class="toasts" aria-live="assertive">
    <div v-for="t in toasts" :key="t.id" class="toast" :class="t.level" role="alert">
      <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 3h6a3 3 0 0 1 3 3v12a3 3 0 0 1-3 3H9a3 3 0 0 1-3-3V6a3 3 0 0 1 3-3zM12 7v10" /></svg>
      <div><b>{{ t.title }}</b><p>{{ t.text }}</p></div>
      <button aria-label="Close" @click="dismiss(t.id)">×</button>
    </div>
  </TransitionGroup>
</template>
