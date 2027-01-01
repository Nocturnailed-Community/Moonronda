<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { call } from './api.js'

const kinds = { owe: 'You owe', waiting: 'Waiting on', decision: 'Open decisions' }
const folders = { notes: 'Notes', meetings: 'Meetings', drafts: 'Drafts' }

const tab = ref('followups')
const error = ref('')
const info = ref(null)
const list = ref([])
const notes = ref([])
const hits = ref(null)
const query = ref('')
const open = ref(null)
const text = ref('')
const saved = ref('')
const item = reactive({ kind: 'owe', text: '', who: '', due: '' })
const fresh = reactive({ folder: 'notes', title: '' })

const today = new Date().toLocaleDateString('en-CA')
const groups = computed(() =>
  Object.entries(kinds).map(([kind, title]) => [
    title,
    list.value.filter((f) => f.kind === kind && !f.done).sort((a, b) => (a.due || '9999').localeCompare(b.due || '9999')),
  ]),
)
const done = computed(() => list.value.filter((f) => f.done))
const dirty = computed(() => open.value && text.value !== saved.value)

async function guarded(work) {
  error.value = ''
  try {
    await work()
  } catch (e) {
    error.value = String(e)
  }
}
const refresh = () =>
  guarded(async () => {
    list.value = (await call('followups')) ?? []
    notes.value = (await call('brain_list')) ?? []
  })
const add = () =>
  guarded(async () => {
    await call('followup_add', { ...item })
    Object.assign(item, { text: '', who: '', due: '' })
    await refresh()
  })
const setDone = (f, value) => guarded(async () => (await call('followup_done', { id: f.id, done: value }), await refresh()))
const remove = (f) => guarded(async () => (await call('followup_remove', { id: f.id }), await refresh()))

// Perubahan yang belum disimpan tidak boleh hilang hanya karena pindah catatan.
const write = async () => {
  if (!dirty.value) return
  await call('brain_save', { path: open.value, text: text.value })
  saved.value = text.value
}
const show = (path) =>
  guarded(async () => {
    await write()
    saved.value = text.value = (await call('brain_read', { path })) ?? ''
    open.value = path
  })
const save = () => guarded(async () => (await write(), await refresh()))
const create = () =>
  guarded(async () => {
    const path = await call('brain_create', { folder: fresh.folder, title: fresh.title, text: '' })
    fresh.title = ''
    await refresh()
    if (path) await show(path)
  })
const search = () =>
  guarded(async () => (hits.value = query.value.trim() ? ((await call('brain_search', { query: query.value })) ?? []) : null))

// Pindah menu juga tidak membuang tulisan.
onBeforeUnmount(() => guarded(write))

onMounted(async () => {
  await guarded(async () => (info.value = await call('brain_info')))
  await refresh()
})
</script>

<template>
  <section>
    <header>
      <h1>Second brain</h1>
      <div class="actions">
        <button :class="{ solid: tab === 'followups' }" @click="tab = 'followups'">Follow-ups</button>
        <button :class="{ solid: tab === 'notes' }" @click="tab = 'notes'">Notes</button>
        <button @click="refresh">Reload</button>
      </div>
    </header>
    <p class="dim">
      Plain files on this computer<template v-if="info">, in <code>{{ info.folder }}</code></template>.
      <button @click="guarded(() => call('brain_open'))">Open folder</button>
    </p>
    <p v-if="error" class="bad" role="alert">{{ error }}</p>

    <template v-if="tab === 'followups'">
      <form class="tile form" @submit.prevent="add">
        <label for="apa">New follow-up</label>
        <input id="apa" v-model="item.text" placeholder="Send the server report" />
        <div class="actions">
          <select v-model="item.kind" aria-label="Kind">
            <option value="owe">I owe this</option>
            <option value="waiting">I am waiting for it</option>
            <option value="decision">Decision to make</option>
          </select>
          <input v-model="item.who" placeholder="Who" aria-label="Who" />
          <input v-model="item.due" type="date" aria-label="Due date" />
          <button class="solid" :disabled="!item.text.trim()">Add</button>
        </div>
      </form>
      <template v-for="[title, rows] in groups" :key="title">
        <h2>{{ title }} ({{ rows.length }})</h2>
        <div v-for="f in rows" :key="f.id" class="tile result">
          <input type="checkbox" :aria-label="`Done: ${f.text}`" @change="setDone(f, true)" />
          <div>
            <b>{{ f.text }}</b>
            <p class="dim">
              {{ f.who }}
              <span v-if="f.due" :class="{ bad: f.due < today }">{{ f.due < today ? 'overdue since' : 'due' }} {{ f.due }}</span>
            </p>
          </div>
          <button :aria-label="`Delete: ${f.text}`" @click="remove(f)">×</button>
        </div>
      </template>
      <details v-if="done.length" class="tile group">
        <summary>Done <em>{{ done.length }}</em></summary>
        <div v-for="f in done" :key="f.id" class="actions">
          <span class="dim">{{ f.text }}</span>
          <button @click="setDone(f, false)">Reopen</button>
          <button @click="remove(f)">Delete</button>
        </div>
      </details>
    </template>

    <template v-else>
      <form class="tile form" @submit.prevent="create">
        <label for="judul">New note</label>
        <div class="actions">
          <select v-model="fresh.folder" aria-label="Folder">
            <option v-for="(name, id) in folders" :key="id" :value="id">{{ name }}</option>
          </select>
          <input id="judul" v-model="fresh.title" placeholder="Title" />
          <button class="solid" :disabled="!fresh.title.trim()">Create</button>
        </div>
      </form>
      <input v-model="query" type="search" placeholder="Search notes" aria-label="Search notes" @input="search" />
      <div v-if="hits" class="log">
        <p v-if="!hits.length">Nothing found.</p>
        <div v-for="h in hits" :key="h.path"><button @click="show(h.path)">{{ h.path }}</button><span>{{ h.line }}</span></div>
      </div>
      <div v-else class="actions">
        <button v-for="n in notes" :key="n.path" :class="{ solid: n.path === open }" @click="show(n.path)">{{ n.path }}</button>
        <span v-if="!notes.length" class="dim">No notes yet.</span>
      </div>
      <div v-if="open" class="tile form">
        <label for="isi">{{ open }}</label>
        <textarea id="isi" v-model="text" rows="18" spellcheck="false"></textarea>
        <div class="actions">
          <button class="solid" :disabled="!dirty" @click="save">Save</button>
          <span class="dim">{{ dirty ? 'Not saved yet' : 'Saved' }}</span>
        </div>
      </div>
    </template>
  </section>
</template>
