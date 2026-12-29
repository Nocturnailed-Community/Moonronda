<script setup>
import { reactive, ref, watch } from 'vue'
import { call } from './api.js'

const emit = defineEmits(['web'])
const servers = ref(JSON.parse(localStorage.getItem('vps') ?? '[]'))
watch(servers, (v) => localStorage.setItem('vps', JSON.stringify(v)), { deep: true })

// `ssh`: bisa dipasangi agen. Layanan terkelola hanya bisa diperiksa dari luar.
const kinds = {
  vps: { name: 'VPS', ssh: true },
  cloud: { name: 'Cloud (VM)', ssh: true, tip: 'Also check the security group or firewall in your cloud provider panel.' },
  fisik: { name: 'Physical / on-premises server', ssh: true, tip: 'Also check the router or office firewall rules.' },
  kelola: { name: 'Managed service (no SSH)', ssh: false, tip: 'Without SSH, ownership cannot be proven, so it is not scanned.' },
}
// Entri lama belum punya jenis.
const kindOf = (s) => kinds[s.kind] ?? kinds.vps

const kind = ref('vps')
const login = ref('root')
const host = ref('')
const authorized = ref(false)
// Sandi per server hanya di memori; daftar yang disimpan tidak memuatnya.
const passwords = reactive({})
const error = ref('')
const copied = ref('')
const ports = reactive({})
const busy = reactive({})

// Karakter dibatasi karena alamat ini ikut masuk ke perintah yang disalin ke terminal.
const safe = (s, extra) => new RegExp(`^[A-Za-z0-9][A-Za-z0-9.${extra}-]*$`).test(s)

function add() {
  const h = host.value.trim()
  const u = login.value.trim()
  const ssh = kinds[kind.value].ssh
  if (!safe(h, ':') || (ssh && !safe(u, '_'))) return (error.value = 'Enter a user and a domain/IP without spaces or special characters.')
  error.value = ''
  if (!servers.value.some((s) => s.host === h)) servers.value.push({ kind: kind.value, login: ssh ? u : '', host: h })
  host.value = ''
}

async function check(s) {
  const h = s.host
  busy[h] = true
  error.value = ''
  try {
    ports[h] = (await call('port_check', { host: h, ssh: sshOf(s), password: passwords[h] ?? '' })) ?? []
  } catch (e) {
    error.value = String(e)
  } finally {
    busy[h] = false
  }
}

async function copy(key, text) {
  await navigator.clipboard.writeText(text)
  copied.value = key
}
const install = (s) => `sh scripts/add-vps.sh <linux-package.tar.gz> <hub-data-dir> ${s.login}@${s.host}`
const lock = 'sudo sh wg-protect.sh lock 22,5432'
// Login SSH menjadi bukti kepemilikan sebelum server diperiksa.
const sshOf = (s) => (s.login ? `${s.login}@${s.host}` : '')
const open = (h) => (ports[h] ?? []).filter((p) => p.open)
</script>

<template>
  <section>
    <h1>Server</h1>
    <div class="tile form">
      <label for="alamat">Add a server</label>
      <form class="actions" @submit.prevent="add">
        <select v-model="kind" aria-label="Server type">
          <option v-for="(k, id) in kinds" :key="id" :value="id">{{ k.name }}</option>
        </select>
        <input v-if="kinds[kind].ssh" v-model="login" aria-label="SSH user" placeholder="SSH user" style="flex: 0 0 140px; min-width: 0" />
        <input id="alamat" v-model="host" placeholder="domain or IP" />
        <button :disabled="!host.trim()">Add</button>
      </form>
      <label class="check actions"><input v-model="authorized" type="checkbox" /> I am authorized to test these servers</label>
      <p class="dim">Before a port check or web scan, the app logs in over SSH with your key, SSH agent, or password to confirm the address is yours. Log in once in a terminal to accept the host key. Passwords and keys are not stored.</p>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <p v-if="!servers.length" class="note">No servers yet.</p>

    <div v-for="(s, i) in servers" :key="s.host" class="tile">
      <label>{{ kindOf(s).name }} · {{ s.login ? `${s.login}@` : '' }}{{ s.host }}</label>
      <input v-if="kindOf(s).ssh" v-model="passwords[s.host]" type="password" autocomplete="off" :aria-label="'SSH password for ' + s.host" placeholder="Password (empty: use your SSH key)" />
      <div>
        <button class="solid" :disabled="!authorized || !kindOf(s).ssh || busy[s.host]" @click="check(s)">{{ busy[s.host] ? 'Verifying and checking…' : 'Check ports' }}</button>
        <button v-if="kindOf(s).ssh" @click="emit('web', s.host, sshOf(s), passwords[s.host] ?? '')">Web scan</button>
        <button v-if="kindOf(s).ssh" @click="copy('pasang' + s.host, install(s))">{{ copied === 'pasang' + s.host ? 'Copied' : 'Copy install command' }}</button>
        <button v-if="kindOf(s).ssh" @click="copy('kunci' + s.host, lock)">{{ copied === 'kunci' + s.host ? 'Copied' : 'Copy WireGuard command' }}</button>
        <button @click="servers.splice(i, 1)">Remove</button>
      </div>
      <p v-if="kindOf(s).tip" class="dim">{{ kindOf(s).tip }}</p>
      <template v-if="ports[s.host]">
        <p v-if="!open(s.host).length">None of the checked ports is open from this computer.</p>
        <p v-for="p in open(s.host)" :key="p.port">
          <i :class="p.risky ? 'high' : 'ok'"></i>{{ p.port }} {{ p.service }} open<span v-if="p.risky" class="bad"> · should not be open to the internet</span>
        </p>
        <p class="dim">{{ ports[s.host].length }} common ports checked. If this computer is on a VPN, this is not the view from the internet.</p>
      </template>
    </div>
    <p class="note">The agent needs a Linux server with SSH. Run the install command on the Hub machine and the WireGuard command on the server after <code>wg-protect.sh setup</code>. Agent status appears on the Hub dashboard.</p>
  </section>
</template>

<style scoped>
.tile { margin-bottom: 8px; }
</style>
