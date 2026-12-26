<script setup>
import { reactive, ref, watch } from 'vue'
import { call } from './api.js'

const emit = defineEmits(['web'])
const servers = ref(JSON.parse(localStorage.getItem('vps') ?? '[]'))
watch(servers, (v) => localStorage.setItem('vps', JSON.stringify(v)), { deep: true })

// `ssh`: bisa dipasangi agen. Layanan terkelola hanya bisa diperiksa dari luar.
const kinds = {
  vps: { name: 'VPS', ssh: true },
  cloud: { name: 'Cloud (VM)', ssh: true, tip: 'Periksa juga security group atau firewall di panel penyedia cloud.' },
  fisik: { name: 'Server fisik / on-premise', ssh: true, tip: 'Periksa juga aturan router atau firewall kantor.' },
  kelola: { name: 'Layanan terkelola (tanpa SSH)', ssh: false, tip: 'Hanya bisa diperiksa dari luar: cek port dan scan web. Tidak bisa dipasangi agen.' },
}
// Entri lama belum punya jenis.
const kindOf = (s) => kinds[s.kind] ?? kinds.vps

const kind = ref('vps')
const login = ref('root')
const host = ref('')
const authorized = ref(false)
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
  if (!safe(h, ':') || (ssh && !safe(u, '_'))) return (error.value = 'Isi pengguna dan domain/IP tanpa spasi atau tanda khusus.')
  error.value = ''
  if (!servers.value.some((s) => s.host === h)) servers.value.push({ kind: kind.value, login: ssh ? u : '', host: h })
  host.value = ''
}

async function check(h) {
  busy[h] = true
  error.value = ''
  try {
    ports[h] = (await call('port_check', { host: h })) ?? []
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
const install = (s) => `sh scripts/add-vps.sh <paket-linux.tar.gz> <direktori-data-hub> ${s.login}@${s.host}`
const lock = 'sudo sh wg-protect.sh lock 22,5432'
const open = (h) => (ports[h] ?? []).filter((p) => p.open)
</script>

<template>
  <section>
    <h1>Server</h1>
    <div class="tile form">
      <label for="alamat">Tambah server</label>
      <form class="actions" @submit.prevent="add">
        <select v-model="kind" aria-label="Jenis server">
          <option v-for="(k, id) in kinds" :key="id" :value="id">{{ k.name }}</option>
        </select>
        <input v-if="kinds[kind].ssh" v-model="login" aria-label="Pengguna SSH" placeholder="pengguna SSH" style="flex: 0 0 140px; min-width: 0" />
        <input id="alamat" v-model="host" placeholder="domain atau IP" />
        <button :disabled="!host.trim()">Tambah</button>
      </form>
      <label class="check actions"><input v-model="authorized" type="checkbox" /> Saya berwenang memeriksa server-server ini</label>
      <p class="dim">Daftar disimpan di komputer ini. Aplikasi tidak membuka SSH dan tidak menyimpan sandi atau kunci.</p>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <p v-if="!servers.length" class="note">Belum ada server.</p>

    <div v-for="(s, i) in servers" :key="s.host" class="tile">
      <label>{{ kindOf(s).name }} · {{ s.login ? `${s.login}@` : '' }}{{ s.host }}</label>
      <div>
        <button class="solid" :disabled="!authorized || busy[s.host]" @click="check(s.host)">{{ busy[s.host] ? 'Mengecek…' : 'Cek port' }}</button>
        <button @click="emit('web', s.host)">Scan web</button>
        <button v-if="kindOf(s).ssh" @click="copy('pasang' + s.host, install(s))">{{ copied === 'pasang' + s.host ? 'Tersalin' : 'Salin perintah pasang' }}</button>
        <button v-if="kindOf(s).ssh" @click="copy('kunci' + s.host, lock)">{{ copied === 'kunci' + s.host ? 'Tersalin' : 'Salin perintah WireGuard' }}</button>
        <button @click="servers.splice(i, 1)">Hapus</button>
      </div>
      <p v-if="kindOf(s).tip" class="dim">{{ kindOf(s).tip }}</p>
      <template v-if="ports[s.host]">
        <p v-if="!open(s.host).length">Tidak ada port yang diperiksa terbuka dari komputer ini.</p>
        <p v-for="p in open(s.host)" :key="p.port">
          <i :class="p.risky ? 'high' : 'ok'"></i>{{ p.port }} {{ p.service }} terbuka<span v-if="p.risky" class="bad"> · sebaiknya tidak terbuka ke internet</span>
        </p>
        <p class="dim">{{ ports[s.host].length }} port umum diperiksa. Jika komputer ini sedang di VPN, hasilnya bukan pandangan dari internet.</p>
      </template>
    </div>
    <p class="note">Agen butuh server Linux dengan SSH. Perintah pasang dijalankan di mesin Hub, perintah WireGuard di server setelah <code>wg-protect.sh setup</code>. Status agen dilihat di dashboard Hub.</p>
  </section>
</template>

<style scoped>
.tile { margin-bottom: 8px; }
</style>
