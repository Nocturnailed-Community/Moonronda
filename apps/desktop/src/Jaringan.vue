<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import { call } from './api.js'

const state = ref(null)
const busy = ref(false)
const error = ref('')

// Server VPN sendiri: aplikasi hanya menyusun perintah; dijalankan pengguna di VPS-nya.
const login = ref('')
const key = ref('')
const copied = ref(false)
const script = 'https://raw.githubusercontent.com/Nocturnailed-Community/Moonronda/main/scripts/vpn-server.sh'
// Karakter dibatasi karena keduanya ikut masuk ke perintah yang disalin ke terminal.
const ready = computed(
  () => /^([A-Za-z0-9_][A-Za-z0-9._-]*@)?[A-Za-z0-9][A-Za-z0-9.-]*$/.test(login.value.trim()) && /^[A-Za-z0-9+/]{43}=$/.test(key.value.trim()),
)
const command = computed(() => {
  const server = login.value.trim()
  const host = server.split('@').pop()
  return `ssh -t ${server} "curl -fsSLo vpn-server.sh ${script} && sudo sh vpn-server.sh setup ${key.value.trim()} ${host}"`
})
async function copy() {
  await navigator.clipboard.writeText(command.value)
  copied.value = true
}

watch(command, () => (copied.value = false))

async function refresh() {
  state.value = await call('network_state')
}
async function run(command, args) {
  busy.value = true
  error.value = ''
  try {
    if (command) await call(command, args)
    await refresh()
  } catch (e) {
    error.value = String(e)
  } finally {
    busy.value = false
  }
}
onMounted(() => run())
</script>

<template>
  <section>
    <h1>Network</h1>
    <p v-if="error" class="bad" role="alert">{{ error }}</p>
    <p v-if="!state" class="note">{{ busy ? 'Reading…' : 'Not available.' }}</p>
    <template v-else>
      <h2>Ad and malware blocking</h2>
      <div class="tile">
        <label>{{ state.blocked ? `On · ${state.blocked} names blocked` : 'Off' }}</label>
        <div v-if="state.windows" class="actions">
          <button class="solid" :disabled="busy" @click="run('ad_blocking', { on: true })">{{ state.blocked ? 'Update lists' : 'Turn on' }}</button>
          <button :disabled="busy || !state.blocked" @click="run('ad_blocking', { on: false })">Turn off</button>
        </div>
        <p v-else class="dim">Run <code>sudo ronda dns block --ads</code> in a terminal.</p>
        <p class="dim">Applies to every browser through the system hosts file; Windows asks for administrator approval. Ads served from the site's own domain (such as on YouTube) are not blocked. If a site breaks, turn it off and check again.</p>
      </div>

      <h2>VPN</h2>
      <p v-if="!state.windows" class="note">VPN control is available on Windows only.</p>
      <p v-else-if="!state.vpns.length" class="note">No VPN profiles. Add one in Windows Settings, Network &amp; internet, VPN, with the details from your network administrator.</p>
      <div v-for="v in state.vpns" :key="v.name" class="tile">
        <label><i :class="v.ConnectionStatus === 'Connected' ? 'ok' : 'unknown'"></i>{{ v.Name }} · {{ v.TunnelType }} · {{ v.ConnectionStatus }}</label>
        <div class="actions">
          <button v-if="v.ConnectionStatus !== 'Connected'" class="solid" :disabled="busy" @click="run('vpn_connect', { name: v.Name })">Connect</button>
          <button v-else :disabled="busy" @click="run('vpn_disconnect', { name: v.Name })">Disconnect</button>
        </div>
        <p class="dim">{{ v.SplitTunneling ? 'Only addresses routed to the VPN go through it.' : 'All traffic goes through this VPN while connected.' }}</p>
      </div>
      <div v-if="state.windows && state.vpns.length" class="actions">
        <button :disabled="busy" @click="run()">Refresh status</button>
      </div>
    </template>

    <h2>Your own VPN server</h2>
    <form class="tile form" @submit.prevent="copy">
      <label for="vps">SSH login of your VPS</label>
      <input id="vps" v-model="login" placeholder="root@203.0.113.10" spellcheck="false" />
      <label for="kunci">Public key of this computer</label>
      <input id="kunci" v-model="key" placeholder="From the WireGuard app: Add empty tunnel" spellcheck="false" />
      <div class="actions">
        <button class="solid" :disabled="!ready">{{ copied ? 'Copied' : 'Copy setup command' }}</button>
      </div>
      <p class="dim">Run it in a terminal. It installs a WireGuard server on your Linux VPS (needs wireguard-tools, iptables, and curl) and prints the configuration to paste into the WireGuard app from wireguard.com. Your private key stays in that app.</p>
    </form>

    <h2>Public VPN</h2>
    <p class="note">If you have no VPS, use a provider you trust, such as Proton VPN (free plan) or Cloudflare WARP, installed from its official site. The operator can see which sites you visit. Neither a public VPN nor your own server gives access to a campus or office network; that needs their VPN.</p>
  </section>
</template>

<style scoped>
.tile { margin-bottom: 8px; }
</style>
