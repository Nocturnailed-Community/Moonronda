<script setup>
import { onMounted, ref } from 'vue'
import { call } from './api.js'

const state = ref(null)
const busy = ref(false)
const error = ref('')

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
  </section>
</template>

<style scoped>
.tile { margin-bottom: 8px; }
</style>
