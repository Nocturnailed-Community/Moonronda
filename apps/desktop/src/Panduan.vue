<script setup>
const topics = [
  ['Getting started', 'Press ▶ Check to run the checks. Click a finding to see the risk and the fix command. The app only reads; you run fixes yourself, for example with ronda fix <ID>.'],
  ['What the statuses mean', 'Failed: needs attention. Unknown: could not be read, often because you are not an administrator. Passed only means that one check passed, not that the computer is safe.'],
  ['Integrity and history', 'The first integrity check saves the starting state. After that only changes are reported.'],
  ['Network', 'Turn ad and malware blocking on or off, and connect the VPN profiles you set up in Windows. Passwords are typed in the Windows dialog, not in this app.'],
  ['Second brain', 'Keep follow-ups, notes, and drafts as files on this computer.'],
  ['Chat', 'Ask an AI about your work or findings with an API key, a local model, Claude Code, or Codex.'],
  ['Connect', 'Add Moonronda to your editor or AI agent over MCP.'],
  ['Watermark', 'Add a purpose and date over a copy of your ID card, documents, or photos, and black out parts of it. Nothing is uploaded.'],
  ['Web scan', 'Enter a domain or IP and the SSH login of its server. The app confirms over SSH that the address is yours before scanning. This is a passive check, not a penetration test.'],
  ['Vulnerabilities', 'Choose a project folder, read its dependencies, then agree to send package names and versions to OSV.dev.'],
  ['Secrets in code', 'Run it before committing. From a terminal: ronda secrets <folder>.'],
  ['Server', 'Record a VPS, cloud VM, physical server, or managed service, then check which ports are open. Linux servers with SSH can also run the agent; managed services can only be checked from outside.'],
  ['Notifications', 'In the Notifications menu, fill in a Telegram bot, a Discord webhook, or a mail server. New findings are forwarded while the app is open. On headless servers: ronda notify init, then rondad sends them.'],
  ['IT support', 'Create a diagnostic report, read it, then send it to your IT team yourself. From a terminal: ronda report --out report.md.'],
]
</script>

<template>
  <section>
    <h1>Guide</h1>
    <details v-for="([title, text], i) in topics" :key="title" class="tile group" :open="i === 0">
      <summary>{{ title }}</summary>
      <p>{{ text }}</p>
    </details>
    <p class="note">Full guide: <code>docs/guide.md</code> in the Moonronda repository.</p>
  </section>
</template>

<style scoped>
details p { margin: 0; padding: 0 14px 12px; }
</style>
