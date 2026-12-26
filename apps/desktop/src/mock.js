const finding = (id, title, severity, status, fix = null) => ({
  id, title, severity, status, fix, fix_disrupts_access: id === 'rdp-disabled',
  risk: 'Contoh penjelasan risiko untuk pratinjau.', evidence: 'contoh', attack: ['T1110'],
})
const now = Math.floor(Date.now() / 1000)

export default {
  overview: { elevated: false, daemon: null, os: 'windows', version: '0.2.0' },
  scan: [
    finding('defender-tamper', 'Tamper Protection aktif', 'high', 'fail'),
    finding('autorun', 'AutoRun mati untuk semua drive', 'medium', 'fail', "Set-ItemProperty ... -Value 255"),
    finding('script-block-logging', 'Log PowerShell Script Block aktif', 'low', 'fail', 'Set-ItemProperty ...'),
    finding('bitlocker', 'Drive sistem dilindungi BitLocker', 'medium', 'unknown'),
    finding('uac', 'UAC aktif', 'critical', 'pass'),
    finding('firewall-public', 'Firewall profil Public aktif', 'critical', 'pass'),
    finding('rdp-disabled', 'Remote Desktop mati', 'medium', 'pass'),
  ],
  integrity: { first: false, changes: [{ ts: now - 60, kind: 'added', source: 'integritas', message: 'Baru: task:\\Contoh\\Updater', attack: 'T1053.005' }] },
  inventory: [
    { category: 'package', name: 'Contoh Editor', version: '1.2.0' },
    { category: 'port', name: 'tcp 0.0.0.0:445', version: '' },
    { category: 'mcp', name: 'budi: moonronda (.claude.json)', version: 'ronda' },
  ],
  web_scan: [
    finding('web:csp:contoh.com', '[A05] Content-Security-Policy dipasang — contoh.com', 'medium', 'fail'),
    finding('web:https:contoh.com', '[A02] Lalu lintas dipaksa ke HTTPS — contoh.com', 'high', 'pass'),
  ],
  deps_list: { files: ['Cargo.lock', 'web/package-lock.json'], packages: 214, truncated: false },
  deps_check: { checked: 214, vulnerable: [{ ecosystem: 'npm', name: 'contoh-pustaka', version: '1.0.0', ids: ['GHSA-contoh-0001'] }], summaries: { 'GHSA-contoh-0001': 'Contoh ringkasan kerentanan' } },
  port_check: [{ port: 22, service: 'SSH', open: true, risky: false }, { port: 5432, service: 'PostgreSQL', open: true, risky: true }],
  secret_scan: { files: 42, truncated: false, hits: [{ file: 'src/config.js', line: 12, kind: 'Sandi atau token tertulis', hint: 'Ra1h…' }] },
  support_report: '# Laporan diagnosis Moonronda (contoh)\n\n## Sistem\n\nNama : contoh-pc',
  notify_status: { telegram: false, discord: true, email: false, min_severity: 'high' },
  notify_test: 'Discord: terkirim',
  ai_has_key: false,
  ai_models: ['contoh-model'],
  ai_preview: 'Sistem: windows\nPemeriksaan: Tamper Protection aktif (defender-tamper)\nStatus: Fail\nBukti: contoh',
  ai_explain: 'Contoh jawaban asisten.',
  events: [{ ts: now - 3600, kind: 'login_failed', source: 'eventlog', message: 'Gagal login budi dari 10.0.0.5', attack: 'T1110' }],
}
