const finding = (id, title, severity, status, fix = null) => ({
  id, title, severity, status, fix, fix_disrupts_access: id === 'rdp-disabled',
  risk: 'Sample risk description for the preview.', evidence: 'sample', attack: ['T1110'],
})
const now = Math.floor(Date.now() / 1000)

export default {
  overview: { elevated: false, daemon: null, os: 'windows', version: '0.5.0' },
  scan: [
    finding('defender-tamper', 'Tamper Protection is on', 'high', 'fail'),
    finding('autorun', 'AutoRun is off for all drives', 'medium', 'fail', "Set-ItemProperty ... -Value 255"),
    finding('script-block-logging', 'PowerShell Script Block logging is on', 'low', 'fail', 'Set-ItemProperty ...'),
    finding('bitlocker', 'System drive is protected by BitLocker', 'medium', 'unknown'),
    finding('uac', 'UAC is on', 'critical', 'pass'),
    finding('firewall-public', 'Public firewall profile is on', 'critical', 'pass'),
    finding('rdp-disabled', 'Remote Desktop is off', 'medium', 'pass'),
  ],
  integrity: { first: false, changes: [{ ts: now - 60, kind: 'added', source: 'integritas', message: 'New: task:\\Sample\\Updater', attack: 'T1053.005' }] },
  inventory: [
    { category: 'package', name: 'Sample Editor', version: '1.2.0' },
    { category: 'port', name: 'tcp 0.0.0.0:445', version: '' },
    { category: 'mcp', name: 'budi: moonronda (.claude.json)', version: 'ronda' },
  ],
  brain_info: { folder: 'C:\\Users\\you\\Moonronda Brain', program: 'C:\\Program Files\\Moonronda\\moonronda-desktop.exe' },
  followups: [
    { id: 1, kind: 'owe', text: 'Send the server report', who: 'Sample client', due: '2026-01-15', done: false },
    { id: 2, kind: 'waiting', text: 'Invoice approval', who: 'Finance', due: '', done: false },
  ],
  brain_list: [{ path: 'meetings/Sample kickoff.md', title: 'Sample kickoff', updated: now }],
  brain_read: '# Sample kickoff\n\nDecided to close port 22 to the internet.',
  brain_search: [{ path: 'meetings/Sample kickoff.md', line: 'Decided to close port 22 to the internet.' }],
  brain_create: 'drafts/Sample.md',
  chat_providers: ['claude'],
  chat_send: 'Sample assistant answer.',
  network_state: {
    blocked: 0,
    windows: true,
    vpns: [{ Name: 'Office VPN', TunnelType: 'L2tp', ConnectionStatus: 'Disconnected', SplitTunneling: false }],
  },
  web_scan: [
    finding('web:csp:example.com', '[A05] Content-Security-Policy is set — example.com', 'medium', 'fail'),
    finding('web:https:example.com', '[A02] Traffic is forced to HTTPS — example.com', 'high', 'pass'),
  ],
  deps_list: { files: ['Cargo.lock', 'web/package-lock.json'], packages: 214, truncated: false },
  deps_check: { checked: 214, vulnerable: [{ ecosystem: 'npm', name: 'sample-library', version: '1.0.0', ids: ['GHSA-sample-0001'] }], summaries: { 'GHSA-sample-0001': 'Sample vulnerability summary' } },
  port_check: [{ port: 22, service: 'SSH', open: true, risky: false }, { port: 5432, service: 'PostgreSQL', open: true, risky: true }],
  secret_scan: { files: 42, truncated: false, hits: [{ file: 'src/config.js', line: 12, kind: 'Hard-coded password or token', hint: 'Ra1h…' }] },
  support_report: '# Moonronda diagnostic report (sample)\n\n## System\n\nName : sample-pc',
  notify_status: { telegram: false, discord: true, email: false, min_severity: 'high' },
  notify_test: 'Discord: sent',
  ai_has_key: false,
  ai_models: ['sample-model'],
  ai_preview: 'System: windows\nCheck: Tamper Protection is on (defender-tamper)\nStatus: Fail\nEvidence: sample',
  ai_explain: 'Sample assistant answer.',
  events: [{ ts: now - 3600, kind: 'login_failed', source: 'eventlog', message: 'Failed login budi from 10.0.0.5', attack: 'T1110' }],
}
