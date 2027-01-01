# Release notes

## Unreleased

- **Second brain:** a new desktop menu for follow-ups (what you owe, wait for, or still have to decide), notes, meeting
  notes, and drafts, kept as plain files in `Moonronda Brain` in your home folder. Nothing is sent for you.
- **Chat:** ask an AI with your follow-ups, notes, and failed checks as context, through an API key, a local model, or
  your installed Claude Code or Codex. You can see exactly what will be sent.
- **Connect:** setup for VS Code, Antigravity, Claude Code, Codex, Claude Desktop, and other editors. The desktop app is
  now an MCP server (`moonronda-desktop mcp`), and `ronda mcp` can read the second brain and add to it.
- **Watermark:** a new desktop menu to mark copies of ID cards, documents, and photos with their purpose and date, black
  out sensitive parts, and save without the original photo metadata. Images never leave the computer.

## 0.5.0

- **Password login for the ownership check:** besides SSH keys, the desktop app accepts the server password (not stored),
  and `ronda web` reads `RONDA_SSH_PASSWORD`. Scheduled scans still need a key.
- **Your own VPN server:** `scripts/vpn-server.sh` turns a Linux VPS into a WireGuard VPN, with access per device. The
  desktop **Network** menu prepares the setup command and lists public VPN options.

## 0.4.0

- **Ad blocking:** `ronda dns block --ads`, and a switch in the new desktop **Network** menu (asks for administrator
  approval on Windows).
- **VPN:** the **Network** menu lists your Windows VPN profiles and connects or disconnects them through the Windows
  dialog. If an L2TP server behind NAT fails with error 809, ask your administrator about the
  `AssumeUDPEncapsulationContextOnSendRule` setting.
- **Email with Resend:** documented setup through Resend SMTP, port 2465 now uses TLS directly, and a clear message when
  the sender address is missing.
- **Ownership check before scanning:** web scans and the desktop port check only run against this computer or a server
  you can log in to over SSH (`ronda web --ssh user@host`, `web_ssh` in `tools.json`). Existing `tools.json` web
  entries for other machines need `web_ssh`.

## 0.3.0

- **Windows and macOS vulnerabilities** on the Hub: Windows builds against Microsoft's Security Update Guide, macOS
  versions against Apple security releases (from the community SOFA feed). Operating system only, not apps.
  Update the agents so they report their version.
- **`ronda-hub mcp`**: a read-only MCP server over all devices on the Hub.
- **`ronda dns`**: block known malware domains through the hosts file, reversibly.
- **Proposed fixes:** AI agents can propose a built-in fix through `ronda mcp`; you review it with
  `ronda fix --proposed`, which shows the command and asks.
- **English everywhere:** `ronda`, `ronda-hub`, the Hub dashboard, and check titles. Terminal status words are now
  `PASS`, `FAIL`, and `SKIP` (JSON output is unchanged).

## 0.2.0

- **Desktop app** for Windows, macOS, and Linux: findings, integrity, inventory, history, notifications, AI assistant,
  OWASP web scan, dependency vulnerabilities, server list, secret finder, and a report for IT teams.
- **For developers:** `ronda secrets`, `ronda deps`, `ronda web`, and a read-only MCP server (`ronda mcp`).
- **For IT support:** `ronda report`.
- **Notifications** to Telegram, Discord, and email (`ronda notify`, daemon, and desktop).
- **Servers:** install on many VPSs, and limit SSH and databases to WireGuard.
- **Apache-2.0** license.
- **Moonronda Hub**: web dashboard, outbound-only mTLS agents, device enrollment and revocation.
- **Linux package vulnerabilities** through OSV.dev and CISA KEV (Ubuntu, Debian, Rocky Linux, AlmaLinux).
- **Lynis and OSV-Scanner adapters**, off by default.

## 0.1.0

- The `ronda` CLI and `rondad` daemon for Linux, Windows, and macOS.
- Security checks, file integrity, inventory, and security logs.

## Good to know

- Binaries are not signed yet; Windows SmartScreen and macOS Gatekeeper will warn you. Compare downloads with
  `SHA256SUMS`.
- The Hub dashboard has a single account without MFA. Do not expose it to the internet.
