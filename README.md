<div align="center">

<img src="apps/desktop/public/logo.svg" alt="Moonronda logo" width="104">

# moonronda

**A night patrol for your computers and servers.**<br>
A security monitor for Linux, Windows, and macOS, written in Rust.

[![CI](https://github.com/Nocturnailed-Community/Moonronda/actions/workflows/ci.yml/badge.svg)](https://github.com/Nocturnailed-Community/Moonronda/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Status](https://img.shields.io/badge/status-preview-orange)

[Features](#features) · [Download](#download) · [Usage](#usage) · [VPS](#many-vpss) · [OWASP](#web-scan-owasp) · [Vulnerabilities](#vulnerabilities) · [Guide](docs/guide.md) · [Hub](docs/hub.md)

<img src="docs/images/desktop.png" alt="Moonronda Desktop: the Overview page with sample data" width="900">

</div>

Your data stays on your device or on your own Hub, with no telemetry. Moonronda is **not an antivirus**.

*Ronda* is the Indonesian neighborhood night watch.

## Features

### Security and monitoring

| Feature | What it does | Where |
| --- | --- | --- |
| **Security checks** | About 22 checks per OS (firewall, disk encryption, remote access, updates, and more). Each shows severity, risk, evidence, a MITRE ATT&CK ID, and a fix command where one exists | Desktop **Overview**, `ronda scan` |
| **Guided fix** | Shows the exact command, asks before running it, then checks again. Fixes that could cut off access are flagged and skipped by `--all` | `ronda fix` |
| **Integrity** | Saves a baseline of important files and persistence points (systemd, cron, PAM, `~/.ssh`, Run keys, services, scheduled tasks, LaunchAgents, hosts), then reports what changed | **Integrity**, `ronda integrity` |
| **Inventory** | Packages, listening ports, VS Code/Chrome/Edge extensions, MCP servers, and AI agent hooks | **Inventory**, `ronda inventory` |
| **Security logs** | sudo, SSH/RDP, failed logins, and new accounts from journald, Event Log, or Unified Log; repeated failed logins become an incident | `ronda logs` |
| **History** | Changes and incidents in SQLite with a hash chain, so edits to old records can be detected | **History**, `ronda events`, `ronda verify` |
| **DNS blocklist** | Blocks known malware domains (URLhaus) through the hosts file; reversible | `ronda dns` |
| **Background patrol** | The `rondad` service (systemd, Windows Service, launchd) scans every 6 hours and watches files continuously | `rondad` |

### Developers

| Feature | What it does | Where |
| --- | --- | --- |
| **Secrets in code** | Finds private keys, cloud and API tokens, and hard-coded passwords; values are never shown in full. Works as a pre-commit hook or CI step | **Secrets in code**, `ronda secrets` |
| **Project vulnerabilities** | Reads `Cargo.lock`, `package-lock.json`, and `requirements.txt` and asks OSV.dev about them, after you agree to send names and versions | **Vulnerabilities**, `ronda deps` |
| **Network** | Block ads and malware domains system-wide; connect your Windows VPN profiles | **Network**, `ronda dns block --ads` |
| **Second brain** | Follow-ups, notes, meeting notes, and drafts as plain files on your computer | **Second brain** |
| **Chat** | Ask an AI with your follow-ups, notes, and findings as context, using an API key, a local model, or your signed-in Claude Code or Codex | **Chat** |
| **Watermark** | Marks ID card, document, and photo copies with their purpose and date, and blacks out sensitive parts, offline | **Watermark** |
| **Web scan** | Passive OWASP-style checks of your own site | **Web scan**, `ronda web` |
| **AI agents and editors (MCP)** | VS Code, Antigravity, Claude Code, Codex, and others read findings and your second brain, add notes and follow-ups, and propose fixes | **Connect**, `ronda mcp`, `ronda proposals` |

### IT support and teams

| Feature | What it does | Where |
| --- | --- | --- |
| **Diagnostic report** | System, memory, disks, network, listening ports with their programs, and failed or unknown checks, in one Markdown file you read before sending | **IT support**, `ronda report` |
| **Notifications** | New findings and incidents to Telegram, Discord, or email | **Notifications**, `ronda notify` |
| **Servers** | Keeps a list of VPSs, cloud VMs, physical servers, and managed services; checks common ports and prepares install and WireGuard commands | **Server** |
| **Hub** | A self-hosted dashboard for many devices; agents connect outbound only over mutual TLS. Flags vulnerable Linux packages, Windows builds, and macOS versions | `ronda-hub`, `ronda agent` |
| **Hub for AI agents** | A read-only MCP server over all devices on the Hub | `ronda-hub mcp` |
| **Many VPSs** | Installs and enrolls the agent on several servers over your own SSH | `scripts/add-vps.sh` |
| **Your own VPN** | Turns your Linux VPS into a WireGuard VPN server, with access given or removed per device | **Network**, `scripts/vpn-server.sh` |
| **WireGuard lock** | Makes SSH, panels, and databases reachable only through your WireGuard tunnel | `scripts/wg-protect.sh` |
| **Extra tools** | Optional Lynis and OSV-Scanner adapters, off by default | `ronda tools` |

### In the desktop app

| Feature | What it does |
| --- | --- |
| **Night patrol sounds** | A wooden-gong sound for new findings, with a different rhythm per severity; can be muted |
| **AI assistant** (optional) | Explains a finding using any OpenAI-compatible provider (default `ai.nocturnailed.com`; also OpenAI, Anthropic, Gemini, OpenCode, local Ollama, or your own). The key stays in the system credential store, and you see the data before it is sent |
| **Guide** | Short help inside the app; the full version is [docs/guide.md](docs/guide.md) |
| **Light and dark themes** | Switch from the top of the sidebar |

The desktop app only reads; fixes still run through `ronda fix`.

## Download

Get it from the [Releases](https://github.com/Nocturnailed-Community/Moonronda/releases) page and compare against
`SHA256SUMS`. v0.5.0 is a pre-release. Nothing is **signed** yet, so your system will warn you.

| Desktop app | File | When warned |
| --- | --- | --- |
| Windows | `moonronda-desktop-…-windows-x64.exe` or `.msi` | SmartScreen: **More info** → **Run anyway** |
| macOS | `…-macos-apple-silicon.dmg` or `…-macos-intel.dmg` | **System Settings** → **Privacy & Security** → **Open Anyway** |
| Linux | `…-linux-x64.AppImage`, `.deb`, or `.rpm` | AppImage: `chmod +x` first |

The command-line programs (`ronda`, `rondad`, `ronda-hub`) are in the `.zip` and `.tar.gz` packages: extract, then run
`sudo sh scripts/install.sh` (Linux, macOS) or `scripts\install.ps1` (administrator PowerShell).

## Install from source

You need stable Rust and a C compiler (Visual Studio Build Tools on Windows).

Linux and macOS:

```sh
cargo build --release
sudo ./scripts/install.sh
```

Windows (administrator PowerShell):

```powershell
cargo build --release
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

Uninstall with `--uninstall` (Linux/macOS) or `-Uninstall` (Windows).

## Usage

`ronda` works without the daemon. Run it with `sudo` or as Administrator so every check can be read; a check that
cannot be read shows `?`, not passed. The [guide](docs/guide.md) covers each feature in more detail.

### Check and fix

```sh
ronda scan                              # security checks
ronda scan --format json > result.json  # save for another program
ronda fix firewall-public               # an ID from the scan: show the command, ask, check again
ronda fix --all                         # everything that failed, except fixes that can cut off access
```

### Watch for changes

```sh
ronda integrity                  # first run saves a baseline, later runs report changes
ronda inventory                  # packages, ports, extensions, MCP servers, hooks
ronda logs --hours 24            # sudo, SSH/RDP, failed logins, new accounts
ronda events --limit 20          # history of changes and incidents
ronda verify                     # check the history's hash chain
ronda daemon findings            # results from rondad (also: ping, events, inventory, rescan)
```

### Block malware domains

```sh
ronda dns block                  # download the list, ask, then add it to the hosts file (admin/root)
ronda dns block --allow example.com --yes   # update without asking, keeping one name reachable
ronda dns status
ronda dns unblock                # remove everything Moonronda added
```

The default list is the [URLhaus hosts filter](https://gitlab.com/malware-filter/urlhaus-filter); run `ronda dns block`
again to update it. Only Moonronda's marked section is changed, and every name points to `0.0.0.0`. It blocks exact
names only, not subdomains or connections made straight to an IP address. Integrity monitoring will report the change
to the hosts file.

### For developers

```sh
ronda secrets                    # hard-coded keys, tokens, and passwords here (exit 1 if any)
ronda deps ../api                # vulnerable dependencies per OSV.dev (names and versions are sent)
ronda web staging.example.com --ssh root@vps   # passive OWASP checks, after proving the site is yours
ronda tools                      # optional tools you enabled (Lynis, OSV-Scanner)
claude mcp add --transport stdio moonronda -- ronda mcp   # let an AI agent read findings
```

### For IT support

```sh
ronda report                     # system, disks, network, ports, and findings
ronda report --out report.md     # save it; read it before sending
```

### Notifications: Telegram, Discord, and email

```sh
ronda notify init                # create alerts.json, then fill in your channels
ronda notify test                # send a test message
ronda notify send                # check and send failed findings (for cron)
```

Fill in one channel or all of them:

```json
{
  "min_severity": "high",
  "telegram": { "token": "<token from @BotFather>", "chat_id": "<chat id>" },
  "discord_webhook": "https://discord.com/api/webhooks/<id>/<token>",
  "email": { "server": "smtp.example.com", "port": 587, "user": "ronda@example.com",
             "password": "<app password>", "from": "", "to": "it@example.com" }
}
```

To send email through [Resend](https://resend.com/docs/send-with-smtp), use your API key as the SMTP password and a sender
on a domain you verified there:

```json
"email": { "server": "smtp.resend.com", "port": 465, "user": "resend",
           "password": "<Resend API key>", "from": "ronda@yourdomain.com", "to": "it@example.com" }
```

When `rondad` is running, new findings and incidents are sent automatically. In the desktop app, use the
**Notifications** menu. Finding titles and the computer name are sent to the services you choose. `alerts.json` holds
secrets: do not share it.

### Connect to a Hub

```sh
ronda agent join device.json     # the file from "ronda-hub enroll"
ronda agent send                 # send a report now
ronda agent leave                # stop and delete the device key
```

The daemon only serves root/Administrator (and the user running it).

## Many VPSs

Run this on the Hub machine, with the Linux release package that matches the VPS architecture:

```sh
sh scripts/add-vps.sh <linux-package.tar.gz> <hub-data-dir> root@vps1 root@vps2
```

Each VPS is installed over your own SSH and enrolled in the Hub. SSH keys and passwords are not stored. The agent only
opens outbound connections, and the Hub cannot send commands to a server. SSH, panels, and databases can be limited to
WireGuard. This script has not been tested on a real VPS. See [docs/hub.md](docs/hub.md) (Indonesian).

## Web scan (OWASP)

```sh
ronda web example.com 203.0.113.10:8080 --ssh root@203.0.113.10
```

Before scanning, Moonronda proves the target is yours: every IP address of the domain must belong to this computer, or to
the server you log in to with `--ssh` (your SSH key or agent, or a password in the `RONDA_SSH_PASSWORD` environment
variable or the desktop app, never stored; log in once first to accept the host key). Otherwise nothing
is sent to the target. A domain behind a CDN or load balancer cannot be proven this way; scan the server's own address.
The desktop app asks for the same login, also before a port check.

Checks HTTPS, HSTS, CSP and other headers, cookies, CORS, server version, directory listing, and exposed files
(`.env`, `.git`, `server-status`, `phpinfo`). Also in the desktop app, **Web scan** menu.

This is a small part of the OWASP Top 10 and **not a penetration test**: injection, authentication, and application
logic are not tested. Only use it on sites you own or are authorized to test.

## Vulnerabilities

- **Linux packages:** the Hub matches packages against [OSV.dev](https://osv.dev) using distro advisories, and marks
  CVEs listed in CISA KEV. Supported: Ubuntu, Debian, Rocky Linux, AlmaLinux. Turn off with `ronda-hub serve --no-vuln`.
- **Windows:** the Hub compares the device's build with the fixed builds in Microsoft's
  [Security Update Guide](https://msrc.microsoft.com/update-guide) for the last 12 months. It covers the operating
  system only, not Office, .NET, or other apps.
- **macOS:** the Hub compares the version with Apple security releases from [SOFA](https://sofa.macadmins.io), a
  community feed by Mac Admins, within the same major version. Apps are not covered.
- **Project dependencies:** `ronda deps` or the desktop **Vulnerabilities** menu reads `Cargo.lock`,
  `package-lock.json`, and `requirements.txt`. [OSV-Scanner](https://github.com/google/osv-scanner) can also run
  through `ronda tools`; it is off by default and only runs if the binary checksum matches.
- Linux package and dependency names and versions are sent to OSV.dev. For Windows and macOS the Hub only downloads the
  feeds; nothing about your devices is sent.

## Build the desktop app

Built with Tauri and Vue. Linux needs WebKitGTK 4.1.

```sh
cd apps/desktop
npm ci
npm run tauri dev      # development
npm run tauri build    # installer for the current OS
```

![Moonronda Hub dashboard with sample data](docs/images/dashboard.jpg)

## Security and its limits

- IPC uses a Unix socket (caller identity checked) or a named pipe with an ACL. `rondad` opens no network port; to the
  Hub it only makes outbound connections and ignores the response body.
- The daemon accepts no free-form commands and runs no fixes; `ronda fix` only runs commands from the built-in catalog.
- Sudo logs record only the program name, not its arguments. The MCP inventory keeps no arguments or env.
- The hash chain helps detect altered records, but an attacker with root can rewrite all of it, and deleting the last
  event goes unnoticed.
- A change reported once becomes the new baseline.
- There are no signed release binaries yet.

## Layout

| Crate | Contents |
| --- | --- |
| `ronda-core` | finding and event model, integrity snapshot, `Collector` trait |
| `ronda-store` | SQLite with a hash chain |
| `ronda-ipc` | daemon protocol and client |
| `ronda-checks` | checks as data, web scan, secrets, dependencies, report, notifications |
| `ronda-linux`, `ronda-windows`, `ronda-macos` | per-OS collectors |
| `ronda-agent` | sending reports to the Hub |
| `ronda-daemon` | the `rondad` binary |
| `ronda-cli` | the `ronda` binary |
| `ronda-hub` | the `ronda-hub` binary: report receiver, vulnerability check, dashboard |

## AI agents (MCP)

In the desktop app, the **Connect** menu gives the configuration for each editor and agent; the app itself is the server
(`moonronda-desktop mcp`), so nothing else needs installing. With the command-line tool:

```sh
claude mcp add --transport stdio moonronda -- ronda mcp
```

On a Hub, `ronda-hub mcp` answers for all devices. It opens no network port; from your own machine, run it through SSH:

```sh
claude mcp add --transport stdio moonronda-hub -- ssh root@hub ronda-hub --data /var/lib/moonronda-hub mcp
```

Data the agent reads, including your notes, is sent to its model provider and is not redacted yet. No tool runs a fix or a command.
`ronda mcp` can add new notes and follow-ups (never change or delete them) and record a proposal for a built-in fix; you review it with
`ronda fix --proposed`, which shows the command and asks. The second brain is the folder `Moonronda Brain` in your home folder, or
`MOONRONDA_BRAIN`.

## Not there yet (roadmap)

Vulnerabilities in Windows and macOS apps, eBPF/ETW/Endpoint Security, a per-application firewall.

## License

[Apache-2.0](LICENSE).
