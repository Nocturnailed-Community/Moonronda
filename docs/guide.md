# Moonronda guide

Moonronda checks the security and health of a computer or server. It is **not an antivirus**, and a "passed" result
only means that one check passed.


- [Install](#install)
- [Everyday use](#everyday-use)
- [For developers](#for-developers)
- [For IT support](#for-it-support)
- [Notifications](#notifications)
- [Servers](#servers)
- [Troubleshooting](#troubleshooting)

## Install

The desktop app and ready-made packages are on the
[Releases](https://github.com/Nocturnailed-Community/Moonronda/releases) page. Nothing is signed yet, so your system
will warn you.

Or install from source (needs stable Rust and a C compiler):

```sh
git clone https://github.com/Nocturnailed-Community/Moonronda
cd Moonronda
cargo install --path crates/ronda-cli --locked     # the "ronda" command only
```

For the background service (`rondad`) and the desktop app, see the [README](../README.md).

## Everyday use

```sh
ronda scan               # security checks
ronda fix <ID>           # show the command, ask, run it, check again
ronda integrity          # first run saves a baseline, later runs report changes
ronda inventory          # packages, ports, extensions, MCP servers, hooks
ronda logs --hours 24    # security logs
```

| Desktop status | In the terminal | Meaning |
| --- | --- | --- |
| Passed | PASS | That check passed |
| Failed | FAIL | Needs attention; see the risk and fix command |
| Unknown | ? | Could not be read, often because you are not administrator/root |
| Skipped | SKIP | Does not apply to this device |

In the desktop app, press **▶ Check**, then click a finding for details. The app only reads.

## Block malware domains

`ronda dns block` (as administrator/root) downloads a list of known malware domains, shows how many there are, asks,
and adds them to the hosts file. `ronda dns unblock` removes them; `ronda dns status` counts them. Use
`--allow <name>` if a site you need is listed, and `--source` for your own list. Run it again to update.

## For developers

### Keep keys out of commits

```sh
ronda secrets              # current folder
ronda secrets src .env     # specific folders or files
```

It looks for private keys, AWS keys, GitHub and Slack tokens, `sk-` and Google API keys, and passwords or tokens
written directly in code. Values are never shown in full. Exit code 1 if anything is found.

As a hook, save this as `.git/hooks/pre-commit` and `chmod +x` it:

```sh
#!/bin/sh
git diff --cached --name-only --diff-filter=ACM -z | xargs -0 -r ronda secrets --
```

The hook reads the files on disk, not exactly what is staged.

- A line that is safe: add the comment `ronda:abaikan`.
- A key that was ever committed must be **rotated**; deleting the line does not remove it from history.
- Pattern matching can miss things. No findings is not a guarantee.
- `node_modules`, `target`, `vendor`, `dist`, `build`, `.venv`, `.git`, and files over 1 MB are skipped.

### Check dependencies

```sh
ronda deps                 # current folder
ronda deps ../api --format json
```

Reads `Cargo.lock`, `package-lock.json`, and `requirements.txt` (`name==version`), then **sends package names and
versions** to [OSV.dev](https://osv.dev). Exit code 1 if something is vulnerable or nothing could be read.
"Unmaintained" advisories count too; there is no ignore list yet.

### In CI

```yaml
- run: cargo install --git https://github.com/Nocturnailed-Community/Moonronda ronda-cli --locked
- run: ronda secrets
- run: ronda deps
```

### Sites and AI agents

```sh
ronda dns block --ads             # block ad and malware domains (admin/root); 'ronda dns unblock' undoes it
ronda web staging.example.com --ssh root@vps   # passive, not a pentest; --ssh proves it is yours
claude mcp add --transport stdio moonronda -- ronda mcp
```

Only test sites you own or are authorized to test. Data an AI agent reads over MCP is sent to its model provider.

## For IT support

```sh
ronda report                      # show
ronda report --out report.md      # save (never overwrites a file)
```

Or use the **IT support** menu in the desktop app. The report has system, memory, disk, and network details, ports
with their programs, and failed or unknown security findings. **Nothing is sent automatically.** It contains the
device name, IP addresses, and a list of programs, so ask the user to read it before sending.

To watch many devices at once, use the [Hub](hub.md).

## Notifications

New findings can be sent to Telegram, Discord, or email.

- **Telegram:** create a bot with @BotFather, copy its token, send the bot one message, then read `chat.id` from
  `https://api.telegram.org/bot<token>/getUpdates`.
- **Discord:** channel settings → Integrations → Webhooks → copy the URL.
- **Email:** an SMTP server and an app password (not your main password). Port 465 uses TLS directly, others STARTTLS.

In the desktop app, use the **Notifications** menu; secrets are kept in the system credential store. On a server, run
`sudo ronda notify init`, fill in `alerts.json`, then `sudo ronda notify test`. `rondad` checks every minute. There
is a sample file in the [README](../README.md#notifications-telegram-discord-and-email). If both the desktop app and
the daemon are configured, a message can be sent twice.

## Servers

[docs/hub.md](hub.md) (Indonesian) covers the Hub, installing many VPSs, and limiting SSH and databases to WireGuard.
The **Server** menu in the desktop app checks ports and prepares the commands.

| Type | Port check and web scan | Agent and WireGuard |
| --- | --- | --- |
| VPS, cloud VM, physical server (Linux with SSH) | yes | yes |
| Windows or macOS server | yes | install from source; the VPS and WireGuard scripts are Linux only |
| Managed service without SSH (hosting, PaaS, managed database) | yes | no |

In the cloud, also check the security group or firewall in your provider panel.

## Troubleshooting

| Symptom | Try |
| --- | --- |
| Many `?` statuses | Run as Administrator or with `sudo` |
| The app says rondad is not connected | The service is not installed; the app works without it |
| The desktop app does not open on Linux | Install WebKitGTK 4.1 |
| Windows or macOS warns about an unknown program | Binaries are not signed yet; build from source yourself |
| "Address already in use" | Find what uses the port with `ronda report` |

## VPN: your own server, or a public one

**Your own VPS (Linux, with `wireguard-tools`, `iptables`, and SSH).**

1. Install the WireGuard app from [wireguard.com](https://www.wireguard.com/install/), choose *Add empty tunnel*, and copy
   the public key.
2. On the VPS: `sudo sh vpn-server.sh setup <public-key> <server-ip>`. Open UDP 51821 in the provider's firewall.
3. Paste the printed lines into the tunnel, keeping your own `PrivateKey` line, then activate it.

`add <public-key>` gives another device access, `remove <public-key>` takes it away, `uninstall` removes the server.
The script is tested with network namespaces, not yet on a real VPS. All IPv4 traffic leaves from the VPS; IPv6 is
blocked while connected.

**Public VPN.** Without a VPS, use a provider you trust, such as [Proton VPN](https://protonvpn.com/free-vpn) (free plan)
or [Cloudflare WARP](https://one.one.one.one/), from their official sites. Moonronda does not include one. The operator
can see which sites you visit; avoid unknown free servers.

Neither gives access to a campus or office network. For that, use the VPN profile their administrator gives you.
