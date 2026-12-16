<div align="center">

<img width="1280" height="640" alt="bf" src="https://github.com/user-attachments/assets/f18aa6c4-40ef-4a5f-8dd3-47509757d376" />

**A lightweight TCP proxy firewall for BBS telnet connections, built with Node.js.**

By **[Sysop Network](https://github.com/SysopNetwork)** — https://github.com/SysopNetwork/BBSFirewall

[![Node.js](https://img.shields.io/badge/Node.js-22%2B-brightgreen?logo=node.js&logoColor=white)](https://nodejs.org/)
[![License](https://img.shields.io/badge/license-MIT-blue?logo=opensourceinitiative&logoColor=white)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey?logo=linux&logoColor=white)]()
[![PM2](https://img.shields.io/badge/PM2-ready-2B037A?logo=pm2&logoColor=white)](https://pm2.keymetrics.io/)

📋 **[See what's new in v2.0.0 →](CHANGELOG.md)** · 🔒 **[Security guide →](SECURITY.md)**

Web admin tour video: https://www.youtube.com/watch?v=T7KO5lqoNOs

</div>

---

## ✨ Features

| | Feature | Description |
|---|---|---|
| 🔀 | **TCP Proxy** | Forwards telnet connections to a backend BBS server |
| 🚪 | **Additional Listeners** | More incoming ports, each forwarding to its own backend (telnet, RLogin, SSH passthrough or SSH terminate), managed from the editor and applied without a restart |
| 🖥️ | **fTelnet Web Terminal** | Optional WebSocket proxy for the [fTelnet](https://github.com/rickparrish/fTelnet) browser client — a drop-in for fTelnetProxy, with every firewall check applied and never an open relay |
| 🔒 | **SSH** | Encrypted SSH access — answered by the firewall and proxied to the telnet backend, or passed through to a backend with its own SSH server |
| 🌐 | **HTTPS Redirect** | Redirects both HTTP (port 80) and HTTPS (port 443) to a configured URL |
| 🔑 | **Let's Encrypt** | Built-in cert setup script with auto-renewal, no downtime required |
| 🛠️ | **Web Config Editor** | HTTPS admin UI (port 8443) to edit `.env` and IP lists; trusted-host + login gated |
| 🔐 | **Two-Factor Auth** | TOTP authenticator app + one-time backup codes protect the admin UI, on top of scrypt-hashed passwords |
| 📜 | **Logs** | Search every log file at once, read any file with live follow, and download one file or all of them as a `.zip` — grouped by service, with older files folded into per-month sections |
| 👥 | **Admin Roles** | Global Admin and Firewall Admin accounts — helpers can run the firewall day to day without being able to change who reaches the admin tools |
| 🧱 | **Host Firewall (UFW)** | Keeps the host's own ufw rules in step with your settings, and copies blocked addresses into the kernel (Linux, optional) |
| 📊 | **System Stats** | Live CPU, memory, disk, and bandwidth metrics for the running firewall process |
| 🔌 | **Management API** | Key-authenticated REST API to automate firewall configuration from your own tooling |
| 📡 | **PROXY Protocol v1** | Passes the real client IP to the backend BBS (requires compatible backend) |
| 🌍 | **Country Blocking** | Block connections by country using a local GeoIP database |
| ✅ | **IP Whitelist** | Trusted IPs that bypass all firewall rules |
| 🚫 | **IP Blocklist** | Permanently block specific IPs or CIDR ranges |
| ⚡ | **Rate Limiting** | Automatic flood protection with configurable temporary blocks |
| 🎯 | **Auto-Block Triggers** | Blacklist an IP that sends a known bot/scanner/exploit string in its first bytes |
| 🔗 | **Per-IP Connection Limit** | Cap simultaneous connections from a single IP |
| 🖥️ | **Encoding Detection** | Automatic UTF-8/CP437 detection with separate backend routing |
| 🛑 | **Graceful Shutdown** | Clean shutdown on SIGTERM/SIGINT, active sessions drain properly |
| ⚙️ | **PM2 Ready** | Includes `ecosystem.config.js` for process management |

---

## 🚀 Installation

### One-line install (Ubuntu / Debian)

```bash
curl -fsSL https://github.com/SysopNetwork/BBSFirewall/releases/latest/download/install.sh -o install.sh
less install.sh          # it runs as root, so read it first
sudo bash install.sh
```

This downloads the installer from the latest release, where it is covered by the release signature. To check it before running it, see [Verifying a download](#verifying-a-download).

The installer:
- installs Node.js 26 LTS from nodejs.org (checksum-checked) unless Node 22 or newer is already there (an older Node, such as Ubuntu 24.04's 18, is left in place)
- downloads the latest release and **verifies it before anything is unpacked**: the Sysop Network release-key signature, the tarball checksum, and every file against the signed file list
- installs the pinned dependencies (`npm ci`)
- asks the setup questions (ports, your BBS, SSH, the editor and who may open it)
- creates the first admin account and a self-signed editor certificate
- starts BBSFirewall with pm2 and makes it start on boot
- sets up rotation for pm2's log files (`/etc/logrotate.d/bbsfirewall`)

It never turns on or changes ufw. Use the **Firewall check** in the editor for that. It also refuses to install over an existing install; use `node update.js` there.

To set it up without questions, use the **[install command builder](https://sysopnetwork.github.io/BBSFirewall/)** (the same page is `installer/index.html` in this repository, if you would rather open it locally). Fill in the form and it builds the command, with your answers passed as `BBSFW_*` variables and `--yes`. Only the admin password is asked on the server. Other options: `--version vX.Y.Z`, `--dir PATH` (default `/BBSFirewall`) and `--no-start`. For an offline install, `BBSFW_RELEASE_DIR=/path/to/release-files` installs from a folder holding the four release files. They are verified the same way.

### Requirements (manual install)

- Node.js 22 or newer recommended (26 LTS preferred). It still runs on 18 and 20, but those no longer get security fixes
- Root or `CAP_NET_BIND_SERVICE` to bind ports below 1024 (23, 80, 443)
- Linux (Ubuntu or Debian) recommended for production. It also runs on Windows, with a manual install (see below)

### Windows

`install.sh` is for Ubuntu and Debian only. On Windows, install by hand with the **Quick start (manual)** steps below. Things that work differently:

- **Starting on boot:** pm2's `pm2 startup` does not support Windows. Run BBSFirewall as a Windows service instead, with a service wrapper (NSSM, for example).
- **Certificates and SSH host key:** the `setup-*.sh` helper scripts are for Linux. Point `CONFIG_EDITOR_CERT_PATH`/`CONFIG_EDITOR_KEY_PATH` (and the HTTPS/fTelnet cert settings, if used) at certificate files you already have, and make the SSH host key with `ssh-keygen` (included with Windows' OpenSSH client).
- **Not available:** everything in **Host Firewall (UFW)**, including the Firewall check, kernel block push and the kernel rate limit. Leave `UFW_ENABLED` off and use Windows Defender Firewall to open only the ports you need. Make sure callers cannot reach your BBS's own telnet/SSH ports directly, or they can go around the firewall.
- **Everything else works the same:** the whitelist, blocklist, rate limits, connection caps, country blocking, auto-block triggers, SSH, fTelnet, additional listeners, logging and the web config editor.

Ports below 1024 need no special rights on Windows. Running the BBS and BBSFirewall on the same Windows machine is fine: point `BACKEND_HOST` at `127.0.0.1` and move the BBS's telnet port off 23.

### Quick start (manual)

```bash
# 1. Clone the repo
git clone https://github.com/SysopNetwork/BBSFirewall.git
cd BBSFirewall

# 2. Install the pinned dependencies (exactly the versions in package-lock.json)
npm ci --omit=dev

# 3. Create your config
cp .env.example .env
nano .env   # set BACKEND_HOST, BACKEND_PORT at minimum

# 4. Start it
npm start
```

### Production (PM2)

```bash
npm install -g pm2

pm2 start ecosystem.config.js
pm2 save
pm2 startup   # follow the printed command to enable auto-start on boot
```

PM2 commands:

```bash
pm2 start ecosystem.config.js   # start
pm2 stop bbsfirewall            # stop
pm2 restart bbsfirewall         # restart
pm2 logs bbsfirewall            # tail logs
pm2 list                        # status
```

pm2 keeps everything BBSFirewall prints in `/root/.pm2/logs` and never trims it. Run this once so the system's logrotate rotates those files (weekly or past 50 MB, four compressed copies, no restart). The one-line installer already does it.

```bash
sudo bash setup-logrotate.sh
```

---

## 🔄 Updating

```bash
node update.js --check     # see if a newer release exists — changes nothing
node update.js             # check, confirm, download, apply, then offer to restart
node update.js --yes       # skip the "apply this update?" confirmation (still asks about restart)
node update.js --rollback  # list backups made by previous updates
node update.js --rollback pre-update-1.5.2-2026-12-15T12-00-00-000Z   # restore one
node update.js --verify    # check the installed files against the release's signed file list
```

Every update downloads the tagged GitHub release and, from v2.0.0 on, **verifies it before touching anything**: the release key's signature, the tarball's checksum, and every file against the signed file list (see [Verifying a download](#verifying-a-download)). A release that fails any check is refused, and nothing changes. Only then does it back up the current install, overlay the release, install the pinned dependencies (`npm ci`), and re-validate your `.env` before restarting —
if anything in that chain fails, it automatically restores the pre-update backup so the
old version keeps running instead of a broken one. Your `.env` and list files (whitelist,
blocklist, trusted hosts, triggers) are never touched by an update.

The same thing is available from the web editor's **System › Updates & maintenance** page (an "Update now" button
next to GeoIP/SSH key/certs), and over the [Management API](API.md)
(`GET /api/update/check`, `POST /api/update/apply`, `POST /api/update/rollback`).

Self-update is **Linux-only** (it shells out to `tar` and `pm2`) — on another OS, or a
host missing `tar`, the check still works so you can see whether an update exists, but
applying one is refused; update that install manually (`git pull` or re-download +
`npm ci --omit=dev`) instead. It also never runs on a schedule — always an explicit command or
button click.

Releases from before v2.0.0 were not signed. The updater installs one of those only when
asked for it by tag over the Management API with `allowUnverified: true`, and it says the
release was not verified. Any newer release without a valid signature is always refused.

### Verifying a download

From v2.0.0 on, every release carries five files: `BBSFirewall-<tag>.tar.gz`, `FILES.sha256` (the hash of every file in it), `install.sh` (the installer, the same file as in the tarball), `SHA256SUMS` (the hashes of those three), and `SHA256SUMS.sig`, a signature over `SHA256SUMS` made with the Sysop Network release key. The self-updater checks all of this before it changes anything. To check a download by hand on Linux (OpenSSL 3):

```bash
TAG=v2.0.0
BASE=https://github.com/SysopNetwork/BBSFirewall/releases/download/$TAG
for f in BBSFirewall-$TAG.tar.gz FILES.sha256 install.sh SHA256SUMS SHA256SUMS.sig; do curl -fsSLO "$BASE/$f"; done

sha256sum -c SHA256SUMS            # the tarball, the file list and the installer are intact

# The signature. The public keys are in release-keys.js (and in SECURITY.md):
# save the primary key's PEM block as release-primary.pem.
cut -d' ' -f2 SHA256SUMS.sig | base64 -d > SHA256SUMS.sig.bin
openssl pkeyutl -verify -pubin -inkey release-primary.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig.bin

# Independent of our key: GitHub's record of which workflow built the tarball (gh CLI).
gh attestation verify BBSFirewall-$TAG.tar.gz -R SysopNetwork/BBSFirewall
```

Then install the pinned dependencies with `npm ci --omit=dev`, which installs exactly the versions in `package-lock.json`. Once it is installed, `node update.js --verify` (or **Verify installed files** on the Updates card) checks every file against the signed list again at any time.


---

## ⚙️ Configuration

All settings live in `.env`. Copy `.env.example` to get started — every option is documented there.

### 🌐 Network

<table>
<tr>
<th width="270">Variable</th>
<th>Description</th>
<th width="170">Default</th>
</tr>
<tr><td><code>LISTEN_PORT</code></td><td>Port to listen on for incoming telnet connections</td><td><code>23</code></td></tr>
<tr><td><code>BACKEND_HOST</code></td><td>Backend BBS server hostname or IP</td><td><code>127.0.0.1</code></td></tr>
<tr><td><code>BACKEND_PORT</code></td><td>Backend BBS server port</td><td><code>23</code></td></tr>
<tr><td><code>BACKEND_BLOCK_METADATA</code></td><td>Refuse any backend that is a link-local address or a cloud metadata endpoint (<code>169.254.169.254</code> and others), checked on the resolved address at connect time. Applies to every backend: telnet, SSH, fTelnet and additional listeners. Global Admin only.</td><td><code>true</code></td></tr>
<tr><td><code>BACKEND_BLOCKED_ADDRESSES</code></td><td>More IPs or CIDR ranges no backend may use, comma-separated. Global Admin only.</td><td><em>(empty)</em></td></tr>
<tr><td><code>ENCODING_DETECTION</code></td><td>Enable automatic UTF-8/CP437 encoding detection</td><td><code>false</code></td></tr>
<tr><td><code>BACKEND_PORT_CP437</code></td><td>Backend port for CP437 (DOS/ANSI) clients</td><td><code>2323</code></td></tr>
<tr><td><code>BACKEND_PORT_UTF8</code></td><td>Backend port for UTF-8 (Unicode) clients</td><td><code>2423</code></td></tr>
</table>

### 🔗 Connection Limits

<table>
<tr>
<th width="270">Variable</th>
<th>Description</th>
<th width="170">Default</th>
</tr>
<tr><td><code>MAX_CONNECTIONS</code></td><td>Maximum total simultaneous connections</td><td><code>100</code></td></tr>
<tr><td><code>MAX_CONNECTIONS_PER_IP</code></td><td>Max simultaneous connections from a single IP (<code>0</code> = unlimited)</td><td><code>0</code></td></tr>
<tr><td><code>CONNECTION_TIMEOUT</code></td><td>Idle connection timeout in milliseconds (<code>0</code> to disable)</td><td><code>300000</code></td></tr>
<tr><td><code>BACKEND_CONNECT_TIMEOUT_MS</code></td><td>Max wait for the backend TCP connection to establish (<code>0</code> to disable)</td><td><code>10000</code></td></tr>
</table>

### 🌍 Country Blocking

<table>
<tr>
<th width="270">Variable</th>
<th>Description</th>
<th width="170">Default</th>
</tr>
<tr><td><code>BLOCKED_COUNTRIES</code></td><td>Comma-separated ISO country codes to block (e.g. <code>CN,RU,KP</code>)</td><td><em>(empty)</em></td></tr>
<tr><td><code>BLOCK_UNKNOWN_COUNTRIES</code></td><td>Block connections with undetermined country</td><td><code>false</code></td></tr>
</table>

### 🛡️ IP Lists

<table>
<tr>
<th width="270">Variable</th>
<th>Description</th>
<th width="170">Default</th>
</tr>
<tr><td><code>WHITELIST_PATH</code></td><td>Path to IP whitelist file (bypasses all firewall rules)</td><td><em>(empty)</em></td></tr>
<tr><td><code>BLOCKLIST_PATH</code></td><td>Path to IP blocklist file (permanent blocks)</td><td><em>(empty)</em></td></tr>
</table>

### ⚡ Rate Limiting

<table>
<tr>
<th width="270">Variable</th>
<th>Description</th>
<th width="170">Default</th>
</tr>
<tr><td><code>RATE_LIMIT_ENABLED</code></td><td>Enable connection flood protection</td><td><code>true</code></td></tr>
<tr><td><code>MAX_CONNECTIONS_PER_WINDOW</code></td><td>Max connection attempts per IP per time window</td><td><code>10</code></td></tr>
<tr><td><code>RATE_LIMIT_WINDOW_MS</code></td><td>Time window in milliseconds</td><td><code>60000</code></td></tr>
<tr><td><code>RATE_LIMIT_BLOCK_DURATION_MS</code></td><td>Temporary block duration in milliseconds</td><td><code>300000</code></td></tr>
<tr><td><code>RATE_LIMIT_IPV6_PREFIX</code></td><td>IPv6 callers are counted per network of this size, for the rate limit and <code>MAX_CONNECTIONS_PER_IP</code> (128 = per address)</td><td><code>64</code></td></tr>
</table>

### 🎯 Auto-Block Triggers

Scan the first bytes a telnet/SSH caller sends for known bot / scanner / exploit strings and blacklist the source IP on a match. Patterns are read from a list file — plain text is a case-insensitive substring, `/regex/flags` is a JS regex (a match must fit within about 1KB of input; `^` means the start of the connection), and `\xNN \r \n \t \0` escapes work in plain patterns (for TLS/binary probes). Also applies to SSH shell input and remote commands in terminate mode. Whitelisted IPs are exempt. Copy `triggers.txt.example` to `triggers.txt` to start.

<table>
<tr>
<th width="270">Variable</th>
<th>Description</th>
<th width="170">Default</th>
</tr>
<tr><td><code>TRIGGER_BLOCK_ENABLED</code></td><td>Enable auto-block on a trigger match</td><td><code>false</code></td></tr>
<tr><td><code>TRIGGER_LIST_PATH</code></td><td>Path to the trigger pattern file</td><td><code>./triggers.txt</code></td></tr>
<tr><td><code>TRIGGER_SCAN_BYTES</code></td><td>Bytes of the caller's first data to scan (16–65536)</td><td><code>1024</code></td></tr>
<tr><td><code>TRIGGER_BLOCK_MODE</code></td><td><code>blocklist</code> = append to <code>blocklist.txt</code> (permanent); <code>temp</code> = in-memory block</td><td><code>blocklist</code></td></tr>
<tr><td><code>TRIGGER_BLOCK_DURATION_MS</code></td><td>Block length for <code>temp</code> mode</td><td><code>86400000</code></td></tr>
</table>

### 📡 PROXY Protocol

<table>
<tr>
<th width="270">Variable</th>
<th>Description</th>
<th width="170">Default</th>
</tr>
<tr><td><code>PROXY_PROTOCOL_ENABLED</code></td><td>Prepend real client IP to backend TCP stream</td><td><code>false</code></td></tr>
</table>

### 🌐 Web Redirect

<table>
<tr>
<th width="270">Variable</th>
<th>Description</th>
<th width="170">Default</th>
</tr>
<tr><td><code>WEB_REDIRECT_ENABLED</code></td><td>Redirect HTTP traffic on port 80</td><td><code>false</code></td></tr>
<tr><td><code>WEB_REDIRECT_URL</code></td><td>Destination URL for redirects (used by both HTTP and HTTPS)</td><td><em>(empty)</em></td></tr>
</table>

### 🔒 HTTPS Redirect

<table>
<tr>
<th width="270">Variable</th>
<th>Description</th>
<th width="170">Default</th>
</tr>
<tr><td><code>HTTPS_REDIRECT_ENABLED</code></td><td>Redirect HTTPS traffic on port 443</td><td><code>false</code></td></tr>
<tr><td><code>HTTPS_REDIRECT_PORT</code></td><td>Port to listen on for HTTPS</td><td><code>443</code></td></tr>
<tr><td><code>HTTPS_CERT_PATH</code></td><td>Path to TLS certificate (fullchain)</td><td><code>./certs/fullchain.pem</code></td></tr>
<tr><td><code>HTTPS_KEY_PATH</code></td><td>Path to TLS private key</td><td><code>./certs/privkey.pem</code></td></tr>
<tr><td><code>ACME_WEBROOT</code></td><td>Directory for Let's Encrypt challenge files</td><td><code>./certs/webroot</code></td></tr>
</table>

### 🛠️ Web Config Editor

<table>
<tr>
<th width="270">Variable</th>
<th>Description</th>
<th width="170">Default</th>
</tr>
<tr><td><code>CONFIG_EDITOR_ENABLED</code></td><td>Enable the HTTPS web config editor</td><td><code>false</code></td></tr>
<tr><td><code>CONFIG_EDITOR_PORT</code></td><td>Port the editor listens on (must differ from LISTEN_PORT / SSH port)</td><td><code>8443</code></td></tr>
<tr><td><code>CONFIG_EDITOR_BIND</code></td><td>Address to bind the editor listener to</td><td><code>0.0.0.0</code></td></tr>
<tr><td><code>CONFIG_EDITOR_CERT_PATH</code></td><td>Path to the editor's TLS certificate (fullchain)</td><td><code>./certs/config-editor/fullchain.pem</code></td></tr>
<tr><td><code>CONFIG_EDITOR_KEY_PATH</code></td><td>Path to the editor's TLS private key</td><td><code>./certs/config-editor/privkey.pem</code></td></tr>
<tr><td><code>CONFIG_EDITOR_TRUSTEDHOSTS_PATH</code></td><td>IPv4/IPv6 CIDR allowlist file — empty/missing denies all</td><td><code>./trustedhosts.txt</code></td></tr>
<tr><td><code>CONFIG_EDITOR_SESSION_TIMEOUT_MS</code></td><td>Idle session timeout (min 60000)</td><td><code>1800000</code></td></tr>
<tr><td><code>CONFIG_EDITOR_PM2_APP</code></td><td>pm2 process name the Restart button acts on</td><td><code>bbsfirewall</code></td></tr>
<tr><td><code>CONFIG_EDITOR_HTTP_REDIRECT_ENABLED</code></td><td>Answer plain-HTTP requests on the editor's own port with a 301 to <code>https://</code> (same port, no extra listener)</td><td><code>true</code></td></tr>
<tr><td><code>CONFIG_EDITOR_HSTS</code></td><td>Send HSTS (180 days, this hostname only). Only with a real certificate: browsers then refuse to click past a certificate warning, so an expired certificate locks them out until renewed. Ignored when reached by IP</td><td><code>false</code></td></tr>
</table>

### 🔌 Management API

<table>
<tr>
<th width="270">Variable</th>
<th>Description</th>
<th width="170">Default</th>
</tr>
<tr><td><code>API_ENABLED</code></td><td>Enable the management API (requires <code>CONFIG_EDITOR_ENABLED=true</code>)</td><td><code>false</code></td></tr>
<tr><td><code>API_KEY</code></td><td>Bearer key clients send; minimum 24 characters</td><td><em>(required when enabled)</em></td></tr>
<tr><td><code>API_TRUSTEDHOSTS_PATH</code></td><td>Optional source-IP allowlist file; empty/missing = any IP (key still required)</td><td><code>./api-trustedhosts.txt</code></td></tr>
</table>

### 📋 Logging

<table>
<tr>
<th width="270">Variable</th>
<th>Description</th>
<th width="170">Default</th>
</tr>
<tr><td><code>LOG_LEVEL</code></td><td>Console log level: <code>debug</code>, <code>info</code>, <code>warn</code>, <code>error</code></td><td><code>info</code></td></tr>
<tr><td><code>LOG_FILE_ENABLED</code></td><td>Write daily log files, one folder per service</td><td><code>true</code></td></tr>
<tr><td><code>LOG_DIR</code></td><td>Folder for the log files</td><td><code>./logs</code></td></tr>
<tr><td><code>LOG_FILE_LEVEL</code></td><td>File log level: <code>off</code>, <code>blocked</code>, <code>connections</code> (also admin logins and changes), <code>info</code>, <code>debug</code></td><td><code>connections</code></td></tr>
<tr><td><code>LOG_RETENTION_DAYS</code></td><td>Delete log files older than this (1–3650)</td><td><code>30</code></td></tr>
</table>

Each service can override the file level or switch its file off: <code>TELNET_</code>, <code>SSH_</code>, <code>SSH_PASSTHROUGH_</code>, <code>FTELNET_</code>, <code>WEB_</code> and <code>CONFIG_EDITOR_</code> + <code>LOG_LEVEL</code> / <code>LOG_ENABLED</code>. See <code>.env.example</code>.

### 🔒 SSH Server

<table>
<tr>
<th width="270">Variable</th>
<th>Description</th>
<th width="170">Default</th>
</tr>
<tr><td><code>SSH_MODE</code></td><td><code>off</code>, <code>terminate</code> (the firewall answers SSH and connects callers to the telnet backend) or <code>passthrough</code> (forwards the encrypted stream to a backend SSH server)</td><td><code>off</code></td></tr>
<tr><td><code>SSH_LISTEN_PORT</code></td><td>Port callers use for SSH</td><td><code>2222</code></td></tr>
<tr><td><code>SSH_HOST_KEY</code></td><td>Host private key file (terminate)</td><td><code>./ssh_host_key</code></td></tr>
<tr><td><code>SSH_CIPHERS</code></td><td>Comma-separated list of allowed SSH ciphers (terminate)</td><td><em>(see below)</em></td></tr>
<tr><td><code>SSH_BACKEND_HOST</code></td><td>Backend SSH server (passthrough)</td><td><code>BACKEND_HOST</code></td></tr>
<tr><td><code>SSH_BACKEND_PORT</code></td><td>Backend SSH port (passthrough)</td><td><code>22</code></td></tr>
<tr><td><code>SSH_PROXY_PROTOCOL</code></td><td>Send a PROXY header to the backend SSH server — only if it understands it (passthrough)</td><td><code>false</code></td></tr>
</table>

`SSH_ENABLED=true` from older versions still works and means `SSH_MODE=terminate`.

### 🖥️ fTelnet Web Terminal

<table>
<tr>
<th width="270">Variable</th>
<th>Description</th>
<th width="170">Default</th>
</tr>
<tr><td><code>FTELNET_ENABLED</code></td><td>Run the WebSocket proxy for the fTelnet web terminal</td><td><code>false</code></td></tr>
<tr><td><code>FTELNET_LISTEN_PORT</code></td><td>One port for both <code>ws://</code> and <code>wss://</code></td><td><code>723</code></td></tr>
<tr><td><code>FTELNET_CERT_DOMAIN</code> / <code>FTELNET_CERT_EMAIL</code></td><td>Hostname (and optional contact email) for the proxy's own Let's Encrypt certificate, issued from <strong>System › Certificates</strong> or <code>bash setup-certs.sh &lt;host&gt; --ftelnet</code></td><td><em>(empty)</em></td></tr>
<tr><td><code>FTELNET_CERT_PATH</code> / <code>FTELNET_KEY_PATH</code></td><td>Override for the <code>wss://</code> certificate. Empty = its own certificate in <code>certs/ftelnet/</code> once issued, otherwise the web redirect's. Checked about once a minute, so issuing or renewing needs no restart.</td><td><em>(empty)</em></td></tr>
<tr><td><code>FTELNET_ALLOWED_ORIGINS</code></td><td>Comma-separated web sites allowed to use the proxy, e.g. <code>https://www.mybbs.com</code>. Empty = any site.</td><td><em>(empty)</em></td></tr>
<tr><td><code>FTELNET_RLOGIN_PORT</code></td><td>The BBS's RLogin port on <code>BACKEND_HOST</code>, for fTelnet's rlogin connection type. Empty = RLogin refused.</td><td><em>(empty)</em></td></tr>
<tr><td><code>FTELNET_RLOGIN_PROXY_PROTOCOL</code></td><td>Send a PROXY header to the RLogin port — only if it understands it</td><td><code>false</code></td></tr>
</table>

### 🧱 Host Firewall (UFW)

<table>
<tr>
<th width="270">Variable</th>
<th>Description</th>
<th width="170">Default</th>
</tr>
<tr><td><code>UFW_ENABLED</code></td><td>Let BBSFirewall manage its own tagged ufw rules (Preview / Apply on the Host firewall › UFW rules page). Needs ufw installed and already turned on.</td><td><code>false</code></td></tr>
<tr><td><code>HOST_ADMIN_SSH_PORT</code></td><td>The port <em>you</em> log in to the server on (not the BBS's SSH port). Required with <code>UFW_ENABLED</code>.</td><td><em>(empty)</em></td></tr>
<tr><td><code>UFW_AUTO_APPLY</code></td><td>Apply rule changes automatically at startup and after each Save, instead of Preview + Apply</td><td><code>false</code></td></tr>
<tr><td><code>UFW_PUSH_BLOCKS</code></td><td>Copy blocklist entries and trigger auto-blocks into ufw as kernel <code>deny</code> rules</td><td><code>false</code></td></tr>
<tr><td><code>UFW_BLOCK_MAX_RULES</code></td><td>Most block rules to push (1–10000)</td><td><code>1000</code></td></tr>
<tr><td><code>UFW_RATE_LIMIT_ENABLED</code></td><td>Kernel connection-rate limit on the BBS ports (see below)</td><td><code>false</code></td></tr>
<tr><td><code>UFW_RATE_LIMIT_PER_MINUTE</code></td><td>New connections a minute allowed from one address (1–10000)</td><td><code>12</code></td></tr>
<tr><td><code>UFW_RATE_LIMIT_BURST</code></td><td>Connections in quick succession allowed before the rate applies (1–10000)</td><td><code>6</code></td></tr>
<tr><td><code>UFW_RATE_LIMIT_PORTS</code></td><td>Ports to limit; empty = telnet, SSH, fTelnet and additional listeners. Never the admin SSH or editor port.</td><td><em>(empty)</em></td></tr>
<tr><td><code>UFW_RATE_LIMIT_IPV6_PREFIX</code></td><td>IPv6 addresses are counted per network of this size (32–128)</td><td><code>64</code></td></tr>
<tr><td><code>FIREWALL_CHECK_KERNEL</code></td><td>Include kernel network settings in the Firewall check (read-only)</td><td><code>true</code></td></tr>
</table>

---

## 🖥️ fTelnet Web Terminal

[fTelnet](https://github.com/rickparrish/fTelnet) is an HTML5 telnet/RLogin client you can embed in your BBS's web site. A browser cannot open a telnet connection itself, so fTelnet connects over a WebSocket to a proxy, which makes the real connection. That proxy is usually [fTelnetProxy](https://github.com/rickparrish/fTelnetProxy). With `FTELNET_ENABLED=true`, BBSFirewall does the same job and speaks the same protocol, so the fTelnet embed works unchanged.

Telnet connections from fTelnet go to the same BBS as regular telnet callers, `BACKEND_HOST`:`BACKEND_PORT` (with `PROXY_PROTOCOL_ENABLED` applied the same way), so they need no settings of their own. Only RLogin has its own setting, `FTELNET_RLOGIN_PORT`, because it is a different port on the BBS.

Differences from running a separate fTelnetProxy:

- **Same checks as telnet.** Web terminal callers go through the whitelist, blocklist, rate limit, per-IP and global connection caps, country blocking and auto-block triggers. They are checked when the TCP connection arrives, before any TLS or HTTP work.
- **Not an open relay.** fTelnet asks for a host and port. The host is ignored. The port only chooses where to connect, from a fixed set: telnet on `BACKEND_HOST` (`LISTEN_PORT` or `BACKEND_PORT`), RLogin on `BACKEND_HOST` (`FTELNET_RLOGIN_PORT`), or a telnet or RLogin [additional listener](#-additional-listeners) (its port, or its backend port). Any other port is refused.
- **The BBS sees the real IP.** Telnet connections send a PROXY header when `PROXY_PROTOCOL_ENABLED=true`, just like the telnet proxy.
- **One port for `ws://` and `wss://`.** A web page served over `https://` can only use `wss://`, so you need a certificate for the hostname in `ProxyHostname`. If the web redirect's certificate already covers it, nothing more is needed. Otherwise set `FTELNET_CERT_DOMAIN` and click **Issue cert for fTelnet** on **System › Certificates**. The proxy switches to it within a minute, and renewals don't restart anything.

### Setup

```ini
FTELNET_ENABLED=true
FTELNET_LISTEN_PORT=723
FTELNET_ALLOWED_ORIGINS=https://www.mybbs.com
```

Then, in your fTelnet embed options:

| fTelnet option | Value |
|---|---|
| `Hostname` | your BBS's hostname (only shown to the caller; the proxy always connects to `BACKEND_HOST`) |
| `Port` | your telnet port (`LISTEN_PORT`), `FTELNET_RLOGIN_PORT` for RLogin, or the port of a telnet/RLogin additional listener |
| `ConnectionType` | `telnet` or `rlogin` |
| `ProxyHostname` | this server's public hostname (must match the certificate) |
| `ProxyPort` and `ProxyPortSecure` | both set to `FTELNET_LISTEN_PORT` |

With `UFW_ENABLED=true`, the port is opened to Anywhere like the other public listeners. Connections are logged under `logs/ftelnet/`.

---

## 🚪 Additional Listeners

Beyond the main telnet, SSH and fTelnet ports, BBSFirewall can open more incoming ports, each forwarding to its own backend. Use them for a second BBS, a door server, an RLogin port or another SSH port. Manage them on **Services › Additional listeners** in the config editor. Each row has:

| Field | Meaning |
|---|---|
| On | Off keeps the row but closes the port |
| Name | Shown in logs and on the Dashboard |
| Type | `Telnet`, `RLogin` or `SSH passthrough` forward the bytes as they are. `SSH terminate` answers SSH itself, the same way as `SSH_MODE=terminate`, using the main `SSH_HOST_KEY`, and connects the shell to the backend over telnet |
| Port | The incoming port |
| Backend host / port | Where callers on this port are sent |
| PROXY | Send a PROXY Protocol v1 header first, so the backend sees the caller's real IP |
| Max | Most callers at once on this port. `0` means only the global `MAX_CONNECTIONS` |

How they behave:

- **Same checks everywhere, counted per IP.** Every caller goes through the whitelist, blocklist, rate limit, per-IP cap and country blocking. Telnet and RLogin callers also go through the auto-block triggers. Counters are per caller IP across **all** ports, so spreading connections over several ports does not get round a cap. Every listener also counts toward the global `MAX_CONNECTIONS`.
- **No restart.** Save applies the change straight away. A row whose type and port stay the same keeps its port open and sends the next caller to the new backend. A changed or removed port is closed, and callers already connected through it stay connected. If the same Save also changes `.env` settings, the listeners change at the restart, together with those settings.
- **Checked on Save.** A port that clashes with any other port the firewall opens (or with `HOST_ADMIN_SSH_PORT`) is refused. So is a backend that points back at the firewall itself.
- **fTelnet.** A telnet or RLogin listener can be reached from the fTelnet web terminal. Put the listener's port, or its backend port, in the embed's `Port`.
- **UFW.** With `UFW_ENABLED=true`, listener ports are opened to Anywhere like the other public ports.
- **Monitoring.** The Dashboard shows each listener. `GET /status` lists them in `extraListeners`.

The list is stored in `listeners.json` in the app folder (gitignored, chmod 600, backed up into `ENVBACKUPS/` on every change). You can also edit it by hand, followed by a restart:

```json
{
  "listeners": [
    { "id": "doors", "name": "Door games", "enabled": true, "type": "telnet", "port": 2323,
      "backendHost": "127.0.0.1", "backendPort": 2324, "proxyProtocol": false, "maxConnections": 0 }
  ]
}
```

A malformed file stops the firewall at startup with a clear error, the same as a bad `.env` value. At most 32 listeners are supported.

---

## 🔒 SSH Server

`SSH_MODE` picks what answers on the BBS's SSH port:

- **`terminate`** — the firewall is the SSH server. It accepts any username and password and connects the caller to the BBS over telnet, so callers can use an SSH client even when the BBS has no SSH of its own. The BBS's own login screen is what protects accounts.
- **`passthrough`** — the firewall only filters by IP and forwards the encrypted SSH stream to a backend that runs its own SSH server, so public-key logins and SFTP keep working end to end.

Every caller goes through the same checks as telnet (blocklist, rate limit, connection caps, country blocking) the moment it connects.

### Terminate mode setup

Generate an SSH host key (only needed once — or use the **Services › SSH** page):

```bash
ssh-keygen -t rsa -b 4096 -f ssh_host_key -N "" -m PEM
```

Enable in `.env`:

```env
SSH_MODE=terminate
SSH_LISTEN_PORT=22
SSH_HOST_KEY=./ssh_host_key
```

Connect from any SSH client — any username and password works:

```bash
ssh yourserver.example.com
```

The firewall answers the BBS's telnet option negotiation itself, so callers never see stray negotiation bytes, and binary transfers such as Zmodem pass through intact. Callers must finish logging in within 2 minutes.

### Passthrough mode setup

```env
SSH_MODE=passthrough
SSH_LISTEN_PORT=22
SSH_BACKEND_HOST=127.0.0.1
SSH_BACKEND_PORT=2222
SSH_PROXY_PROTOCOL=false   # true only if the backend SSH server reads PROXY headers
```

### Default SSH Ciphers

Includes both modern and legacy ciphers for old terminal clients:

- `aes128-gcm@openssh.com`, `aes256-gcm@openssh.com`
- `aes128-ctr`, `aes192-ctr`, `aes256-ctr`
- `aes128-cbc`, `aes192-cbc`, `aes256-cbc`
- `3des-cbc` (for very old clients)

---

## 🧱 Host Firewall (UFW)

On Linux, BBSFirewall can manage the host's own ufw rules, adding a kernel-level layer that keeps working while the firewall restarts. It is off by default and never turns ufw itself on or off.

1. Install ufw, allow the port you log in on, and turn it on yourself:

   ```bash
   ufw allow 22/tcp     # your admin SSH port
   ufw enable
   ```

2. Set `UFW_ENABLED=true` and `HOST_ADMIN_SSH_PORT`, restart, and open **Host firewall › UFW rules**. **Preview** shows what would change; **Apply** makes it so. The BBS ports are opened to everyone, while the config editor and your admin SSH port are limited to Trusted Hosts. Apply refuses any change that would leave your admin SSH port without an allow rule. BBSFirewall only touches rules it tagged (`bbsfw`); your own rules are left alone.

   With `UFW_AUTO_APPLY=true` the same changes are made automatically at startup and after each Save, so adding or removing a Trusted Host updates the rules right away. It is stricter than a manual Apply: if it can't tell which ports sshd listens on, or the change would remove more than half of the rules, it changes nothing and the UFW rules page asks you to Preview and Apply yourself.
3. Optionally set `UFW_PUSH_BLOCKS=true` to copy blocklist entries and trigger auto-blocks into ufw as `deny` rules (tagged `bbsfw-auto`). Anything overlapping Trusted Hosts, the Whitelist or localhost is never pushed, and pushing is refused while Trusted Hosts is empty. Turning it off leaves the rules in place; remove them with **Remove pushed rules** in the same card.
4. Optionally set `UFW_RATE_LIMIT_ENABLED=true` for a **kernel connection-rate limit** on the BBS ports. An address that opens new connections faster than `UFW_RATE_LIMIT_PER_MINUTE` (after a burst of `UFW_RATE_LIMIT_BURST`) has the extra ones dropped by the kernel, before BBSFirewall sees them. That stops port scanners and connection floods at the cheapest point, while BBSFirewall's own rate limit still applies to whatever gets through. Connections already open are never affected. The Whitelist and Trusted Hosts are exempt, and the admin SSH and editor ports are never limited. BBSFirewall writes a marked block into ufw's own custom-rules files (`/etc/ufw/before.rules` and `before6.rules`, backed up first) and reloads ufw, so the limit survives reboots. If the reload fails, the old files are put back. Turning it off removes the block. The UFW rules page shows the limit and how many attempts it has dropped.

### Firewall check

The **Firewall check** at the top of **Host firewall › UFW rules** (Global Admin only) is a read-only look at the host's ufw setup. It runs when you open the page, and any problem it finds also shows on the Dashboard. It checks:

- ufw is installed and enabled
- incoming traffic is denied by default (and forwarded traffic, unless the box routes)
- ufw logging is on
- IPv6 is filtered (`IPV6=yes`)
- BBSFirewall's own rules are in place
- no other rules sit on the ports BBSFirewall manages. A hand-made `allow from Anywhere` on the admin SSH port or the editor port is flagged as a risk, because it bypasses Trusted Hosts.
- no other ports are open to everyone

Three fixes can be applied from the page, each after typing `FIX`: **set default deny**, **turn logging on**, and **remove selected rules**. They need `UFW_ENABLED=true`. Each fix re-reads ufw first and is refused if, afterwards, a port sshd listens on, the admin SSH port or the editor port would have no allow rule, or your own address could no longer reach the editor. The fixes never touch BBSFirewall's own rules, and application-profile rules such as `OpenSSH` are left for you to remove with `ufw` yourself. BBSFirewall still never turns ufw on or off.

> A cloud provider's own network firewall sits in front of ufw and is invisible to it. If ufw says a port is open but callers still can't connect, check the provider's firewall too.

---

## 🌐 Web & HTTPS Redirect

BBSFirewall can redirect web browsers that hit your firewall's IP address to your BBS website.

### HTTP redirect (port 80)

```env
WEB_REDIRECT_ENABLED=true
WEB_REDIRECT_URL=https://yourbbs.example.com
```

### HTTPS redirect (port 443)

Requires a TLS certificate. Run `setup-certs.sh` to get a free one from Let's Encrypt (see below).

```env
HTTPS_REDIRECT_ENABLED=true
HTTPS_REDIRECT_PORT=443
HTTPS_CERT_PATH=./certs/fullchain.pem
HTTPS_KEY_PATH=./certs/privkey.pem
```

`WEB_REDIRECT_URL` is used as the destination for both HTTP and HTTPS redirects.

> **Note:** On Linux, binding ports 80 and 443 requires root or the `CAP_NET_BIND_SERVICE` capability.

---

## 🔑 Let's Encrypt Certificates

BBSFirewall includes `setup-certs.sh` to get a free TLS certificate from Let's Encrypt using certbot's webroot method. The HTTP server stays running the whole time — no downtime.

### Requirements

- Port 80 must be reachable from the internet
- `WEB_REDIRECT_ENABLED=true` in your `.env`
- BBSFirewall must be running before you run the script
- DNS must already point your domain to this server

### Get a certificate

```bash
bash setup-certs.sh yourdomain.com --email you@example.com
```

The script will:
1. Install certbot if it's not already there
2. Verify port 80 is listening
3. Run certbot in webroot mode (no service interruption)
4. Copy the certificates to `./certs/`
5. Install a renewal hook that auto-copies new certs and restarts BBSFirewall
6. Print the `.env` lines to add

### Manual renewal

```bash
bash setup-certs.sh yourdomain.com --renew
```

Renewal is also automatic via certbot's built-in systemd timer — you don't have to think about it.

---

## 🛠️ Web Config Editor

An HTTPS admin UI (default port **8443**) for editing `.env` and the whitelist / blocklist / trustedhosts files from a browser instead of SSH. It runs in-process with the firewall on its own port and its own TLS certificate.

### Two gates

1. **Trusted-host allowlist** — `trustedhosts.txt`, one IPv4/IPv6 address or CIDR per line. Any address **not** matched is refused before the login page is even shown. An empty or missing file locks everyone out (fail-closed).
2. **Login** — a scrypt-hashed password (`node setup-admin.js` creates it in `.admin-security.json`, kept out of `.env`), checked with a constant-time compare and exchanged for a short-lived, IP-bound session cookie (`HttpOnly`, `Secure`, `SameSite=Strict`). Optional MFA (TOTP + one-time backup codes) can be turned on from Security Settings in the header. Failed logins/MFA codes lock the source IP for 15 minutes after 5 tries. Mutating requests also require a per-session CSRF token.

### Setup

```bash
# 1. Certificate — Let's Encrypt for a public hostname...
bash setup-config-cert.sh admin.example.com --email you@example.com

# ...or self-signed for a bare IP / internal hostname
bash setup-config-cert.sh 203.0.113.10 --self-signed

# 2. Allowlist the IP(s) you will administer from
cp trustedhosts.txt.example trustedhosts.txt
$EDITOR trustedhosts.txt

# 3. Enable it in .env
CONFIG_EDITOR_ENABLED=true
CONFIG_EDITOR_PORT=8443
CONFIG_EDITOR_CERT_PATH=./certs/config-editor/fullchain.pem
CONFIG_EDITOR_KEY_PATH=./certs/config-editor/privkey.pem
CONFIG_EDITOR_TRUSTEDHOSTS_PATH=./trustedhosts.txt

# 4. Create the admin account (username/password no longer live in .env)
node setup-admin.js

# 5. Restart
pm2 restart bbsfirewall
```

Then browse to `https://your-host:8443/`. Enable MFA (TOTP + backup codes) afterward
from Security Settings, under your username in the top-right of the header.

> **Expose the editor port directly.** The trusted-host gate matches the real TCP peer address — it deliberately ignores `X-Forwarded-For`. Behind a reverse proxy every request would appear to come from the proxy, breaking the gate; the editor logs a warning if it sees a forwarding header. For defence in depth, also restrict the port at the host firewall (`ufw allow from <admin-ip> to any port 8443`) or bind it to a private interface / `127.0.0.1` (SSH tunnel) with `CONFIG_EDITOR_BIND`.

### Layout

A menu on the left groups everything by what it is for. Groups fold away with a click, and the editor remembers which ones you closed. Light and dark themes are a button in the header.

- **Firewall policy** — **Allow & block lists** (Whitelist and Blocklist, with "Add my IP" / "/24" / "/29" buttons), **Auto-block triggers** (settings and the pattern list), **Country blocking** (settings plus one-click **download / update** of the MaxMind GeoIP database; needs `MAXMIND_LICENSE_KEY` saved), and **Limits & rate limiting**.
- **Services** — **Telnet**, **SSH** (plus **generate an SSH host key** for terminate mode), **Additional listeners**, **fTelnet web terminal**, **Web redirect** and **PROXY Protocol**.
- **Host firewall** — **UFW rules**: settings, Preview / Apply, kernel block push and the ufw drop log (Global Admin only).
- **Monitor** — **System stats** (live CPU %, load average, memory, process RSS, disk, bandwidth current/avg/peak, BBSFirewall folder and log-file disk usage, per-interface throughput, and firewall counters; refreshes every 4s) and **Logs** (the per-proxy rotated log files written by `file-logger.js`, grouped by proxy type, with anything older than 30 days folded into per-month sections. Search every file at once, open a file at any point with **Follow** for today's file, download one file or all of them as a `.zip`, or delete one; delete is Global Admin only).
- **System** — **Admin access** (editor settings and Trusted Hosts), **API & status** (Management API settings, API Trusted Hosts, Status Endpoint Trusted Hosts), **Certificates** (issue a Let's Encrypt certificate for the editor or the port-443 redirect; installs certbot if missing and shows certbot's output), and **Updates & maintenance** (check for / apply updates or roll back to a backup — see [Updating](#-updating); logging settings; server reboot). Updates, rollback and reboot are Global Admin only.

Every setting has its own help text, with a *more* link for longer explanations (e.g. SSH terminate vs passthrough). One **Save changes** button at the bottom saves every page at once.
- **Security Settings** — under your username in the header: change your password, enable/disable MFA (TOTP QR code + one-time backup codes), regenerate backup codes, and whitelist your own IP.

### Behavior

- **Save** writes `.env` (only when a setting actually changed) after a timestamped backup into an `ENVBACKUPS/` folder next to `.env` (`.env.bak.<ISO>`, newest 15 kept), then validates the result in a fresh process. A save that only changes lists leaves `.env` alone and needs no restart. If validation fails the previous `.env` is restored and the errors are returned — the running config is never left broken.
- `.env` comments and layout are preserved; disabling an optional field comments its line out; new keys are appended under a marked block.
- Editing `trustedhosts.txt` in the UI takes effect immediately (no restart). `.env` changes need a restart — the **Restart firewall** button runs `pm2 restart`, with a **Stay signed in after restart** checkbox: leave it checked and the page carries your session over and reconnects on its own; uncheck it to be logged out on restart.
- Downloading/updating the GeoIP database and issuing the editor's own certificate both take effect live (no restart). Issuing the port-443 redirect certificate needs a restart.
- The `setup-config-cert.sh` Let's Encrypt mode installs its own renewal hook; renew manually with `bash setup-config-cert.sh --renew`.

### Plain-HTTP redirect

A browser that visits `http://your-host:8443` (plain HTTP on the editor's HTTPS port) would otherwise fail the TLS handshake with `ERR_EMPTY_RESPONSE`. With `CONFIG_EDITOR_HTTP_REDIRECT_ENABLED=true` (the default) the editor peeks the first byte of each connection: a TLS handshake is served normally, and a plain-HTTP request gets a `301` to `https://<CONFIG_EDITOR_CERT_DOMAIN or the request's Host>:<port><path>`. Same port, no extra listener. Set it to `false` to just drop such requests.

### Certificate renewal

```bash
bash setup-config-cert.sh --renew
```

### Management API

Enable `API_ENABLED=true` and set `API_KEY` (min 24 chars) to expose the same operations as the editor UI over REST, on the **same HTTPS port** under `/api/*`. Meant for a remote dashboard. The config editor must be enabled — the API has no listener of its own.

> **Full reference, response shapes, and sample code (curl / Node / Python): [API.md](API.md).** A ready-to-run check is bundled as `api-smoke.sh`.

**Auth** — every request carries the key, not a cookie:

```
Authorization: Bearer <API_KEY>          # or:   X-API-Key: <API_KEY>
```

The key is compared in constant time and never logged; 5 bad keys from one IP lock that IP out of the API for 15 minutes (its own counter — separate from the browser login). The API lane is **independent of `trustedhosts.txt`** — a caller does not need to be a trusted editor host — but you can narrow it by source IP with `api-trustedhosts.txt` (same file format; **empty or missing = any IP**, the key still applies). Edit it live from the `api-trustedhosts.txt` tab.

| Method + path | Does |
|---|---|
| `GET /api/config` | Full `.env` (grouped, with the current list-file contents and `status.version`) |
| `GET /api/health` | Cert/GeoIP/SSH host key health |
| `GET /api/stats` | Live host + firewall metrics (CPU, memory, disk, network, connection counters) |
| `POST /api/save` | Write `.env` and/or the list files — same body the UI sends: `{"env":{"KEY":{"value":"...","enabled":true}},"files":{"blocklist":"..."}}`. Same backup → validate-in-child → restore-on-failure guard. |
| `POST /api/restart` | `pm2 restart` the firewall |
| `POST /api/geoip` | Download/update the MaxMind database (`{"action":"download"\|"update"}`) |
| `POST /api/sshkey` | Generate the SSH host key (`{"type":"rsa"\|"ed25519","overwrite":false}`) |
| `POST /api/cert` | Issue a Let's Encrypt certificate (`{"target":"editor"\|"redirect"}`) |
| `GET /api/update/check` | Check GitHub for a newer release |
| `POST /api/update/apply` | Download and apply an update, then restart (`{}` or `{"tag":"v2.0.0"}`) |
| `POST /api/update/rollback` | Restore a previous update backup, then restart (`{"backup":"pre-update-…"}`) |

```bash
curl -s https://your-host:8443/api/stats -H "Authorization: Bearer $API_KEY"

curl -s https://your-host:8443/api/save -H "Authorization: Bearer $API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"env":{"BLOCKED_COUNTRIES":{"value":"CN,RU,KP","enabled":true}},"files":{}}'
```

> The API has the **same power as the admin UI** — including rewriting `.env` (its own `API_KEY`, the editor password, everything). A changed `API_KEY` or any `.env` mode change applies on the next restart, not immediately.

---

## 📈 Status Endpoint (uptime monitoring)

A lightweight `GET /status` on the config editor's HTTPS port, for monitoring tools like [Uptime Kuma](https://github.com/louislam/uptime-kuma) that just need a quick liveness check — no API key, no login. Requires `CONFIG_EDITOR_ENABLED=true` (it shares that listener; no port of its own).

```bash
curl -s https://your-host:8443/status
```

```json
{
  "ok": true,
  "version": "2.0.0",
  "uptimeSec": 86412,
  "listeners": { "telnet": true, "ssh": true, "webRedirect": true, "ftelnet": false, "configEditor": true },
  "extraListeners": [ { "name": "Door games", "type": "telnet", "port": 2323, "up": true } ]
}
```

`ok` reflects the telnet listener specifically (the app's core job); `listeners` gives a per-service breakdown if your monitor supports a JSON-path check (Uptime Kuma's "HTTP(s) - Json Query" monitor type, checking `$.ok == true`, for example). Values are read from the actual running servers, not just from `.env` flags, so a bind failure shows up as down.

Since there's **no key or session to fall back on**, `status-trustedhosts.txt` is **fail-closed** like `trustedhosts.txt` — an empty or missing file blocks *everyone*, including you. Add your monitoring host's IP before relying on this:

```
# status-trustedhosts.txt
203.0.113.10        # your Uptime Kuma server
```

Edit it live from **System › API & status** ("Status Endpoint Trusted Hosts") or `STATUS_TRUSTEDHOSTS_PATH` in `.env`.

---

## 📡 PROXY Protocol v1

BBSFirewall can prepend a PROXY Protocol v1 header to every backend connection so the destination BBS can see the real client IP instead of the firewall's IP.

```env
PROXY_PROTOCOL_ENABLED=true
```

When enabled, every connection to the backend starts with:

```
PROXY TCP4 203.0.113.45 192.0.2.1 56324 23
```

Fields: `protocol`, `real client IP`, `proxy IP`, `client port`, `proxy port`.

This works for both telnet and SSH connections.

> ⚠️ **Important:** The backend BBS software must support PROXY Protocol, or have a module/plugin that reads and strips the header before the BBS sees it. **Enabling this against an incompatible backend will break all connections** — the BBS will receive the header line as garbage data at the start of every session.

Compatible backends include HAProxy, Nginx, Synchronet, WWIV, Mystic, and any software with a PROXY Protocol module. Standard Major BBS v10 requires a companion MBBS module to handle the header.

Full spec: https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt

---

## 🌍 Country Blocking

Block connections from specific countries using a local MaxMind GeoLite2 database. No external API calls — the lookup happens entirely on your server.

### Setup

```bash
npm run setup-geoip
```

Follow the on-screen instructions. A free MaxMind account is required at [maxmind.com](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data).

### Configuration

```env
BLOCKED_COUNTRIES=CN,RU,KP,IR
BLOCK_UNKNOWN_COUNTRIES=false
```

Use [ISO 3166-1 alpha-2](https://en.wikipedia.org/wiki/ISO_3166-1_alpha-2) two-letter country codes.

---

## 🛡️ IP Filtering & Rate Limiting

### Whitelist

IPs in the whitelist bypass **all** firewall rules — country blocking, rate limiting, blocklist, per-IP limits. Use this for trusted admin IPs.

```bash
cp whitelist.txt.example whitelist.txt
# Add your trusted IPs — one per line, CIDR ranges supported
```

```env
WHITELIST_PATH=./whitelist.txt
```

### Blocklist

Permanently blocked IPs. Rejected immediately on connect regardless of any other setting.

```bash
cp blocklist.txt.example blocklist.txt
# Add IPs to block — one per line, CIDR ranges supported
```

```env
BLOCKLIST_PATH=./blocklist.txt
```

### Rate Limiting

Automatically blocks IPs that hammer the connection too frequently. Temporary blocks expire after `RATE_LIMIT_BLOCK_DURATION_MS`.

IPv6 callers are counted per /64 (`RATE_LIMIT_IPV6_PREFIX`), for the rate limit and for `MAX_CONNECTIONS_PER_IP`, and a rate-limit block covers that whole network. One IPv6 host is normally given a whole /64, so counting each address alone would let it rotate addresses to dodge both. Callers who share one /64 (a household or office) share its limits, just as callers behind one IPv4 address do. Auto-block triggers still block the exact address.

```env
RATE_LIMIT_ENABLED=true
MAX_CONNECTIONS_PER_WINDOW=10
RATE_LIMIT_WINDOW_MS=60000
RATE_LIMIT_BLOCK_DURATION_MS=300000
```

### Connection Decision Order

Every incoming connection goes through these checks in order:

| Step | Check | Action |
|:---:|---|---|
| 1 | ✅ Whitelist | Matched IPs are allowed immediately — all other checks skipped |
| 2 | 🚫 Blocklist | Permanent block |
| 3 | ⚡ Rate limit | Temporary block if threshold exceeded |
| 4 | 🔗 Per-IP connection limit | Reject if over `MAX_CONNECTIONS_PER_IP` |
| 5 | 🌍 GeoIP country check | Block if country is in `BLOCKED_COUNTRIES` |
| 6 | 🔀 Forward | Connect to backend BBS |
| 7 | 🎯 Trigger scan | While forwarding, scan the caller's first `TRIGGER_SCAN_BYTES`; blacklist + drop on a match |

---

## 🖥️ Encoding Detection

BBSFirewall can detect whether a connecting SSH client prefers UTF-8 or CP437 and route them to separate backend ports. Useful if your BBS software runs separate instances for each encoding.

```env
ENCODING_DETECTION=true
BACKEND_PORT_CP437=2323
BACKEND_PORT_UTF8=2423
```

Detection for SSH clients is based on the client's `LANG`/`LC_ALL` environment variables and terminal type. Telnet connections always default to CP437 — there's no reliable way to detect encoding before the connection is established.

---

## 📁 Architecture

```
BBSFirewall/
├── server.js              # Main entry point, connection manager, graceful shutdown
├── proxy.js               # Bidirectional TCP proxy handler
├── ssh.js                 # SSH server — accepts any credentials, proxies to telnet
├── ftelnet.js             # fTelnet web terminal (WebSocket) proxy
├── websocket.js           # Minimal RFC 6455 WebSocket server codec used by ftelnet.js
├── web-redirect.js        # HTTP + HTTPS redirect server with ACME challenge support
├── config-editor.js       # HTTPS web config editor (server, sessions, .env writer, tools, stats)
├── config-editor-ui.js    # Config editor HTML views (login, MFA challenge, app shell)
├── security.js            # Admin password (scrypt) + MFA (TOTP/backup codes) store
├── wordlist.js            # Word list backing 4-word MFA backup codes
├── setup-admin.js         # One-time admin account creation (node setup-admin.js)
├── disable-mfa.js         # Emergency MFA disable (node disable-mfa.js --yes)
├── trustedhosts.js        # IPv4/IPv6 CIDR allowlist matching for the config editor
├── telnet-filter.js       # Telnet client used by SSH terminate mode toward the BBS
├── ufw.js                 # Host firewall (UFW) rule sync
├── ufw-blocks.js          # Pushes blocked addresses into ufw
├── file-logger.js         # Daily per-service log files, search, retention
├── zip-stream.js          # Streams "download all logs" as a .zip
├── updater.js             # Self-update and rollback engine
├── update.js              # Command-line updater (node update.js)
├── metrics.js             # Shared live counters read by the config editor's System stats page
├── proxy-protocol.js      # PROXY Protocol v1 header builder
├── config.js              # Configuration loading and validation
├── logger.js              # Log level filtering
├── geoip.js               # MaxMind GeoLite2 country lookup
├── ipfilter.js            # IP lists, rate limiting, per-IP connection tracking
├── encoding-detector.js   # UTF-8/CP437 detection logic
├── download-geoip.js      # GeoIP database setup helper
├── setup-certs.sh         # Let's Encrypt certificate setup script (web redirect)
├── setup-config-cert.sh   # TLS cert setup for the config editor (LE or self-signed)
├── setup-logrotate.sh     # Rotation for pm2's log files (installs bbsfirewall.logrotate)
├── api-smoke.sh           # Management API smoke test
├── ecosystem.config.js    # PM2 process config
├── package.json
├── API.md                 # Management API reference + sample code
├── SECURITY.md            # Security guide for sysops + how to report a vulnerability
├── CHANGELOG.md           # Release notes
├── .env.example           # Documented example configuration
├── whitelist.txt.example
├── blocklist.txt.example
├── trustedhosts.txt.example
├── triggers.txt.example
├── api-trustedhosts.txt.example
└── data/                  # GeoIP database (not included, run setup-geoip)
```

---

## 🏆 Credits

BBSFirewall is developed and maintained by [Mark Laudenbach](https://github.com/laudenbachm) at [Sysop Network](https://github.com/SysopNetwork).

Built on the foundation of [bbsfw](https://github.com/ryanfantus/bbsfw) by [Ryan Fantus](https://github.com/ryanfantus). Solid starting point — thanks for putting that together.

---

## 🔒 Security

Running BBSFirewall on the open internet? Read the **[Security guide](SECURITY.md)** —
how to lock down the admin editor, accounts and MFA, the API, SSH and PROXY Protocol,
and the server itself. Found a vulnerability? Please report it privately as described
there, not in a public issue.

---

## 💖 Tips / Donations

- **Cash App:** [$laudenbachm](https://cash.app/$laudenbachm)
- **Ko-fi:** [ko-fi.com/laudenbachm](https://ko-fi.com/laudenbachm)

---

## 📄 License

MIT — Copyright (c) 2026 Sysop Network
