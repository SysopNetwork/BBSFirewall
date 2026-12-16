# Changelog

All notable changes to BBSFirewall are documented here. This is the first tracked
entry — see the git history for changes before v1.3.5.

## Unreleased

### 🔧 Changed

- **Dependency updates.** `dotenv` 17 → 18 and `maxmind` 4 → 5 (with its
  `mmdb-lib` and `tiny-lru` dependencies). No change in behaviour: `.env`
  values read back exactly as before, and country lookups give the same
  answers. The build workflows use `actions/setup-node` 7.2.0.

## v2.0.0 — 2026-12-15

### ✨ Added

- **fTelnet web terminal support.** With `FTELNET_ENABLED=true`, BBSFirewall
  can stand in for fTelnetProxy, so the fTelnet browser client can reach your
  BBS. Web callers get the same checks as telnet callers: whitelist, blocklist,
  rate limit, connection caps, country blocking and auto-block triggers. It is
  never an open relay. The host in the fTelnet path is ignored: connections go
  to `BACKEND_HOST` (its telnet or RLogin port) or to a telnet or RLogin
  additional listener's backend, picked by the port in the path. The default
  port is 723 (`FTELNET_LISTEN_PORT`), not fTelnetProxy's 1123, which some
  third-party UTM firewalls flag. `ws://` and `wss://` share one port,
  and the BBS gets the caller's real IP through PROXY Protocol. Settings are in
  the new "fTelnet Web Terminal" section of the config editor. With UFW
  management on, the port is opened automatically. `GET /status` reports it
  as `listeners.ftelnet`.
- **Installer for Ubuntu and Debian.** `install.sh` installs Node.js if needed,
  downloads the latest release and verifies it before unpacking anything (the
  signature, the checksums and every file), installs the pinned dependencies, asks
  the setup questions, creates the first admin account and a self-signed editor
  certificate, and starts BBSFirewall under pm2 with start-on-boot. It never
  changes ufw and never installs over an existing install. The install command
  downloads `install.sh` from the latest release, where the release signature
  covers it. The [install command builder](https://sysopnetwork.github.io/BBSFirewall/)
  (`installer/index.html`) builds the command from a form, so an install can run
  without questions (`--yes`).
- **Log rotation for pm2's log files.** pm2 keeps everything BBSFirewall prints
  in `/root/.pm2/logs` and never trims it, so on a busy board those files grow
  until the disk fills. `setup-logrotate.sh` installs a rule for the system's
  logrotate (`/etc/logrotate.d/bbsfirewall`): rotated weekly or past 50 MB,
  four compressed copies kept, no restart. The installer runs it; on an
  existing install run `sudo bash setup-logrotate.sh` once.
- **Kernel connection-rate limit (optional).** `UFW_RATE_LIMIT_ENABLED` drops new
  connections from an address that opens them too fast, in the kernel, on the BBS
  ports. It stops scanners and connection floods before they reach BBSFirewall.
  The rate, burst, ports and IPv6 prefix are adjustable; the Whitelist and Trusted
  Hosts are exempt, and the admin SSH and editor ports are never limited.
  BBSFirewall writes a marked block into ufw's own `before.rules` files (backed up,
  put back if ufw cannot reload), so it survives reboots. The UFW page shows how
  many attempts it has dropped.
- **Firewall check: kernel settings.** It reports SYN cookies, reverse-path
  filtering, broadcast pings and IP forwarding, with the commands to change them.
  `FIREWALL_CHECK_KERNEL=false` leaves this out.
- **Signed releases.** From v2.0.0, each release's `SHA256SUMS` is signed with a
  Sysop Network Ed25519 release key, and it covers the tarball, a list of every
  file in it, and the installer. Before it changes anything, the self-updater checks the signature, the
  tarball and every file. A release that fails is refused and nothing is touched.
  The public keys (a primary and an offline backup) are built in, so a compromised
  GitHub account alone cannot ship an update a box will accept. Releases are built
  by a GitHub workflow (actions pinned to commit SHAs) with a build provenance
  attestation. Releases from before v2.0.0 install only when requested by tag with
  `allowUnverified`, and are reported as not verified.
- **Verify installed files.** A button on the Updates card, `node update.js
  --verify` and `GET /api/update/verify` compare every installed file with the
  signed list for the running version and name anything missing or altered.
- **Updates remove files a release no longer ships.** Between signed releases,
  the self-updater compares the two signed file lists and deletes files the new
  release dropped, but only ones still exactly as shipped (a file you edited
  stays). Your settings, lists, certificates and logs are never part of a
  release, so they are never touched. If an update fails and rolls back, files
  only the new release had are removed again. Removed files are named in the
  result and kept in the update's backup.
- **Firewall check.** A read-only report on the host's ufw setup at the top of
  **Host firewall › UFW rules** (Global Admin only). Problems also show on the
  Dashboard. It checks:
  - ufw is on, and incoming traffic is denied by default
  - logging is on, and IPv6 is filtered
  - BBSFirewall's own rules are in place
  - rules made outside BBSFirewall that sit on its ports or open other ports to
    everyone (a hand-made `allow from Anywhere` on the admin SSH or editor port
    is flagged as a risk)

  Three fixes, each after typing `FIX`: set default deny, turn logging on, and
  remove selected rules. Every fix is refused if it would leave sshd's port, the
  admin SSH port or the editor port without an allow rule, or cut off your own
  access to the editor. BBSFirewall still never turns ufw on or off.
- **Additional listeners.** Open more incoming ports, each forwarding to its
  own backend host and port: a second BBS, a door server, an RLogin port or
  another SSH port. Types are Telnet, RLogin, SSH passthrough and SSH
  terminate. They are set on the new **Services › Additional listeners** page
  and stored in `listeners.json`. Saving applies them straight away, with no
  restart, and callers already connected stay connected. Every caller gets
  the same checks as on the main ports. Rate limits, per-IP caps and trigger
  blocks count per caller IP across all ports, so spreading over ports does
  not get round them. Each listener can also have its own connection cap and
  PROXY Protocol setting.
  - **Checks on Save:** a port is refused if it clashes with any other port
    the firewall opens, and a backend is refused if it points back at the
    firewall itself.
  - **Other features:** UFW management opens the ports. fTelnet can reach
    telnet and RLogin listeners by their port. The Dashboard shows each
    listener. `GET /status` reports them in `extraListeners`.
- **Certificate for the fTelnet proxy.** Set `FTELNET_CERT_DOMAIN` and click
  **Issue cert for fTelnet** on the Certificates page (or run
  `bash setup-certs.sh <host> --ftelnet`). The proxy uses its own certificate
  when it has one, otherwise the web redirect's, and picks up a new or renewed
  certificate within a minute without a restart.
- **Dashboard.** The editor now opens on a Dashboard. It shows which services
  are actually listening, callers and blocks, server load, and the
  connections blocked today. A "Needs attention" list flags:
  - a service that is on but not listening
  - your account without MFA
  - sign-ins not reaching the log files
  - the editor open to every address
  - certificates that are missing or expiring
  - country blocking without a database
  - SSH without a host key
  - an available update

  `GET /api/stats` gained a `services` list for it.

### 🎨 Changed

- **IPv6 callers are limited per /64.** The rate limit, its temporary block and
  `MAX_CONNECTIONS_PER_IP` now count an IPv6 caller by its /64 network, not by
  its exact address. One IPv6 host is normally given a whole /64 and can use any
  address in it, so it could rotate addresses to get round both limits. Callers
  sharing one /64 share its limits, as callers behind one IPv4 address always
  have. `RATE_LIMIT_IPV6_PREFIX` sets the size (32-128; 128 = the old
  per-address counting). Trigger auto-blocks still block the exact address.
- **Regex triggers cost far less CPU.** Each new piece of a caller's input is
  now checked together with the 1KB before it, instead of rescanning everything
  received so far. One caller sending 64KB a byte at a time used to take about
  1.2 seconds of the firewall's CPU (every connection waits meanwhile); now it
  takes about 0.1 seconds. A regex match must now fit within about 1KB of input.
  `^` still means the start of the connection.
- **New config editor layout.** The five tabs are replaced by a menu on the
  left, grouped by job: Firewall policy, Services, Host firewall, Monitor and
  System. Each page brings together the settings, lists and tools for one
  thing. For example, the SSH page has the SSH settings and the host key
  generator, and Country blocking has the GeoIP download. Menu groups fold away
  and stay folded. Sizes follow browser zoom and display scaling. On a phone
  the menu slides in from a Menu button. Pages can be linked directly (for
  example `#logs`). Light and dark themes and the logos are unchanged.
- **Address lists are tables.** Whitelist, Blocklist and the Trusted Hosts
  lists show one row per address with its note. You can filter them, add an
  address with a note, or remove one with a click. **Edit as text** switches to
  the old text box for bulk changes, and the editor remembers which you chose.
- **One unsaved-changes bar.** The bar at the bottom names every setting and
  list you have changed but not saved, on every page. Pages with changes get a
  dot in the menu, **Discard** puts everything back, and the browser warns
  before you leave with unsaved changes.

### 🔒 Security

- **Reading the logs is on record.** Opening, downloading or searching a log file,
  from the editor or the Management API, is now written to the `config-editor`
  file log at the default level with the account (or API caller) and IP, like a
  login. A search is recorded with its text and every filter. Scrolling a file
  you already opened, following it live and the Dashboard's own "recent blocks"
  panel add no further lines. Before, only downloads were logged, and below the
  default level.
- **Optional HSTS for the editor.** `CONFIG_EDITOR_HSTS=true` sends
  `Strict-Transport-Security` (180 days, that hostname only, no preload), so
  browsers always use `https://` for it. Off by default: once a browser has seen
  it, it won't let you click past a certificate warning on that name, so use it
  only with a real certificate. Not sent when the editor is reached by IP.
- **Backends can no longer be cloud metadata addresses.** With
  `BACKEND_BLOCK_METADATA` (on by default), every backend connection is refused if
  its resolved address is link-local or a cloud metadata endpoint
  (`169.254.169.254` and others), which hand out the server's own credentials. This
  covers telnet, SSH, fTelnet and additional listeners. Before this, an admin
  allowed to set a backend host, a Firewall Admin included, could point a port at
  it. `BACKEND_BLOCKED_ADDRESSES` adds more ranges. Both are Global Admin only.
- **follow-redirects updated to 1.16.3.** The version in use (1.16.0) had three
  high-severity advisories about credential headers surviving a cross-site
  redirect. Only the updater uses it, and it sends no credentials, so the
  practical risk was small.
- **Pinned dependency installs.** Updates install with `npm ci` (exactly the
  versions in `package-lock.json`) instead of `npm install`, and the install
  instructions do the same. CI runs `npm audit` on every change, and Dependabot
  watches the npm packages and the pinned GitHub Actions.

## v1.5.2 — 2026-11-25

### 🐛 Fixed

- **Renewing one certificate no longer sets off the hooks for every other one.**
  Each certbot renewal hook now acts only on its own certificate, so a renewal
  restarts BBSFirewall once. Hooks installed by an older version are updated when
  BBSFirewall starts.
- **Certificate runs from the Tools tab finish even if BBSFirewall restarts
  part-way through.** Before, reissuing a certificate could restart BBSFirewall
  mid-run and kill certbot.
- **A new web redirect certificate is loaded without a restart.** Issuing one
  from the Tools tab now swaps it into the running port-443 redirect, the same
  way the editor's own certificate already was.
- **Certificate runs say what actually happened.** When certbot keeps the
  existing certificate because it isn't due for renewal yet, the output now
  says so, with the expiry date, instead of reporting a new certificate. Runs
  from the Tools tab no longer show the first-time `.env` setup steps, and the
  old advice to set `CONFIG_EDITOR_USERNAME` / `CONFIG_EDITOR_PASSWORD` (replaced
  by `setup-admin.js` in v1.3.5) is gone.
- **`--renew` on the setup scripts no longer breaks standalone certificates.**
  It used to force the webroot method onto every certificate on the box, so a
  certificate set up with certbot's standalone method failed to renew. Each
  certificate now renews the way it was set up, and BBSFirewall restarts once
  at the end, only if something was actually renewed (it used to restart
  once per renewed certificate and again afterwards).

## v1.5.1 — 2026-11-24

### 🐛 Fixed

- **Two listeners can no longer be given the same port.** Settings are checked
  across every enabled listener (telnet, SSH, the HTTP redirect on port 80, the
  HTTPS redirect and the config editor). Before, most clashes (such as the HTTPS
  redirect on the config editor's port) saved fine, and then one of the two
  failed to start after the restart. If your current settings already contain a
  clash, BBSFirewall now names both settings and refuses to start until it's fixed.
- **No more false "pm2 restart failed" error** in the log after a successful
  Restart or Update from the config editor. Real restart failures are still logged.

## v1.5.0 — 2026-09-30

### ✨ Added

- **Host firewall (UFW) rule management** (Tools tab, Global Admin only, off by
  default). Preview and then manually apply tagged ufw rules built from your own
  settings — public listeners open to anyone, the config editor and admin SSH port
  limited to Trusted Hosts. Apply is refused if it would leave the admin SSH port
  without an allow rule. BBSFirewall never turns ufw itself on or off. Also shows
  the host's own ufw drop log.
- **Kernel-level block push** (`UFW_PUSH_BLOCKS`, off by default). Blocklist
  entries and trigger auto-blocks are mirrored into ufw as `deny from` rules, so
  blocked callers are dropped by the kernel even while BBSFirewall restarts.
  Syncs automatically; temporary trigger blocks are removed when they expire.
  Never pushes anything overlapping Trusted Hosts, the Whitelist, or loopback, and
  refuses to push at all with an empty Trusted Hosts list. Capped by
  `UFW_BLOCK_MAX_RULES` (default 1000). Status, "Sync now" and "Remove pushed
  rules" live in the Tools tab.
- **UFW auto-apply** (`UFW_AUTO_APPLY`, off by default). Applies the host firewall
  rule changes automatically at startup and after each Save, so adding or removing
  a Trusted Host updates ufw right away instead of waiting for Preview + Apply.
  Uses the same checks as Apply, and is stricter: if it can't tell which ports sshd
  listens on, or the change would remove more than half of the rules, it changes
  nothing and the Tools tab shows why. The last run's result is shown in the Tools tab.
- **Log search** (Logs tab and `GET /api/logs/search`). Search every log file at
  once by text, type, level and date range — every word must match, `"quotes"`
  for a phrase, `-word` to exclude. Newest matches first, terms highlighted;
  click a result to open that file at that exact line, with the lines around it.
  Download all results as a text file.
- **Better log viewer**: line numbers, colour-coded levels with on/off chips per
  level, a live filter box, "Load older / newer lines" to page through files of
  any size (it used to stop at the last 512 KB), and **Follow (live)** on today's
  file to watch new lines arrive like `tail -f`.
- **Download log files** from the file list or the viewer — the whole file, no
  size limit (`GET /api/logs/download`) — or **every log file at once** as one
  `.zip` with "Download all (.zip)" (`GET /api/logs/download-all`). Streamed, so
  a big log folder doesn't use extra memory.

### 🔒 Security

- **New [security guide](SECURITY.md)** for sysops: locking down the admin editor,
  accounts and MFA, the Management API, SSH modes, PROXY Protocol, ufw and the
  server itself, plus how to report a vulnerability privately.
- **Firewall Admin accounts can no longer change who can reach the editor.** The
  Config Editor, Management API and Host Firewall (UFW) settings, every list-file
  path, and the Trusted Hosts / API / Status allowlists are now Global Admin only —
  shown read-only to a Firewall Admin and refused by the server. A Firewall Admin
  could previously set their own API key (which outlives their account) or lock
  the Global Admin out.
- **List-file paths and `LOG_DIR` must stay inside the BBSFirewall folder**, and
  list files must be `.txt`. A changed path outside it is refused — it previously
  let one Save write any file on the host as root.
- **Turning MFA on asks for your current password**, and MFA setup is refused
  while MFA is already on (disable it first to replace an authenticator). A stolen
  session cookie could previously swap in its own authenticator.
- Login and MFA lockouts now count attempts that arrive at the same moment; the
  password and backup-code checks no longer pause every connected caller.
- Caller-supplied text (e.g. an SSH username) can no longer forge lines in the log
  files or console output.
- A role name that isn't recognised now gets the least access, not the most.
- Trigger regexes with repeated alternation `(a|aa)+` or nested groups `((a+))+`
  are now refused as catastrophic-backtracking risks, like `(a+)+` already was.
- **Installing updates, rolling back, deleting log files and replacing the SSH
  host key are now Global Admin only.** A Firewall Admin could install an older
  release that didn't have the role rules above, and get around them that way.
- **SSH (terminate mode) now checks callers the moment they connect.** The
  blocklist, rate limit, per-IP and global caps, country block and idle timeout
  used to apply only once a caller had sent its SSH banner, so a caller that
  connected and stayed silent was never checked or timed out. Blocked callers
  are now dropped straight away, and every caller must finish logging in
  within 2 minutes.
- SSH (terminate mode): a caller that trips an auto-block trigger is now
  disconnected completely. Before, only that shell closed and the same
  connection could open a new one straight to the BBS.
- The SSH banner no longer names the SSH library and its version, and a
  caller can no longer send an unlimited number of environment variables or
  open more than 4 session channels at once on one connection.
- **With UFW management on, a public port can no longer share the admin SSH
  port.** Setting e.g. `HTTPS_REDIRECT_PORT` to the admin SSH port made the ufw
  rules open that port to everyone — and a Firewall Admin can change those
  ports. Such a setting is now refused, and the admin SSH port is never opened
  to Anywhere.
- **Admin logins and admin changes are now always in the log file.**
  Successful logins, saved settings, GeoIP downloads, SSH host key changes,
  ufw block syncs and "Whitelist my IP" used to be logged only at the `info`
  level, so by default there was no record of who logged in or changed what.

### 🐛 Fixed

- The Tools tab's update **Backups** list (with **Roll back to this**) is now
  always shown to a Global Admin, with a note when there are no backups yet —
  one is saved each time **Update now** runs. It also no longer disappears
  when the GitHub update check fails.
- **Saving no longer drops auto-blocks.** Save used to rewrite every list file
  from what the page loaded, silently deleting trigger auto-blocks (and "Whitelist
  my IP") added since. Only lists you actually edited are written now, keeping any
  lines added on disk meanwhile; if a list changed on disk any other way, nothing
  is saved and you're asked to reload.
- Settings containing `\` or `"` (e.g. an API key) were saved in a form the
  firewall read back differently from what was typed. Values now load exactly as
  entered.
- A blocked caller that never hung up kept a connection slot until
  `CONNECTION_TIMEOUT` (forever at 0); refused connections are now dropped at once.
- SSH (terminate mode) now counts against `MAX_CONNECTIONS`, honours
  `CONNECTION_TIMEOUT` (idle = no session data; SSH keepalives don't count), and allows one BBS shell per SSH connection — one caller
  could previously open unlimited BBS sessions over a single connection.
- SSH (terminate mode) now acts as a proper telnet client toward the BBS: the
  backend's option negotiation no longer shows up as stray characters (e.g.
  `√♥ √☺ √ ²` before the first screen), and 0xFF bytes are escaped/unescaped
  correctly in both directions instead of being corrupted.
- Self-update and rollback no longer freeze every telnet/SSH session while
  `npm install` runs. A rollback no longer restores an old `status-trustedhosts.txt`
  or copies admin-account backups around, and a pre-release tag (`v1.5.0-beta.9`)
  can be pinned.
- An interrupted "Download all (.zip)" no longer leaves the download stuck — two of
  them used to block all further zip downloads until a restart.
- IPv6 whitelist/blocklist entries now match however they're written
  (`2001:DB8:0::1` = `2001:db8::1`).
- Trigger scanning no longer re-scans everything received so far on every
  packet (about 2 s of CPU per caller at a 64 KB `TRIGGER_SCAN_BYTES`).
- Kernel block push never denies an address in the Status or API allowlists.
- UFW Apply refuses to remove the only rule for a port sshd is listening on (e.g.
  after changing Admin SSH port before moving sshd).
- Changing a list's path now starts the new file with the current list, and
  editing that list in the same Save is refused (it went to the old file).
- System Stats, log Follow and UFW sync polling no longer keep an idle session
  signed in forever.
- The plain-HTTP redirect only echoes a well-formed `Host` header; a log file
  deleted mid-download returns 404 instead of an error.
- After "Restart firewall" (and self-update / reboot), the editor could reload
  while the old process was still shutting down and come up empty — no settings,
  no version — until a manual refresh. It now waits for the new process before
  reloading, and retries loading its settings instead of giving up on the first
  failed request. The exiting process also tells browsers to drop their
  connection, so on a host running ufw the page no longer stalls for up to a
  minute on a connection to the old process.
- Host firewall (UFW) Preview/Apply compared Trusted Hosts entries as typed
  (`1.2.3.4/32`, `0.0.0.0/0`) against ufw's own spelling (`1.2.3.4`, `Anywhere`),
  so such entries showed a change that never went away — and Apply would have
  deleted the matching rules. Rules are now always compared in ufw's form, and
  "Anywhere" rules are added/removed one address family at a time (removing the
  IPv4 one no longer silently removes the IPv6 one too).
- The startup banner now shows the version at every LOG_LEVEL.
- Host firewall (UFW) rules for the config editor port only admitted Trusted
  Hosts, silently blocking uptime monitors listed only in Status Trusted Hosts and
  Management API callers. The rule now admits all three lists (and any IP when the
  API is on with an empty API allowlist, matching the app itself).
- Logs tab: the search form and the per-category file tables now lay out
  identically on every box — they used to shift depending on which log types
  existed and how long their names were.
- The self-updater compared versions by splitting on dots only, so a pre-release
  like `1.5.0-beta.1` counted as *newer* than `1.5.0` and would never have been
  offered the final release. Pre-release tags now sort before their release.
- Saving only a list (Trusted Hosts, Blocklist, …) no longer rewrites `.env` or makes
  a `.env` backup. Each such save used to add an identical backup, pushing out the
  older ones worth keeping. The Save message now asks for a restart only when a
  setting actually changed; list changes take effect immediately.

### 🗑️ Removed

- **`UFW_LIMIT_ADMIN_SSH`** (rate-limit the admin SSH port with `ufw limit`). The
  admin SSH port is already limited to Trusted Hosts, and ufw's fixed limit of
  6 connections in 30 seconds locked admins out during ordinary reconnects. A
  leftover `UFW_LIMIT_ADMIN_SSH=true` is ignored with a warning at startup, and
  the admin port gets plain allow rules at the next Apply.

## v1.4.0 — 2026-09-23

### ✨ Added

- **Self-update from the Tools tab**: check for and apply tagged GitHub releases
  directly from the config editor (or the Management API), with automatic backup
  and rollback if anything fails. Linux only.
- **Multiple admin accounts**, each with its own password and MFA, and a role:
  Global Admin (can also manage other admin accounts) or Firewall Admin. A
  Global Admin can require MFA on a specific account, forcing setup at next
  login.
- **Full server reboot** (Tools tab, Global Admin only, off by default —
  enable it in Settings first). A meaningfully bigger action than the existing
  "Restart firewall" button: it reboots the whole host, not just the app. Requires
  typing "REBOOT" to confirm, and is refused unless BBSFirewall can confirm pm2
  has a working boot-time service on the host, with a live pre-flight check shown
  before you ever get to the confirmation box.
- **Unauthenticated `GET /status`** endpoint for uptime monitors (e.g. Uptime
  Kuma), gated by its own trusted-host list.
- **Random username / password generators** in "Add admin account" and the
  password-change form — the password generator uses the browser's crypto API
  and fills/reveals/copies a policy-compliant password in one click.
- **Light theme**, alongside the existing dark theme. A toggle in the header
  switches instantly and remembers your choice; the login and MFA screens pick
  up the saved (or OS-preferred) theme automatically.
- **Reset another admin's password** (Global Admin, Manage Admin Accounts):
  sets a new password on another account without needing its old one. Any
  active session on that account is signed out immediately.

### 🔐 Security

- **The Management API key and MaxMind license key are no longer sent to the
  browser in plaintext.** `GET /api/config` used to include their real values
  for every authenticated session regardless of role — a Firewall Admin
  account (or anyone who saw their screen or captured their traffic) could
  read a credential that grants full, MFA-free control over the firewall.
  These fields are now write-only, the same way the admin password itself
  already worked: leave the field blank on Save to keep the current key,
  type a new one to replace it.
- The Management API lane's read-only endpoints (`/api/config`, `/api/health`,
  `/api/stats`, `/api/update/check`, `/api/logs`, `/api/logs/view`) are no
  longer silent on success — each now logs who read what, so a valid key
  being used to pull config/health/stats/logs leaves an audit trail (visible
  once file-log verbosity is raised to `info`).
- Password change, admin account creation, MFA enable, backup-code
  regeneration, MFA-required policy changes, and log-file deletion are now
  captured under the *default* file-log verbosity — previously only
  password-reset, account-delete, and MFA-disable were, so half of the
  account/credential lifecycle went unlogged unless verbosity was raised.

### 🐛 Fixes

- GeoIP database download no longer hangs when a host's IPv6 route is
  configured but not actually reachable.
- GeoIP "Update database" no longer deletes the existing database before
  confirming a replacement can be downloaded.
- The web-redirect TLS certificate button no longer silently reuses the config
  editor's certificate when both cover the same hostname.

## v1.3.7 — 2026-09-17

### 🐛 Fixes

- Fixed the "Restart" button incorrectly reporting "pm2 was not found on this host"
  after certain restart sequences, even though pm2 was installed and working normally.

## v1.3.6 — 2026-09-17

Security hardening and stability fixes for SSH filtering, MFA, and the config editor.

### 🔐 Security

- SSH connections (`SSH_MODE=terminate`) now enforce country blocking consistently with
  telnet connections.
- IPv6 ranges in the whitelist and blocklist are now matched correctly.
- Enabling MFA, disabling MFA, and regenerating backup codes now sign out any other
  active admin sessions, matching existing password-change behavior.
- Authenticator codes can no longer be reused once accepted.

### 🐛 Fixes

- Fixed a config editor restart issue where, with "stay signed in" left unchecked, the
  previous session could briefly appear active before redirecting to the login page.

### ⬆️ Upgrading

- No action required — all changes apply automatically on update.

## v1.3.5 — 2026-09-16

A major update to the web config editor, focused on admin security and day-to-day
operability.

### 🔐 Security

- **Two-factor authentication** for the web config editor — TOTP authenticator app
  support with one-time backup codes, managed from a new self-service Security Settings
  page under your username in the header.
- Admin passwords are now **scrypt-hashed** and stored outside `.env`
  (`node setup-admin.js`), replacing the old plaintext `CONFIG_EDITOR_USERNAME` /
  `CONFIG_EDITOR_PASSWORD` fields.

### 🎨 Admin UI refresh

- Section icons throughout Settings and Tools.
- A dedicated **Lists** tab for the Whitelist / Blocklist / Trusted Hosts / Triggers /
  API Trusted Hosts editors, split out from Settings.
- Official Sysop Network branding — logo and favicon.
- "Performance" renamed **System Stats**, now also showing bandwidth (current / average
  / peak) and disk usage alongside CPU, memory, and network stats.

### 📜 Logging

- File logging is now **on by default**, with configurable retention (1–3650 days,
  default 30) and automatic daily pruning.
- The **Logs** tab automatically groups files by proxy type, with anything older than
  30 days folded into per-month sections — a long-running board's log list stays
  readable instead of turning into one giant table.

### 🔌 Management API

- Key-authenticated REST API for automating firewall configuration from your own
  tooling, alongside the browser UI.

### ⬆️ Upgrading

- Existing installs: run `node setup-admin.js` once to migrate your `.env` username and
  password into the new hashed store, then remove the old `CONFIG_EDITOR_USERNAME` /
  `CONFIG_EDITOR_PASSWORD` lines from `.env`.
- Two-factor auth is opt-in — enable it from Security Settings whenever you're ready.
