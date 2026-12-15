#!/usr/bin/env bash
#
# BBSFirewall installer - Ubuntu / Debian
# https://github.com/SysopNetwork/BBSFirewall
#
#   curl -fsSL https://github.com/SysopNetwork/BBSFirewall/releases/latest/download/install.sh -o install.sh
#   less install.sh                     # read it first - it runs as root
#   sudo bash install.sh
#
# What it does, in order:
#   1. checks this is Ubuntu or Debian and installs curl, tar and openssl if missing
#   2. installs Node.js (26 LTS, from nodejs.org, checksum-checked) unless a supported Node (22+) is present
#   3. downloads the latest BBSFirewall release and VERIFIES it before anything is
#      unpacked: the Sysop Network release-key signature, the tarball checksum, and
#      every file against the signed file list (the same checks the self-updater does)
#   4. installs the pinned dependencies (npm ci), asks the setup questions, writes .env
#   5. creates the first admin account and a self-signed editor certificate
#   6. starts BBSFirewall with pm2 and makes it start on boot
#
# It never enables or changes ufw (the Firewall check in the editor helps with that),
# and it refuses to install over an existing install (use `node update.js` there).
#
# Options:
#   --yes             take every answer from BBSFW_* variables or the defaults (no prompts,
#                     except the admin password, which is asked on the terminal if there is one)
#   --version vX.Y.Z  install that release instead of the latest
#   --dir PATH        install folder (default /BBSFirewall)
#   --no-start        do not start it or set up pm2
#
# Answers for --yes (the web page at installer/index.html builds these):
#   BBSFW_LISTEN_PORT BBSFW_BACKEND_HOST BBSFW_BACKEND_PORT BBSFW_PROXY_PROTOCOL
#   BBSFW_SSH_MODE (off|terminate|passthrough) BBSFW_SSH_PORT BBSFW_SSH_BACKEND_PORT
#   BBSFW_EDITOR_PORT BBSFW_TRUSTED_HOSTS (comma-separated IPs/CIDRs) BBSFW_EDITOR_HOST
#   BBSFW_ADMIN_USER BBSFW_WEB_REDIRECT_URL
#
set -euo pipefail
export NPM_CONFIG_UPDATE_NOTIFIER=false   # no "new npm available" notices in the output

REPO="SysopNetwork/BBSFirewall"
NODE_MAJOR=26
# Oldest Node.js line still getting security fixes (22: until 2027-04-30). An older
# Node (Ubuntu 24.04 ships 18) is left installed and Node 26 goes in /usr/local.
NODE_SUPPORTED=22
INSTALL_DIR="/BBSFirewall"
VERSION=""
ASSUME_YES=0
START=1
# BBSFW_RELEASE_DIR: install from a folder holding the four release files
# (offline installs; they are verified exactly like a download).
# BBSFW_SKIP_SYSTEM=1: no root check, no apt, no Node install, no pm2 (testing).
RELEASE_DIR="${BBSFW_RELEASE_DIR:-}"
SKIP_SYSTEM="${BBSFW_SKIP_SYSTEM:-0}"

# Sysop Network release keys (the same public keys as release-keys.js).
read -r -d '' RELEASE_KEYS_JSON <<'KEYS' || true
[
  {"id":"9eb4878adeb12b6b","name":"primary","pem":"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAtU8Bdw63VhhnosH0a3gILJMyr0VYOo7ci616x5G9Un8=\n-----END PUBLIC KEY-----"},
  {"id":"04fe96e389266ebc","name":"backup","pem":"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA4b68siJIcx5bXWP+6KFUuvpekE3j1ImxsuWzpwdZP2U=\n-----END PUBLIC KEY-----"}
]
KEYS

RED='\033[0;31m'; GRN='\033[0;32m'; YLW='\033[1;33m'; BLU='\033[0;34m'; NC='\033[0m'
info() { echo -e "${BLU}==>${NC} $*"; }
ok()   { echo -e "${GRN}[OK]${NC} $*"; }
warn() { echo -e "${YLW}[!]${NC} $*"; }
die()  { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --yes) ASSUME_YES=1 ;;
    --version) VERSION="${2:-}"; shift ;;
    --dir) INSTALL_DIR="${2:-}"; shift ;;
    --no-start) START=0 ;;
    -h|--help) sed -n '2,40p' "$0"; exit 0 ;;
    *) die "Unknown option: $1 (see --help)" ;;
  esac
  shift
done
[[ -z "$VERSION" || "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "Not a version tag: $VERSION"

TTY=""
if [[ -r /dev/tty && -w /dev/tty ]] && { : </dev/tty; } 2>/dev/null; then TTY=/dev/tty; fi

# ask VAR "Question" default [validator-regex]
ask() {
  local var="$1" q="$2" def="$3" re="${4:-}" val envname="BBSFW_$1"
  val="${!envname:-}"
  if [[ -z "$val" && $ASSUME_YES -eq 0 && -n "$TTY" ]]; then
    while :; do
      read -r -p "$q [$def]: " val <"$TTY" || val=""
      val="${val:-$def}"
      if [[ -z "$re" || "$val" =~ $re ]]; then break; fi
      echo "  That doesn't look right, try again." >"$TTY"
    done
  fi
  val="${val:-$def}"
  [[ -z "$re" || "$val" =~ $re ]] || die "Invalid value for $var: $val"
  printf -v "$var" '%s' "$val"
}
PORT_RE='^([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$'
HOST_RE='^[A-Za-z0-9.:-]+$'

# ---------------------------------------------------------------------------
# 1. System
# ---------------------------------------------------------------------------
if [[ "$SKIP_SYSTEM" != "1" ]]; then
  [[ $EUID -eq 0 ]] || die "Run this as root: sudo bash install.sh"
  [[ -r /etc/os-release ]] || die "Cannot tell which Linux this is (no /etc/os-release)."
  # Read it in a subshell: os-release defines VERSION, NAME and others, and
  # sourcing it here overwrote this script's own VERSION (the release to install).
  # shellcheck disable=SC1091
  OS_ID="$(. /etc/os-release; echo "${ID:-}")"
  OS_LIKE="$(. /etc/os-release; echo "${ID_LIKE:-}")"
  if [[ "$OS_ID" != "ubuntu" && "$OS_ID" != "debian" && " $OS_LIKE " != *" debian "* ]]; then
    die "This installer supports Ubuntu and Debian. For other systems follow the manual install in the README."
  fi
  info "Installing system packages (curl, tar, openssl, ssh-keygen, ca-certificates, libatomic1)"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl ca-certificates tar openssl xz-utils openssh-client hostname logrotate libatomic1 >/dev/null
fi
command -v curl >/dev/null || die "curl is required."
command -v tar >/dev/null || die "tar is required."

# ---------------------------------------------------------------------------
# 2. Node.js
# ---------------------------------------------------------------------------
node_ok() { command -v node >/dev/null && [[ "$(node -p 'process.versions.node.split(".")[0]')" -ge "$1" ]]; }
if node_ok "$NODE_SUPPORTED"; then
  ok "Node.js $(node -v) found"
elif [[ "$SKIP_SYSTEM" == "1" ]]; then
  node_ok 18 || die "Node.js 18 or newer is required."
  ok "Node.js $(node -v) found (testing mode: no Node install)"
else
  if command -v node >/dev/null; then info "Node.js $(node -v) no longer gets security fixes; adding Node.js ${NODE_MAJOR} in /usr/local"; fi
  case "$(uname -m)" in
    x86_64) NARCH=x64 ;; aarch64|arm64) NARCH=arm64 ;; *) die "No Node.js build for $(uname -m); install Node ${NODE_SUPPORTED}+ yourself, then run this again." ;;
  esac
  info "Installing Node.js ${NODE_MAJOR} LTS from nodejs.org"
  NTMP="$(mktemp -d)"
  NBASE="https://nodejs.org/dist/latest-v${NODE_MAJOR}.x"
  curl -fsSL "$NBASE/SHASUMS256.txt" -o "$NTMP/SHASUMS256.txt"
  NFILE="$(grep -oE "node-v[0-9.]+-linux-${NARCH}\.tar\.xz" "$NTMP/SHASUMS256.txt" | head -1)"
  [[ -n "$NFILE" ]] || die "Could not find a Node.js ${NODE_MAJOR} build for linux-${NARCH}."
  curl -fsSL "$NBASE/$NFILE" -o "$NTMP/$NFILE"
  (cd "$NTMP" && grep " $NFILE\$" SHASUMS256.txt | sha256sum -c --quiet -) || die "Node.js download failed its checksum."
  # Unpack and RUN it before it goes anywhere: a Node that cannot start (Node 26
  # needs libatomic1) must never land in /usr/local, in front of a working one.
  mkdir "$NTMP/x"
  tar -xJf "$NTMP/$NFILE" -C "$NTMP/x" --strip-components=1 --exclude='*/CHANGELOG.md' --exclude='*/LICENSE' --exclude='*/README.md'
  NERR="$("$NTMP/x/bin/node" -v 2>&1)" || die "Node.js ${NODE_MAJOR} does not run on this system ($NERR). Nothing was installed."
  # Into /usr/local (nodejs.org's own layout): node, npm and anything installed
  # with npm -g (pm2) all land in /usr/local/bin, which is on PATH.
  cp -a "$NTMP/x/." /usr/local/
  rm -rf "$NTMP"
  hash -r
  node_ok "$NODE_MAJOR" || die "Node.js did not install correctly (node on PATH: $(command -v node))."
  ok "Node.js $(node -v) installed"
fi

# ---------------------------------------------------------------------------
# 3. Download and verify the release
# ---------------------------------------------------------------------------
[[ ! -e "$INSTALL_DIR/server.js" ]] || die "BBSFirewall is already installed in $INSTALL_DIR. Update it with: cd $INSTALL_DIR && node update.js"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [[ -n "$RELEASE_DIR" ]]; then
  TAG="${VERSION:-$(cd "$RELEASE_DIR" && ls BBSFirewall-v*.tar.gz | head -1 | sed -E 's/^BBSFirewall-(v.*)\.tar\.gz$/\1/')}"
  for f in "BBSFirewall-$TAG.tar.gz" SHA256SUMS SHA256SUMS.sig FILES.sha256; do cp "$RELEASE_DIR/$f" "$WORK/" || die "Missing $f in $RELEASE_DIR"; done
else
  if [[ -n "$VERSION" ]]; then API="https://api.github.com/repos/$REPO/releases/tags/$VERSION"; else API="https://api.github.com/repos/$REPO/releases/latest"; fi
  info "Finding the release on GitHub"
  curl -fsSL -H 'Accept: application/vnd.github+json' "$API" -o "$WORK/release.json" || die "Could not reach GitHub ($API)."
  TAG="$(node -p 'require(process.argv[1]).tag_name' "$WORK/release.json")"
  info "Downloading BBSFirewall $TAG"
  for f in "BBSFirewall-$TAG.tar.gz" SHA256SUMS SHA256SUMS.sig FILES.sha256; do
    URL="$(node -e 'const r=require(process.argv[1]);const a=(r.assets||[]).find(x=>x.name===process.argv[2]);process.stdout.write(a?a.browser_download_url:"")' "$WORK/release.json" "$f")"
    [[ -n "$URL" ]] || die "$TAG has no $f - it is not a signed release, so it was not installed."
    curl -fsSL "$URL" -o "$WORK/$f" || die "Download of $f failed."
  done
fi

info "Verifying the release signature and checksums"
cat >"$WORK/verify.js" <<'JS'
// Same checks as release-verify.js: Ed25519 signature over SHA256SUMS by a
// Sysop Network key, then the tarball and FILES.sha256 against it.
const crypto = require('crypto'); const fs = require('fs'); const path = require('path');
const [dir, tag, keysJson] = process.argv.slice(2);
const keys = JSON.parse(keysJson);
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const idOf = (pem) => sha(crypto.createPublicKey(pem).export({ type: 'spki', format: 'der' })).slice(0, 16);
const sums = fs.readFileSync(path.join(dir, 'SHA256SUMS'));
let signer = null;
for (const line of fs.readFileSync(path.join(dir, 'SHA256SUMS.sig'), 'utf8').split(/\r?\n/)) {
  const m = /^([0-9a-f]{16})\s+([A-Za-z0-9+/=]+)$/.exec(line.trim());
  if (!m) continue;
  const k = keys.find((x) => x.id === m[1] && idOf(x.pem) === m[1]);
  if (k && crypto.verify(null, sums, crypto.createPublicKey(k.pem), Buffer.from(m[2], 'base64'))) { signer = k; break; }
}
if (!signer) { console.error('The release is NOT signed by a Sysop Network release key. Nothing was installed.'); process.exit(1); }
const list = new Map(sums.toString('utf8').split(/\r?\n/).filter(Boolean).map((l) => { const m = /^([0-9a-f]{64}) [ *](.+)$/.exec(l); return m ? [m[2], m[1]] : [l, '']; }));
for (const f of [`BBSFirewall-${tag}.tar.gz`, 'FILES.sha256']) {
  if (list.get(f) !== sha(fs.readFileSync(path.join(dir, f)))) { console.error(`${f} does not match its signed checksum. Nothing was installed.`); process.exit(1); }
}
console.log(`signed by the ${signer.name} key (${signer.id})`);
JS
SIGNER="$(node "$WORK/verify.js" "$WORK" "$TAG" "$RELEASE_KEYS_JSON")" || die "Verification failed."
ok "Release $TAG $SIGNER"

STAGE="$WORK/stage"
mkdir -p "$STAGE"
tar -xzf "$WORK/BBSFirewall-$TAG.tar.gz" -C "$STAGE" --strip-components=1
# Every unpacked file must be exactly what the signed list says, nothing extra.
node -e '
  const v = require(process.argv[1] + "/release-verify.js");
  const fs = require("fs");
  const t = v.verifyTree(process.argv[1], v.parseSums(fs.readFileSync(process.argv[2], "utf8")), { exact: true });
  if (!t.ok) { console.error("Unpacked files do not match the signed list: " + JSON.stringify(t)); process.exit(1); }
  console.log(t.checked);' "$STAGE" "$WORK/FILES.sha256" >"$WORK/count" || die "File check failed. Nothing was installed."
ok "All $(cat "$WORK/count") files match the signed list"

# ---------------------------------------------------------------------------
# 4. Install and configure
# ---------------------------------------------------------------------------
mkdir -p "$(dirname "$INSTALL_DIR")"
if [[ -e "$INSTALL_DIR" ]]; then
  rmdir "$INSTALL_DIR" 2>/dev/null || die "$INSTALL_DIR already exists and is not empty. Choose another folder with --dir."
fi
mv "$STAGE" "$INSTALL_DIR"
cd "$INSTALL_DIR"
info "Installing the pinned dependencies (npm ci)"
npm ci --omit=dev --no-audit --no-fund --loglevel=error >/dev/null || die "npm ci failed."
ok "Dependencies installed"

echo ""
info "A few questions (press Enter for the value in brackets)"
ask LISTEN_PORT "Public telnet port callers connect to" "23" "$PORT_RE"
ask BACKEND_HOST "Your BBS's address (where callers are forwarded)" "127.0.0.1" "$HOST_RE"
DEF_BACKEND_PORT=2323; [[ "$LISTEN_PORT" != "2323" ]] || DEF_BACKEND_PORT=2324
ask BACKEND_PORT "Your BBS's telnet port" "$DEF_BACKEND_PORT" "$PORT_RE"
if [[ "$BACKEND_HOST" =~ ^(127\.|localhost$|::1$) && "$BACKEND_PORT" == "$LISTEN_PORT" ]]; then
  die "The BBS can't listen on port $LISTEN_PORT on this same machine: BBSFirewall needs that port. Move the BBS to another port (for example 2323)."
fi
ask PROXY_PROTOCOL "Send PROXY Protocol so the BBS sees callers' real IPs? (true/false)" "false" '^(true|false)$'
ask SSH_MODE "SSH for callers: off, terminate (BBSFirewall answers SSH) or passthrough (your BBS has SSH)" "off" '^(off|terminate|passthrough)$'
if [[ "$SSH_MODE" != "off" ]]; then
  ask SSH_PORT "Public SSH port for callers (not your own admin SSH port)" "2222" "$PORT_RE"
  [[ "$SSH_MODE" != "passthrough" ]] || ask SSH_BACKEND_PORT "Your BBS's SSH port" "2223" "$PORT_RE"
fi
ask EDITOR_PORT "Web config editor port" "8443" "$PORT_RE"
# Your address, when installing over SSH. sudo strips SSH_CLIENT and
# SSH_CONNECTION by default, so fall back to the login session's remote host
# (who -m reads the terminal; stdin may be the piped script, so give it the tty).
ME="${SSH_CLIENT:-${SSH_CONNECTION:-}}"; ME="${ME%% *}"
if [[ -z "$ME" ]]; then
  ME="$(who -m 2>/dev/null </dev/tty | sed -n 's/.*(\([0-9A-Fa-f.:]*\)).*/\1/p' | head -n1 || true)"
  [[ "$ME" =~ ^[0-9.]+$ || "$ME" == *:*:* ]] || ME=""
fi
ask TRUSTED_HOSTS "Addresses allowed to open the editor (comma-separated IPs or CIDRs)" "${ME:-127.0.0.1}" '^[0-9A-Fa-f.:/, ]+$'
DEF_HOST="$(hostname -f 2>/dev/null || true)"; [[ "$DEF_HOST" == *.* ]] || DEF_HOST="$(hostname -I 2>/dev/null | awk '{print $1}')"
ask EDITOR_HOST "Hostname or IP you will open the editor with" "${DEF_HOST:-127.0.0.1}" "$HOST_RE"
ask WEB_REDIRECT_URL "Redirect web browsers on port 80 to (your BBS web site, empty = off)" "" '^(|https?://[^ ]+)$'

umask 077
{
  echo "# BBSFirewall settings, written by install.sh on $(date -u +%Y-%m-%d)."
  echo "# Every option is described in .env.example; change them from the web editor."
  echo "LISTEN_PORT=$LISTEN_PORT"
  echo "BACKEND_HOST=$BACKEND_HOST"
  echo "BACKEND_PORT=$BACKEND_PORT"
  echo "PROXY_PROTOCOL_ENABLED=$PROXY_PROTOCOL"
  echo "SSH_MODE=$SSH_MODE"
  [[ "$SSH_MODE" == "off" ]] || echo "SSH_LISTEN_PORT=$SSH_PORT"
  [[ "$SSH_MODE" != "passthrough" ]] || { echo "SSH_BACKEND_HOST=$BACKEND_HOST"; echo "SSH_BACKEND_PORT=$SSH_BACKEND_PORT"; }
  [[ "$SSH_MODE" != "terminate" ]] || echo "SSH_HOST_KEY=./ssh_host_key"
  echo "WHITELIST_PATH=./whitelist.txt"
  echo "BLOCKLIST_PATH=./blocklist.txt"
  if [[ -n "$WEB_REDIRECT_URL" ]]; then echo "WEB_REDIRECT_ENABLED=true"; echo "WEB_REDIRECT_URL=$WEB_REDIRECT_URL"; fi
  echo "CONFIG_EDITOR_ENABLED=true"
  echo "CONFIG_EDITOR_PORT=$EDITOR_PORT"
  echo "CONFIG_EDITOR_CERT_DOMAIN=$EDITOR_HOST"
} >.env
: >whitelist.txt; : >blocklist.txt
tr ',' '\n' <<<"$TRUSTED_HOSTS" | sed 's/^ *//; s/ *$//' | grep -v '^$' >trustedhosts.txt
ok "Settings written to $INSTALL_DIR/.env"
if ! grep -qvE '^(127\.[0-9./]+|::1(/128)?)$' trustedhosts.txt; then
  warn "Trusted Hosts holds only this server's own loopback address, so the editor can only be"
  warn "opened from this server itself (for example through an SSH tunnel). Add your own IP to"
  warn "$INSTALL_DIR/trustedhosts.txt to open it from your browser."
fi

if [[ "$SSH_MODE" == "terminate" && ! -e ssh_host_key ]]; then
  ssh-keygen -q -t ed25519 -N "" -f ssh_host_key >/dev/null 2>&1 || ssh-keygen -q -t rsa -b 4096 -m PEM -N "" -f ssh_host_key
  ok "SSH host key created"
fi
CERT_OUT="$(bash setup-config-cert.sh "$EDITOR_HOST" --self-signed 2>&1)" || { echo "$CERT_OUT" >&2; die "Creating the editor certificate failed."; }
ok "Self-signed certificate for the editor created (replace it with a Let's Encrypt one from System > Certificates)"

# ---------------------------------------------------------------------------
# 5. Admin account
# ---------------------------------------------------------------------------
echo ""
if [[ -n "$TTY" ]]; then
  info "Create the first admin account for the web editor"
  node setup-admin.js <"$TTY" >"$TTY" 2>&1 || die "Admin setup did not finish. Run: cd $INSTALL_DIR && node setup-admin.js"
else
  warn "No terminal to ask for an admin password, so the web editor is off for now. To turn it on, run:"
  echo "      cd $INSTALL_DIR && node setup-admin.js && sed -i 's/^CONFIG_EDITOR_ENABLED=false/CONFIG_EDITOR_ENABLED=true/' .env && pm2 restart bbsfirewall"
  sed -i 's/^CONFIG_EDITOR_ENABLED=true$/CONFIG_EDITOR_ENABLED=false/' .env
fi

node -e 'require("./config").validateConfig()' || die "The settings did not pass validation. Fix .env in $INSTALL_DIR and start it with: pm2 start ecosystem.config.js"
ok "Settings validated"

# ---------------------------------------------------------------------------
# 6. Start
# ---------------------------------------------------------------------------
if [[ $START -eq 1 && "$SKIP_SYSTEM" != "1" ]]; then
  command -v pm2 >/dev/null || { info "Installing pm2"; npm install -g pm2@6 --no-audit --no-fund --loglevel=error >/dev/null; }
  # npm's global bin may not be on PATH (a Node installed elsewhere): link it.
  if ! command -v pm2 >/dev/null; then
    PM2_BIN="$(npm prefix -g)/bin/pm2"
    [[ -x "$PM2_BIN" ]] || die "pm2 did not install."
    ln -sf "$PM2_BIN" /usr/local/bin/pm2
    hash -r
  fi
  pm2 start ecosystem.config.js >/dev/null
  pm2 save >/dev/null
  # pm2 never trims its own log files; the system's logrotate does it.
  if bash setup-logrotate.sh >/dev/null 2>&1; then ok "pm2's log files will be rotated (/etc/logrotate.d/bbsfirewall)"
  else warn "Could not set up log rotation for pm2's logs. Run it later with: sudo bash $INSTALL_DIR/setup-logrotate.sh"; fi
  if [[ -d /run/systemd/system ]]; then
    pm2 startup systemd -u root --hp /root >/dev/null
    ok "BBSFirewall is running and will start on boot"
  else
    # Containers and some minimal systems run without systemd.
    ok "BBSFirewall is running"
    warn "No systemd here (a container?), so it will not start by itself after a reboot. Start it again with: pm2 resurrect"
  fi
fi

echo ""
echo -e "${GRN}BBSFirewall $TAG is installed in $INSTALL_DIR.${NC}"
echo "  Callers:      telnet to this server, port $LISTEN_PORT -> your BBS at $BACKEND_HOST:$BACKEND_PORT"
echo "  Web editor:   https://$EDITOR_HOST:$EDITOR_PORT  (your browser will warn once about the self-signed certificate)"
echo "  Next:         open the editor's Dashboard and the Firewall check (Host firewall > UFW rules),"
echo "                and get a real certificate from System > Certificates."
echo "  Your own address must be in Trusted Hosts to open the editor: $TRUSTED_HOSTS"
