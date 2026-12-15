/**
 * BBSFirewall - Web-based configuration editor
 *
 * An HTTPS admin UI, on its own port and its own TLS certificate, for editing
 * the .env file and the whitelist / blocklist / trustedhosts list files without
 * shelling into the box. Two independent gates protect it:
 *
 *   1. Trusted-host allowlist  - TRUSTEDHOSTS.TXT (IPv4/IPv6 CIDR). An address
 *      that is not listed never gets past the socket handler. An empty or
 *      missing list denies everyone.
 *   2. Login session           - username/password from .env, checked with a
 *      constant-time compare, exchanged for a random session cookie
 *      (HttpOnly, Secure, SameSite=Strict) with idle and absolute timeouts.
 *
 * Mutating requests additionally require a per-session CSRF token header.
 *
 * A missing or unreadable certificate logs an error and skips the editor; the
 * telnet proxy and everything else keep running.
 *
 * The request router keeps every /api/* route in one place so a future
 * key-authenticated management API can be added alongside the browser routes.
 *
 * https://github.com/SysopNetwork/BBSFirewall
 */

const https = require('https');
const net = require('net');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { promisify } = require('util');
const { execFile, execFileSync, spawn } = require('child_process');
const execFileAsync = promisify(execFile);
const dotenv = require('dotenv');

const logger = require('./logger');
const { config, ftelnetCertPairs } = require('./config');
const listenersFile = require('./listeners');
const trustedhosts = require('./trustedhosts');
const ufw = require('./ufw');
const ufwCheck = require('./ufw-check');
const ufwRateLimit = require('./ufw-ratelimit');
const ufwBlocks = require('./ufw-blocks');
const views = require('./config-editor-ui');
const metrics = require('./metrics');
const security = require('./security');
const updater = require('./updater');
const webRedirect = require('./web-redirect');

const log = logger.getLogger('config-editor');

const ABSOLUTE_SESSION_MS = 12 * 60 * 60 * 1000; // hard cap regardless of activity
const LOGIN_MAX_FAILS = 5;
const LOGIN_LOCK_MS = 15 * 60 * 1000;
const MFA_MAX_FAILS = 5;
const MFA_LOCK_MS = 15 * 60 * 1000;
const MAX_BODY_BYTES = 512 * 1024;
const ENV_BACKUPS_KEPT = 15;
const ENV_BACKUP_DIRNAME = 'ENVBACKUPS';
const ACTION_TIMEOUT_MS = 240 * 1000; // long-running shell actions (certbot, geoip)
const SESSION_STORE = path.join(__dirname, '.config-editor-sessions.json');
// __Host- prefix: the browser only accepts this cookie when it is Secure, has
// Path=/ and carries no Domain attribute — which is exactly how it is set.
const COOKIE_NAME = '__Host-bbsfw_admin';
const TOKEN_RE = /^[0-9a-f]{64}$/;
const SECRET_FILE_MODE = 0o600;

// Site branding assets. A fixed, small map (not a general static-file route)
// so there is no path-traversal surface — pathname is looked up, never joined
// onto a filesystem path.
const STATIC_ASSETS = {
  '/favicon.ico': { file: path.join(__dirname, 'assets', 'favicon.ico'), type: 'image/x-icon' },
  '/assets/logo.svg': { file: path.join(__dirname, 'assets', 'logo-dark.svg'), type: 'image/svg+xml' },
  '/assets/logo-light.svg': { file: path.join(__dirname, 'assets', 'logo-light.svg'), type: 'image/svg+xml' },
};

let server = null;      // the https.Server (services connections handed to it by muxServer)
let shuttingDown = false;
let muxServer = null;    // the net.Server that actually listens on CONFIG_EDITOR_PORT
let sweepTimer = null;
let lastCpuSample = null;   // for CPU-% deltas
let lastNetSample = null;   // for network throughput deltas
let proxyHeaderWarned = false;
let firewallInstance = null; // set by startConfigEditorServer(firewall) — see /status handler

const sessions = new Map();   // token -> { username, ip, created, lastSeen, csrf, mfaVerified }
const loginFails = new Map(); // ip  -> { count, until } — browser login
const apiFails = new Map();   // ip  -> { count, until } — management API key (kept separate
                              // so a dashboard flooding a bad key can't lock a human admin
                              // out of the web UI from the same source IP)
const mfaFails = new Map();   // ip  -> { count, until } — MFA code/backup-code attempts,
                              // kept separate so guessing MFA codes can't also burn through
                              // the (looser) password-lockout budget for the same IP
const busy = new Set();       // in-flight mutating operations (one at a time)

// ---------------------------------------------------------------------------
// .env field schema — drives the settings form. Keys not listed here are still
// preserved on save (the writer works off the raw file), they just do not get
// a dedicated widget.
// ---------------------------------------------------------------------------
const ENV_SCHEMA = [
  { name: 'Network', icon: 'network',
    help: 'Where the firewall listens for callers and which BBS it forwards them to.',
    fields: [
      { key: 'LISTEN_PORT', type: 'port', label: 'Telnet listen port', def: '23', required: true,
        help: 'TCP port callers connect to. 23 is standard telnet; ports below 1024 need the process to run as root.' },
      { key: 'BACKEND_HOST', type: 'string', label: 'Backend host', def: '127.0.0.1', required: true,
        help: 'Hostname or IP of the BBS the firewall forwards accepted connections to.' },
      { key: 'BACKEND_PORT', type: 'port', label: 'Backend port', def: '23', required: true,
        help: 'Port the BBS listens on (usually 23 for telnet).' },
      { key: 'BACKEND_BLOCK_METADATA', type: 'bool', label: 'Refuse cloud metadata / link-local backends', def: 'true',
        help: 'On (recommended): no backend - this one, SSH passthrough, fTelnet or an additional listener - may be a link-local address (169.254.x.x, fe80::) or a cloud metadata endpoint. Global Admin only.',
        helpLong: 'Cloud servers answer on 169.254.169.254 (and a few other addresses) with the VM’s own credentials. Anyone who can set a backend host could otherwise point a port at it and read them. The check uses the address a hostname actually resolves to, at connect time. Refused connections are logged as BLOCKED. Turn it off only if your BBS really lives on a link-local address.' },
      { key: 'BACKEND_BLOCKED_ADDRESSES', type: 'csv', label: 'More addresses no backend may use', def: '',
        help: 'Optional IPs or CIDR ranges, comma-separated, refused as backends in the same way (for example an internal network the BBS must never reach). Global Admin only.' },
      { key: 'ENCODING_DETECTION', type: 'bool', label: 'Encoding-based backend routing', def: 'false',
        help: 'Send UTF-8 and CP437 callers to different backend ports.',
        helpLong: 'When on, the firewall guesses the caller’s character encoding and routes CP437 (DOS/ANSI) clients to BACKEND_PORT_CP437 and UTF-8 clients to BACKEND_PORT_UTF8, instead of the single BACKEND_PORT. Only reliable for SSH callers (telnet gives nothing to sniff, so telnet always uses the CP437 port).' },
      { key: 'BACKEND_PORT_CP437', type: 'port', label: 'CP437 backend port', def: '2323',
        help: 'Backend port for CP437/DOS clients when encoding routing is on.' },
      { key: 'BACKEND_PORT_UTF8', type: 'port', label: 'UTF-8 backend port', def: '2423',
        help: 'Backend port for UTF-8/Unicode clients when encoding routing is on.' },
    ]},
  { name: 'Connection Limits', icon: 'limit',
    help: 'Caps on how many connections the firewall will carry at once.',
    fields: [
      { key: 'MAX_CONNECTIONS', type: 'int', label: 'Max total connections', def: '100', required: true,
        help: 'Hard ceiling on simultaneous connections across all callers. New connections past this are dropped immediately.' },
      { key: 'MAX_CONNECTIONS_PER_IP', type: 'int', label: 'Max connections per IP (0 = unlimited)', def: '3', required: true,
        help: 'How many simultaneous connections one IP may hold. 0 disables the per-IP cap. Whitelisted IPs are exempt.' },
      { key: 'CONNECTION_TIMEOUT', type: 'int', label: 'Idle timeout (ms, 0 = off)', def: '300000', required: true,
        help: 'Drop a connection after this many milliseconds with no traffic. 300000 = 5 minutes. 0 disables it.' },
    ]},
  { name: 'Country Blocking', icon: 'globe',
    help: 'Refuse callers by country using a local MaxMind GeoLite2 database. Needs the database downloaded (GeoIP database card below) and a MaxMind license key.',
    fields: [
      { key: 'MAXMIND_LICENSE_KEY', type: 'secret', label: 'MaxMind license key', def: '',
        help: 'Free key from maxmind.com. Once set (and saved), use the GeoIP database card below to download or update the GeoIP database.' },
      { key: 'BLOCKED_COUNTRIES', type: 'csv', label: 'Blocked country codes', def: '',
        help: 'Comma-separated ISO 3166-1 alpha-2 codes, e.g. CN,RU,KP,IR. Callers geolocated to one of these are refused.' },
      { key: 'BLOCK_UNKNOWN_COUNTRIES', type: 'bool', label: 'Block when country is unknown', def: 'false',
        help: 'Also refuse callers whose IP cannot be geolocated. Off by default so unusual-but-legitimate IPs still get through.' },
    ]},
  { name: 'IP Lists', icon: 'list',
    help: 'Files listing IPs/CIDRs. Edit their contents in the Whitelist / Blocklist sections below.',
    fields: [
      { key: 'WHITELIST_PATH', type: 'string', label: 'Whitelist file path', def: './whitelist.txt',
        help: 'IPs in this file bypass every firewall rule — rate limit, per-IP cap, country block, and the blocklist.' },
      { key: 'BLOCKLIST_PATH', type: 'string', label: 'Blocklist file path', def: './blocklist.txt',
        help: 'IPs in this file are refused outright, permanently, unless also whitelisted.' },
    ]},
  { name: 'Rate Limiting', icon: 'gauge',
    help: 'Flood protection: temporarily block an IP that reconnects too fast.',
    fields: [
      { key: 'RATE_LIMIT_ENABLED', type: 'bool', label: 'Enable rate limiting', def: 'true', required: true,
        help: 'Master switch for the sliding-window flood protection below.' },
      { key: 'MAX_CONNECTIONS_PER_WINDOW', type: 'int', label: 'Max attempts per window', def: '10', required: true,
        help: 'Connection attempts one IP may make within the window before it is temporarily blocked.' },
      { key: 'RATE_LIMIT_WINDOW_MS', type: 'int', label: 'Window length (ms)', def: '60000', required: true,
        help: 'Length of the sliding window, in milliseconds. 60000 = 1 minute. Minimum 1000.' },
      { key: 'RATE_LIMIT_BLOCK_DURATION_MS', type: 'int', label: 'Block duration (ms)', def: '300000', required: true,
        help: 'How long an IP stays blocked after tripping the limit. 300000 = 5 minutes.' },
      { key: 'RATE_LIMIT_IPV6_PREFIX', type: 'int', label: 'IPv6 network size counted as one caller', def: '64', required: false,
        help: 'An IPv6 caller is counted per network of this size, for the rate limit above and for Max connections per IP. One host is normally given a whole /64 and can use any address in it, so counting each address alone let it dodge both limits. 32-128; 128 = each address on its own.' },
    ]},
  { name: 'Auto-Block Triggers', icon: 'alert',
    help: 'Scan the first bytes a caller sends for known bot / scanner / exploit strings and blacklist the source IP on a match. Edit the pattern list in the Triggers section below. Whitelisted IPs are never auto-blocked.',
    fields: [
      { key: 'TRIGGER_BLOCK_ENABLED', type: 'bool', label: 'Enable auto-block on trigger match', def: 'false',
        help: 'Off by default. A real caller who sends one of these strings in the first few bytes would be blocked too — keep the list tight.' },
      { key: 'TRIGGER_LIST_PATH', type: 'string', label: 'Trigger list file', def: './triggers.txt',
        help: 'One pattern per line. Plain text = case-insensitive substring; /regex/flags = JS regex; \\xNN \\r \\n \\t \\0 escapes work in plain patterns (for binary probes).' },
      { key: 'TRIGGER_SCAN_BYTES', type: 'int', label: 'Bytes scanned per connection', def: '1024',
        help: 'Only the first N bytes the caller sends are checked (16-65536). Scanners send their probe immediately; a real session sails past this and is never scanned again.' },
      { key: 'TRIGGER_BLOCK_MODE', type: 'enum', label: 'Block mode', def: 'blocklist', options: ['blocklist', 'temp'],
        help: 'blocklist = append the IP to blocklist.txt permanently (also blocked in memory right away). temp = in-memory block only, for the duration below.' },
      { key: 'TRIGGER_BLOCK_DURATION_MS', type: 'int', label: 'Temp block duration (ms)', def: '86400000',
        help: 'Used when mode is temp. 86400000 = 24 hours.' },
    ]},
  { name: 'PROXY Protocol', icon: 'exchange',
    help: 'Optional way to tell the backend the real caller IP.',
    fields: [
      { key: 'PROXY_PROTOCOL_ENABLED', type: 'bool', label: 'Send PROXY Protocol v1 to telnet backend', def: 'false',
        help: 'Prepend a PROXY v1 header so the BBS sees the caller’s IP instead of the firewall’s.',
        helpLong: 'Only enable this if the backend BBS (or a companion module) understands PROXY Protocol v1. Sent to a backend that does not, the header is read as session garbage and every connection breaks.' },
    ]},
  { name: 'Web Redirect', icon: 'redirect',
    help: 'Optional tiny web server so browsers that hit the firewall’s IP get bounced to your real site. Issue a Let’s Encrypt certificate for port 443 from System › Certificates.',
    fields: [
      { key: 'WEB_REDIRECT_ENABLED', type: 'bool', label: 'Enable HTTP (port 80) redirect', def: 'false',
        help: 'Serve a 301 redirect on port 80. Also serves Let’s Encrypt ACME challenges for cert issuance.' },
      { key: 'WEB_REDIRECT_URL', type: 'string', label: 'Redirect destination URL', def: '',
        help: 'Where to send visitors, e.g. https://www.yourbbs.com. Used by both the HTTP and HTTPS redirect.' },
      { key: 'HTTPS_REDIRECT_ENABLED', type: 'bool', label: 'Enable HTTPS (port 443) redirect', def: 'false',
        help: 'Also redirect on port 443. Requires the certificate paths below.' },
      { key: 'HTTPS_REDIRECT_PORT', type: 'port', label: 'HTTPS redirect port', def: '443',
        help: 'Port for the HTTPS redirect listener.' },
      { key: 'HTTPS_CERT_PATH', type: 'string', label: 'HTTPS redirect cert path', def: './certs/fullchain.pem',
        help: 'Path to the fullchain PEM for the port-443 redirect. setup-certs.sh / System › Certificates write this.' },
      { key: 'HTTPS_KEY_PATH', type: 'string', label: 'HTTPS redirect key path', def: './certs/privkey.pem',
        help: 'Path to the private key PEM for the port-443 redirect.' },
      { key: 'HTTPS_CERT_DOMAIN', type: 'string', label: 'Redirect cert domain', def: '',
        help: 'Public hostname (DNS must point here) System › Certificates issues the port-443 Let’s Encrypt certificate for.' },
      { key: 'HTTPS_CERT_EMAIL', type: 'string', label: 'Redirect cert contact email', def: '',
        help: 'Optional. Certbot sends expiry warnings here.' },
    ]},
  { name: 'Config Editor', icon: 'lock',
    help: 'This admin UI. Changing the port or certificate takes effect after a restart. The admin ' +
      'username/password and MFA are no longer set here — run "node setup-admin.js" once to create the ' +
      'account, then use Security Settings (top-right of the header) to change the password or enable MFA.',
    fields: [
      { key: 'CONFIG_EDITOR_ENABLED', type: 'bool', label: 'Enable this editor', def: 'false', required: true,
        help: 'Turn the editor on. Disabling it here means you cannot get back in without SSH.' },
      { key: 'CONFIG_EDITOR_PORT', type: 'port', label: 'Editor listen port', def: '8443', required: true,
        help: 'HTTPS port for this UI. Must differ from LISTEN_PORT and the SSH port.' },
      { key: 'CONFIG_EDITOR_BIND', type: 'string', label: 'Bind address', def: '0.0.0.0',
        help: '0.0.0.0 listens on every interface; set a specific IP to limit it, or 127.0.0.1 to require an SSH tunnel.' },
      { key: 'CONFIG_EDITOR_CERT_PATH', type: 'string', label: 'Editor cert path', def: './certs/config-editor/fullchain.pem',
        help: 'Fullchain PEM for this UI’s HTTPS. Written by setup-config-cert.sh / System › Certificates.' },
      { key: 'CONFIG_EDITOR_KEY_PATH', type: 'string', label: 'Editor key path', def: './certs/config-editor/privkey.pem',
        help: 'Private key PEM for this UI’s HTTPS.' },
      { key: 'CONFIG_EDITOR_CERT_DOMAIN', type: 'string', label: 'Editor cert domain', def: '',
        help: 'Public hostname System › Certificates issues this UI’s Let’s Encrypt certificate for.' },
      { key: 'CONFIG_EDITOR_CERT_EMAIL', type: 'string', label: 'Editor cert contact email', def: '',
        help: 'Optional certbot contact email for the editor certificate.' },
      { key: 'CONFIG_EDITOR_TRUSTEDHOSTS_PATH', type: 'string', label: 'Trusted hosts file path', def: './trustedhosts.txt',
        help: 'File of IPs/CIDRs allowed to reach this UI at all. Edit its contents in the Trusted Hosts section below. Empty = nobody.' },
      { key: 'CONFIG_EDITOR_SESSION_TIMEOUT_MS', type: 'int', label: 'Session idle timeout (ms)', def: '1800000',
        help: 'Log an idle admin out after this long. 1800000 = 30 minutes. Minimum 60000.' },
      { key: 'CONFIG_EDITOR_HTTP_REDIRECT_ENABLED', type: 'bool', label: 'Redirect plain HTTP to HTTPS', def: 'true',
        help: 'On by default. When a browser hits this editor’s port with plain http:// (no TLS), answer with a 301 to the https:// URL instead of failing the handshake (ERR_EMPTY_RESPONSE). Same port — no extra listener. Set false to just drop such requests.' },
      { key: 'CONFIG_EDITOR_HSTS', type: 'bool', label: 'HSTS (always use HTTPS)', def: 'false',
        help: 'Off by default. Tells browsers to always use https:// for this editor’s hostname, for 180 days. Only with a real certificate, reached by hostname (browsers ignore it for a bare IP).',
        helpLong: 'Once a browser has seen this, it will not let you click past a certificate warning on this hostname. If the editor’s certificate ever expires, that browser cannot open the editor until the certificate is renewed (over SSH: bash setup-config-cert.sh --renew) or the 180 days pass. It applies to the whole hostname on every port, so plain http:// on the same name (the port-80 web redirect, for one) is sent to https:// by the browser too. It never covers other names (no includeSubDomains) and is not submitted to browser preload lists.' },
      { key: 'REBOOT_ENABLED', type: 'bool', label: 'Allow full server reboot', def: 'false',
        help: 'Off by default. Adds a "Reboot server" button to System › Updates & maintenance for Global Admin accounts — a full OS reboot, not just an app restart.',
        helpLong: 'Meaningfully higher risk than the always-available "Restart firewall" button: that one restarts the BBSFirewall process (always SSH-recoverable in seconds); this one reboots the whole host, which is unreachable for several minutes and, if the box does not actually come back on its own, can need your hosting provider\'s own console to recover. Turning this on does not remove the other safety rails — it is only reachable by a Global Admin account, requires typing "REBOOT" to confirm, and is still refused at request time unless BBSFirewall can confirm pm2 has a working boot-time service on this host. Leave this off unless you specifically want that recovery option available.' },
    ]},
  { name: 'Management API', icon: 'key',
    help: 'Key-authenticated REST access to everything on this page (config, list files, restart, tools, stats) for a remote dashboard. Rides on this editor’s HTTPS port under /api/*, so the editor must be enabled. Authenticated by the bearer key below; optionally restricted by source IP in the API Trusted Hosts section below. This is a separate lane — an API caller does NOT need to be in trustedhosts.txt.',
    fields: [
      { key: 'API_ENABLED', type: 'bool', label: 'Enable the management API', def: 'false',
        help: 'Needs this config editor enabled — the API has no listener of its own.' },
      { key: 'API_KEY', type: 'secret', label: 'API bearer key', def: '',
        help: 'Sent by clients as "Authorization: Bearer <key>" or "X-API-Key: <key>". Minimum 24 characters. Restart to apply a change.' },
      { key: 'API_TRUSTEDHOSTS_PATH', type: 'string', label: 'API IP allowlist file', def: './api-trustedhosts.txt',
        help: 'IPs/CIDRs allowed to call the API. Edit its contents in the API Trusted Hosts section below. Empty or missing = any IP may call (the key still applies).' },
    ]},
  { name: 'Logging', icon: 'file',
    help: 'Console verbosity and per-proxy log files (on by default).',
    fields: [
      { key: 'LOG_LEVEL', type: 'enum', label: 'Console log level', def: 'info', options: ['debug', 'info', 'warn', 'error'],
        help: 'How much the process prints to its stdout/pm2 log. debug is very noisy.' },
      { key: 'LOG_FILE_ENABLED', type: 'bool', label: 'Enable per-proxy file logging', def: 'true',
        help: 'Write a daily-rotated log file per proxy service under the log directory. On by default; old files are pruned automatically (see Retention below).' },
      { key: 'LOG_DIR', type: 'string', label: 'Log directory', def: './logs',
        help: 'Base directory for the per-proxy log folders.' },
      { key: 'LOG_FILE_LEVEL', type: 'enum', label: 'Default file log level', def: 'connections',
        options: ['off', 'blocked', 'connections', 'info', 'debug'],
        help: 'Event detail written to the files. Each level includes the ones before it: blocked → connections → info → debug.' },
      { key: 'LOG_RETENTION_DAYS', type: 'int', label: 'Log retention (days)', def: '30',
        help: 'Delete rotated log files older than this many days. 1-3650 (10 years). Checked once a day, so a lowered value can take up to 24h to take effect.' },
    ]},
  { name: 'SSH', icon: 'terminal',
    help: 'Optional SSH front door on its own port. Pick a mode below — the two modes do very different things.',
    fields: [
      { key: 'SSH_MODE', type: 'enum', label: 'SSH mode', def: 'off', options: ['off', 'terminate', 'passthrough'],
        help: 'off = no SSH listener. terminate = the firewall IS the SSH server. passthrough = the firewall is a plain pipe to a backend that runs its own SSH.',
        helpLong: 'TERMINATE — the firewall speaks SSH itself, accepts any username/password, decrypts the session, and opens a plain telnet connection to BACKEND_HOST:BACKEND_PORT. Use this when the BBS only does telnet. Needs an SSH host key (generate one with the SSH host key card on this page) and a cipher list for old terminal clients. Encoding detection works here. Trade-offs: no public-key / passwordless login, no SFTP, and Zmodem/Ymodem file transfers are unreliable over the bridge — the firewall→backend hop is plain telnet.\n\nPASSTHROUGH — the firewall does NOT decrypt anything. It runs the same IP-layer checks as the telnet proxy (whitelist, blocklist, rate limit, country block, per-IP cap) and forwards the still-encrypted stream to a backend that runs its own SSH daemon (SSH_BACKEND_HOST:SSH_BACKEND_PORT). Preserves public-key login, SFTP, and reliable file transfers because the client is really talking to the backend’s sshd. No host key or cipher settings needed here; encoding detection is off (nothing to sniff).\n\nRule of thumb: backend is telnet-only → terminate. Backend already has sshd → passthrough.' },
      { key: 'SSH_LISTEN_PORT', type: 'port', label: 'SSH listen port', def: '2222',
        help: 'Port the SSH front door listens on (both modes use this).' },
      { key: 'SSH_HOST_KEY', type: 'string', label: 'SSH host key path', def: './ssh_host_key',
        help: 'terminate mode only. Path to the firewall’s SSH private host key. Generate one with the SSH host key card on this page if you do not have it.' },
      { key: 'SSH_BACKEND_HOST', type: 'string', label: 'SSH backend host', def: '',
        help: 'passthrough mode only. The backend that runs its own SSH server. Defaults to BACKEND_HOST if left unset.' },
      { key: 'SSH_BACKEND_PORT', type: 'port', label: 'SSH backend port', def: '22',
        help: 'passthrough mode only. Port of the backend SSH daemon.' },
      { key: 'SSH_PROXY_PROTOCOL', type: 'bool', label: 'Send PROXY Protocol v1 to SSH backend', def: 'false',
        help: 'passthrough mode only. Prepend a PROXY v1 header for the backend sshd. Only enable if that sshd understands it — a plain SSH server drops the handshake otherwise.' },
    ]},
  { name: 'fTelnet Web Terminal', icon: 'network',
    help: 'Optional WebSocket listener so the fTelnet web terminal (an HTML5 telnet/RLogin client you embed in a web page) can reach the BBS through the firewall — the same job as a stand-alone fTelnetProxy. Callers get every check telnet callers get. Telnet connections go to the same BBS as regular telnet callers (Backend host and port on the Telnet page, with the same PROXY Protocol setting), so there is nothing extra to set for them; only RLogin needs its own port below. In your fTelnet embed, set ProxyHostname to this server’s public name, both ProxyPort and ProxyPortSecure to the port below, and Port to your telnet port (or the RLogin port).',
    fields: [
      { key: 'FTELNET_ENABLED', type: 'bool', label: 'Enable the fTelnet proxy', def: 'false',
        help: 'Off by default. Restart to apply.',
        helpLong: 'fTelnet runs in the browser and cannot open a raw telnet connection, so it opens a WebSocket (ws:// or wss://) to a proxy, which makes the real connection to the BBS. With this on, BBSFirewall is that proxy. It is never an open relay: fTelnet names a host and port in its request, but the host is ignored — connections always go to BACKEND_HOST. The port only chooses telnet (LISTEN_PORT or BACKEND_PORT) or RLogin (the RLogin port below); any other port is refused. Telnet connections follow the PROXY Protocol setting above, so the BBS sees the caller’s real IP.' },
      { key: 'FTELNET_LISTEN_PORT', type: 'port', label: 'WebSocket listen port', def: '723',
        help: 'One port serves both ws:// and wss://. Use it for both ProxyPort and ProxyPortSecure in the fTelnet embed. Opened to Anywhere by UFW management.' },
      { key: 'FTELNET_CERT_DOMAIN', type: 'string', label: 'wss:// cert domain', def: '',
        help: 'Public hostname the fTelnet embed uses as ProxyHostname (DNS must point here). System › Certificates issues its Let’s Encrypt certificate. Not needed if the web redirect’s certificate already covers that name.' },
      { key: 'FTELNET_CERT_EMAIL', type: 'string', label: 'wss:// cert contact email', def: '',
        help: 'Optional. Certbot sends expiry warnings here.' },
      { key: 'FTELNET_CERT_PATH', type: 'string', label: 'wss:// cert path (override)', def: '',
        help: 'Leave empty: the proxy uses its own certificate once issued (certs/ftelnet/), otherwise the web redirect’s. Set a fullchain PEM path only to use some other certificate.',
        helpLong: 'A web page served over https can only open wss://, so in practice the proxy needs a certificate for the hostname in the fTelnet embed. With this empty, the proxy checks about once a minute and uses, in order: its own Let’s Encrypt certificate in certs/ftelnet/ (issued from System › Certificates), then the port-443 redirect certificate (HTTPS_CERT_PATH). Issuing, renewing or switching needs no restart.' },
      { key: 'FTELNET_KEY_PATH', type: 'string', label: 'wss:// key path (override)', def: '',
        help: 'Private key PEM to go with the cert path above. Leave both empty for the automatic choice.' },
      { key: 'FTELNET_ALLOWED_ORIGINS', type: 'csv', label: 'Allowed web pages (origins)', def: '',
        help: 'Comma-separated, e.g. https://www.mybbs.com,https://mybbs.com. Only pages on these sites may use the proxy. Empty = any site.',
        helpLong: 'Browsers send the address of the page that opened the WebSocket (its Origin), and this list is checked against it. It stops other web sites from embedding a terminal that uses your proxy. It does not stop a program that fakes the header — every caller still goes through the IP checks either way.' },
      { key: 'FTELNET_RLOGIN_PORT', type: 'port', label: 'BBS RLogin port', def: '',
        help: 'For fTelnet’s rlogin connection type: the RLogin port on BACKEND_HOST (often 513). The embed’s Port must be this same number. Empty = RLogin refused.' },
      { key: 'FTELNET_RLOGIN_PROXY_PROTOCOL', type: 'bool', label: 'Send PROXY Protocol v1 to RLogin port', def: 'false',
        help: 'Only if the BBS’s RLogin port understands PROXY Protocol. Telnet connections use the PROXY Protocol setting above instead.' },
    ]},
  { name: 'Host Firewall (UFW)', icon: 'shield',
    help: 'Optional — reconciles a tagged subset of this host’s own ufw rules against the settings above (telnet/SSH/web-redirect ports open to anyone, the config editor and admin SSH port scoped to Trusted Hosts). Requires ufw installed. Off by default. This never enables or disables ufw itself — turn ufw on yourself first; BBSFirewall only ever manages individual rules within an already-active ufw. Changes are made from the Host firewall card on this page (Preview, then Apply), or automatically with Auto-apply below.',
    fields: [
      { key: 'UFW_ENABLED', type: 'bool', label: 'Enable UFW rule management', def: 'false',
        help: 'Needs Admin SSH port set below, and ufw already installed and enabled on this host.' },
      { key: 'HOST_ADMIN_SSH_PORT', type: 'port', label: 'Admin SSH port (this host)', def: '',
        help: 'The port YOU manage this server with — not necessarily SSH_LISTEN_PORT above, which is the BBS’s own SSH front door. Required to enable UFW management; never inferred.',
        helpLong: 'This is deliberately a separate, explicit field rather than something BBSFirewall guesses. In SSH passthrough mode, port 22 is likely the BBS’s own sshd, not this host’s management SSH — conflating the two could compute a rule set that leaves your actual admin access without an allow rule. Scoped to the same Trusted Hosts list as the config editor.' },
      { key: 'UFW_AUTO_APPLY', type: 'bool', label: 'Auto-apply on save/startup', def: 'false',
        help: 'Applies rule changes automatically at startup and after each Save, instead of a manual Preview + Apply. Needs UFW rule management on.',
        helpLong: 'Uses the same checks as Apply: never leaves the admin SSH port without an allow rule, and never removes the only rule for a port sshd is listening on. It is stricter than a manual Apply: if it cannot tell which ports sshd uses, or the change would remove more than half of the rules, it changes nothing and the Host firewall card asks you to Preview and Apply yourself. Settings changed in .env take effect at the next restart, so that is when their rules are applied; Trusted Hosts changes apply right after Save. The result of the last run is shown in the Host firewall card.' },
      { key: 'UFW_PUSH_BLOCKS', type: 'bool', label: 'Push blocks to ufw (kernel-level)', def: 'false',
        help: 'Mirrors Blocklist entries and trigger auto-blocks into ufw as "deny from" rules, so blocked callers are dropped by the kernel even while BBSFirewall restarts. Runs automatically. Needs UFW rule management on and a non-empty Trusted Hosts list.',
        helpLong: 'Each rule denies the address on EVERY port, so entries that overlap Trusted Hosts, the Status or API allowlists, the Whitelist, or loopback are never pushed (the Host firewall card lists any it skipped). Rate-limit blocks are not pushed — they are short and hit ordinary callers who reconnect too fast. Temporary trigger blocks are removed from ufw when they expire. Turning this off stops syncing but leaves already-pushed rules in place; remove them from the Host firewall card.' },
      { key: 'UFW_BLOCK_MAX_RULES', type: 'int', label: 'Max pushed block rules', def: '1000',
        help: 'Upper limit on kernel block rules (1-10000). Over the limit, temporary blocks come first, then CIDR ranges, then the newest single IPs — the app still blocks everything else itself.' },
      { key: 'UFW_RATE_LIMIT_ENABLED', type: 'bool', label: 'Kernel connection-rate limit', def: 'false',
        help: 'Drops new connections from an address that opens them faster than the rate below, in the kernel, before they reach BBSFirewall. Stops port scanners and connection floods cheaply. Open sessions are never affected. Needs UFW rule management on.',
        helpLong: 'BBSFirewall adds a marked block to ufw\u2019s own custom-rules file (/etc/ufw/before.rules and before6.rules) and reloads ufw, so the limit survives reboots. It covers the BBS ports only, never the admin SSH port or this editor\u2019s port. Whitelist and Trusted Hosts addresses are exempt. Counting is per source address (IPv6: per /64 by default). Changes apply at startup and shortly after a Save; turning this off removes the block. If ufw cannot reload the rules, the previous files are put back.' },
      { key: 'UFW_RATE_LIMIT_PER_MINUTE', type: 'int', label: 'Rate limit: new connections per minute', def: '12',
        help: 'Sustained new connections allowed per minute from one address (1-10000), after the burst below.' },
      { key: 'UFW_RATE_LIMIT_BURST', type: 'int', label: 'Rate limit: burst', def: '6',
        help: 'How many connections in quick succession are allowed before the per-minute rate applies (1-10000).' },
      { key: 'UFW_RATE_LIMIT_PORTS', type: 'csv', label: 'Rate limit: ports', def: '',
        help: 'Ports to limit, comma-separated. Empty = the BBS ports: telnet, SSH, fTelnet and additional listeners. The admin SSH and editor ports are never limited.' },
      { key: 'UFW_RATE_LIMIT_IPV6_PREFIX', type: 'int', label: 'Rate limit: IPv6 prefix', def: '64',
        help: 'IPv6 addresses are counted per network of this size (32-128). 64 treats one household or server as one caller.' },
      { key: 'FIREWALL_CHECK_KERNEL', type: 'bool', label: 'Firewall check: kernel settings', def: 'true',
        help: 'Include kernel network settings (SYN cookies, reverse-path filtering, broadcast pings, IP forwarding) in the Firewall check. Read-only.' },
    ]},
];

const SCHEMA_KEYS = new Set(ENV_SCHEMA.flatMap((s) => s.fields.map((f) => f.key)));
// key -> field def, for doSave's "blank means keep the current secret" handling
// and buildConfigPayload's redaction below.
const SCHEMA_FIELDS = new Map(ENV_SCHEMA.flatMap((s) => s.fields.map((f) => [f.key, f])));

// Settings a 'firewall_admin' may see but not change. Each one either controls
// who can reach this editor/API (so a firewall_admin could lock the Global
// Admin out, or mint an API key that outlives their own account), is already
// Global-Admin-only elsewhere (reboot, UFW), or names a file path this process
// reads or writes as root. Whole sections are listed by name, single fields by
// key. The Management API lane has no role and is not restricted by this.
const MASTER_ONLY_SECTIONS = new Set(['Config Editor', 'Management API', 'Host Firewall (UFW)']);
const MASTER_ONLY_KEYS = new Set([
  ...ENV_SCHEMA.filter((s) => MASTER_ONLY_SECTIONS.has(s.name)).flatMap((s) => s.fields.map((f) => f.key)),
  'WHITELIST_PATH', 'BLOCKLIST_PATH', 'TRIGGER_LIST_PATH', 'LOG_DIR',
  'SSH_HOST_KEY', 'HTTPS_CERT_PATH', 'HTTPS_KEY_PATH', 'FTELNET_CERT_PATH', 'FTELNET_KEY_PATH',
  // The backend guard limits what a Firewall Admin can point a backend at.
  'BACKEND_BLOCK_METADATA', 'BACKEND_BLOCKED_ADDRESSES',
]);
// List files that decide who reaches this editor, the API, or GET /status.
const MASTER_ONLY_FILES = new Set(['trustedhosts', 'apihosts', 'statushosts']);

// Paths this editor writes list files to (or, for LOG_DIR, deletes files
// under). Unchecked, one Save pointing WHITELIST_PATH at /etc/cron.d/x or at
// ./server.js turned "edit the whitelist" into writing any file as root.
const LIST_PATH_KEYS = new Set([
  'WHITELIST_PATH', 'BLOCKLIST_PATH', 'TRIGGER_LIST_PATH', 'CONFIG_EDITOR_TRUSTEDHOSTS_PATH', 'API_TRUSTEDHOSTS_PATH',
]);
const DIR_PATH_KEYS = new Set(['LOG_DIR']);
// Which list file each path key names (listFileTargets() form names).
const LIST_KEY_FILE = {
  WHITELIST_PATH: 'whitelist',
  BLOCKLIST_PATH: 'blocklist',
  TRIGGER_LIST_PATH: 'triggers',
  CONFIG_EDITOR_TRUSTEDHOSTS_PATH: 'trustedhosts',
  API_TRUSTEDHOSTS_PATH: 'apihosts',
};
const PROTECTED_APP_DIRS = new Set(['node_modules', '.git', 'update-backups', 'ENVBACKUPS', 'ADMINBACKUPS', 'certs', 'data', 'assets']);

// Returns why `p` is not an acceptable list file (asDir=false) or log folder
// (asDir=true), or null when it is: it must resolve inside the BBSFirewall
// folder, outside the folders the app manages itself, and a list file must be
// a .txt file.
function appPathError(p, asDir) {
  const abs = path.resolve(String(p || ''));
  const rel = path.relative(__dirname, abs);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    return `must be inside the BBSFirewall folder (${__dirname})`;
  }
  if (PROTECTED_APP_DIRS.has(rel.split(path.sep)[0])) {
    return `must not be inside the app's own ${rel.split(path.sep)[0]} folder`;
  }
  if (!asDir && !/\.txt$/i.test(abs)) return 'must be a .txt file';
  return null;
}

// Normalises list-file text exactly the way doSave writes it, so "unchanged"
// can be compared against what is on disk.
function normalizeListText(text) {
  let t = String(text || '').replace(/\r\n/g, '\n');
  if (t !== '' && !t.endsWith('\n')) t += '\n';
  return t;
}

// ---------------------------------------------------------------------------
// .env parsing / writing
// ---------------------------------------------------------------------------

const ENV_LINE_RE = /^(\s*)(#\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$/;

// Reads one .env value exactly the way the running app will: through dotenv
// itself. A hand-written copy of its quoting rules drifted from the real
// thing (backslashes and quotes written by this editor came back doubled in
// the app while the editor showed them correctly).
function stripEnvValue(raw) {
  const v = dotenv.parse(`K=${raw}`).K;
  return v === undefined ? '' : v;
}

// Writes a value in the first form dotenv reads back byte-for-byte: bare,
// then 'single', `backtick`, "double" quotes (dotenv unescapes nothing in the
// first two, only \n and \r in double quotes). Each candidate is checked with
// dotenv itself; a value no form can carry is refused rather than saved wrong.
function serializeEnvValue(v) {
  if (/[\r\n]/.test(v)) throw new Error('value must not contain a newline');
  if (v === '') return '';
  for (const candidate of [v, `'${v}'`, `\`${v}\``, `"${v}"`]) {
    if (stripEnvValue(candidate) === v) return candidate;
  }
  throw new Error(`value ${JSON.stringify(v)} cannot be stored in .env exactly — it mixes ', \` and " quote characters`);
}

// Parse .env text into { active: {K:v}, commented: {K:v} }.
function parseEnvText(text) {
  const active = {};
  const commented = {};
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(ENV_LINE_RE);
    if (!m) continue;
    const key = m[3];
    const val = stripEnvValue(m[4]);
    if (m[2]) {
      if (!(key in commented) && !(key in active)) commented[key] = val;
    } else {
      active[key] = val;
    }
  }
  return { active, commented };
}

// Apply { KEY: { value, enabled } } to raw .env text, preserving comments and
// layout. enabled=false comments the line out; new keys are appended.
function applyEnvUpdates(originalText, updates) {
  const eol = originalText.includes('\r\n') ? '\r\n' : '\n';
  const lines = originalText.split(/\r?\n/);
  const handled = new Set();

  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(ENV_LINE_RE);
    if (!m) continue;
    const key = m[3];
    if (!(key in updates)) continue;

    const indent = m[1];
    const u = updates[key];

    if (handled.has(key)) {
      // A later duplicate definition — neutralise it so there is no ambiguity.
      if (!m[2]) lines[i] = `${indent}# ${key}=${m[4].trim()}`;
      continue;
    }
    handled.add(key);

    if (u.enabled === false) {
      const keep = (u.value !== undefined && u.value !== '') ? serializeEnvValue(u.value) : m[4].trim();
      lines[i] = `${indent}# ${key}=${keep}`;
    } else {
      lines[i] = `${indent}${key}=${serializeEnvValue(u.value == null ? '' : String(u.value))}`;
    }
  }

  const appended = [];
  for (const [key, u] of Object.entries(updates)) {
    if (handled.has(key)) continue;
    if (u.enabled === false) continue;
    if (u.value == null || u.value === '') continue;
    appended.push(`${key}=${serializeEnvValue(String(u.value))}`);
  }

  if (appended.length) {
    if (lines.length && lines[lines.length - 1].trim() !== '') lines.push('');
    lines.push('# ---------------------------------------------------------------------------');
    lines.push('# Added by the BBSFirewall config editor');
    lines.push('# ---------------------------------------------------------------------------');
    lines.push(...appended);
  }

  return lines.join(eol);
}

// ---------------------------------------------------------------------------
// Small inline validation (fast feedback). The authoritative check is a child
// `node -e "require('./config').validateConfig()"` against the written file.
// ---------------------------------------------------------------------------
function inlineValidate(map) {
  const errors = [];
  const asInt = (k) => (map[k] && map[k].enabled !== false ? Number(map[k].value) : undefined);
  const port = (k, label) => {
    const v = asInt(k);
    if (v === undefined || map[k].value === '') return;
    if (!Number.isInteger(v) || v < 1 || v > 65535) errors.push(`${label} must be an integer 1-65535`);
  };
  port('LISTEN_PORT', 'LISTEN_PORT');
  port('BACKEND_PORT', 'BACKEND_PORT');
  port('CONFIG_EDITOR_PORT', 'CONFIG_EDITOR_PORT');
  port('SSH_LISTEN_PORT', 'SSH_LISTEN_PORT');
  port('HTTPS_REDIRECT_PORT', 'HTTPS_REDIRECT_PORT');
  port('HOST_ADMIN_SSH_PORT', 'HOST_ADMIN_SSH_PORT');
  port('FTELNET_LISTEN_PORT', 'FTELNET_LISTEN_PORT');
  port('FTELNET_RLOGIN_PORT', 'FTELNET_RLOGIN_PORT');

  if (map.UFW_ENABLED && map.UFW_ENABLED.value === 'true' && map.UFW_ENABLED.enabled !== false &&
      (!map.HOST_ADMIN_SSH_PORT || !map.HOST_ADMIN_SSH_PORT.value)) {
    errors.push('HOST_ADMIN_SSH_PORT is required when UFW rule management is enabled');
  }

  if (map.CONFIG_EDITOR_PORT && map.LISTEN_PORT &&
      map.CONFIG_EDITOR_PORT.value && map.LISTEN_PORT.value &&
      Number(map.CONFIG_EDITOR_PORT.value) === Number(map.LISTEN_PORT.value)) {
    errors.push('CONFIG_EDITOR_PORT must differ from LISTEN_PORT');
  }

  if (map.SSH_MODE && !['off', 'terminate', 'passthrough'].includes(map.SSH_MODE.value)) {
    errors.push('SSH_MODE must be one of: off, terminate, passthrough');
  }

  const retentionDays = asInt('LOG_RETENTION_DAYS');
  if (retentionDays !== undefined && map.LOG_RETENTION_DAYS.value !== '' &&
      (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 3650)) {
    errors.push('LOG_RETENTION_DAYS must be an integer 1-3650');
  }
  return errors;
}

// Pull the human-readable lines out of a failed validateConfig() child. Its
// stderr is a full Node stack trace wrapped around the message we want.
function extractValidationErrors(err) {
  const stderr = (err && err.stderr && err.stderr.toString()) || '';
  // Anchor on the thrown message line ("Error: Configuration validation
  // failed:"), not the identical text in Node's code-frame echo above it.
  const m = stderr.match(/\bError:\s*Configuration validation failed:\r?\n/);
  if (m) {
    const after = stderr.slice(m.index + m[0].length);
    const lines = [];
    for (const raw of after.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line) continue;
      if (/^at\s/.test(line) || line.startsWith('Node.js v') || line === '^') break;
      lines.push(line);
    }
    if (lines.length) return lines.join('\n');
  }
  if (err && err.signal === 'SIGTERM') return 'validation timed out';
  return (err && err.message) || 'unknown validation error';
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function clientIp(req) {
  const raw = (req.socket && req.socket.remoteAddress) || '';
  return raw.replace(/^::ffff:/i, '');
}

// Neutralise control characters before putting attacker-influenced text (a
// submitted username) into a log line, so it cannot forge log entries.
function sanitizeForLog(s) {
  return String(s == null ? '' : s).replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, 200);
}

// Simple one-at-a-time lock for mutating operations (save, restart, the Tools
// actions). Each spawns a subprocess and/or rewrites files; overlapping runs
// invite corruption and resource exhaustion.
function acquire(res, name) {
  if (busy.has(name)) {
    sendJson(res, 429, { error: `A "${name}" operation is already running — wait for it to finish.` });
    return false;
  }
  busy.add(name);
  return true;
}
function release(name) { busy.delete(name); }

function chmodQuiet(p, mode) {
  try { fs.chmodSync(p, mode); } catch (_) { /* best effort (e.g. Windows) */ }
}

function safeEqual(a, b) {
  const ab = Buffer.from(String(a), 'utf8');
  const bb = Buffer.from(String(b), 'utf8');
  if (ab.length !== bb.length) {
    crypto.timingSafeEqual(ab, ab);
    return false;
  }
  return crypto.timingSafeEqual(ab, bb);
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie;
  if (!raw) return out;
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    let val = part.slice(idx + 1).trim();
    try { val = decodeURIComponent(val); } catch (_) { /* malformed %xx — keep raw */ }
    out[part.slice(0, idx).trim()] = val;
  }
  return out;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error('request body too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

// Render an HTML page with a fresh per-response script nonce, so the CSP can
// use 'nonce-...' for scripts instead of 'unsafe-inline'. buildHtml(nonce) must
// put nonce="<nonce>" on the single inline <script>.
function sendPage(res, status, buildHtml) {
  const nonce = crypto.randomBytes(16).toString('base64url');
  const html = buildHtml(nonce);
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': Buffer.byteLength(html),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy':
      `default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; img-src 'self'; ` +
      "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  });
  res.end(html);
}

// Cached on first read: these files ship with the release and never change
// while the process runs, so there's no point re-reading disk on every hit.
const staticAssetCache = new Map();
function serveStaticAsset(res, pathname) {
  const asset = STATIC_ASSETS[pathname];
  if (!asset) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end('Not found');
  }
  let data = staticAssetCache.get(pathname);
  if (!data) {
    try {
      data = fs.readFileSync(asset.file);
    } catch (_) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      return res.end('Not found');
    }
    staticAssetCache.set(pathname, data);
  }
  res.writeHead(200, {
    'Content-Type': asset.type,
    'Content-Length': data.length,
    'Cache-Control': 'public, max-age=86400',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(data);
}

function redirect(res, location) {
  res.writeHead(302, { Location: location, 'Cache-Control': 'no-store' });
  res.end();
}

function cookieHeader(token, maxAgeSec) {
  const parts = [
    `${COOKIE_NAME}=${token}`,
    'Path=/',
    'HttpOnly',
    'Secure',
    'SameSite=Strict',
  ];
  if (maxAgeSec === 0) parts.push('Max-Age=0');
  return parts.join('; ');
}

// ---------------------------------------------------------------------------
// session management
// ---------------------------------------------------------------------------

// mfaVerified starts false when the account has MFA enabled (the router
// gate below then restricts this session to the MFA-verify/logout routes
// until it passes) and true otherwise, so the gate is a no-op when MFA is
// off.
//
// `role` ('master_admin'/'firewall_admin') is captured once here, the same "decided at
// login, never re-checked" pattern mfaVerified already uses above - the only
// way it can go stale is the account being deleted out from under the
// session, and handleDeleteAccount revokes that account's sessions directly.
//
// `mfaSetupRequired` (v1.4): true only when the account's MFA is OFF but its
// per-account policy (`mfaRequired`, set by a master_admin) demands it - see
// handleLoginPost. Mutually exclusive with the mfaVerified gate in practice
// (that gate only ever fires when MFA is already ON), but kept as its own
// flag rather than overloading mfaVerified, since "must verify an existing
// factor" and "must enroll a new one" need different allowed routes below.
function createSession(username, ip, mfaVerified, role, mfaSetupRequired) {
  const token = crypto.randomBytes(32).toString('hex');
  const csrf = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  sessions.set(token, {
    username, ip, created: now, lastSeen: now, csrf,
    // Every caller passes the account's (normalized) role; a missing one gets
    // the least access rather than the most.
    mfaVerified: !!mfaVerified, role: security.ROLES.includes(role) ? role : 'firewall_admin',
    mfaSetupRequired: !!mfaSetupRequired,
  });
  return { token, csrf };
}

// Signs out every OTHER session belonging to `username` (own account only -
// NOT a global sign-everyone-out, now that more than one admin account can
// exist). Pass `exceptToken: null` to revoke every session for that user,
// including their own (used when deleting an account outright).
function revokeOtherSessionsForUser(username, exceptToken) {
  for (const [token, s] of sessions) {
    if (token !== exceptToken && s.username === username) sessions.delete(token);
  }
}

// touch=false: the request is a page's own timer (System Stats refresh, log
// Follow, UFW sync progress), not the admin doing something, so it must not
// count as activity - otherwise an open tab kept the idle timeout from ever
// firing. The idle/absolute checks still apply to it.
function getSession(req, touch = true) {
  const token = parseCookies(req)[COOKIE_NAME];
  if (!token || !TOKEN_RE.test(token)) return null;
  const s = sessions.get(token);
  if (!s) return null;

  const now = Date.now();
  if (now - s.lastSeen > config.configEditor.sessionTimeoutMs ||
      now - s.created > ABSOLUTE_SESSION_MS ||
      s.ip !== clientIp(req)) {
    sessions.delete(token);
    return null;
  }
  if (touch) s.lastSeen = now;
  return { token, ...s };
}

function destroySession(req) {
  const token = parseCookies(req)[COOKIE_NAME];
  if (token) sessions.delete(token);
}

function sweepSessions() {
  const now = Date.now();
  for (const [token, s] of sessions) {
    if (now - s.lastSeen > config.configEditor.sessionTimeoutMs ||
        now - s.created > ABSOLUTE_SESSION_MS) {
      sessions.delete(token);
    }
  }
  for (const [ip, f] of loginFails) {
    if (now > f.until) loginFails.delete(ip);
  }
  for (const [ip, f] of apiFails) {
    if (now > f.until) apiFails.delete(ip);
  }
  for (const [ip, f] of mfaFails) {
    if (now > f.until) mfaFails.delete(ip);
  }
}

function isLocked(map, ip, maxFails = LOGIN_MAX_FAILS) {
  const f = map.get(ip);
  if (!f) return false;
  if (Date.now() > f.until) { map.delete(ip); return false; }
  return f.count >= maxFails;
}

function recordFail(map, ip, lockMs = LOGIN_LOCK_MS) {
  const f = map.get(ip) || { count: 0, until: 0 };
  f.count += 1;
  f.until = Date.now() + lockMs;
  map.set(ip, f);
}

const loginLocked = (ip) => isLocked(loginFails, ip);
const recordLoginFail = (ip) => recordFail(loginFails, ip);
const apiLocked = (ip) => isLocked(apiFails, ip);
const recordApiFail = (ip) => recordFail(apiFails, ip);
const mfaLocked = (ip) => isLocked(mfaFails, ip, MFA_MAX_FAILS);
const recordMfaFail = (ip) => recordFail(mfaFails, ip, MFA_LOCK_MS);

// ---------------------------------------------------------------------------
// runtime status
// ---------------------------------------------------------------------------

let pm2Available = null;
// Only a SUCCESSFUL detection is cached (permanently — pm2 isn't going to
// vanish once found). A failure is never cached: the startup warm-up call
// below is fire-and-forget, so a request landing in the first instant after
// boot can race it and see pm2Available still null; spawning the pm2 CLI can
// also just be transiently slow right after this process itself restarted
// (small/busy box). Caching that as a permanent "not found" wedged the
// Restart button with a false "pm2 was not found on this host" for the rest
// of the process's life — observed for real, not just in theory.
async function hasPm2() {
  if (pm2Available) return true;
  try {
    await execFileAsync('pm2', ['-v'], { timeout: 4000 });
    pm2Available = true;
    return true;
  } catch (_) {
    return false;
  }
}

// Used to gate /api/reboot: a full OS reboot is only safe to offer when pm2
// will actually bring BBSFirewall back up on its own. Three independent
// signals, each checked separately rather than collapsed into one boolean, so
// the UI can tell an admin WHICH part is missing instead of just "no":
//   1. enabled — `pm2 startup` installed a systemd unit (pm2-<user>) and it's
//      enabled to start at boot. A unit can exist but not be enabled, or
//      belong to a different user than the one pm2 runs as now.
//   2. active  — that unit is running right now, not just enabled-but-dead.
//   3. appSaved — this app is actually IN pm2's saved process list
//      (~/.pm2/dump.pm2, or $PM2_HOME/dump.pm2), which is what the boot unit
//      actually resurrects. enabled+active with the app missing from the dump
//      (e.g. `pm2 start` without a later `pm2 save`) would still come back up
//      as an empty pm2 with nothing running — the single most likely way this
//      whole check gives a false "safe."
// `ok` (enabled && active) is the HARD gate used to block the reboot — a
// reliable systemd-level signal. `appSaved` is best-effort/advisory only: it
// depends on locating and parsing pm2's dump file correctly, which is a
// weaker assumption (different PM2_HOME, unreadable file, format drift), so a
// null/false appSaved surfaces as a warning in the UI rather than also
// blocking the request — "do our best to check pm2," not "assume the worst
// when one advisory probe can't read a file." Not cached like hasPm2()/
// hasCertbot() — this can legitimately flip mid-session (an admin fixing it
// after a first blocked attempt), and it only ever runs right before a
// reboot, never on a hot path.
async function pm2StartupStatus() {
  const appName = config.configEditor.pm2AppName || 'bbsfirewall';
  const status = { unit: null, enabled: false, active: false, appSaved: null, appName };

  try {
    const { stdout } = await execFileAsync(
      'systemctl', ['list-unit-files', '--type=service', '--no-legend'], { timeout: 4000 },
    );
    const m = stdout.match(/^(pm2-\S+\.service)\s+enabled/m);
    if (m) { status.unit = m[1]; status.enabled = true; }
  } catch (_) { /* systemctl unavailable/failed — leave enabled:false */ }

  if (status.unit) {
    try {
      const { stdout } = await execFileAsync('systemctl', ['is-active', status.unit], { timeout: 4000 });
      status.active = stdout.trim() === 'active';
    } catch (_) { /* is-active exits non-zero for inactive states — leave active:false */ }
  }

  try {
    const dumpPath = path.join(process.env.PM2_HOME || path.join(os.homedir(), '.pm2'), 'dump.pm2');
    const dump = JSON.parse(fs.readFileSync(dumpPath, 'utf-8'));
    status.appSaved = Array.isArray(dump)
      && dump.some((p) => (p && (p.name || (p.pm2_env && p.pm2_env.name))) === appName);
  } catch (_) { status.appSaved = null; /* couldn't check — unknown, not necessarily bad */ }

  status.ok = status.enabled && status.active;
  return status;
}

function humanUptime(sec) {
  sec = Math.floor(sec);
  const d = Math.floor(sec / 86400); sec -= d * 86400;
  const h = Math.floor(sec / 3600); sec -= h * 3600;
  const m = Math.floor(sec / 60); sec -= m * 60;
  return [d && `${d}d`, h && `${h}h`, m && `${m}m`, `${sec}s`].filter(Boolean).join(' ');
}

let cachedVersion = null;
function appVersion() {
  if (cachedVersion !== null) return cachedVersion;
  try {
    cachedVersion = String(require('./package.json').version || '');
  } catch (_) {
    cachedVersion = '';
  }
  return cachedVersion;
}

// The editable list files, by form name, at the paths the running process uses.
function listFileTargets() {
  return [
    ['whitelist', config.whitelistPath || './whitelist.txt'],
    ['blocklist', config.blocklistPath || './blocklist.txt'],
    ['trustedhosts', config.configEditor.trustedHostsPath || './trustedhosts.txt'],
    ['triggers', config.triggerBlock.listPath || './triggers.txt'],
    ['apihosts', config.api.trustedHostsPath || './api-trustedhosts.txt'],
    ['statushosts', config.status.trustedHostsPath || './status-trustedhosts.txt'],
  ];
}

function readFileSafe(p) {
  try {
    return { content: fs.readFileSync(path.resolve(p), 'utf-8'), exists: true };
  } catch (err) {
    if (err.code === 'ENOENT') return { content: '', exists: false };
    return { content: '', exists: false, error: err.message };
  }
}

// Read the value of one key from the .env file (fresh from disk, so a value the
// admin just saved but hasn't restarted into is still seen).
function envFileValue(key) {
  try {
    const parsed = parseEnvText(fs.readFileSync(path.resolve(config.configEditor.envPath), 'utf-8'));
    return parsed.active[key];
  } catch (_) {
    return undefined;
  }
}

// --- health probes (folded into /api/config) ---------------------------------

function geoipStatus() {
  const dbPath = path.join(__dirname, 'data', 'GeoLite2-Country.mmdb');
  const out = { dbPath, exists: false, sizeBytes: 0, ageDays: null, licenseKeySet: false };
  out.licenseKeySet = !!(envFileValue('MAXMIND_LICENSE_KEY') || '').trim();
  try {
    const st = fs.statSync(dbPath);
    out.exists = true;
    out.sizeBytes = st.size;
    out.ageDays = Math.floor((Date.now() - st.mtimeMs) / 86400000);
  } catch (_) { /* not downloaded yet */ }
  return out;
}

// These two probes shell out (`ssh-keygen -l`, `openssl x509`). /api/config
// folds them in via buildHealth(), and an API client may poll it — so cache the
// results briefly. Tools actions that change a key/cert call invalidateHealthCache().
const HEALTH_CACHE_TTL_MS = 4000;
let sshHostKeyCache = null;       // { at, value }
let certInfoCache = new Map();    // resolved path -> { at, value }

function invalidateHealthCache() {
  sshHostKeyCache = null;
  certInfoCache = new Map();
}

async function sshHostKeyStatus() {
  if (sshHostKeyCache && Date.now() - sshHostKeyCache.at < HEALTH_CACHE_TTL_MS) {
    return sshHostKeyCache.value;
  }
  const value = await sshHostKeyStatusFresh();
  sshHostKeyCache = { at: Date.now(), value };
  return value;
}

async function sshHostKeyStatusFresh() {
  const keyPath = path.resolve(envFileValue('SSH_HOST_KEY') || config.sshHostKey || './ssh_host_key');
  const out = { path: keyPath, exists: false, fingerprint: null, type: null };
  try {
    fs.statSync(keyPath);
    out.exists = true;
    try {
      const { stdout } = await execFileAsync('ssh-keygen', ['-l', '-f', keyPath], { timeout: 4000 });
      const r = stdout.toString().trim();
      // "3072 SHA256:abc... comment (RSA)"
      const m = r.match(/^(\d+)\s+(\S+)\s+.*\((\w+)\)\s*$/);
      if (m) { out.fingerprint = m[2]; out.type = m[3]; }
      else out.fingerprint = r;
    } catch (_) { /* ssh-keygen missing or unreadable key */ }
  } catch (_) { /* no key yet */ }
  return out;
}

async function certInfo(certPath) {
  const abs = certPath ? path.resolve(certPath) : '';
  const cached = certInfoCache.get(abs);
  if (cached && Date.now() - cached.at < HEALTH_CACHE_TTL_MS) return cached.value;
  const value = await certInfoFresh(certPath);
  certInfoCache.set(abs, value);
  return value;
}

async function certInfoFresh(certPath) {
  const out = { path: certPath, exists: false, subject: null, notAfter: null, daysLeft: null, selfSigned: null };
  let abs;
  try { abs = path.resolve(certPath); fs.statSync(abs); out.exists = true; }
  catch (_) { return out; }
  try {
    const { stdout } = await execFileAsync('openssl', ['x509', '-in', abs, '-noout', '-subject', '-issuer', '-enddate'],
      { timeout: 4000 });
    const txt = stdout.toString();
    const sub = txt.match(/^subject=(.*)$/m);
    const iss = txt.match(/^issuer=(.*)$/m);
    const end = txt.match(/^notAfter=(.*)$/m);
    if (sub) out.subject = sub[1].trim();
    if (end) {
      out.notAfter = end[1].trim();
      const t = Date.parse(out.notAfter);
      if (!Number.isNaN(t)) out.daysLeft = Math.round((t - Date.now()) / 86400000);
    }
    if (sub && iss) out.selfSigned = sub[1].trim() === iss[1].trim();
  } catch (_) { /* openssl missing */ }
  return out;
}

let certbotAvailable = null;
// Same reasoning as hasPm2() above — only a successful detection sticks.
async function hasCertbot() {
  if (certbotAvailable) return true;
  try {
    await execFileAsync('certbot', ['--version'], { timeout: 5000 });
    certbotAvailable = true;
    return true;
  } catch (_) {
    return false;
  }
}

// Runs the shelled-out probes concurrently — each is a separate child process,
// so there is no reason to make a caller wait for them one after another (that
// used to serialize up to ~4 blocking execFileSync calls behind /api/config,
// stalling the Settings tab and header version behind whichever probe was
// slowest AND blocking the Node event loop for every other connection while
// any one of them ran).
// The certificate the fTelnet proxy would use with the saved .env: the first
// candidate whose files exist (config.js ftelnetCertPairs). `source` says which
// one: 'custom' (FTELNET_CERT_PATH), 'ftelnet' (its own), 'redirect', or
// 'none' when no candidate exists (then wss:// is refused).
async function ftelnetCertInfo() {
  const pairs = ftelnetCertPairs((k) => envFileValue(k) || '');
  const pick = pairs.find((p) => {
    try { fs.statSync(path.resolve(p.cert)); fs.statSync(path.resolve(p.key)); return true; } catch (_) { return false; }
  });
  return Object.assign(await certInfo((pick || pairs[0]).cert), { source: pick ? pick.source : 'none' });
}

async function buildHealth() {
  const ce = config.configEditor;
  const rebootEnabled = !!config.configEditor.rebootEnabled;
  const [sshHostKey, editorCert, redirectCert, ftelnetCert, certbotInstalled, pm2Startup] = await Promise.all([
    sshHostKeyStatus(),
    certInfo(envFileValue('CONFIG_EDITOR_CERT_PATH') || ce.certPath),
    certInfo(envFileValue('HTTPS_CERT_PATH') || config.httpsCertPath),
    ftelnetCertInfo(),
    hasCertbot(),
    rebootEnabled && process.platform === 'linux' ? pm2StartupStatus() : Promise.resolve(null),
  ]);
  return {
    geoip: geoipStatus(),
    sshHostKey,
    certs: { editor: editorCert, redirect: redirectCert, ftelnet: ftelnetCert },
    certbotInstalled,
    domains: {
      editor: envFileValue('CONFIG_EDITOR_CERT_DOMAIN') || '',
      redirect: envFileValue('HTTPS_CERT_DOMAIN') || '',
      ftelnet: envFileValue('FTELNET_CERT_DOMAIN') || '',
    },
    ftelnetEnabled: envFileValue('FTELNET_ENABLED') === 'true',
    sshMode: envFileValue('SSH_MODE') || config.sshMode || 'off',
    platform: process.platform,
    rebootEnabled,
    pm2Startup,
  };
}

// ---------------------------------------------------------------------------
// /api/config — current values for the form
// ---------------------------------------------------------------------------
// Fast and synchronous except for hasPm2(), whose successful result is cached
// (warmed at startup — see startConfigEditorServer) so this stays non-blocking
// in practice; a not-yet-warmed or transiently-failed check just re-runs next
// call rather than wedging the result. Health data (ssh-keygen/openssl/certbot probes)
// lives behind the separate /api/health endpoint so a slow probe never delays
// the Settings sections or the header version — see buildHealth().
async function buildConfigPayload(session) {
  const secrets = security.readSecrets(session.username);
  const envPath = path.resolve(config.configEditor.envPath);
  let envText = '';
  try { envText = fs.readFileSync(envPath, 'utf-8'); } catch (_) {}
  const parsed = parseEnvText(envText);

  const sections = ENV_SCHEMA.map((sec) => ({
    name: sec.name,
    help: sec.help || null,
    icon: sec.icon || null,
    fields: sec.fields.map((f) => {
      const active = Object.prototype.hasOwnProperty.call(parsed.active, f.key);
      const rawValue = active ? parsed.active[f.key] : (f.required ? (parsed.commented[f.key] || f.def || '') : '');
      const isSecret = f.type === 'secret';
      return {
        key: f.key,
        type: f.type,
        label: f.label,
        help: f.help || null,
        helpLong: f.helpLong || null,
        required: !!f.required,
        masterOnly: MASTER_ONLY_KEYS.has(f.key),
        options: f.options || null,
        enabled: f.required ? true : active,
        // A secret's actual value never reaches the browser, for ANY
        // session (this used to send it in plaintext to every authenticated
        // role, including firewall_admin, even though the Management API
        // key it can hold has full admin power and bypasses MFA entirely -
        // found in review 2026-09-23). Write-only from here on, same as the
        // admin password itself: doSave() below treats a blank submission as
        // "leave the current key alone," not "clear it." hasValue tells the
        // UI whether one is already set, without revealing what it is.
        value: isSecret ? '' : rawValue,
        hasValue: isSecret ? !!rawValue : undefined,
        placeholder: !active ? (parsed.commented[f.key] || f.def || '') : '',
      };
    }),
  }));

  const files = {};
  for (const [name, p] of listFileTargets()) {
    const r = readFileSafe(p);
    files[name] = { path: p, content: r.content, exists: r.exists, masterOnly: MASTER_ONLY_FILES.has(name) };
  }

  // Additional listeners as saved on disk (not as running: an .env change
  // waiting for a restart can hold them back). `base` is the file text, sent
  // back on Save so an edit made elsewhere in the meantime is not overwritten.
  const lf = listenersFile.loadListeners();
  const listeners = {
    items: lf.listeners,
    base: lf.text,
    error: lf.error,
    status: listenerStatus(),
    types: listenersFile.TYPES,
    max: listenersFile.MAX_LISTENERS,
  };

  return {
    csrf: session.csrf,
    username: session.username,
    sections,
    files,
    listeners,
    status: {
      pid: process.pid,
      version: appVersion(),
      uptimeHuman: humanUptime(process.uptime()),
      pm2: await hasPm2(),
      envPath,
      ip: session.ip,
      role: session.role || 'master_admin',
      mfaEnabled: !!(secrets && secrets.mfa && secrets.mfa.enabled),
      backupCodesRemaining: secrets ? secrets.backupCodes.filter((c) => !c.usedAt).length : 0,
    },
  };
}

// ---------------------------------------------------------------------------
// /api/save
// Timestamped .env backups are kept in an ENVBACKUPS/ folder next to .env,
// newest ENV_BACKUPS_KEPT retained.
// ---------------------------------------------------------------------------
function pruneBackups(backupDir, base) {
  try {
    const backups = fs.readdirSync(backupDir)
      .filter((n) => n.startsWith(base + '.bak.'))
      .sort();
    while (backups.length > ENV_BACKUPS_KEPT) {
      fs.unlinkSync(path.join(backupDir, backups.shift()));
    }
  } catch (_) { /* best effort */ }
}

// Earlier versions wrote .env backups next to .env. Move any that are still
// there into the ENVBACKUPS folder so everything lives in one place.
function migrateLegacyBackups(dir, backupDir, base) {
  try {
    for (const n of fs.readdirSync(dir)) {
      if (!n.startsWith(base + '.bak.')) continue;
      try { fs.renameSync(path.join(dir, n), path.join(backupDir, n)); } catch (_) {}
    }
  } catch (_) { /* best effort */ }
}

async function handleSave(req, res, session) {
  if (!acquire(res, 'save')) return;
  try {
    await doSave(req, res, session);
  } finally {
    release('save');
  }
}

async function doSave(req, res, session) {
  let payload;
  try {
    payload = JSON.parse(await readBody(req));
  } catch (err) {
    return sendJson(res, 400, { error: 'Invalid request body' });
  }

  const envInput = (payload && payload.env) || {};
  const filesInput = (payload && payload.files) || {};
  // Each list file's text as the page loaded it (the browser sends these;
  // older API callers don't). Lets a save tell "the admin edited this" apart
  // from "the file changed on disk since the page loaded" - trigger auto-blocks
  // and "Whitelist my IP" append to these files while the page is open.
  const filesBase = (payload && payload.filesBase) || {};
  const diskList = new Map(listFileTargets().map(([name, p]) => [name, normalizeListText(readFileSafe(p).content)]));
  const listEdited = (name) => {
    const submitted = normalizeListText(filesInput[name]);
    return typeof filesBase[name] === 'string'
      ? submitted !== normalizeListText(filesBase[name])
      : submitted !== diskList.get(name);
  };

  const envPath = path.resolve(config.configEditor.envPath);
  const dir = path.dirname(envPath);
  const base = path.basename(envPath);

  let originalText = '';
  try { originalText = fs.readFileSync(envPath, 'utf-8'); }
  catch (err) {
    if (err.code !== 'ENOENT') return sendJson(res, 500, { error: 'Cannot read .env: ' + err.message });
  }
  const currentParsed = parseEnvText(originalText);

  // Build the update map from submitted schema fields only.
  const updates = {};
  for (const [key, entry] of Object.entries(envInput)) {
    if (!SCHEMA_KEYS.has(key)) continue;
    if (typeof entry !== 'object' || entry === null) continue;
    let value = entry.value == null ? '' : String(entry.value);
    // A secret field's real value is never sent to the browser (see
    // buildConfigPayload) — the UI always submits it back empty unless the
    // admin actually typed a new one. Blank here means "leave the current
    // key alone," not "clear it," same as leaving a password field blank —
    // substitute the value already on disk instead of overwriting it with
    // empty. To genuinely clear one, disable the field or hand-edit .env.
    if (value === '' && (SCHEMA_FIELDS.get(key) || {}).type === 'secret') {
      value = currentParsed.active[key] || '';
    }
    if (/[\r\n]/.test(value)) return sendJson(res, 400, { error: `${key} must not contain a newline` });
    const enabled = entry.required ? true : entry.enabled !== false;
    updates[key] = { value, enabled };
  }

  // What the form showed for a key before this save: the same value/enabled
  // pair buildConfigPayload sends, so a field the admin left alone always
  // compares equal (a required key missing from .env shows its default).
  const isChanged = (key) => {
    const f = SCHEMA_FIELDS.get(key);
    const active = Object.prototype.hasOwnProperty.call(currentParsed.active, key);
    const curEnabled = f.required ? true : active;
    const curValue = active ? currentParsed.active[key] : (f.required ? (currentParsed.commented[key] || f.def || '') : '');
    const u = updates[key];
    if (u.enabled !== curEnabled) return true;
    return u.enabled && u.value !== curValue;
  };

  if (session.role === 'firewall_admin') {
    const blockedKeys = Object.keys(updates).filter((k) => MASTER_ONLY_KEYS.has(k) && isChanged(k));
    const blockedFiles = [...MASTER_ONLY_FILES].filter((name) => typeof filesInput[name] === 'string' && listEdited(name));
    if (blockedKeys.length || blockedFiles.length) {
      return sendJson(res, 403, {
        error: 'Only a Global Admin account can change: ' + [...blockedKeys, ...blockedFiles].join(', '),
      });
    }
  }

  // A changed list-file path or log folder must stay inside the app folder.
  // Only CHANGED values are checked, so a box whose .env was hand-set to some
  // other location can still save everything else.
  for (const key of Object.keys(updates)) {
    const asDir = DIR_PATH_KEYS.has(key);
    if (!asDir && !LIST_PATH_KEYS.has(key)) continue;
    if (!updates[key].enabled || !updates[key].value || !isChanged(key)) continue;
    const err = appPathError(updates[key].value, asDir);
    if (err) return sendJson(res, 400, { error: `${key} ${err}.` });
    // The running process keeps using the OLD path until a restart, so an
    // edit to the same list in this save would land in the old file and the
    // new one would come up without it.
    const listName = LIST_KEY_FILE[key];
    if (listName && typeof filesInput[listName] === 'string' && listEdited(listName)) {
      return sendJson(res, 400, {
        error: `${key} is changing in this save, so edit that list after the restart — ` +
          'save the path change on its own first.',
      });
    }
  }

  const inlineErrors = inlineValidate(updates);
  if (inlineErrors.length) return sendJson(res, 400, { errors: inlineErrors });

  // Validate the trusted hosts text before we let it through.
  if (typeof filesInput.trustedhosts === 'string') {
    const check = trustedhosts.validateText(filesInput.trustedhosts);
    if (check.invalid.length) {
      return sendJson(res, 400, {
        error: 'trustedhosts.txt has unparseable lines: ' + check.invalid.slice(0, 5).join(', '),
      });
    }
  }

  // Same check for the API IP allowlist (same file format).
  if (typeof filesInput.apihosts === 'string') {
    const check = trustedhosts.validateText(filesInput.apihosts);
    if (check.invalid.length) {
      return sendJson(res, 400, {
        error: 'api-trustedhosts.txt has unparseable lines: ' + check.invalid.slice(0, 5).join(', '),
      });
    }
  }

  // Same check for the /status endpoint's IP allowlist (same file format).
  if (typeof filesInput.statushosts === 'string') {
    const check = trustedhosts.validateText(filesInput.statushosts);
    if (check.invalid.length) {
      return sendJson(res, 400, {
        error: 'status-trustedhosts.txt has unparseable lines: ' + check.invalid.slice(0, 5).join(', '),
      });
    }
  }

  // Validate the trigger patterns: reject unparseable lines and regexes that
  // backtrack pathologically (a ReDoS the scan would run against every caller).
  if (typeof filesInput.triggers === 'string') {
    let tv = { invalid: [], slow: [] };
    try { tv = require('./ipfilter').validateTriggerText(filesInput.triggers); } catch (_) {}
    if (tv.invalid && tv.invalid.length) {
      return sendJson(res, 400, {
        error: 'triggers.txt has unparseable lines: ' + tv.invalid.slice(0, 5).join(', '),
      });
    }
    if (tv.slow && tv.slow.length) {
      return sendJson(res, 400, {
        error: 'triggers.txt has a regex that backtracks dangerously (possible ReDoS): ' +
          tv.slow.slice(0, 3).join(', '),
      });
    }
  }

  // Decide each list file's new content up front, so a conflict refuses the
  // whole save before .env is touched. With a base from the page:
  //   - not edited               -> left alone (never rewritten from a stale copy)
  //   - disk unchanged since load -> the admin's text
  //   - disk only GREW since load -> the admin's text + the lines added since
  //                                  (auto-blocks, "Whitelist my IP")
  //   - disk changed otherwise   -> 409, reload and redo the edit
  // Without a base (Management API callers) the submitted text is the file.
  // Nothing between here and the writes below yields the event loop, so no
  // auto-block can land in between.
  const fileWrites = new Map();
  const conflicts = [];
  for (const [name] of listFileTargets()) {
    if (typeof filesInput[name] !== 'string') continue;
    const submitted = normalizeListText(filesInput[name]);
    if (typeof filesBase[name] !== 'string') { fileWrites.set(name, submitted); continue; }
    if (!listEdited(name)) continue;
    const baseText = normalizeListText(filesBase[name]);
    const disk = diskList.get(name);
    if (disk === baseText) fileWrites.set(name, submitted);
    else if (disk.startsWith(baseText)) fileWrites.set(name, submitted + disk.slice(baseText.length));
    else conflicts.push(name);
  }
  // Additional listeners (listeners.json). Same rules as a list file: only
  // written when the submitted list differs, and refused if the file changed
  // on disk since the page loaded (no merging - entries are not append-only).
  const lDisk = listenersFile.loadListeners();
  let listenersText = null; // new file text, or null = leave alone
  if (Array.isArray(payload && payload.listeners)) {
    const list = payload.listeners.map(listenersFile.normalizeListener);
    const text = listenersFile.serializeListeners(list);
    const current = lDisk.error ? lDisk.text : listenersFile.serializeListeners(lDisk.listeners);
    // A file that can't be read shows as an empty list. A save that left that
    // empty list alone (any other setting changed) must not replace the file:
    // it may hold real listeners with one typo, fixable by hand.
    const untouchedBroken = lDisk.error && !list.length && payload.listenersBase === lDisk.text;
    if (text !== current && !untouchedBroken) {
      const lErrors = listenersFile.validateListeners(list);
      if (lErrors.length) return sendJson(res, 400, { errors: lErrors });
      if (typeof payload.listenersBase === 'string' && payload.listenersBase !== lDisk.text) conflicts.push('listeners');
      listenersText = text;
    }
  }

  if (conflicts.length) {
    return sendJson(res, 409, {
      error: `${conflicts.join(', ')} changed on disk since this page loaded. Nothing was saved — ` +
        'reload the page and make your edit again.',
    });
  }

  let newText;
  try {
    newText = applyEnvUpdates(originalText, updates);
  } catch (err) {
    return sendJson(res, 400, { error: err.message });
  }

  // Back up (into ENVBACKUPS/), then write - only when .env actually changes.
  // A Save that only edits a list file used to rewrite .env anyway and make an
  // identical backup each time, and since only the newest backups are kept,
  // routine list edits pushed out the ones worth having.
  const envChanged = newText !== originalText;
  const listenersChanged = listenersText !== null;
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const backupDir = path.join(dir, ENV_BACKUP_DIRNAME);
  const backupPath = path.join(backupDir, `${base}.bak.${stamp}`);
  let backupMade = false;
  const lFile = listenersFile.LISTENERS_FILE;
  const lBase = path.basename(lFile);
  const lHadFile = fs.existsSync(lFile);
  const restoreListeners = () => {
    try {
      if (lHadFile) fs.writeFileSync(lFile, lDisk.text, { mode: SECRET_FILE_MODE });
      else fs.unlinkSync(lFile);
    } catch (_) {}
  };
  if (listenersChanged) {
    try {
      if (lHadFile) {
        fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
        const lb = path.join(backupDir, `${lBase}.bak.${stamp}`);
        fs.copyFileSync(lFile, lb);
        chmodQuiet(lb, SECRET_FILE_MODE);
        pruneBackups(backupDir, lBase);
      }
      fs.writeFileSync(lFile, listenersText, { mode: SECRET_FILE_MODE });
      chmodQuiet(lFile, SECRET_FILE_MODE);
    } catch (err) {
      return sendJson(res, 500, { error: 'Write failed (listeners.json): ' + err.message });
    }
  }
  // Listeners alone still get the fresh-process check below: it is what
  // compares their ports with the ones .env opens.
  if (envChanged || listenersChanged) {
    if (envChanged) {
      try {
        if (originalText !== '') {
          fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
          migrateLegacyBackups(dir, backupDir, base);
          fs.copyFileSync(envPath, backupPath);
          chmodQuiet(backupPath, SECRET_FILE_MODE);
          backupMade = true;
        }
        fs.writeFileSync(envPath, newText, { mode: SECRET_FILE_MODE });
        chmodQuiet(envPath, SECRET_FILE_MODE); // mode: only applies on create; enforce on overwrite too
      } catch (err) {
        if (listenersChanged) restoreListeners();
        return sendJson(res, 500, { error: 'Write failed: ' + err.message });
      }
    }

    // Authoritative validation: a fresh process loading the new file. The child
    // must see the file's values, not this process's — dotenv does not override
    // an env var that is already set, and every key that was in .env at startup
    // is still in our process.env. Strip every key either .env mentions so the
    // child's dotenv repopulates them from the new file (a key the user removed
    // then reads as unset, which is what we want to validate).
    const staleKeys = new Set(SCHEMA_KEYS);
    for (const src of [originalText, newText]) {
      for (const line of src.split(/\r?\n/)) {
        const m = line.match(ENV_LINE_RE);
        if (m) staleKeys.add(m[3]);
      }
    }
    const childEnv = {};
    for (const [k, v] of Object.entries(process.env)) {
      if (!staleKeys.has(k)) childEnv[k] = v;
    }
    childEnv.DOTENV_CONFIG_QUIET = 'true';

    try {
      execFileSync(process.execPath, ['-e', 'require("./config").validateConfig()'], {
        cwd: __dirname,
        stdio: 'pipe',
        timeout: 8000,
        env: childEnv,
      });
    } catch (err) {
      // Put back exactly what this save wrote - never touch an .env it left alone.
      if (envChanged) {
        if (backupMade) {
          try { fs.copyFileSync(backupPath, envPath); } catch (_) {}
        } else {
          try { fs.unlinkSync(envPath); } catch (_) {}
        }
      }
      if (listenersChanged) restoreListeners();
      pruneBackups(backupDir, base);
      const detail = extractValidationErrors(err);
      const what = [envChanged ? '.env' : null, listenersChanged ? 'listeners' : null].filter(Boolean).join(' and ');
      return sendJson(res, 400, { error: `Configuration rejected, ${what} restored:\n` + detail });
    }

    pruneBackups(backupDir, base);
  }

  // A list whose path just changed: if nothing is at the new path yet, start
  // it with the current list, so the restart doesn't come up with an empty
  // one (an empty Trusted Hosts list locks everyone out of this editor).
  const fileResults = {};
  for (const [key, listName] of Object.entries(LIST_KEY_FILE)) {
    const u = updates[key];
    if (!u || !u.enabled || !u.value || !isChanged(key)) continue;
    const abs = path.resolve(u.value);
    if (fs.existsSync(abs)) continue;
    try {
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, diskList.get(listName), { mode: SECRET_FILE_MODE });
      chmodQuiet(abs, SECRET_FILE_MODE);
      fileResults[`${listName}-new-path`] = `created ${u.value} from the current list`;
    } catch (err) {
      fileResults[`${listName}-new-path`] = `error: could not create ${u.value}: ${err.message}`;
    }
  }

  // Write the list files after the .env passes.
  for (const [name, target] of listFileTargets()) {
    if (typeof filesInput[name] !== 'string') continue;
    if (!fileWrites.has(name)) { fileResults[name] = 'unchanged'; continue; }
    // Same rule as a changed path above, applied to the path actually being
    // written - covers a .env hand-edited to point somewhere unsafe.
    const pathErr = appPathError(target, false);
    if (pathErr) {
      fileResults[name] = `error: not written — ${target} ${pathErr}`;
      fileWrites.delete(name);
      continue;
    }
    try {
      const text = fileWrites.get(name);
      const abs = path.resolve(target);
      fs.writeFileSync(abs, text, { mode: SECRET_FILE_MODE });
      chmodQuiet(abs, SECRET_FILE_MODE);
      fileResults[name] = 'saved';
    } catch (err) {
      fileResults[name] = 'error: ' + err.message;
    }
  }

  // Reload the trusted-host allowlist so the change takes effect immediately.
  loadedTrustedHosts = trustedhosts.loadTrustedHosts(config.configEditor.trustedHostsPath);
  // Same for the API IP allowlist.
  loadedApiHosts = trustedhosts.loadTrustedHosts(config.api.trustedHostsPath);
  // Same for the /status endpoint's IP allowlist.
  loadedStatusHosts = trustedhosts.loadTrustedHosts(config.status.trustedHostsPath);

  // Reload the ipfilter list files that changed, so edits apply without a restart.
  try {
    const ipf = require('./ipfilter').getIPFilter();
    if (ipf) {
      if (fileWrites.has('whitelist') && ipf.reloadWhitelist) ipf.reloadWhitelist();
      if (fileWrites.has('blocklist') && ipf.reloadBlocklist) ipf.reloadBlocklist();
      if (fileWrites.has('triggers') && ipf.reloadTriggers) ipf.reloadTriggers();
    }
  } catch (_) { /* ipfilter not ready — restart will pick it up */ }
  // Trusted Hosts protects addresses from the kernel block push, so a change
  // there must reconcile too (the list reloads above only cover ipfilter's).
  ufwBlocks.requestSync();
  // Trusted Hosts (and the API/Status lists) decide who the editor and admin
  // SSH port rules admit. .env changes only take effect after a restart, and
  // the startup run picks those up.
  requestUfwAutoApply('settings saved');
  // The kernel rate limit exempts Trusted Hosts and the Whitelist.
  ufwRateLimit.requestSync('settings saved');

  // Additional listeners apply now - unless .env changed too, since its
  // ports only change at the restart and the listeners were checked against
  // the new ones (a port moved from .env to a listener would not bind yet).
  let listenersApplied = false;
  if (listenersChanged && !envChanged && firewallInstance && firewallInstance.applyListeners) {
    firewallInstance.applyListeners();
    ufwRateLimit.requestSync('listeners changed'); // their ports are rate-limited too
    listenersApplied = true;
  }

  log.warn(`Config saved by "${sanitizeForLog(session.username)}" from ${clientIp(req)}` +
    (listenersChanged ? ' (additional listeners changed)' : ''));

  return sendJson(res, 200, {
    ok: true,
    backup: backupMade ? `${ENV_BACKUP_DIRNAME}/${path.basename(backupPath)}` : null,
    // .env changes need a restart; list files are reloaded live above.
    envChanged,
    listenersChanged,
    listenersApplied,
    files: fileResults,
    trustedHostCount: loadedTrustedHosts.entries.length,
  });
}

// ---------------------------------------------------------------------------
// session persistence across a restart
// The restart button can carry the current admin session over the pm2 restart
// so the admin is not bounced to the login screen. Sessions are written to a
// root-only file next to .env and read back exactly once, at startup.
// ---------------------------------------------------------------------------
function persistSessions() {
  try {
    const out = [];
    for (const [token, s] of sessions) {
      out.push({ token, username: s.username, ip: s.ip, created: s.created, lastSeen: s.lastSeen, csrf: s.csrf,
        mfaVerified: !!s.mfaVerified, role: s.role, mfaSetupRequired: !!s.mfaSetupRequired });
    }
    fs.writeFileSync(SESSION_STORE, JSON.stringify({ savedAt: Date.now(), sessions: out }), { mode: 0o600 });
    return out.length;
  } catch (err) {
    log.warn(`Config editor: could not persist sessions — ${err.message}`);
    return 0;
  }
}

function loadPersistedSessions() {
  let raw;
  try {
    raw = fs.readFileSync(SESSION_STORE, 'utf-8');
  } catch (_) {
    return 0; // nothing to restore
  }
  // Single-use: delete immediately so a later crash-restart can't resurrect them.
  try { fs.unlinkSync(SESSION_STORE); } catch (_) {}

  let data;
  try { data = JSON.parse(raw); } catch (_) { return 0; }
  const now = Date.now();
  let restored = 0;
  for (const s of (data.sessions || [])) {
    if (!s || !TOKEN_RE.test(String(s.token || '')) || !TOKEN_RE.test(String(s.csrf || ''))) continue;
    if (!Number.isFinite(s.lastSeen) || !Number.isFinite(s.created)) continue;
    if (now - s.lastSeen > config.configEditor.sessionTimeoutMs) continue;
    if (now - s.created > ABSOLUTE_SESSION_MS) continue;
    sessions.set(s.token, {
      username: String(s.username || ''),
      ip: String(s.ip || ''),
      created: s.created,
      lastSeen: s.lastSeen,
      csrf: s.csrf,
      // Preserve MFA-verified status across the carry-over: this is the same
      // already-authenticated admin restarting their own firewall, not a new
      // login, so it should not re-challenge for MFA. Defaults to false (the
      // safer state) for an older persisted session that predates this field.
      mfaVerified: !!s.mfaVerified,
      // Anything but a current role name (a pre-roles or pre-rename session,
      // or a damaged file) comes back with the LEAST access; that admin can
      // sign in again to get their account's real role.
      role: security.ROLES.includes(s.role) ? s.role : 'firewall_admin',
      // Same reasoning: an older persisted session predates mfaRequired
      // entirely, so false (no forced enrollment) is the accurate default,
      // not just the "safe" one.
      mfaSetupRequired: !!s.mfaSetupRequired,
    });
    restored++;
  }
  return restored;
}

// ---------------------------------------------------------------------------
// /api/restart
// ---------------------------------------------------------------------------
// The pm2 command is a child of this process, and pm2 stops a whole process
// tree - so a restart that WORKS ends our own pm2 command with a signal, which
// execFile reports as an error. A real failure has an exit code instead, and
// our own timeout sets `killed`.
function stoppedByOwnRestart(err) {
  return !err.killed && (err.signal === 'SIGINT' || err.signal === 'SIGTERM');
}

async function handleRestart(req, res, session) {
  if (!acquire(res, 'restart')) return;
  const name = config.configEditor.pm2AppName || 'bbsfirewall';

  let keepSession = true;
  try {
    const body = JSON.parse(await readBody(req) || '{}');
    if (body && body.keepSession === false) keepSession = false;
  } catch (_) { /* default keepSession = true */ }

  if (!(await hasPm2())) {
    release('restart');
    return sendJson(res, 200, {
      ok: true,
      restarting: false,
      message: 'pm2 was not found on this host. Restart BBSFirewall manually to apply .env changes.',
    });
  }
  // Lock stays held: the process is about to exit, which clears it anyway.

  let carried = 0;
  if (keepSession) {
    carried = persistSessions();
  } else {
    try { fs.unlinkSync(SESSION_STORE); } catch (_) {}
    // Log this admin out NOW, not just on the next process's empty session
    // map — the old process keeps running for a few seconds while pm2 tears
    // it down (see stopConfigEditorServer's comment), and without this it
    // stays fully authenticated on any request that reaches it during that
    // window, which is the opposite of what "don't keep me signed in" asked
    // for. Only this one session is touched, not the whole Map, so it can't
    // reintroduce the false-401 bug that removing the blanket clear fixed.
    destroySession(req);
  }

  log.warn(`Restart requested by "${sanitizeForLog(session.username)}" from ${clientIp(req)} ` +
    `(pm2 restart ${name}, keepSession=${keepSession})`);
  sendJson(res, 200, {
    ok: true,
    restarting: true,
    keepSession,
    message: keepSession
      ? `Restarting "${name}". Your session will carry over — the page reconnects on its own in a few seconds.`
      : `Restarting "${name}". You will be signed out; sign in again in a few seconds.`,
  });

  // Fire after the response has flushed — this also restarts the editor itself.
  setTimeout(() => {
    execFile('pm2', ['restart', name, '--update-env'], { timeout: 20000 }, (err) => {
      if (err && !stoppedByOwnRestart(err)) {
        log.error(`pm2 restart failed: ${err.message}`);
        release('restart'); // let the admin try again; we did not actually restart
      }
    });
  }, 750);
}

// ---------------------------------------------------------------------------
// /api/reboot — Global Admin only, full OS-level reboot (v1.4).
// Meaningfully higher blast radius than
// /api/restart above: that one restarts the pm2 process, which is always
// SSH-recoverable within seconds; this one reboots the whole host, which is
// unreachable for minutes and — if pm2 doesn't actually resurrect
// BBSFirewall on boot — can need the hosting provider's own console to
// recover. A provider-role recovery tool for unsticking a box that an app
// restart hasn't fixed, not a customer-facing button: gated to
// requireMasterAdmin, OFF by default behind its own REBOOT_ENABLED opt-in
// (config.configEditor.rebootEnabled — same "opt-in feature flag" shape as
// API_ENABLED/SSH_ENABLED/TRIGGER_BLOCK_ENABLED elsewhere in this file),
// requires the caller to type the literal string "REBOOT" (checked
// server-side, not just a disabled button client-side), refuses on a
// non-Linux host, and hard-blocks (no override) unless pm2StartupStatus().ok
// confirms an enabled AND active pm2 boot service — the whole point of the
// check being that a reboot with no working boot service silently turns
// "unstick the box" into "take it down permanently until someone reaches it
// another way." Browser session lane only (not on the Management API) — same
// reasoning as /api/security/*: this wants an interactive typed confirmation
// in front of it, not something a leaked API key can fire with no friction.
// ---------------------------------------------------------------------------
async function handleRebootServer(req, res, session) {
  if (!requireMasterAdmin(res, session)) return;
  if (!acquire(res, 'reboot')) return;

  if (!config.configEditor.rebootEnabled) {
    release('reboot');
    return sendJson(res, 403, {
      error: 'Server reboot is disabled. Enable "Allow full server reboot" in System › Admin ' +
        'access and restart BBSFirewall to turn it on.',
    });
  }

  if (process.platform !== 'linux') {
    release('reboot');
    return sendJson(res, 400, {
      error: `Server reboot is only supported on Linux hosts (this host reports "${process.platform}").`,
    });
  }

  let body;
  try { body = JSON.parse(await readBody(req) || '{}'); } catch (_) { body = {}; }
  if (String(body.confirm || '') !== 'REBOOT') {
    release('reboot');
    return sendJson(res, 400, { error: 'Type REBOOT to confirm.' });
  }

  const pm2Startup = await pm2StartupStatus();
  if (!pm2Startup.ok) {
    release('reboot');
    return sendJson(res, 400, {
      error: 'No enabled, running pm2 boot service was found on this host (pm2 startup). Rebooting ' +
        'now would not reliably bring BBSFirewall back up. Run "pm2 startup" (follow its printed ' +
        'command) and "pm2 save" on the host, then try again.',
      pm2Startup,
    });
  }
  // Lock stays held deliberately: the host is about to go down, which clears
  // it anyway, same reasoning as handleRestart above.

  if (pm2Startup.appSaved === false || pm2Startup.appSaved === null) {
    log.warn(`Reboot proceeding for "${sanitizeForLog(session.username)}" but pm2's saved process ` +
      `list does not confirm "${pm2Startup.appName}" will be resurrected (appSaved=${pm2Startup.appSaved}) ` +
      '— consider running "pm2 save" on the host.');
  }
  log.warn(`FULL SERVER REBOOT requested by "${sanitizeForLog(session.username)}" ` +
    `(role ${session.role}) from ${clientIp(req)} — pm2Startup=${JSON.stringify(pm2Startup)} ` +
    '— executing "shutdown -r now" in 750ms');
  sendJson(res, 200, {
    ok: true,
    rebooting: true,
    message: 'Rebooting the server now. The whole host will be unreachable for a few minutes — ' +
      'there is no way to confirm success from here, so check back shortly.',
  });

  // Fire after the response has flushed, same pattern as handleRestart.
  setTimeout(() => {
    execFile('shutdown', ['-r', 'now'], { timeout: 10000 }, (err) => {
      if (err) {
        log.error(`Server reboot command failed: ${err.message}`);
        release('reboot'); // let the admin try again; the host did not actually reboot
      }
    });
  }, 750);
}

// ---------------------------------------------------------------------------
// shell-backed actions (Tools tab): run a command, capture output, return it.
// ---------------------------------------------------------------------------
function runAction(file, args, opts, cb) {
  const started = Date.now();
  execFile(file, args, {
    cwd: __dirname,
    timeout: (opts && opts.timeout) || ACTION_TIMEOUT_MS,
    maxBuffer: 4 * 1024 * 1024,
    env: { ...process.env, DOTENV_CONFIG_QUIET: 'true' },
  }, (err, stdout, stderr) => {
    const output = ((stdout || '') + (stderr || '')).replace(/\x1b\[[0-9;]*m/g, '');
    cb({
      ok: !err,
      exitCode: err ? (err.code == null ? -1 : err.code) : 0,
      timedOut: !!(err && err.killed),
      ms: Date.now() - started,
      output: output.trim(),
    });
  });
}

// Like runAction, but the command is not left as a child of this process: pm2
// stops a whole process tree, so a restart part-way through (another admin, a
// renewal hook) would otherwise kill certbot with it. The launcher shell exits
// at once, and the exit code comes back through a file.
const DETACHED_LAUNCHER = 'd=$1; shift; ' +
  '( "$@" >"$d/out" 2>&1 </dev/null; echo $? >"$d/rc.tmp"; mv "$d/rc.tmp" "$d/rc" ) &';

function runDetachedAction(file, args, opts, cb) {
  if (process.platform === 'win32') return runAction(file, args, opts, cb);
  const started = Date.now();
  const timeout = (opts && opts.timeout) || ACTION_TIMEOUT_MS;
  let dir = null;
  let child = null;
  let timer = null;
  let finished = false;
  const finish = (exitCode, timedOut, error) => {
    if (finished) return;
    finished = true;
    clearInterval(timer);
    let output = error || '';
    try { output = fs.readFileSync(path.join(dir, 'out'), 'utf8') + output; } catch (_) {}
    try { if (dir) fs.rmSync(dir, { recursive: true, force: true }); } catch (_) {}
    cb({
      ok: exitCode === 0,
      exitCode,
      timedOut,
      ms: Date.now() - started,
      output: output.replace(/\x1b\[[0-9;]*m/g, '').trim(),
    });
  };
  try {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bbsfw-action-'));
    child = spawn('sh', ['-c', DETACHED_LAUNCHER, 'sh', dir, file, ...args], {
      cwd: __dirname,
      detached: true, // own process group, so a timeout can stop all of it
      stdio: 'ignore',
      env: { ...process.env, DOTENV_CONFIG_QUIET: 'true', ...(opts && opts.env) },
    });
  } catch (err) {
    return finish(-1, false, err.message);
  }
  child.on('error', (err) => finish(-1, false, err.message));
  timer = setInterval(() => {
    let rc = '';
    try { rc = fs.readFileSync(path.join(dir, 'rc'), 'utf8').trim(); } catch (_) {}
    if (rc) return finish(Number(rc), false);
    if (Date.now() - started > timeout) {
      try { process.kill(-child.pid, 'SIGTERM'); } catch (_) {}
      finish(-1, true, '\nTimed out.');
    }
  }, 300);
}

// ---------------------------------------------------------------------------
// /api/geoip  { action: 'download' | 'update' }
// ---------------------------------------------------------------------------
async function handleGeoip(req, res, session) {
  if (!acquire(res, 'geoip')) return;
  let action = 'download';
  try {
    const b = JSON.parse(await readBody(req) || '{}');
    if (b && b.action === 'update') action = 'update';
  } catch (_) {}

  if (!(envFileValue('MAXMIND_LICENSE_KEY') || '').trim()) {
    release('geoip');
    return sendJson(res, 400, {
      error: 'Set MAXMIND_LICENSE_KEY in the Country Blocking section and Save before downloading the database.',
    });
  }

  const args = ['download-geoip.js'];
  if (action === 'update') args.push('--force');

  log.warn(`GeoIP ${action} requested by "${sanitizeForLog(session.username)}" from ${clientIp(req)}`);
  runAction(process.execPath, args, { timeout: ACTION_TIMEOUT_MS }, async (r) => {
    release('geoip');
    if (r.ok) {
      try {
        await require('./geoip').reloadGeoIP();
        r.output += '\n\nGeoIP database reloaded into the running firewall.';
      } catch (e) {
        r.output += `\n\nDownloaded, but live reload failed (${e.message}). Restart to load it.`;
      }
    }
    sendJson(res, r.ok ? 200 : 400, {
      ok: r.ok,
      action,
      exitCode: r.exitCode,
      output: r.output,
      geoip: geoipStatus(),
    });
  });
}

// ---------------------------------------------------------------------------
// /api/sshkey  { overwrite?: bool, type?: 'rsa' | 'ed25519' }
// ---------------------------------------------------------------------------
async function handleSshKey(req, res, session) {
  if (!requireGlobalAdmin(res, session)) return;
  if (!acquire(res, 'sshkey')) return;
  let overwrite = false;
  let type = 'rsa';
  try {
    const b = JSON.parse(await readBody(req) || '{}');
    if (b && b.overwrite === true) overwrite = true;
    if (b && b.type === 'ed25519') type = 'ed25519';
  } catch (_) {}

  const keyPath = path.resolve(envFileValue('SSH_HOST_KEY') || config.sshHostKey || './ssh_host_key');

  // This handler deletes keyPath (+ .pub) before generating. Refuse to point
  // that at anything outside the app directory or at a source/config file — a
  // typo'd SSH_HOST_KEY should never let the button delete .env or a .js file.
  const relToApp = path.relative(__dirname, keyPath);
  const bad = relToApp.startsWith('..') || path.isAbsolute(relToApp) ||
    /\.(env|js|json|sh|pem|cjs|mjs)$/i.test(path.basename(keyPath)) ||
    path.basename(keyPath).startsWith('.env');
  if (bad) {
    release('sshkey');
    return sendJson(res, 400, {
      error: `Refusing to use SSH_HOST_KEY path "${keyPath}". Set it to a plain filename ` +
        `inside the BBSFirewall directory (e.g. ./ssh_host_key) and Save first.`,
    });
  }

  if (fs.existsSync(keyPath) && !overwrite) {
    release('sshkey');
    return sendJson(res, 409, {
      error: `A host key already exists at ${keyPath}. Re-run with "overwrite" to replace it (existing SSH clients will see a changed host key).`,
      sshHostKey: await sshHostKeyStatus(),
    });
  }

  try {
    if (fs.existsSync(keyPath)) fs.unlinkSync(keyPath);
    if (fs.existsSync(keyPath + '.pub')) fs.unlinkSync(keyPath + '.pub');
    const dir = path.dirname(keyPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  } catch (err) {
    release('sshkey');
    return sendJson(res, 500, { error: `Could not clear the old key: ${err.message}` });
  }

  const args = type === 'ed25519'
    ? ['-t', 'ed25519', '-N', '', '-C', 'bbsfirewall-host-key', '-f', keyPath]
    : ['-t', 'rsa', '-b', '3072', '-m', 'PEM', '-N', '', '-C', 'bbsfirewall-host-key', '-f', keyPath];

  log.warn(`SSH host key (${type}) generation requested by "${sanitizeForLog(session.username)}" from ${clientIp(req)}`);
  runAction('ssh-keygen', args, { timeout: 30000 }, async (r) => {
    release('sshkey');
    if (r.ok) {
      try { fs.chmodSync(keyPath, 0o600); } catch (_) {}
      invalidateHealthCache();
    }
    sendJson(res, r.ok ? 200 : 500, {
      ok: r.ok,
      output: r.output || (r.ok ? `Host key written to ${keyPath}` : 'ssh-keygen failed'),
      sshHostKey: await sshHostKeyStatus(),
      note: r.ok ? 'Set SSH_MODE=terminate (if not already) and restart to use it.' : undefined,
    });
  });
}

// ---------------------------------------------------------------------------
// /api/cert  { target: 'editor' | 'redirect' }
// Runs the matching setup script in Let's Encrypt mode. The scripts install
// certbot themselves if it is missing.
// ---------------------------------------------------------------------------
async function handleCert(req, res, session) {
  if (!acquire(res, 'cert')) return;
  let target = 'editor';
  try {
    const b = JSON.parse(await readBody(req) || '{}');
    if (b && (b.target === 'redirect' || b.target === 'ftelnet')) target = b.target;
  } catch (_) {}

  const PREFIX = { editor: 'CONFIG_EDITOR_CERT', redirect: 'HTTPS_CERT', ftelnet: 'FTELNET_CERT' }[target];
  const domain = (envFileValue(PREFIX + '_DOMAIN') || '').trim();
  const email = (envFileValue(PREFIX + '_EMAIL') || '').trim();

  if (!domain) {
    release('cert');
    return sendJson(res, 400, {
      error: {
        editor: 'Set CONFIG_EDITOR_CERT_DOMAIN in the Config Editor section and Save first.',
        redirect: 'Set HTTPS_CERT_DOMAIN in the Web Redirect section and Save first.',
        ftelnet: 'Set FTELNET_CERT_DOMAIN in the fTelnet Web Terminal section and Save first.',
      }[target],
    });
  }
  if (!/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(domain)) {
    release('cert');
    return sendJson(res, 400, { error: `"${domain}" does not look like a hostname.` });
  }
  if (email && !/^[^\s@"]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(email)) {
    release('cert');
    return sendJson(res, 400, { error: `"${email}" does not look like an email address.` });
  }

  const script = target === 'editor' ? 'setup-config-cert.sh' : 'setup-certs.sh';
  const args = [script, domain];
  if (email) args.push('--email', email);
  if (target === 'ftelnet') args.push('--ftelnet');

  log.warn(`Let's Encrypt issuance for ${target} (${domain}) requested by "${sanitizeForLog(session.username)}" from ${clientIp(req)}`);
  // The cert file the running listener loads. Comparing it before and after
  // tells a real reissue apart from certbot's "not yet due for renewal" no-op,
  // which also exits 0.
  // For fTelnet that is the copy setup-certs.sh --ftelnet writes; the proxy
  // itself loads it within a minute (FTELNET_CERT_PATH unset).
  const certPath = {
    editor: envFileValue('CONFIG_EDITOR_CERT_PATH') || config.configEditor.certPath,
    redirect: envFileValue('HTTPS_CERT_PATH') || config.httpsCertPath,
    ftelnet: './certs/ftelnet/fullchain.pem',
  }[target];
  const keyPath = {
    editor: envFileValue('CONFIG_EDITOR_KEY_PATH') || config.configEditor.keyPath,
    redirect: envFileValue('HTTPS_KEY_PATH') || config.httpsKeyPath,
    ftelnet: './certs/ftelnet/privkey.pem',
  }[target];
  const readCert = () => { try { return fs.readFileSync(path.resolve(certPath)); } catch (_) { return null; } };
  const certBefore = readCert();

  runDetachedAction('bash', args, { timeout: ACTION_TIMEOUT_MS, env: { BBSFW_SKIP_RESTART: '1' } }, async (r) => {
    release('cert');
    if (r.ok) invalidateHealthCache();
    if (r.ok) {
      const certAfter = readCert();
      const label = { editor: 'the editor', redirect: 'the port-443 redirect', ftelnet: 'the fTelnet proxy' }[target];
      if (certBefore && certAfter && certBefore.equals(certAfter)) {
        r.output += `\n\nThe certificate did not change, so there was nothing new to load into ${label}.`;
      } else if (target === 'ftelnet') {
        const custom = envFileValue('FTELNET_CERT_PATH');
        r.output += custom
          ? `\n\nCertificate issued to certs/ftelnet/. FTELNET_CERT_PATH is set to ${custom}, so the proxy keeps using that one; clear it to use this certificate.`
          : '\n\nCertificate issued. The fTelnet proxy loads it within a minute — no restart needed.';
      } else {
        const reloaded = target === 'editor'
          ? reloadEditorCert()
          : webRedirect.reloadHttpsCert(certPath, keyPath);
        r.output += reloaded
          ? `\n\nNew certificate loaded into ${label} — no restart needed.`
          : `\n\nCertificate issued. Restart the firewall to load it into ${label}.`;
      }
    }
    const health = await buildHealth();
    sendJson(res, r.ok ? 200 : 400, {
      ok: r.ok,
      target,
      domain,
      exitCode: r.exitCode,
      certbotInstalled: health.certbotInstalled,
      output: r.output || (r.ok ? 'done' : 'certbot failed — see console output above'),
      health,
    });
  });
}

// ---------------------------------------------------------------------------
// UFW shared state computation — used by both /api/ufw/preview and
// /api/ufw/apply so they can never diverge on what "current" and "desired"
// mean. Always re-reads live ufw state and recomputes from the CURRENT
// config on every call — apply must never act on a diff the client merely
// remembers from an earlier preview (config or the live rules could have
// changed in between). Returns either { error, status, ...partial } for a
// non-fatal "here's why there's nothing to show" case, or the full state.
// ---------------------------------------------------------------------------
async function computeUfwState() {
  if (!config.ufw.enabled) {
    return { ok: false, status: 200, body: { enabled: false } };
  }

  const available = await ufw.hasUfw();
  if (!available) {
    return { ok: false, status: 200, body: { enabled: true, available: false, error: 'ufw is not installed on this host.' } };
  }

  let current;
  try {
    current = await ufw.getCurrentRules();
  } catch (err) {
    return { ok: false, status: 500, body: { enabled: true, available: true, error: `Could not read ufw status: ${err.message}` } };
  }

  if (!current.active) {
    return {
      ok: false, status: 200,
      body: {
        enabled: true, available: true, ufwActive: false,
        error: 'ufw is installed but not enabled on this host. Enable it yourself first — ' +
          'BBSFirewall never turns ufw on or off, only manages rules within an already-active ufw.',
      },
    };
  }

  const adminPort = config.ufw.adminSshPort;
  const ipv6Supported = ufw.hasIpv6Support();
  const desired = ufw.desiredRules(config, Object.assign(ufwDesiredOpts(), { ipv6Supported }));
  const diff = ufw.diffRules(current.rules, desired);

  // Safety rail: a diff must never be allowed to leave the admin SSH port
  // without an allow/limit rule. Since
  // desiredRules() only omits that rule when adminTrustedHosts ends up empty
  // (typically an empty trustedhosts.txt), checking "does desired contain a
  // rule for this port" catches both an unset port AND an empty trust list in
  // one place, rather than re-deriving the same condition two different ways.
  const adminRuleOk = !adminPort || desired.some((r) => r.to === `${adminPort}/tcp`);
  // ...and a diff must never strip the last rule from a port sshd is
  // actually listening on (see ufw.sshdLockoutRemovals).
  const sshdPorts = await ufw.listeningSshdPorts();
  const sshdLockout = ufw.sshdLockoutRemovals(diff, desired, sshdPorts);

  return {
    ok: true,
    status: 200,
    body: {
      enabled: true,
      available: true,
      ufwActive: true,
      adminSshPort: adminPort,
      adminRuleOk,
      sshdPorts, // null = could not be determined on this host
      sshdLockout,
      ipv6Supported,
      current: current.rules.filter((r) => r.comment === ufw.TAG),
      desired,
      diff,
      inSync: diff.toAdd.length === 0 && diff.toRemove.length === 0,
    },
  };
}

// ---------------------------------------------------------------------------
// /api/ufw/preview — Global Admin only, read-only. Phase 1 (see ufw.js):
// reports drift between the
// host's current tagged ufw rules and what BBSFirewall's config would want,
// but never applies anything. Browser session lane only, same reasoning as
// /api/reboot: an action this shaped deserves an interactive admin looking
// at a diff, not a bare API key.
// ---------------------------------------------------------------------------
async function handleUfwPreview(req, res, session) {
  if (!requireMasterAdmin(res, session)) return;
  const state = await computeUfwState();
  return sendJson(res, state.status, state.body);
}

// ---------------------------------------------------------------------------
// /api/ufw/apply — Global Admin only, mutating. Requires typing "APPLY" to
// confirm (same UX pattern as /api/reboot's "REBOOT"), and always recomputes
// the diff fresh server-side rather than trusting anything the client saw in
// an earlier preview — see computeUfwState()'s own comment for why. Hard
// refuses if adminRuleOk is false: the whole point of the admin-port safety
// rail is that this check runs immediately before the one action that could
// act on its absence, not just at preview time where a refusal is easy to
// shrug off and click past anyway (there's no "past" to click here — preview
// and apply are two different requests).
// ---------------------------------------------------------------------------
async function handleUfwApply(req, res, session) {
  if (!requireMasterAdmin(res, session)) return;
  if (!acquire(res, 'ufw')) return;

  let body;
  try { body = JSON.parse(await readBody(req) || '{}'); } catch (_) { body = {}; }
  if (String(body.confirm || '') !== 'APPLY') {
    release('ufw');
    return sendJson(res, 400, { error: 'Type APPLY to confirm.' });
  }

  const state = await computeUfwState();
  if (!state.ok) {
    release('ufw');
    return sendJson(res, state.status, state.body);
  }
  if (!state.body.adminRuleOk) {
    release('ufw');
    return sendJson(res, 400, {
      error: `Refusing: the computed rule set would leave the admin SSH port (${state.body.adminSshPort}) ` +
        'without an allow/limit rule — check Trusted Hosts is not empty, then try again.',
    });
  }
  if (state.body.sshdLockout.length) {
    release('ufw');
    const ports = [...new Set(state.body.sshdLockout.map((r) => r.to))].join(', ');
    return sendJson(res, 400, {
      error: `Refusing: this would remove the only BBSFirewall rule for ${ports}, where sshd is listening ` +
        'right now. Move sshd to the new admin port (or set Admin SSH port back) first, then apply.',
    });
  }
  if (state.body.inSync) {
    release('ufw');
    return sendJson(res, 200, { ok: true, applied: false, message: 'Already in sync — nothing to apply.' });
  }

  const diff = state.body.diff;
  log.warn(`UFW apply requested by "${sanitizeForLog(session.username)}" from ${clientIp(req)} — ` +
    `${diff.toAdd.length} to add, ${diff.toRemove.length} to remove: ${JSON.stringify(diff)}`);

  let result;
  try {
    result = await ufw.applyDiff(diff, { dryRun: false });
  } catch (err) {
    release('ufw');
    log.error(`UFW apply failed: ${err.message}`);
    return sendJson(res, 500, { error: `Apply failed partway through: ${err.message}. Preview again to see the current state — some changes may have already taken effect.` });
  }

  release('ufw');
  log.warn(`UFW apply completed by "${sanitizeForLog(session.username)}": ${JSON.stringify(result.changes)}`);
  return sendJson(res, 200, { ok: true, applied: true, changes: result.changes });
}

// ---------------------------------------------------------------------------
// /api/ufw/check — the Firewall check (ufw-check.js): read-only report on the
// host's ufw baseline. POST /api/ufw/check/fix applies one fix after a typed
// FIX, with the lockout rails in ufw-check.js. Both Global Admin only, which
// also keeps them off the key-authenticated API lane (it has no role).
// ---------------------------------------------------------------------------
function ufwDesiredOpts() {
  return {
    trustedHosts: loadedTrustedHosts ? loadedTrustedHosts.entries : [],
    statusHosts: loadedStatusHosts ? loadedStatusHosts.entries : [],
    apiHosts: loadedApiHosts ? loadedApiHosts.entries : [],
    apiEnabled: !!config.api.enabled,
    adminSshPort: config.ufw.adminSshPort,
    // A listener whose port failed to bind (another service holds it) must
    // not get an Anywhere rule: that would open the OTHER service to the
    // world. Only a definite failure counts - one still retrying its bind
    // keeps its rule, so an auto-apply can't close a port about to come up.
    failedListenerIds: listenerStatus().filter((l) => l.state === 'error').map((l) => l.id),
  };
}

async function handleUfwCheck(req, res, session) {
  if (!requireMasterAdmin(res, session)) return;
  try {
    return sendJson(res, 200, await ufwCheck.runCheck(config, ufwDesiredOpts()));
  } catch (err) {
    return sendJson(res, 500, { error: `Could not read ufw: ${err.message}` });
  }
}

async function handleUfwCheckFix(req, res, session) {
  if (!requireMasterAdmin(res, session)) return;
  if (!acquire(res, 'ufw')) return;
  try {
    let body;
    try { body = JSON.parse(await readBody(req) || '{}'); } catch (_) { body = {}; }
    if (String(body.confirm || '') !== 'FIX') return sendJson(res, 400, { error: 'Type FIX to confirm.' });
    const action = String(body.action || '');
    const keys = Array.isArray(body.rules) ? body.rules.slice(0, 200).map(String) : [];
    log.warn(`Firewall check fix "${sanitizeForLog(action)}" requested by "${sanitizeForLog(session.username)}" from ${clientIp(req)}` +
      (keys.length ? ` (${keys.length} rule(s))` : ''));
    let result;
    try {
      result = await ufwCheck.applyFix(config, { action, keys, clientIp: clientIp(req) });
    } catch (err) {
      log.warn(`Firewall check fix "${sanitizeForLog(action)}" not applied: ${err.message}`);
      return sendJson(res, 400, { error: err.message });
    }
    log.warn(`Firewall check fix "${sanitizeForLog(action)}" by "${sanitizeForLog(session.username)}": ` +
      (result.changes.length ? JSON.stringify(result.changes) : 'nothing to change'));
    // Removing rules can leave BBSFirewall's own set incomplete; let the
    // normal auto-apply put any missing tagged rule back.
    requestUfwAutoApply('firewall check fix');
    return sendJson(res, 200, { ok: true, changes: result.changes });
  } finally {
    release('ufw');
  }
}

// ---------------------------------------------------------------------------
// UFW auto-apply (UFW_AUTO_APPLY). Runs the same computeUfwState() and safety
// rails as /api/ufw/apply above, at startup and after every Save, so the
// tagged rules follow Trusted Hosts and the listener ports without a manual
// Preview + Apply. Stricter than the manual path, because nobody looks at the
// diff before it runs:
//   - the ports sshd listens on must be known (manual Apply goes ahead without);
//   - a diff removing more than half of the tagged rules (and more than 3) is
//     left for a person to Apply;
//   - it never runs alongside a manual Apply: it takes the same 'ufw' lock,
//     and waits and retries if the lock is held.
// A skipped run changes nothing; it is logged and shown in the Tools tab.
// ---------------------------------------------------------------------------
const UFW_AUTO_DEBOUNCE_MS = 3000;
const UFW_AUTO_RETRY_MS = 5000;
const UFW_AUTO_STARTUP_DELAY_MS = 10000;
let ufwAutoTimer = null;
let ufwAutoRunning = false;
let ufwAutoLast = null; // { at, reason, ok, applied, added, removed, message }

function ufwAutoApplyOn() {
  return !!(config.ufw.enabled && config.ufw.autoApply);
}

function requestUfwAutoApply(reason, delayMs = UFW_AUTO_DEBOUNCE_MS) {
  if (!ufwAutoApplyOn()) return;
  if (ufwAutoTimer) clearTimeout(ufwAutoTimer);
  ufwAutoTimer = setTimeout(() => {
    ufwAutoTimer = null;
    runUfwAutoApply(reason).catch((err) => log.error(`UFW auto-apply failed: ${err.message}`));
  }, delayMs);
  if (ufwAutoTimer.unref) ufwAutoTimer.unref();
}

function ufwAutoRemovalTooLarge(diff, currentCount) {
  return diff.toRemove.length > Math.max(3, Math.floor(currentCount / 2));
}

async function runUfwAutoApply(reason) {
  if (!ufwAutoApplyOn()) return;
  if (ufwAutoRunning || busy.has('ufw')) {
    requestUfwAutoApply(reason, UFW_AUTO_RETRY_MS);
    return;
  }
  ufwAutoRunning = true;
  busy.add('ufw');
  const record = (r) => { ufwAutoLast = { at: new Date().toISOString(), reason, added: 0, removed: 0, ...r }; };
  const skip = (message) => {
    log.warn(`UFW auto-apply skipped (${reason}): ${message}`);
    record({ ok: false, applied: false, message });
  };
  try {
    const state = await computeUfwState();
    if (!state.ok) return skip(state.body.error || 'ufw is not ready.');
    const b = state.body;
    if (b.inSync) return record({ ok: true, applied: false, message: 'Already in sync.' });
    if (!b.adminRuleOk) {
      return skip(`The rules would leave the admin SSH port (${b.adminSshPort}) without an allow rule. ` +
        'Check that Trusted Hosts is not empty.');
    }
    if (b.sshdLockout.length) {
      const ports = [...new Set(b.sshdLockout.map((r) => r.to))].join(', ');
      return skip(`This would remove the only rule for ${ports}, where sshd is listening. ` +
        'Move sshd first, or use Preview and Apply.');
    }
    if (b.sshdPorts === null) {
      return skip('Could not tell which ports sshd listens on, so nothing was changed automatically. ' +
        'Use Preview and Apply.');
    }
    if (ufwAutoRemovalTooLarge(b.diff, b.current.length)) {
      return skip(`This would remove ${b.diff.toRemove.length} of ${b.current.length} rules, which is too ` +
        'large a change to make automatically. Use Preview and Apply.');
    }

    const diff = b.diff;
    log.warn(`UFW auto-apply (${reason}): ${diff.toAdd.length} to add, ${diff.toRemove.length} to remove: ` +
      JSON.stringify(diff));
    const result = await ufw.applyDiff(diff, { dryRun: false });
    log.warn(`UFW auto-apply completed (${reason}): ${JSON.stringify(result.changes)}`);
    record({
      ok: true, applied: true, added: diff.toAdd.length, removed: diff.toRemove.length,
      message: `Added ${diff.toAdd.length}, removed ${diff.toRemove.length}.`,
    });
  } catch (err) {
    log.error(`UFW auto-apply failed (${reason}): ${err.message}`);
    record({ ok: false, applied: false, message: `Failed partway through: ${err.message}. ` +
      'Use Preview to check the current state.' });
  } finally {
    ufwAutoRunning = false;
    busy.delete('ufw');
  }
}

// ---------------------------------------------------------------------------
// /api/ufw/log — Global Admin only, read-only. A connection
// ufw blocks at the kernel level never reaches BBSFirewall, so without this
// it is invisible in the app's own logs. Tails /var/log/ufw.log (standard
// Ubuntu path, see ufw.js's getRecentLog() comment) — not one of file-logger's
// managed files, so no list/view/delete UI reuse; this only ever reads it.
// Gated behind the same UFW_ENABLED flag as the rest of the feature rather
// than a separate toggle.
// ---------------------------------------------------------------------------
async function handleUfwLog(req, res, session) {
  if (!requireMasterAdmin(res, session)) return;
  if (!config.ufw.enabled) {
    return sendJson(res, 200, { enabled: false });
  }
  const result = ufw.getRecentLog();
  return sendJson(res, 200, { enabled: true, ...result });
}

// ---------------------------------------------------------------------------
// /api/ufw/blocks* — kernel-level block push (ufw-blocks.js). Global Admin,
// browser lane only, same as the rest of the UFW card. Status is read-only;
// "sync" just runs the same reconcile the automatic triggers run; "remove"
// deletes every bbsfw-auto rule and is refused while the push is still on.
// ---------------------------------------------------------------------------
async function handleUfwBlocksStatus(req, res, session) {
  if (!requireMasterAdmin(res, session)) return;
  return sendJson(res, 200, {
    ...await ufwBlocks.getStatus(),
    // pending: a run is queued (a Save just happened); the page keeps polling
    // until it has run, so the result shows without a manual refresh.
    autoApply: { enabled: ufwAutoApplyOn(), running: ufwAutoRunning, pending: !!ufwAutoTimer, last: ufwAutoLast },
    rateLimit: await ufwRateLimit.getStatus(config),
  });
}

async function handleUfwBlocksSync(req, res, session) {
  if (!requireMasterAdmin(res, session)) return;
  if (!config.ufw.enabled || !config.ufw.pushBlocks) {
    return sendJson(res, 400, { error: 'Block push is off — enable "Push blocks to ufw" in Settings first.' });
  }
  log.warn(`UFW block sync requested by "${sanitizeForLog(session.username)}" from ${clientIp(req)}`);
  // Not awaited: a first push of a large blocklist can outlast the HTTP
  // request timeout. The UI polls GET /api/ufw/blocks for progress instead.
  ufwBlocks.syncNow().catch((err) => log.error(`UFW block sync failed: ${err.message}`));
  return sendJson(res, 200, { ok: true, started: true });
}

async function handleUfwBlocksRemove(req, res, session) {
  if (!requireMasterAdmin(res, session)) return;
  let body;
  try { body = JSON.parse(await readBody(req) || '{}'); } catch (_) { body = {}; }
  if (String(body.confirm || '') !== 'REMOVE') {
    return sendJson(res, 400, { error: 'Type REMOVE to confirm.' });
  }
  if (!acquire(res, 'ufw')) return;
  try {
    const result = await ufwBlocks.removeAll();
    log.warn(`UFW pushed block rules removed by "${sanitizeForLog(session.username)}" from ${clientIp(req)}: ` +
      `${result.removed} removed, ${result.errors.length} error(s)`);
    return sendJson(res, 200, { ok: result.errors.length === 0, ...result });
  } catch (err) {
    return sendJson(res, 400, { error: err.message });
  } finally {
    release('ufw');
  }
}

// ---------------------------------------------------------------------------
// /api/update/* — self-update via updater.js (see its header for the full
// backup -> download -> overlay -> npm install -> validateConfig() ->
// restart, with an automatic rollback on any failure).
// ---------------------------------------------------------------------------
const UPDATE_CACHE_TTL_MS = 60 * 1000; // GitHub's unauthenticated API is rate-limited to 60 req/hr
let updateCheckCache = null; // { at, value }

function invalidateUpdateCache() { updateCheckCache = null; }

async function handleUpdateCheck(req, res) {
  if (updateCheckCache && Date.now() - updateCheckCache.at < UPDATE_CACHE_TTL_MS) {
    return sendJson(res, 200, updateCheckCache.value);
  }
  const info = await updater.checkForUpdate(__dirname);
  const value = {
    ...info,
    platformSupported: !updater.checkPlatform(),
    tarAvailable: await updater.hasTar(),
    backups: updater.listBackups(__dirname),
  };
  updateCheckCache = { at: Date.now(), value };
  sendJson(res, info.error ? 502 : 200, value);
}

// Fire the pm2 restart after the HTTP response has flushed — same pattern
// and same session carry-over as handleRestart, since a successful update
// always needs a restart to actually run the new code.
function restartAfterUpdate(req, keepSession) {
  const name = config.configEditor.pm2AppName || 'bbsfirewall';
  if (keepSession) {
    persistSessions();
  } else {
    try { fs.unlinkSync(SESSION_STORE); } catch (_) {}
    destroySession(req);
  }
  setTimeout(() => {
    execFile('pm2', ['restart', name, '--update-env'], { timeout: 20000 }, (err) => {
      if (err && !stoppedByOwnRestart(err)) {
        log.error(`pm2 restart after update failed: ${err.message}`);
        release('update'); // let the admin try again; the code was already updated on disk
      }
    });
  }, 750);
}

// GET /api/update/verify: are the installed files exactly the signed release's?
// Read-only (it fetches the signed file list from GitHub). Global Admin or API.
async function handleUpdateVerify(req, res, session) {
  if (!requireGlobalAdmin(res, session)) return;
  const r = await updater.verifyInstalled(__dirname);
  log.warn(`Installed-file check by "${sanitizeForLog(session.username)}": ` +
    (r.ok ? `all ${r.checked} files of v${r.version} match` : sanitizeForLog(r.error || 'failed')));
  return sendJson(res, 200, r);
}

async function handleUpdateApply(req, res, session) {
  if (!requireGlobalAdmin(res, session)) return;
  if (!acquire(res, 'update')) return;
  let tag;
  let keepSession = true;
  let allowUnverified = false;
  try {
    const b = JSON.parse(await readBody(req) || '{}');
    if (b && typeof b.tag === 'string') tag = b.tag;
    if (b && b.keepSession === false) keepSession = false;
    // Only meaningful with a tag naming a release from before v2.0.0 (see
    // updater.js LEGACY_TAGS): installs it although it cannot be verified.
    if (b && b.allowUnverified === true) allowUnverified = true;
  } catch (_) {}

  log.warn(`Update ${tag ? `to "${sanitizeForLog(tag)}" ` : ''}${allowUnverified ? '(unverified allowed) ' : ''}requested by "${sanitizeForLog(session.username)}" from ${clientIp(req)}`);
  const result = await updater.applyUpdate({ tag, appDir: __dirname, allowUnverified });
  invalidateUpdateCache();
  const how = result.ok ? (result.verified
    ? ` Signature verified (${result.verified.keyName} key), ${result.verified.files} files checked.`
    : ' NOT verified: this release is from before releases were signed.') +
    (result.removedFiles && result.removedFiles.length
      ? ` Removed ${result.removedFiles.length} file(s) it no longer ships: ${result.removedFiles.slice(0, 10).join(', ')}.` : '') : '';
  if (result.ok) log.warn(`Update to v${result.newVersion} applied:${how}`);

  if (!result.ok) {
    release('update');
    return sendJson(res, 400, result);
  }

  if (!(await updater.hasPm2())) {
    release('update');
    return sendJson(res, 200, {
      ...result,
      restarting: false,
      message: `Updated to v${result.newVersion}.${how} pm2 was not found on this host — restart BBSFirewall manually to run the new version.`,
    });
  }

  // Lock stays held: the process is about to exit, which clears it anyway.
  sendJson(res, 200, {
    ...result,
    restarting: true,
    keepSession,
    message: keepSession
      ? `Updated to v${result.newVersion}.${how} Restarting — the page reconnects on its own in a few seconds.`
      : `Updated to v${result.newVersion}.${how} Restarting — you will be signed out; sign in again in a few seconds.`,
  });
  restartAfterUpdate(req, keepSession);
}

async function handleUpdateRollback(req, res, session) {
  if (!requireGlobalAdmin(res, session)) return;
  if (!acquire(res, 'update')) return;
  let backup;
  let keepSession = true;
  try {
    const b = JSON.parse(await readBody(req) || '{}');
    backup = b && b.backup;
    if (b && b.keepSession === false) keepSession = false;
  } catch (_) {}

  if (!backup) {
    release('update');
    return sendJson(res, 400, { error: 'Missing "backup" name.' });
  }

  log.warn(`Rollback to "${sanitizeForLog(backup)}" requested by "${sanitizeForLog(session.username)}" from ${clientIp(req)}`);
  const result = await updater.rollbackToBackup(backup, __dirname);
  invalidateUpdateCache();

  if (!result.ok) {
    release('update');
    return sendJson(res, 400, result);
  }

  if (!(await updater.hasPm2())) {
    release('update');
    return sendJson(res, 200, {
      ...result,
      restarting: false,
      message: `Restored v${result.newVersion}. pm2 was not found on this host — restart BBSFirewall manually to run it.`,
    });
  }

  sendJson(res, 200, {
    ...result,
    restarting: true,
    keepSession,
    message: keepSession
      ? `Restored v${result.newVersion}. Restarting — the page reconnects on its own in a few seconds.`
      : `Restored v${result.newVersion}. Restarting — you will be signed out; sign in again in a few seconds.`,
  });
  restartAfterUpdate(req, keepSession);
}

// Hot-swap the editor's own TLS certificate without a restart.
function reloadEditorCert() {
  if (!server || typeof server.setSecureContext !== 'function') return false;
  try {
    const ce = config.configEditor;
    const key = fs.readFileSync(path.resolve(envFileValue('CONFIG_EDITOR_KEY_PATH') || ce.keyPath));
    const cert = fs.readFileSync(path.resolve(envFileValue('CONFIG_EDITOR_CERT_PATH') || ce.certPath));
    server.setSecureContext({ key, cert });
    log.info('Config editor: TLS certificate reloaded');
    return true;
  } catch (err) {
    log.warn(`Config editor: cert reload failed — ${err.message}`);
    return false;
  }
}

// ---------------------------------------------------------------------------
// /api/stats — live performance numbers for the Performance tab
// ---------------------------------------------------------------------------
function cpuPercent() {
  const cpus = os.cpus();
  let idle = 0, total = 0;
  for (const c of cpus) {
    for (const k of Object.keys(c.times)) total += c.times[k];
    idle += c.times.idle;
  }
  let pct = null;
  if (lastCpuSample) {
    const dIdle = idle - lastCpuSample.idle;
    const dTotal = total - lastCpuSample.total;
    if (dTotal > 0) pct = Math.max(0, Math.min(100, Math.round((1 - dIdle / dTotal) * 100)));
  }
  lastCpuSample = { idle, total };
  return { percent: pct, cores: cpus.length, model: cpus[0] ? cpus[0].model.trim() : null };
}

function networkRates() {
  // Linux only. Returns per-interface bytes/sec since the last call.
  let text;
  try { text = fs.readFileSync('/proc/net/dev', 'utf-8'); }
  catch (_) { return null; }

  const now = Date.now();
  const cur = {};
  for (const line of text.split('\n')) {
    const m = line.match(/^\s*([^:]+):\s*(\d+)(?:\s+\d+){7}\s+(\d+)/);
    if (!m) continue;
    const iface = m[1].trim();
    if (iface === 'lo') continue;
    cur[iface] = { rx: Number(m[2]), tx: Number(m[3]) };
  }

  let rates = null;
  if (lastNetSample && lastNetSample.at) {
    const dt = (now - lastNetSample.at) / 1000;
    if (dt > 0) {
      rates = {};
      for (const iface of Object.keys(cur)) {
        const prev = lastNetSample.data[iface];
        if (!prev) continue;
        rates[iface] = {
          rxBytesPerSec: Math.max(0, Math.round((cur[iface].rx - prev.rx) / dt)),
          txBytesPerSec: Math.max(0, Math.round((cur[iface].tx - prev.tx) / dt)),
        };
      }
    }
  }
  lastNetSample = { at: now, data: cur };
  return rates;
}

function diskInfo() {
  try {
    if (typeof fs.statfsSync === 'function') {
      const s = fs.statfsSync(__dirname);
      const total = s.blocks * s.bsize;
      const free = s.bavail * s.bsize;
      return { totalBytes: total, freeBytes: free, usedBytes: total - free, path: __dirname };
    }
  } catch (_) {}
  return null;
}

// Recursive size of the BBSFirewall install directory, excluding node_modules
// and .git (the numbers a sysop actually cares about — "how much am I using
// beyond dependencies I didn't put there") and symlinks (avoids cycles).
// Cached briefly: a full recursive walk on every 4s /api/stats poll is real
// disk I/O, especially once node_modules is excluded but everything else
// (certs, ENVBACKUPS, data/, logs/) still gets walked.
const FOLDER_SIZE_CACHE_MS = 60 * 1000;
let folderSizeCache = null; // { at, bytes }
const FOLDER_SIZE_EXCLUDE = new Set(['node_modules', '.git']);

function folderSize(dir) {
  let total = 0;
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (_) { return 0; }
  for (const entry of entries) {
    if (FOLDER_SIZE_EXCLUDE.has(entry.name)) continue;
    if (entry.isSymbolicLink()) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      total += folderSize(full);
    } else if (entry.isFile()) {
      try { total += fs.statSync(full).size; } catch (_) {}
    }
  }
  return total;
}

function cachedFolderSize() {
  const now = Date.now();
  if (folderSizeCache && now - folderSizeCache.at < FOLDER_SIZE_CACHE_MS) {
    return folderSizeCache.bytes;
  }
  const bytes = folderSize(__dirname);
  folderSizeCache = { at: now, bytes };
  return bytes;
}

function handleStats(res) {
  const ipf = (() => {
    try { return require('./ipfilter').getIPFilter(); } catch (_) { return null; }
  })();

  const mem = process.memoryUsage();
  const stats = {
    now: Date.now(),
    host: {
      hostname: os.hostname(),
      version: appVersion(),
      platform: process.platform,
      osUptimeSec: Math.floor(os.uptime()),
      procUptimeSec: Math.floor(process.uptime()),
      loadavg: os.loadavg().map((n) => Math.round(n * 100) / 100),
      cpu: cpuPercent(),
      memTotalBytes: os.totalmem(),
      memFreeBytes: os.freemem(),
      nodeVersion: process.version,
    },
    process: {
      pid: process.pid,
      rssBytes: mem.rss,
      heapUsedBytes: mem.heapUsed,
      heapTotalBytes: mem.heapTotal,
    },
    network: networkRates(),
    disk: diskInfo(),
    folder: { totalBytes: cachedFolderSize(), excludesNodeModules: true },
    logsBytes: require('./file-logger').listLogFiles().reduce((sum, f) => sum + f.size, 0),
    firewall: {
      ...metrics.snapshot(),
      ipfilter: ipf && typeof ipf.getStats === 'function' ? ipf.getStats() : null,
    },
    geoip: geoipStatus(),
    services: buildServices(),
  };
  sendJson(res, 200, stats);
}

// ---------------------------------------------------------------------------
// /api/logs — view/delete the per-proxy rotated log files (file-logger.js).
// Listing and viewing are plain reads; delete goes through the same one-at-a-
// time busy lock as the other mutating Tools actions.
// ---------------------------------------------------------------------------
function handleLogsList(res) {
  try {
    const files = require('./file-logger').listLogFiles();
    return sendJson(res, 200, {
      dir: path.resolve(config.fileLog.dir || './logs'),
      enabled: !!config.fileLog.enabled,
      files,
    });
  } catch (err) {
    return sendJson(res, 500, { error: 'Could not list log files: ' + err.message });
  }
}

// Optional paging params (the viewer's "Load older", "Follow" and jump-to-a-
// search-hit): ?before=<byte>, ?after=<byte>, or ?line=<n>. With none, the
// response is the same tail it always was, plus the offsets — `content`,
// `truncated` and `size` keep their original meaning for existing API callers.
// Reading the logs is an audit event, like a login: written at the default
// file level (log.connection), so it is on record without raising LOG_FILE_LEVEL.
// Only opening a file counts. The viewer's paging (before) and follow-mode
// polling (after) are the same read continuing and would flood the log.
function auditLogRead(who, pathname, query) {
  const file = () => `${sanitizeForLog(query.get('proxy'))}/${sanitizeForLog(query.get('file'))}`;
  if (pathname === '/api/logs/view') {
    if (query.get('after') !== null || query.get('before') !== null) return;
    log.connection(`Log file opened by ${who}: ${file()}${query.get('line') ? ` (at line ${sanitizeForLog(query.get('line'))})` : ''}`);
  } else if (pathname === '/api/logs/download') {
    log.connection(`Log file downloaded by ${who}: ${file()}`);
  } else if (pathname === '/api/logs/download-all') {
    log.connection(`All log files downloaded (zip) by ${who}`);
  } else if (pathname === '/api/logs/search') {
    if (isDashboardBlocksSearch(query)) return;
    log.connection(`Logs searched by ${who}: ${describeLogSearch(query)}`);
  }
}

// Every filter of a log search, so a filter-only search isn't logged blank.
function describeLogSearch(query) {
  const parts = [];
  const q = query.get('q');
  if (q) parts.push(`"${sanitizeForLog(q)}"`);
  for (const k of ['proxy', 'level', 'from', 'to', 'limit']) {
    const v = query.get(k);
    if (v) parts.push(`${k}=${sanitizeForLog(v)}`);
  }
  return parts.length ? parts.join(' ') : '(no filters)';
}

// The Dashboard's "recent blocks" panel searches today's BLOCKED lines (newest
// 10) every 30s while it is open; auditing it would bury real searches. Only
// that exact request is skipped: anyone sending it on purpose gets back the
// same 10 lines the Dashboard shows. "Today" is the browser's local date, so
// accept any date within two days of the server's clock (time zones).
function isDashboardBlocksSearch(query) {
  const keys = [...new Set(query.keys())].sort().join(',');
  if (keys !== 'from,level,limit' || query.get('level') !== 'BLOCKED' || query.get('limit') !== '10') return false;
  const from = query.get('from');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(from)) return false;
  const t = Date.parse(`${from}T12:00:00Z`);
  return Number.isFinite(t) && Math.abs(t - Date.now()) <= 2 * 24 * 3600 * 1000;
}

async function handleLogsView(res, query) {
  const proxy = query.get('proxy') || '';
  const file = query.get('file') || '';
  const fl = require('./file-logger');
  try {
    let result;
    if (query.get('line')) {
      result = await fl.readLogAroundLine(proxy, file, query.get('line'));
    } else if (query.get('after') !== null) {
      result = await fl.readLogRange(proxy, file, { after: query.get('after') });
    } else if (query.get('before') !== null) {
      result = await fl.readLogRange(proxy, file, { before: query.get('before') });
    } else {
      result = await fl.readLogRange(proxy, file);
    }
    return sendJson(res, 200, { proxy, file, truncated: !result.atStart, ...result });
  } catch (err) {
    if (err.code === 'ENOENT') return sendJson(res, 404, { error: 'Log file not found' });
    return sendJson(res, 400, { error: err.message });
  }
}

// Streams the whole file as an attachment — no size cap, never buffered.
function handleLogsDownload(res, query) {
  const proxy = query.get('proxy') || '';
  const file = query.get('file') || '';
  let full;
  let size;
  try {
    full = require('./file-logger').logFilePath(proxy, file);
    size = fs.statSync(full).size; // inside the try: the file can be pruned in between
  } catch (err) {
    if (err.code === 'ENOENT') return sendJson(res, 404, { error: 'Log file not found' });
    return sendJson(res, 400, { error: err.message });
  }
  // `file` passed resolveLogFile()'s strict [a-z0-9-] + date shape, so it is
  // safe to put in the header as-is.
  res.writeHead(200, {
    'Content-Type': 'text/plain; charset=utf-8',
    'Content-Disposition': `attachment; filename="${file}"`,
    'Content-Length': size,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  const stream = fs.createReadStream(full);
  stream.on('error', () => res.destroy());
  stream.pipe(res);
}

// Streams files (never loads them whole) and yields between chunks, so a
// search can't stall proxying — but it is still disk + CPU work, so only a
// couple may run at once.
const LOG_SEARCH_MAX_CONCURRENT = 2;
let logSearchesRunning = 0;

async function handleLogsSearch(res, query) {
  if (logSearchesRunning >= LOG_SEARCH_MAX_CONCURRENT) {
    return sendJson(res, 429, { error: 'Another log search is still running — try again in a moment.' });
  }
  logSearchesRunning++;
  try {
    const started = Date.now();
    const result = await require('./file-logger').searchLogs({
      q: query.get('q') || '',
      proxy: query.get('proxy') || '',
      level: query.get('level') || '',
      from: query.get('from') || '',
      to: query.get('to') || '',
      limit: query.get('limit') || '',
    });
    return sendJson(res, 200, { ...result, ms: Date.now() - started });
  } catch (err) {
    return sendJson(res, 400, { error: err.message });
  } finally {
    logSearchesRunning--;
  }
}

// Every log file in one .zip, streamed (zip-stream.js) — nothing is buffered,
// so a large log folder costs disk reads, not memory. Size/count are checked
// BEFORE any bytes go out: once streaming starts, an error can only cut the
// download short, not turn into a clean JSON error.
let logZipsRunning = 0;
async function handleLogsDownloadAll(req, res) {
  const zip = require('./zip-stream');
  const files = require('./file-logger').listLogFiles();
  if (!files.length) return sendJson(res, 404, { error: 'There are no log files to download.' });
  const total = files.reduce((n, f) => n + f.size, 0);
  if (total > zip.MAX_ZIP_BYTES || files.length > zip.MAX_ZIP_ENTRIES) {
    return sendJson(res, 413, { error: 'Too much log data for one zip — download files individually, or lower LOG_RETENTION_DAYS.' });
  }
  if (logZipsRunning >= 2) return sendJson(res, 429, { error: 'Another log download is still running — try again in a moment.' });
  logZipsRunning++;
  const host = require('os').hostname().toLowerCase().replace(/[^a-z0-9.-]/g, '') || 'bbsfirewall';
  const name = `bbsfirewall-logs-${host}-${new Date().toISOString().slice(0, 10)}.zip`;
  const root = path.resolve(config.fileLog.dir || './logs');
  res.writeHead(200, {
    'Content-Type': 'application/zip',
    'Content-Disposition': `attachment; filename="${name}"`,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  try {
    await zip.streamZip(res, files.map((f) => ({
      name: `${f.proxy}/${f.file}`,
      path: path.join(root, f.proxy, f.file),
      mtime: new Date(f.mtime),
    })));
    res.end();
  } catch (err) {
    log.error(`Log zip download failed: ${err.message}`);
    res.destroy(); // a truncated zip must not look complete
  } finally {
    logZipsRunning--;
  }
}

async function handleLogsDelete(req, res, session) {
  if (!requireGlobalAdmin(res, session)) return;
  if (!acquire(res, 'logs')) return;
  try {
    let payload;
    try { payload = JSON.parse((await readBody(req)) || '{}'); } catch (_) {
      return sendJson(res, 400, { error: 'Invalid request body' });
    }
    const proxy = payload && payload.proxy;
    const file = payload && payload.file;
    require('./file-logger').deleteLogFile(proxy, file);
    // warn, not info: deleting a log file destroys evidence of past activity,
    // so it should be captured under the default file-log verbosity same as
    // the other account/credential-lifecycle events, not require raising it.
    log.warn(`Log file deleted by "${sanitizeForLog(session.username)}" from ${clientIp(req)}: ${proxy}/${file}`);
    return sendJson(res, 200, { ok: true, proxy, file });
  } catch (err) {
    if (err.code === 'ENOENT') return sendJson(res, 404, { error: 'Log file not found' });
    return sendJson(res, 400, { error: err.message });
  } finally {
    release('logs');
  }
}

// ---------------------------------------------------------------------------
// login
// ---------------------------------------------------------------------------
// Fixed scrypt record used when no admin account exists yet, so
// verifyPassword() still does real scrypt work and "no admin configured"
// takes the same time as "wrong password" — never leaks setup state to an
// unauthenticated caller. Computed once (the salt/params don't need to be
// secret; nothing will ever match this hash).
const DUMMY_PASSWORD_RECORD = security.hashPassword(crypto.randomBytes(32).toString('hex'));

async function handleLoginPost(req, res, ip) {
  if (loginLocked(ip)) {
    return sendPage(res, 429, (n) => views.loginPage({ nonce: n, error: 'Too many failed attempts. Try again later.' }));
  }

  const body = await readBody(req);
  const form = new URLSearchParams(body);
  const username = form.get('username') || '';
  const password = form.get('password') || '';

  // With more than one possible account, the exact-match lookup by username
  // IS the username check - there's no separate "cfgUser" to compare against
  // anymore. Still always runs real scrypt work against SOME record (the
  // account's own, or the dummy) so response time doesn't reveal whether the
  // username exists.
  //
  // The scrypt check is awaited (off the event loop), so parallel requests
  // could all pass the lockout test above before any failure was counted.
  // Re-test now that the body is in, and count this attempt as a failure
  // BEFORE the await - a success clears it below.
  if (loginLocked(ip)) {
    return sendPage(res, 429, (n) => views.loginPage({ nonce: n, error: 'Too many failed attempts. Try again later.' }));
  }
  recordLoginFail(ip);
  const secrets = security.readSecrets(username);
  const passRecord = secrets ? secrets.password : DUMMY_PASSWORD_RECORD;
  const passOk = await security.verifyPasswordAsync(password, passRecord);
  const ok = !!secrets && passOk;
  if (!ok) {
    log.blocked(`Failed config editor login for "${sanitizeForLog(username)}" from ${ip}`);
    return sendPage(res, 401, (n) => views.loginPage({ nonce: n, error: 'Invalid username or password.' }));
  }

  loginFails.delete(ip);
  const mfaEnabled = !!(secrets.mfa && secrets.mfa.enabled);
  // Policy requires MFA but this account hasn't set it up yet - route it into
  // forced enrollment instead of the normal app (see the mfaSetupRequired
  // gate in onRequest). Irrelevant once mfaEnabled is true: the existing
  // verify-gate already covers that account from here on.
  const mfaSetupRequired = !mfaEnabled && !!secrets.mfaRequired;
  const { token } = createSession(username, ip, !mfaEnabled, secrets.role, mfaSetupRequired);
  const maxAge = Math.floor(ABSOLUTE_SESSION_MS / 1000);
  res.writeHead(302, {
    Location: '/',
    'Set-Cookie': cookieHeader(token, maxAge) + `; Max-Age=${maxAge}`,
    'Cache-Control': 'no-store',
  });
  res.end();
  // connection, not info: the file log records it at the default level, so
  // every admin login is on record. Admin changes log at warn for the same reason.
  log.connection(`Config editor login: "${sanitizeForLog(username)}" from ${ip}`);
}

// ---------------------------------------------------------------------------
// /api/security/* — MFA verification (completes login) + the Security
// Settings self-service actions (change password, enable/disable MFA,
// regenerate backup codes, whitelist my IP). Browser session lane only —
// deliberately not exposed on the key-authenticated Management API.
// ---------------------------------------------------------------------------

// Marks the CALLER'S OWN in-memory session verified — `session` here is the
// {token, ...} copy getSession() returns, not the object stored in the
// sessions Map, so the Map entry has to be updated directly (or a fresh
// login next request would still see mfaVerified:false).
function markSessionMfaVerified(session) {
  const stored = sessions.get(session.token);
  if (stored) stored.mfaVerified = true;
}

async function handleMfaVerifyLogin(req, res, session, ip) {
  if (mfaLocked(ip)) {
    return sendJson(res, 429, { error: 'Too many failed attempts. Try again later.' });
  }
  let body;
  try { body = JSON.parse(await readBody(req) || '{}'); } catch (_) { body = {}; }

  const secrets = security.readSecrets(session.username);
  if (!secrets || !secrets.mfa || !secrets.mfa.enabled || !secrets.mfa.secret) {
    // Shouldn't normally be reachable (mfaVerified starts true when MFA is
    // off), but fail closed rather than silently accepting anything.
    return sendJson(res, 400, { error: 'MFA is not enabled on this account.' });
  }

  // Same pre-counting as handleLoginPost: re-test the lock now the body is in,
  // and count the attempt before the (awaited) backup-code check.
  if (mfaLocked(ip)) {
    return sendJson(res, 429, { error: 'Too many failed attempts. Try again later.' });
  }
  recordMfaFail(ip);
  let ok = false;
  if (body.backupCode) {
    ok = await security.verifyAndConsumeBackupCodeAsync(session.username, String(body.backupCode));
  } else if (body.code) {
    ok = security.verifyTotp(secrets, 'secret', String(body.code));
  }

  if (!ok) {
    log.blocked(`Failed MFA verification for "${sanitizeForLog(session.username)}" from ${ip}`);
    return sendJson(res, 401, { error: 'Invalid code.' });
  }

  mfaFails.delete(ip);
  markSessionMfaVerified(session);
  log.connection(`MFA verified for "${sanitizeForLog(session.username)}" from ${ip}`);
  return sendJson(res, 200, { ok: true });
}

async function handleChangePassword(req, res, session) {
  if (!acquire(res, 'security')) return;
  let body;
  try { body = JSON.parse(await readBody(req) || '{}'); } catch (_) { body = {}; }
  const current = String(body.currentPassword || '');
  const next = String(body.newPassword || '');

  const secrets = security.readSecrets(session.username);
  if (!secrets) { release('security'); return sendJson(res, 400, { error: 'No admin account configured.' }); }
  if (!(await security.verifyPasswordAsync(current, secrets.password))) {
    release('security');
    return sendJson(res, 401, { error: 'Current password is incorrect.' });
  }
  const pwErr = security.passwordError(next);
  if (pwErr) {
    release('security');
    return sendJson(res, 400, { error: pwErr });
  }

  // Hash first (awaited), then re-read and write with no await in between -
  // see the note above security.hashPasswordAsync.
  const newRecord = await security.hashPasswordAsync(next);
  const fresh = security.readSecrets(session.username);
  if (!fresh) { release('security'); return sendJson(res, 400, { error: 'No admin account configured.' }); }
  fresh.password = newRecord;
  security.writeSecrets(fresh);

  // An attacker holding a stolen session cookie should not survive a
  // password change — drop every OTHER session for THIS account (other
  // admins' sessions are unaffected).
  revokeOtherSessionsForUser(session.username, session.token);

  release('security');
  // warn, not info: a credential change should be captured under the default
  // file-log verbosity ('connections' tier), not require raising it to
  // 'info' — same reasoning as the other account/credential-lifecycle events
  // below (MFA enable, account create, backup-code regen).
  log.warn(`Password changed by "${sanitizeForLog(session.username)}" from ${clientIp(req)}`);
  return sendJson(res, 200, { ok: true });
}

async function handleMfaSetup(req, res, session) {
  if (!acquire(res, 'security')) return;
  let body;
  try { body = JSON.parse(await readBody(req) || '{}'); } catch (_) { body = {}; }

  const secrets = security.readSecrets(session.username);
  if (!secrets) { release('security'); return sendJson(res, 400, { error: 'No admin account configured.' }); }

  // Enrolling over a live factor would let a stolen session cookie swap in
  // the attacker's authenticator with no password or current code - the
  // exact proof handleMfaDisable demands. Replacing an authenticator means
  // disabling MFA first.
  if (secrets.mfa && secrets.mfa.enabled) {
    release('security');
    return sendJson(res, 409, { error: 'MFA is already enabled. Disable it first to set up a new authenticator.' });
  }
  // Voluntary enrollment re-proves the password, same as change-password -
  // otherwise a stolen cookie enrolls its own authenticator and signs the
  // real owner out. Forced enrollment is exempt: that session was created by
  // a password login moments ago and can reach nothing but these endpoints.
  if (!session.mfaSetupRequired && !(await security.verifyPasswordAsync(String(body.currentPassword || ''), secrets.password))) {
    release('security');
    return sendJson(res, 401, { error: 'Current password is incorrect.' });
  }

  const pendingSecret = security.generateTotpSecret();
  const fresh = security.readSecrets(session.username); // re-read after the await
  if (!fresh || (fresh.mfa && fresh.mfa.enabled)) {
    release('security');
    return sendJson(res, 409, { error: 'MFA is already enabled. Disable it first to set up a new authenticator.' });
  }
  fresh.mfa.pendingSecret = pendingSecret;
  security.writeSecrets(fresh);

  release('security');
  return sendJson(res, 200, {
    ok: true,
    secret: pendingSecret,
    otpauthUrl: security.otpauthUrl(secrets.username, pendingSecret),
  });
}

async function handleMfaConfirm(req, res, session) {
  if (!acquire(res, 'security')) return;
  let body;
  try { body = JSON.parse(await readBody(req) || '{}'); } catch (_) { body = {}; }

  const secrets = security.readSecrets(session.username);
  if (!secrets || !secrets.mfa.pendingSecret) {
    release('security');
    return sendJson(res, 400, { error: 'No MFA setup in progress — start from "Enable MFA" again.' });
  }
  // Same rule as handleMfaSetup: never replace a live factor this way (a
  // pendingSecret left over from before MFA was enabled must not work either).
  if (secrets.mfa.enabled) {
    release('security');
    return sendJson(res, 409, { error: 'MFA is already enabled. Disable it first to set up a new authenticator.' });
  }
  if (!security.verifyTotp(secrets, 'pendingSecret', String(body.code || ''))) {
    release('security');
    return sendJson(res, 401, { error: 'Invalid code.' });
  }

  // Hash the new codes first (awaited), then re-read and write in one step.
  const backupCodes = security.generateBackupCodes(8);
  const hashed = await Promise.all(backupCodes.map((c) => security.hashBackupCodeAsync(c)));
  const fresh = security.readSecrets(session.username);
  if (!fresh || fresh.mfa.enabled || fresh.mfa.pendingSecret !== secrets.mfa.pendingSecret) {
    release('security');
    return sendJson(res, 409, { error: 'MFA setup changed while confirming — start from "Enable MFA" again.' });
  }
  fresh.mfa.secret = fresh.mfa.pendingSecret;
  fresh.mfa.pendingSecret = null;
  fresh.mfa.enabled = true;
  fresh.mfa.confirmedAt = Date.now();
  fresh.mfa.lastUsedStep = secrets.mfa.lastUsedStep; // the step verifyTotp just accepted
  fresh.backupCodes = hashed;
  security.writeSecrets(fresh);

  // Clears the forced-enrollment gate for THIS session immediately, so an
  // account with mfaRequired policy gets full access right after completing
  // setup rather than needing to reload or log in again. A no-op for the
  // voluntary (Security Settings) enrollment path, where this was already
  // false. Same "mutate the stored Map entry, not the {token,...s} copy"
  // trap as markSessionMfaVerified.
  const stored = sessions.get(session.token);
  if (stored) stored.mfaSetupRequired = false;

  // mfaVerified is decided once, at createSession() time, and never
  // re-checked against the account's current MFA state — so a session opened
  // before MFA was enabled (e.g. a leaked/stolen cookie) would otherwise keep
  // full access forever with the new second factor never enforced against
  // it. Same reasoning as handleChangePassword's revoke-the-rest above.
  revokeOtherSessionsForUser(session.username, session.token);

  release('security');
  log.warn(`MFA enabled by "${sanitizeForLog(session.username)}" from ${clientIp(req)}`);
  // Plaintext codes are returned exactly once, here, and never stored or
  // logged — only their hashes persist.
  return sendJson(res, 200, { ok: true, backupCodes });
}

async function handleMfaDisable(req, res, session) {
  if (!acquire(res, 'security')) return;
  let body;
  try { body = JSON.parse(await readBody(req) || '{}'); } catch (_) { body = {}; }

  const secrets = security.readSecrets(session.username);
  if (!secrets) { release('security'); return sendJson(res, 400, { error: 'No admin account configured.' }); }
  if (!(await security.verifyPasswordAsync(String(body.currentPassword || ''), secrets.password))) {
    release('security');
    return sendJson(res, 401, { error: 'Current password is incorrect.' });
  }

  // Defense in depth against a stolen session cookie alone disabling MFA:
  // still requires a live TOTP code or an unused backup code, same as any
  // other MFA check.
  let factorOk = false;
  if (body.backupCode) {
    factorOk = await security.verifyAndConsumeBackupCodeAsync(session.username, String(body.backupCode));
  } else if (body.code) {
    factorOk = security.verifyTotp(security.readSecrets(session.username), 'secret', String(body.code));
  }
  if (!factorOk) {
    release('security');
    return sendJson(res, 401, { error: 'Invalid code.' });
  }

  const fresh = security.readSecrets(session.username); // re-read after the awaits
  if (!fresh) { release('security'); return sendJson(res, 400, { error: 'No admin account configured.' }); }
  fresh.mfa = { enabled: false, secret: null, pendingSecret: null, confirmedAt: null };
  fresh.backupCodes = [];
  security.writeSecrets(fresh);

  // Security-posture change — same revoke-the-rest policy as password change
  // and MFA enable, above.
  revokeOtherSessionsForUser(session.username, session.token);

  release('security');
  log.warn(`MFA disabled by "${sanitizeForLog(session.username)}" from ${clientIp(req)}`);
  return sendJson(res, 200, { ok: true });
}

async function handleMfaRegenerateBackupCodes(req, res, session) {
  if (!acquire(res, 'security')) return;
  let body;
  try { body = JSON.parse(await readBody(req) || '{}'); } catch (_) { body = {}; }

  const secrets = security.readSecrets(session.username);
  if (!secrets || !secrets.mfa.enabled) {
    release('security');
    return sendJson(res, 400, { error: 'MFA is not enabled on this account.' });
  }
  if (!(await security.verifyPasswordAsync(String(body.currentPassword || ''), secrets.password))) {
    release('security');
    return sendJson(res, 401, { error: 'Current password is incorrect.' });
  }

  const backupCodes = security.generateBackupCodes(8);
  const hashed = await Promise.all(backupCodes.map((c) => security.hashBackupCodeAsync(c)));
  const fresh = security.readSecrets(session.username); // re-read after the awaits
  if (!fresh || !fresh.mfa.enabled) {
    release('security');
    return sendJson(res, 400, { error: 'MFA is not enabled on this account.' });
  }
  fresh.backupCodes = hashed;
  security.writeSecrets(fresh);

  // Security-posture change — same revoke-the-rest policy as above.
  revokeOtherSessionsForUser(session.username, session.token);

  release('security');
  log.warn(`Backup codes regenerated by "${sanitizeForLog(session.username)}" from ${clientIp(req)}`);
  return sendJson(res, 200, { ok: true, backupCodes });
}

// ---------------------------------------------------------------------------
// /api/security/accounts* — master_admin-only admin-account management
// (v1.4). A 'firewall_admin' account
// manages only its OWN password/MFA above; only 'master_admin' ("Global
// Admin" in the UI) can see, add, or remove OTHER admin accounts.
// Browser session lane only, same as the rest of /api/security/*.
// ---------------------------------------------------------------------------
function requireMasterAdmin(res, session) {
  if (session.role === 'master_admin') return true;
  sendJson(res, 403, { error: 'Only a Global Admin account can do this.' });
  return false;
}

// For handlers that are ALSO on the Management API lane: the API key is set
// only by a Global Admin, so a key-authenticated caller is allowed through.
// Used for actions a Firewall Admin must not reach - installing a release
// (an older one lacks the current role rules, so a downgrade was a way
// around them), restoring a backup, deleting log files (the audit trail of
// their own actions), and replacing the SSH host key.
function requireGlobalAdmin(res, session) {
  if (session.isApi) return true;
  return requireMasterAdmin(res, session);
}

function accountSummary(a) {
  return {
    username: a.username, role: a.role, createdAt: a.createdAt,
    mfaEnabled: !!(a.mfa && a.mfa.enabled), mfaRequired: !!a.mfaRequired,
  };
}

async function handleListAccounts(req, res, session) {
  if (!requireMasterAdmin(res, session)) return;
  return sendJson(res, 200, { accounts: security.listAccounts().map(accountSummary) });
}

async function handleCreateAccount(req, res, session) {
  if (!requireMasterAdmin(res, session)) return;
  if (!acquire(res, 'security')) return;
  let body;
  try { body = JSON.parse(await readBody(req) || '{}'); } catch (_) { body = {}; }

  let account;
  try {
    account = security.createAccount(
      String(body.username || ''), String(body.password || ''), String(body.role || 'firewall_admin'), !!body.mfaRequired,
    );
  } catch (err) {
    release('security');
    return sendJson(res, 400, { error: err.message });
  }

  release('security');
  log.warn(`Admin account "${sanitizeForLog(account.username)}" (${account.role}, mfaRequired=${account.mfaRequired}) created by ` +
    `"${sanitizeForLog(session.username)}" from ${clientIp(req)}`);
  return sendJson(res, 200, { ok: true, account: accountSummary(account) });
}

async function handleSetMfaRequired(req, res, session) {
  if (!requireMasterAdmin(res, session)) return;
  if (!acquire(res, 'security')) return;
  let body;
  try { body = JSON.parse(await readBody(req) || '{}'); } catch (_) { body = {}; }
  const username = String(body.username || '');
  const required = !!body.required;

  let account;
  try {
    account = security.setMfaRequired(username, required);
  } catch (err) {
    release('security');
    return sendJson(res, 400, { error: err.message });
  }

  release('security');
  log.warn(`MFA policy for "${sanitizeForLog(username)}" set to required=${required} by ` +
    `"${sanitizeForLog(session.username)}" from ${clientIp(req)}`);
  return sendJson(res, 200, { ok: true, account: accountSummary(account) });
}

async function handleDeleteAccount(req, res, session) {
  if (!requireMasterAdmin(res, session)) return;
  if (!acquire(res, 'security')) return;
  let body;
  try { body = JSON.parse(await readBody(req) || '{}'); } catch (_) { body = {}; }
  const username = String(body.username || '');

  if (username === session.username) {
    release('security');
    return sendJson(res, 400, { error: 'You cannot delete your own account while signed in as it — have another Global Admin remove it.' });
  }
  const accounts = security.listAccounts();
  const target = accounts.find((a) => a.username === username);
  if (target && target.role === 'master_admin' && accounts.filter((a) => a.role === 'master_admin').length <= 1) {
    release('security');
    return sendJson(res, 400, { error: 'Cannot delete the only remaining Global Admin account.' });
  }

  try {
    security.deleteAccount(username);
  } catch (err) {
    release('security');
    return sendJson(res, 400, { error: err.message });
  }

  // The deleted account may have an active session right now — kick it
  // immediately rather than waiting for it to time out on its own.
  revokeOtherSessionsForUser(username, null);

  release('security');
  log.warn(`Admin account "${sanitizeForLog(username)}" deleted by "${sanitizeForLog(session.username)}" from ${clientIp(req)}`);
  return sendJson(res, 200, { ok: true });
}

// Resets ANOTHER account's password without needing its current one — see
// security.resetPassword's own comment for the trust-boundary reasoning.
// Self-reset is refused on purpose: it would let a master_admin bypass
// changePassword's "prove you know the current password" check for their OWN
// account (the exact protection that limits what a stolen session cookie can
// do), so a master_admin resetting their own password still has to go
// through the normal Security Settings flow like anyone else.
async function handleResetPassword(req, res, session) {
  if (!requireMasterAdmin(res, session)) return;
  if (!acquire(res, 'security')) return;
  let body;
  try { body = JSON.parse(await readBody(req) || '{}'); } catch (_) { body = {}; }
  const username = String(body.username || '');
  const newPassword = String(body.newPassword || '');

  if (username === session.username) {
    release('security');
    return sendJson(res, 400, { error: 'Use Security Settings > Change password to change your own password.' });
  }

  try {
    security.resetPassword(username, newPassword);
  } catch (err) {
    release('security');
    return sendJson(res, 400, { error: err.message });
  }

  // Same reasoning as handleDeleteAccount above — an active session on the
  // reset account (the account holder's own, or an attacker's) should not
  // survive the reset.
  revokeOtherSessionsForUser(username, null);

  release('security');
  log.warn(`Password reset for admin account "${sanitizeForLog(username)}" by "${sanitizeForLog(session.username)}" from ${clientIp(req)}`);
  return sendJson(res, 200, { ok: true });
}

// Appends `line` to the file at `absPath` if it is not already present as an
// exact line, chmod 600 like every other list-file write in this module.
// Shared by handleWhitelistMe so it doesn't duplicate doSave's file-write
// steps for a one-line append.
function appendUniqueLine(absPath, line) {
  let content = '';
  try { content = fs.readFileSync(absPath, 'utf8'); } catch (_) { /* file may not exist yet */ }
  const existing = content.split(/\r?\n/).map((l) => l.trim());
  if (existing.includes(line)) return false;
  const withTrailingNewline = content.length && !content.endsWith('\n') ? content + '\n' : content;
  fs.writeFileSync(absPath, withTrailingNewline + line + '\n', { mode: SECRET_FILE_MODE });
  chmodQuiet(absPath, SECRET_FILE_MODE);
  return true;
}

async function handleWhitelistMe(req, res, session) {
  if (!acquire(res, 'save')) return; // shares doSave's lock — both write whitelist.txt
  const ip = session.ip;
  const abs = path.resolve(config.whitelistPath || './whitelist.txt');
  let added;
  try {
    added = appendUniqueLine(abs, ip);
  } catch (err) {
    release('save');
    return sendJson(res, 500, { error: `Could not write whitelist.txt: ${err.message}` });
  }

  try {
    const ipf = require('./ipfilter').getIPFilter();
    if (ipf && ipf.reloadWhitelist) ipf.reloadWhitelist();
  } catch (_) { /* ipfilter not ready — restart will pick it up */ }

  release('save');
  log.warn(`"${sanitizeForLog(session.username)}" whitelisted their own IP ${ip} from Security Settings`);
  return sendJson(res, 200, { ok: true, ip, added });
}

// ---------------------------------------------------------------------------
// Management API — key-authenticated lane that reuses the browser handlers.
// Runs before the trusted-host gate: an API caller is gated by the key and its
// own optional IP allowlist (api-trustedhosts.txt), independently of the
// editor's fail-closed trustedhosts.txt. A browser never sends these headers,
// so the login/session/CSRF path below is untouched.
// ---------------------------------------------------------------------------

// Pull the presented key from Authorization: Bearer <k> or X-API-Key: <k>.
// Returns null when neither header is present (→ fall through to the browser
// lane). Never read from the query string — it would land in logs/history.
function extractApiKey(req) {
  const auth = req.headers['authorization'];
  if (typeof auth === 'string') {
    const m = /^Bearer\s+(.+)$/i.exec(auth.trim());
    if (m && m[1].trim()) return m[1].trim();
  }
  const x = req.headers['x-api-key'];
  if (typeof x === 'string' && x.trim()) return x.trim();
  return null;
}

async function handleApiRequest(req, res, ip, presentedKey) {
  // Brute-force lockout (5 fails / 15 min per IP). Its own counter — a bad-key
  // flood must not lock a human admin out of the browser login from the same IP.
  if (apiLocked(ip)) {
    return sendJson(res, 429, { error: 'Too many failed attempts. Try again later.' });
  }

  // Optional source-IP allowlist. Empty/missing list => any IP may call.
  if (loadedApiHosts && loadedApiHosts.entries.length > 0 &&
      !trustedhosts.isTrusted(ip, loadedApiHosts)) {
    log.blocked(`API: rejected IP ${ip} (${req.method} ${req.url})`);
    return sendJson(res, 403, { error: 'Forbidden' });
  }

  if (!config.api.key || !safeEqual(presentedKey, config.api.key)) {
    recordApiFail(ip);
    log.blocked(`API: bad key from ${ip} (${req.method} ${req.url})`);
    return sendJson(res, 401, { error: 'Invalid API key' });
  }
  apiFails.delete(ip);

  let pathname, query;
  try {
    const u = new URL(req.url, 'https://localhost');
    pathname = decodeURIComponent(u.pathname);
    query = u.searchParams;
  } catch (_) {
    pathname = req.url.split('?')[0];
    query = new URLSearchParams();
  }
  const method = req.method;

  if (!pathname.startsWith('/api/')) {
    return sendJson(res, 404, { error: 'Not found' });
  }

  // Stand-in for a browser session: handlers only read .username (logging) and
  // .csrf (buildConfigPayload — harmless when null). No CSRF check: this lane
  // authenticates per-request with the key and carries no cookie.
  const session = { username: 'api', csrf: null, ip, isApi: true };

  // Every successful call on this lane logs at 'info' — a bad/rejected key
  // already logs at 'blocked' (see above) regardless of verbosity, but a
  // SUCCESSFUL read leaves no trace unless something writes one; without
  // this, a valid key could pull the entire config/health/stats/log listing
  // with zero audit trail. 'info' (not 'warn'/'blocked') is deliberate: API
  // traffic can be frequent (a monitoring dashboard polling every N seconds),
  // so this only appears in the file log once an admin actually raises
  // CONFIG_EDITOR_LOG_LEVEL/LOG_FILE_LEVEL to 'info' or 'debug' — "capture
  // everything if you want it," not "always capture," which would flood the
  // default 'connections' tier with routine polling. Mutating calls below
  // (save/restart/reboot/geoip/etc.) already log via the shared handlers at
  // 'warn' or higher, same as the browser lane — unaffected by this.
  if (pathname === '/api/config' && method === 'GET') {
    log.info(`API: config read by ${ip}`);
    return sendJson(res, 200, await buildConfigPayload(session));
  }
  if (pathname === '/api/health' && method === 'GET') {
    log.info(`API: health read by ${ip}`);
    return sendJson(res, 200, await buildHealth());
  }
  if (pathname === '/api/stats' && method === 'GET') {
    log.info(`API: stats read by ${ip}`);
    return handleStats(res);
  }
  if (pathname === '/api/save' && method === 'POST') {
    return handleSave(req, res, session);
  }
  if (pathname === '/api/restart' && method === 'POST') {
    return handleRestart(req, res, session);
  }
  if (pathname === '/api/geoip' && method === 'POST') {
    return handleGeoip(req, res, session);
  }
  if (pathname === '/api/sshkey' && method === 'POST') {
    return handleSshKey(req, res, session);
  }
  if (pathname === '/api/cert' && method === 'POST') {
    return handleCert(req, res, session);
  }
  if (pathname === '/api/update/check' && method === 'GET') {
    log.info(`API: update-check read by ${ip}`);
    return handleUpdateCheck(req, res);
  }
  if (pathname === '/api/update/apply' && method === 'POST') {
    return handleUpdateApply(req, res, session);
  }
  if (pathname === '/api/update/verify' && method === 'GET') {
    return handleUpdateVerify(req, res, session);
  }
  if (pathname === '/api/update/rollback' && method === 'POST') {
    return handleUpdateRollback(req, res, session);
  }
  if (pathname === '/api/logs' && method === 'GET') {
    log.info(`API: log file list read by ${ip}`);
    return handleLogsList(res);
  }
  if (pathname === '/api/logs/view' && method === 'GET') {
    auditLogRead(`the API from ${ip}`, pathname, query);
    return handleLogsView(res, query);
  }
  if (pathname === '/api/logs/download' && method === 'GET') {
    auditLogRead(`the API from ${ip}`, pathname, query);
    return handleLogsDownload(res, query);
  }
  if (pathname === '/api/logs/download-all' && method === 'GET') {
    auditLogRead(`the API from ${ip}`, pathname, query);
    return handleLogsDownloadAll(req, res);
  }
  if (pathname === '/api/logs/search' && method === 'GET') {
    auditLogRead(`the API from ${ip}`, pathname, query);
    return handleLogsSearch(res, query);
  }
  if (pathname === '/api/logs/delete' && method === 'POST') {
    return handleLogsDelete(req, res, session);
  }
  return sendJson(res, 404, { error: 'Not found' });
}

// ---------------------------------------------------------------------------
// main request handler
// ---------------------------------------------------------------------------
let loadedTrustedHosts = null;
let loadedApiHosts = null;
let loadedStatusHosts = null;

// ---------------------------------------------------------------------------
// GET /status — unauthenticated (no session, no CSRF, no API key), gated only
// by status-trustedhosts.txt. For uptime monitors (e.g. Uptime Kuma) that
// shouldn't need to manage an API key or admin-UI access just to poll
// liveness. `ok` reflects the telnet listener specifically — the app's core
// job — while `listeners` gives a per-service breakdown for a more detailed
// JSON-query check. Real listener state (not config-flag guessing): `.server`/
// `.sshServer`/`.sshPassthroughServer` come from the BBSFirewall instance
// handed to startConfigEditorServer(); the web redirect's state comes from
// web-redirect.js's own isHttpUp()/isHttpsUp() (its servers are module-private
// there, not exposed any other way).
// ---------------------------------------------------------------------------
function buildStatusPayload() {
  const f = firewallInstance;
  const telnetUp = !!(f && f.server && f.server.listening);
  const sshUp = !!(f && (
    (f.sshServer && f.sshServer.listening) ||
    (f.sshPassthroughServer && f.sshPassthroughServer.listening)
  ));
  return {
    ok: telnetUp,
    version: appVersion(),
    uptimeSec: Math.floor(process.uptime()),
    listeners: {
      telnet: telnetUp,
      ssh: sshUp,
      webRedirect: webRedirect.isHttpUp() || webRedirect.isHttpsUp(),
      ftelnet: !!(f && f.ftelnetServer && f.ftelnetServer.listening),
      configEditor: true, // answering this request is proof it's up
    },
    // Additional listeners (listeners.json), kept out of `listeners` above so
    // a monitor that walks those booleans keeps working.
    extraListeners: listenerStatus().map((l) => ({ name: l.name, type: l.type, port: l.port, up: l.up })),
  };
}

function listenerStatus() {
  const f = firewallInstance;
  return f && f.listeners ? f.listeners.status() : [];
}

// Per-service state for the Dashboard (/api/stats `services`). Reads the
// running process: `config` is what this process started with, and `up` comes
// from the real listeners, so a setting saved but not yet restarted shows its
// old state, and a port that failed to bind shows as down.
function buildServices() {
  const f = firewallInstance;
  const up = (s) => !!(s && s.listening);
  const redirectPorts = [config.webRedirectEnabled ? 80 : null, config.httpsRedirectEnabled ? config.httpsRedirectPort : null]
    .filter(Boolean);
  return [
    { id: 'telnet', label: 'Telnet', ports: [config.listenPort], enabled: true, up: up(f && f.server) },
    { id: 'ssh', label: 'SSH', detail: config.sshMode, ports: [config.sshListenPort], enabled: config.sshMode !== 'off',
      up: up(f && f.sshServer) || up(f && f.sshPassthroughServer) },
    { id: 'ftelnet', label: 'fTelnet', ports: [config.ftelnet.listenPort], enabled: !!config.ftelnet.enabled,
      up: up(f && f.ftelnetServer) },
    ...listenerStatus().map((l) => ({ id: 'listener:' + l.id, label: l.name, detail: l.type, ports: [l.port],
      enabled: true, up: l.up, error: l.error || null })),
    { id: 'web', label: 'Web redirect', ports: redirectPorts, enabled: redirectPorts.length > 0,
      up: (!config.webRedirectEnabled || webRedirect.isHttpUp()) && (!config.httpsRedirectEnabled || webRedirect.isHttpsUp()) },
    { id: 'editor', label: 'Config editor', ports: [config.configEditor.port], enabled: true, up: true },
    { id: 'api', label: 'Management API', ports: [], enabled: !!config.api.enabled, up: !!config.api.enabled },
    { id: 'ufw', label: 'UFW management', ports: [], enabled: !!config.ufw.enabled, up: !!config.ufw.enabled },
  ];
}

function handleStatusEndpoint(req, res, ip) {
  if (!trustedhosts.isTrusted(ip, loadedStatusHosts)) {
    log.blocked(`Status endpoint: rejected untrusted host ${ip}`);
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    return res.end('Forbidden');
  }
  sendJson(res, 200, buildStatusPayload());
}

// CONFIG_EDITOR_HSTS: 180 days, this hostname only (no includeSubDomains), never preload.
const HSTS_MAX_AGE_SEC = 180 * 24 * 3600;
// "fw.example.com:8443" -> "fw.example.com", "[2001:db8::1]:8443" -> "2001:db8::1".
function hostWithoutPort(host) {
  const h = String(host || '').trim();
  if (h.startsWith('[')) return h.slice(1, h.indexOf(']') > 0 ? h.indexOf(']') : undefined);
  return h.replace(/:\d+$/, '');
}

async function onRequest(req, res) {
  // During shutdown, keep answering (see stopConfigEditorServer) but tell the
  // client to drop the connection afterwards, so a browser polling for the
  // restart doesn't keep reusing a socket to the exiting process. Once that
  // process is gone, a host firewall that drops packets for closed
  // connections (ufw's default INVALID rule) never sends a reset back, and a
  // request on the stale socket just hangs until the browser gives up.
  if (shuttingDown) res.setHeader('Connection', 'close');
  if (config.configEditor.hsts && !net.isIP(hostWithoutPort(req.headers.host))) {
    res.setHeader('Strict-Transport-Security', `max-age=${HSTS_MAX_AGE_SEC}`);
  }
  const ip = clientIp(req);

  // Status lane: checked first, before the Management API key lane and the
  // browser trusted-host gate below — so GET /status behaves identically
  // whether or not a caller happens to send an Authorization header, and
  // status-trustedhosts.txt is the only thing that gates it.
  if (req.method === 'GET' && req.url.split('?')[0] === '/status') {
    return handleStatusEndpoint(req, res, ip);
  }

  // The trusted-host gate keys off the real socket peer. If a proxy/load
  // balancer is in front, every request appears to come from that one IP and
  // the gate is meaningless — warn once so a misdeployment is visible.
  if (!proxyHeaderWarned && (req.headers['x-forwarded-for'] || req.headers['forwarded'] ||
      req.headers['x-real-ip'])) {
    proxyHeaderWarned = true;
    log.warn('Config editor: a request carried a forwarding header (X-Forwarded-For / ' +
      'Forwarded / X-Real-IP). The editor must be exposed DIRECTLY — the trusted-host ' +
      'gate uses the real socket peer and ignores these headers, so a reverse proxy ' +
      'breaks it. Bind CONFIG_EDITOR_BIND to a private interface or remove the proxy.');
  }

  // Management API lane: a request carrying an API key is handled here, gated by
  // the key + api-trustedhosts.txt only — not the browser trusted-host gate
  // below. If the API is disabled, fall through (the browser gate then applies).
  const apiKey = extractApiKey(req);
  if (apiKey !== null && config.api.enabled) {
    return handleApiRequest(req, res, ip, apiKey);
  }

  // Gate 1: trusted-host allowlist. Empty/missing list => nobody gets in.
  if (!trustedhosts.isTrusted(ip, loadedTrustedHosts)) {
    log.blocked(`Config editor: rejected untrusted host ${ip} (${req.method} ${req.url})`);
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    res.end('Forbidden');
    return;
  }

  let pathname, query;
  try {
    const u = new URL(req.url, 'https://localhost');
    pathname = decodeURIComponent(u.pathname);
    query = u.searchParams;
  } catch (_) {
    pathname = req.url.split('?')[0];
    query = new URLSearchParams();
  }
  const method = req.method;

  try {
    // --- unauthenticated routes ---
    if (method === 'GET' && STATIC_ASSETS[pathname]) {
      return serveStaticAsset(res, pathname);
    }
    if (pathname === '/login' && method === 'GET') {
      if (getSession(req)) return redirect(res, '/');
      return sendPage(res, 200, (n) => views.loginPage({ nonce: n }));
    }
    if (pathname === '/login' && method === 'POST') {
      return handleLoginPost(req, res, ip);
    }

    // --- everything below requires a session ---
    const backgroundPoll = method === 'GET' && (pathname === '/api/stats' || pathname === '/api/ufw/blocks' ||
      (pathname === '/api/logs/view' && query.get('after') !== null));
    const session = getSession(req, !backgroundPoll);
    const wantsJson = pathname.startsWith('/api/');

    if (!session) {
      if (wantsJson) return sendJson(res, 401, { error: 'Not authenticated' });
      return redirect(res, '/login');
    }

    // CSRF: every authenticated POST (including /logout) must carry the token.
    // SameSite=Strict already blocks cross-site requests; this is defence in depth.
    if (method === 'POST') {
      const header = req.headers['x-csrf-token'] || '';
      if (!safeEqual(header, session.csrf)) {
        res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        return res.end(JSON.stringify({ error: 'Bad or missing CSRF token' }));
      }
    }

    if (pathname === '/logout' && method === 'POST') {
      destroySession(req);
      res.writeHead(302, { Location: '/login', 'Set-Cookie': cookieHeader('', 0), 'Cache-Control': 'no-store' });
      res.end();
      return;
    }

    // MFA gate: a session that hasn't verified its second factor yet (only
    // possible when the account has MFA enabled — see createSession) may
    // only reach the verify endpoint, to complete login, and the app root,
    // to be served the MFA challenge page. Everything else — including
    // /api/config — 401s until it passes. /logout above is unaffected by
    // this gate on purpose, so a stuck MFA prompt always has a way out.
    if (!session.mfaVerified) {
      if (pathname === '/api/security/mfa/verify-login' && method === 'POST') {
        return handleMfaVerifyLogin(req, res, session, ip);
      }
      if (pathname === '/' && method === 'GET') {
        return sendPage(res, 200, (n) => views.mfaPage({ csrf: session.csrf, nonce: n }));
      }
      if (wantsJson) return sendJson(res, 401, { error: 'MFA verification required' });
      return redirect(res, '/');
    }

    // Forced-enrollment gate (v1.4): this account's mfaRequired policy is on
    // but it hasn't set up MFA yet (mfaVerified above only gates an ALREADY
    // enabled factor, so it's true here and doesn't catch this case). Only
    // the setup/confirm endpoints and the app root (served the enrollment
    // page instead of the normal app) are reachable until it completes.
    if (session.mfaSetupRequired) {
      if (pathname === '/api/security/mfa/setup' && method === 'POST') {
        return handleMfaSetup(req, res, session);
      }
      if (pathname === '/api/security/mfa/confirm' && method === 'POST') {
        return handleMfaConfirm(req, res, session);
      }
      if (pathname === '/' && method === 'GET') {
        return sendPage(res, 200, (n) => views.mfaSetupRequiredPage({ csrf: session.csrf, nonce: n }));
      }
      if (wantsJson) return sendJson(res, 401, { error: 'MFA setup is required before continuing.' });
      return redirect(res, '/');
    }

    if (pathname === '/' && method === 'GET') {
      return sendPage(res, 200, (n) => views.appPage({ csrf: session.csrf, username: session.username, nonce: n }));
    }
    if (pathname === '/api/config' && method === 'GET') {
      return sendJson(res, 200, await buildConfigPayload(session));
    }
    if (pathname === '/api/health' && method === 'GET') {
      return sendJson(res, 200, await buildHealth());
    }
    if (pathname === '/api/stats' && method === 'GET') {
      return handleStats(res);
    }
    if (pathname === '/api/save' && method === 'POST') {
      return handleSave(req, res, session);
    }
    if (pathname === '/api/restart' && method === 'POST') {
      return handleRestart(req, res, session);
    }
    if (pathname === '/api/reboot' && method === 'POST') {
      return handleRebootServer(req, res, session);
    }
    if (pathname === '/api/ufw/preview' && method === 'GET') {
      return handleUfwPreview(req, res, session);
    }
    if (pathname === '/api/ufw/apply' && method === 'POST') {
      return handleUfwApply(req, res, session);
    }
    if (pathname === '/api/ufw/check' && method === 'GET') {
      return handleUfwCheck(req, res, session);
    }
    if (pathname === '/api/ufw/check/fix' && method === 'POST') {
      return handleUfwCheckFix(req, res, session);
    }
    if (pathname === '/api/ufw/log' && method === 'GET') {
      return handleUfwLog(req, res, session);
    }
    if (pathname === '/api/ufw/blocks' && method === 'GET') {
      return handleUfwBlocksStatus(req, res, session);
    }
    if (pathname === '/api/ufw/blocks/sync' && method === 'POST') {
      return handleUfwBlocksSync(req, res, session);
    }
    if (pathname === '/api/ufw/blocks/remove' && method === 'POST') {
      return handleUfwBlocksRemove(req, res, session);
    }
    if (pathname === '/api/geoip' && method === 'POST') {
      return handleGeoip(req, res, session);
    }
    if (pathname === '/api/security/change-password' && method === 'POST') {
      return handleChangePassword(req, res, session);
    }
    if (pathname === '/api/security/mfa/setup' && method === 'POST') {
      return handleMfaSetup(req, res, session);
    }
    if (pathname === '/api/security/mfa/confirm' && method === 'POST') {
      return handleMfaConfirm(req, res, session);
    }
    if (pathname === '/api/security/mfa/disable' && method === 'POST') {
      return handleMfaDisable(req, res, session);
    }
    if (pathname === '/api/security/mfa/regenerate-backup-codes' && method === 'POST') {
      return handleMfaRegenerateBackupCodes(req, res, session);
    }
    if (pathname === '/api/security/whitelist-me' && method === 'POST') {
      return handleWhitelistMe(req, res, session);
    }
    if (pathname === '/api/security/accounts' && method === 'GET') {
      return handleListAccounts(req, res, session);
    }
    if (pathname === '/api/security/accounts/create' && method === 'POST') {
      return handleCreateAccount(req, res, session);
    }
    if (pathname === '/api/security/accounts/delete' && method === 'POST') {
      return handleDeleteAccount(req, res, session);
    }
    if (pathname === '/api/security/accounts/set-mfa-required' && method === 'POST') {
      return handleSetMfaRequired(req, res, session);
    }
    if (pathname === '/api/security/accounts/reset-password' && method === 'POST') {
      return handleResetPassword(req, res, session);
    }
    if (pathname === '/api/sshkey' && method === 'POST') {
      return handleSshKey(req, res, session);
    }
    if (pathname === '/api/cert' && method === 'POST') {
      return handleCert(req, res, session);
    }
    if (pathname === '/api/update/check' && method === 'GET') {
      return handleUpdateCheck(req, res);
    }
    if (pathname === '/api/update/verify' && method === 'GET') {
      return handleUpdateVerify(req, res, session);
    }
    if (pathname === '/api/update/apply' && method === 'POST') {
      return handleUpdateApply(req, res, session);
    }
    if (pathname === '/api/update/rollback' && method === 'POST') {
      return handleUpdateRollback(req, res, session);
    }
    if (pathname === '/api/logs' && method === 'GET') {
      return handleLogsList(res);
    }
    if (pathname === '/api/logs/view' || pathname === '/api/logs/download' ||
        pathname === '/api/logs/download-all' || pathname === '/api/logs/search') {
      if (method === 'GET') auditLogRead(`"${sanitizeForLog(session.username)}" from ${clientIp(req)}`, pathname, query);
    }
    if (pathname === '/api/logs/view' && method === 'GET') {
      return handleLogsView(res, query);
    }
    if (pathname === '/api/logs/download' && method === 'GET') {
      return handleLogsDownload(res, query);
    }
    if (pathname === '/api/logs/download-all' && method === 'GET') {
      return handleLogsDownloadAll(req, res);
    }
    if (pathname === '/api/logs/search' && method === 'GET') {
      return handleLogsSearch(res, query);
    }
    if (pathname === '/api/logs/delete' && method === 'POST') {
      return handleLogsDelete(req, res, session);
    }

    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not found');
  } catch (err) {
    log.error(`Config editor request error: ${err.message}`);
    if (!res.headersSent) {
      sendJson(res, 500, { error: 'Internal error' });
    } else {
      res.end();
    }
  }
}

// ---------------------------------------------------------------------------
// lifecycle
// ---------------------------------------------------------------------------
function startConfigEditorServer(firewall) {
  const ce = config.configEditor;
  firewallInstance = firewall || null;
  if (!ce.enabled) {
    log.info('Config editor is disabled');
    return;
  }

  loadedTrustedHosts = trustedhosts.loadTrustedHosts(ce.trustedHostsPath);
  if (loadedTrustedHosts.error) {
    log.warn(`Config editor: trusted hosts file error — ${loadedTrustedHosts.error}`);
  }
  if (loadedTrustedHosts.invalid.length) {
    log.warn(`Config editor: ${loadedTrustedHosts.invalid.length} unparseable trusted-host line(s) ignored`);
  }
  if (loadedTrustedHosts.entries.length === 0) {
    log.warn(`Config editor: trusted hosts list is empty (${path.resolve(ce.trustedHostsPath)}) — ` +
      'the editor will reject every request until at least one entry is added');
  } else {
    log.info(`Config editor: ${loadedTrustedHosts.entries.length} trusted host entr(y/ies) loaded`);
  }

  loadedApiHosts = trustedhosts.loadTrustedHosts(config.api.trustedHostsPath);
  if (loadedApiHosts.invalid.length) {
    log.warn(`Management API: ${loadedApiHosts.invalid.length} unparseable api-trustedhosts line(s) ignored`);
  }
  if (config.api.enabled) {
    log.info(`Management API: enabled on /api/* — ${loadedApiHosts.entries.length
      ? `${loadedApiHosts.entries.length} allowed IP entr(y/ies)`
      : 'no source-IP restriction'}`);
  } else {
    log.info('Management API is disabled');
  }

  loadedStatusHosts = trustedhosts.loadTrustedHosts(config.status.trustedHostsPath);
  if (loadedStatusHosts.invalid.length) {
    log.warn(`Status endpoint: ${loadedStatusHosts.invalid.length} unparseable status-trustedhosts line(s) ignored`);
  }
  if (loadedStatusHosts.entries.length === 0) {
    log.warn(`Status endpoint: trusted hosts list is empty (${path.resolve(config.status.trustedHostsPath)}) — ` +
      'GET /status will reject every request until at least one entry is added');
  } else {
    log.info(`Status endpoint: ${loadedStatusHosts.entries.length} trusted host entr(y/ies) loaded`);
  }

  const restored = loadPersistedSessions();
  if (restored) {
    log.info(`Config editor: ${restored} admin session(s) carried over the restart`);
  }

  // Warm the forever-caches now so the first /api/config or /api/restart
  // request doesn't pay for the pm2/certbot presence check.
  hasPm2().catch(() => {});
  hasCertbot().catch(() => {});

  // Certbot hooks installed by an older version restart on every renewal,
  // whichever certificate it was. Hooks BBSFirewall did not write are left alone.
  if (process.platform === 'linux' && process.getuid() === 0) {
    execFile('bash', [path.join(__dirname, 'cert-hooks.sh'), 'refresh'], { timeout: 10000 }, (err, stdout) => {
      if (err) log.warn(`Could not refresh the certbot renewal hooks: ${err.message}`);
      else if (stdout.trim()) log.warn(stdout.trim());
    });
  }

  let tlsKey, tlsCert;
  try {
    tlsKey = fs.readFileSync(path.resolve(ce.keyPath));
    tlsCert = fs.readFileSync(path.resolve(ce.certPath));
  } catch (err) {
    log.error(`Config editor: failed to load TLS certificate — ${err.message}`);
    log.error('Run setup-config-cert.sh to create one, then restart.');
    return;
  }

  try {
    server = https.createServer({
      key: tlsKey,
      cert: tlsCert,
      minVersion: 'TLSv1.2',
      honorCipherOrder: true,
    }, (req, res) => {
      onRequest(req, res).catch((err) => {
        log.error(`Config editor unhandled error: ${err.message}`);
        try { res.destroy(); } catch (_) {}
      });
    });
  } catch (err) {
    log.error(`Config editor: could not create HTTPS server — ${err.message}`);
    return;
  }

  // Tighten the slowloris window (defaults are generous). The Tools actions are
  // slow on the RESPONSE side, not the request, so a short request timeout is fine.
  server.headersTimeout = 15000;
  server.requestTimeout = 30000;
  server.keepAliveTimeout = 10000;

  server.on('error', (err) => {
    log.error(`Config editor server error: ${err.message}`);
  });

  // Reject any non-HTTP/garbage on the socket quietly (e.g. a port scanner).
  server.on('clientError', (err, socket) => {
    try { socket.destroy(); } catch (_) {}
  });

  // The https.Server does not listen directly. muxServer owns the port: it peeks
  // the first byte and hands TLS connections (0x16 = handshake record) to the
  // https server untouched, while a plain-HTTP request gets a 301 to https://.
  // Uses 'readable' + read() (paused mode) so no bytes are lost across the
  // emit('connection') handoff — 'data' would put the socket in flowing mode.
  muxServer = net.createServer((socket) => {
    socket.setTimeout(15000, () => socket.destroy());
    socket.once('error', () => { try { socket.destroy(); } catch (_) {} });
    const onReadable = () => {
      const chunk = socket.read();
      if (!chunk || chunk.length === 0) { socket.once('readable', onReadable); return; }
      if (chunk[0] === 0x16) {
        socket.unshift(chunk);
        socket.setTimeout(0);          // hand off; the https server manages timeouts
        server.emit('connection', socket);
      } else if (ce.httpRedirectEnabled) {
        respondPlainRedirect(socket, chunk, ce);
      } else {
        socket.destroy();              // pre-fix behaviour: drop non-TLS
      }
    };
    socket.once('readable', onReadable);
  });

  muxServer.on('error', (err) => {
    if (err.code === 'EADDRINUSE') {
      log.error(`Config editor: port ${ce.port} is already in use`);
    } else {
      log.error(`Config editor listener error: ${err.message}`);
    }
  });

  muxServer.listen(ce.port, ce.bindAddress, () => {
    log.info(`Config editor listening on https://${ce.bindAddress}:${ce.port}` +
      (ce.httpRedirectEnabled ? ' (plain HTTP on this port 301s to HTTPS)' : ''));
  });

  sweepTimer = setInterval(sweepSessions, 60000);
  if (sweepTimer.unref) sweepTimer.unref();

  // Settings changed in .env apply only after a restart; bring the ufw rules
  // in line once things have settled.
  requestUfwAutoApply('startup', UFW_AUTO_STARTUP_DELAY_MS);
}

// Answer a plaintext HTTP request that landed on the TLS port with a raw 301 to
// the https:// URL, then close. Host: prefer CONFIG_EDITOR_CERT_DOMAIN (its cert
// is valid for that name); else the request's Host header; else the bind address.
function respondPlainRedirect(socket, firstChunk, ce) {
  try {
    const head = firstChunk.toString('latin1', 0, Math.min(firstChunk.length, 8192));
    const reqLine = head.split('\r\n', 1)[0] || '';
    const m = /^[A-Z]+\s+(\S+)\s+HTTP\/1\.[01]$/i.exec(reqLine);
    let target = (m && m[1]) || '/';
    if (!target.startsWith('/') || target.length > 2000) target = '/';   // ignore absolute/CONNECT forms

    let host = (envFileValue('CONFIG_EDITOR_CERT_DOMAIN') || ce.certDomain || '').trim();
    if (!host) {
      const hh = (head.match(/\r\nHost:[ \t]*([^\r\n]+)/i) || [])[1] || '';
      host = hh.replace(/:\d+$/, '').trim();
      // Only a plain hostname / IPv4 / [IPv6] may be echoed into Location -
      // anything else (userinfo, paths, odd characters) falls back below.
      if (!/^([A-Za-z0-9-]+\.)*[A-Za-z0-9-]+$|^\[[0-9A-Fa-f:.]+\]$/.test(host)) host = '';
    }
    if (!host) host = (ce.bindAddress && ce.bindAddress !== '0.0.0.0' && ce.bindAddress !== '::')
      ? ce.bindAddress : 'localhost';

    const portPart = ce.port === 443 ? '' : ':' + ce.port;
    const location = `https://${host}${portPart}${target}`;
    socket.end(
      'HTTP/1.1 301 Moved Permanently\r\n' +
      `Location: ${location}\r\n` +
      'Cache-Control: no-store\r\n' +
      'Content-Length: 0\r\n' +
      'Connection: close\r\n\r\n'
    );
  } catch (_) {
    try { socket.destroy(); } catch (_) {}
  }
}

function stopConfigEditorServer() {
  return new Promise((resolve) => {
    shuttingDown = true;
    // Idle keep-alive sockets have nothing left to finish - close them now so
    // clients reconnect (to the next process) instead of reusing them.
    if (server && typeof server.closeIdleConnections === 'function') server.closeIdleConnections();
    if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; }
    // Deliberately NOT sessions.clear() here: muxServer.close() only stops
    // NEW connections — an already-open keep-alive socket (e.g. a browser
    // tab's fetch) keeps being served by this still-alive process until it
    // finishes draining, which can take several seconds. Wiping the map
    // immediately made every request on such a socket 401 for that whole
    // window, which is exactly the request /api/restart's keepSession carry-
    // over (persistSessions/loadPersistedSessions, above) exists to avoid.
    // The Map disappears on its own once the process actually exits.
    server = null; // https.Server never listened on a port; nothing to close
    if (muxServer) {
      muxServer.close(() => { log.info('Config editor server closed'); resolve(); });
      muxServer = null;
    } else {
      resolve();
    }
  });
}

module.exports = { startConfigEditorServer, stopConfigEditorServer };
