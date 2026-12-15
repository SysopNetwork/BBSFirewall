/**
 * BBSFirewall - Configuration
 * https://github.com/SysopNetwork/BBSFirewall
 */

// override: true makes .env the single source of truth. Without it, dotenv
// leaves any variable already present in the environment untouched — and pm2
// caches the shell environment from `pm2 start`, so a value set once (e.g.
// SSH_MODE) sticks across `pm2 restart` and silently wins over an edited .env.
// The web config editor rewrites this file and restarts, so the file must win.
require('dotenv').config({ quiet: true, override: true });

// Only for the cheap existence check in validateConfig() below — avoids
// duplicating the .admin-security.json path constant. security.js does no
// crypto work just to answer secretsExist(), so this stays a fast require.
const security = require('./security');
const backendGuard = require('./backend-guard');

// Valid per-proxy file-logging verbosity tiers, lowest to highest.
const FILE_LOG_LEVELS = ['off', 'blocked', 'connections', 'info', 'debug'];

// Resolve a proxy's file-logging overrides from <PREFIX>_LOG_ENABLED /
// <PREFIX>_LOG_LEVEL. `undefined` means "inherit the global default".
function resolveProxyLog(prefix) {
  const enabledRaw = process.env[`${prefix}_LOG_ENABLED`];
  const levelRaw = process.env[`${prefix}_LOG_LEVEL`];
  return {
    enabled: enabledRaw === undefined ? undefined : enabledRaw === 'true',
    level: levelRaw ? levelRaw.toLowerCase() : undefined,
  };
}

// Where the fTelnet proxy's wss:// certificate comes from, in order of
// preference. FTELNET_CERT_PATH/KEY_PATH set = only that. Otherwise its own
// Let's Encrypt certificate (certs/ftelnet/, issued by setup-certs.sh
// --ftelnet) once it exists, else the port-443 redirect's certificate, which
// is normally issued for the BBS's public hostname. `get` reads a setting, so
// the config editor can resolve the same list from the saved .env.
function ftelnetCertPairs(get) {
  const cert = get('FTELNET_CERT_PATH');
  const key = get('FTELNET_KEY_PATH');
  if (cert || key) {
    return [{ source: 'custom', cert: cert || './certs/ftelnet/fullchain.pem', key: key || './certs/ftelnet/privkey.pem' }];
  }
  return [
    { source: 'ftelnet', cert: './certs/ftelnet/fullchain.pem', key: './certs/ftelnet/privkey.pem' },
    { source: 'redirect', cert: get('HTTPS_CERT_PATH') || './certs/fullchain.pem', key: get('HTTPS_KEY_PATH') || './certs/privkey.pem' },
  ];
}

const config = {
  // Port to listen on for incoming telnet connections
  listenPort: parseInt(process.env.LISTEN_PORT || '23', 10),

  // Backend BBS server to forward connections to
  backendHost: process.env.BACKEND_HOST || '127.0.0.1',
  // Backend address guard (backend-guard.js): no backend may be a link-local
  // or cloud metadata address (on unless BACKEND_BLOCK_METADATA=false), nor
  // anything in BACKEND_BLOCKED_ADDRESSES.
  backendGuard: {
    blockMetadata: process.env.BACKEND_BLOCK_METADATA !== 'false',
    extra: (process.env.BACKEND_BLOCKED_ADDRESSES || '').split(',').map((s) => s.trim()).filter(Boolean),
  },
  backendPort: parseInt(process.env.BACKEND_PORT || '2323', 10),

  // Encoding-based backend routing (route CP437 and UTF-8 clients to separate ports)
  encodingDetection: process.env.ENCODING_DETECTION === 'true',
  backendPortCP437: parseInt(process.env.BACKEND_PORT_CP437 || '2323', 10),
  backendPortUTF8: parseInt(process.env.BACKEND_PORT_UTF8 || '2423', 10),

  // Maximum total simultaneous connections across all clients
  maxConnections: parseInt(process.env.MAX_CONNECTIONS || '100', 10),

  // Maximum simultaneous connections from a single client IP address
  // Set to 0 to disable the limit and allow unlimited connections per IP
  maxConnectionsPerIP: parseInt(process.env.MAX_CONNECTIONS_PER_IP || '0', 10),

  // Connection timeout in milliseconds (0 to disable)
  connectionTimeout: parseInt(process.env.CONNECTION_TIMEOUT || '300000', 10),

  // How long to wait for the backend TCP connection to establish before giving
  // up on a session (ms, 0 to disable). Without this, a backend that silently
  // drops SYN leaves the client paused, holding a global + per-IP slot, until
  // the OS TCP timeout (~20-120s).
  backendConnectTimeout: parseInt(process.env.BACKEND_CONNECT_TIMEOUT_MS || '10000', 10),

  // Country blocking — comma-separated ISO 3166-1 alpha-2 codes (e.g. CN,RU,KP)
  blockedCountries: process.env.BLOCKED_COUNTRIES
    ? process.env.BLOCKED_COUNTRIES.split(',').map(c => c.trim().toUpperCase()).filter(c => c)
    : [],

  // Block connections when the client country cannot be determined
  blockUnknownCountries: process.env.BLOCK_UNKNOWN_COUNTRIES === 'true',

  // Path to IP blocklist file (permanent blocks, supports CIDR)
  blocklistPath: process.env.BLOCKLIST_PATH || '',

  // Path to IP whitelist file (these IPs bypass all firewall rules)
  whitelistPath: process.env.WHITELIST_PATH || '',

  // Auto-block triggers — scan the first bytes a telnet/SSH caller sends for
  // known bot / scanner / exploit strings and blacklist the source IP on a hit.
  // Patterns live in TRIGGER_LIST_PATH (plain substring, or /regex/). Off by
  // default: a real caller sending one of these strings early would be blocked
  // too. Whitelisted IPs are exempt.
  triggerBlock: {
    enabled: process.env.TRIGGER_BLOCK_ENABLED === 'true',
    listPath: process.env.TRIGGER_LIST_PATH || './triggers.txt',
    scanBytes: parseInt(process.env.TRIGGER_SCAN_BYTES || '1024', 10),
    // 'blocklist' — append the IP to blocklist.txt (permanent) + block in memory.
    // 'temp'      — in-memory block only, for durationMs.
    mode: (process.env.TRIGGER_BLOCK_MODE || 'blocklist').toLowerCase(),
    durationMs: parseInt(process.env.TRIGGER_BLOCK_DURATION_MS || '86400000', 10),
  },

  // Rate limiting — blocks IPs that connect too frequently within a time window
  rateLimitEnabled: process.env.RATE_LIMIT_ENABLED !== 'false',
  maxConnectionsPerWindow: parseInt(process.env.MAX_CONNECTIONS_PER_WINDOW || '10', 10),
  rateLimitWindowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS || '60000', 10),
  rateLimitBlockDurationMs: parseInt(process.env.RATE_LIMIT_BLOCK_DURATION_MS || '300000', 10),
  // IPv6 callers are counted per network of this size for the rate limit and
  // MAX_CONNECTIONS_PER_IP (one host normally holds a whole /64). 128 = per address.
  rateLimitIpv6Prefix: parseInt(process.env.RATE_LIMIT_IPV6_PREFIX || '64', 10),

  // PROXY Protocol v1 — prepends the real client IP to the backend TCP stream.
  // Only enable this if your backend BBS (or a companion module) supports PROXY Protocol.
  // Without a compatible backend, enabling this will break all connections.
  proxyProtocolEnabled: process.env.PROXY_PROTOCOL_ENABLED === 'true',

  // Web redirect server — redirects HTTP traffic on port 80 to a configured URL
  // Useful when clients browse to the firewall IP in a web browser
  webRedirectEnabled: process.env.WEB_REDIRECT_ENABLED === 'true',
  webRedirectUrl: process.env.WEB_REDIRECT_URL || '',

  // HTTPS redirect server — same redirect but on port 443 with TLS
  // Requires a certificate. Run setup-certs.sh to get one from Let's Encrypt.
  httpsRedirectEnabled: process.env.HTTPS_REDIRECT_ENABLED === 'true',
  httpsRedirectPort: parseInt(process.env.HTTPS_REDIRECT_PORT || '443', 10),
  httpsCertPath: process.env.HTTPS_CERT_PATH || './certs/fullchain.pem',
  httpsKeyPath: process.env.HTTPS_KEY_PATH || './certs/privkey.pem',

  // Domain + contact email the config editor's "Issue Let's Encrypt certificate"
  // button uses when it runs setup-certs.sh for the port-443 web redirect.
  httpsCertDomain: process.env.HTTPS_CERT_DOMAIN || '',
  httpsCertEmail: process.env.HTTPS_CERT_EMAIL || '',

  // Directory where certbot writes ACME challenge files during cert issuance/renewal.
  // The HTTP redirect server serves files from this path so certbot can verify
  // your domain without stopping BBSFirewall. setup-certs.sh handles this automatically.
  acmeWebroot: process.env.ACME_WEBROOT || './certs/webroot',

  // Web-based configuration editor — an HTTPS admin UI on its own port with its
  // own TLS certificate for editing this .env and the whitelist/blocklist/
  // trustedhosts files. Gated by BOTH a trusted-host allowlist
  // (TRUSTEDHOSTS.TXT, IPv4/IPv6 CIDR — empty means nobody) and a
  // username/password + optional MFA login (node setup-admin.js, security.js).
  // Run setup-config-cert.sh for the certificate.
  configEditor: {
    enabled: process.env.CONFIG_EDITOR_ENABLED === 'true',
    port: parseInt(process.env.CONFIG_EDITOR_PORT || '8443', 10),
    bindAddress: process.env.CONFIG_EDITOR_BIND || '0.0.0.0',
    certPath: process.env.CONFIG_EDITOR_CERT_PATH || './certs/config-editor/fullchain.pem',
    keyPath: process.env.CONFIG_EDITOR_KEY_PATH || './certs/config-editor/privkey.pem',
    // Admin username/password + MFA live in .admin-security.json (security.js),
    // not .env — see setup-admin.js and the "Config Editor" ENV_SCHEMA help text.
    trustedHostsPath: process.env.CONFIG_EDITOR_TRUSTEDHOSTS_PATH || './trustedhosts.txt',
    sessionTimeoutMs: parseInt(process.env.CONFIG_EDITOR_SESSION_TIMEOUT_MS || '1800000', 10),
    envPath: process.env.CONFIG_EDITOR_ENV_PATH || './.env',
    pm2AppName: process.env.CONFIG_EDITOR_PM2_APP || 'bbsfirewall',
    // Domain + contact email the "Issue Let's Encrypt certificate" button uses
    // when it runs setup-config-cert.sh for this editor's own certificate.
    certDomain: process.env.CONFIG_EDITOR_CERT_DOMAIN || '',
    certEmail: process.env.CONFIG_EDITOR_CERT_EMAIL || '',
    // Answer plain-HTTP requests that land on the editor's HTTPS port with a
    // 301 to the https:// URL, instead of failing the TLS handshake
    // (ERR_EMPTY_RESPONSE). Same port — no extra listener. On by default; set
    // CONFIG_EDITOR_HTTP_REDIRECT_ENABLED=false to just drop such requests.
    httpRedirectEnabled: process.env.CONFIG_EDITOR_HTTP_REDIRECT_ENABLED !== 'false',
    // Send Strict-Transport-Security. Opt-in: browsers then refuse to let
    // anyone click past a certificate error on this hostname, so an expired
    // editor certificate would lock the browser out until it is renewed.
    hsts: process.env.CONFIG_EDITOR_HSTS === 'true',
    // Full OS-level reboot from the Tools tab (Provider / Master Admin only,
    // see config-editor.js's handleRebootServer). Off by default, same
    // opt-in shape as API_ENABLED/SSH_ENABLED/TRIGGER_BLOCK_ENABLED — a
    // meaningfully higher-blast-radius action than the always-available
    // pm2-level restart, so it has to be turned on deliberately, not just
    // reached by role. Even when this is true, the handler still hard-blocks
    // unless a live pm2-boot-service check passes at request time.
    rebootEnabled: process.env.REBOOT_ENABLED === 'true',
  },

  // Management API — key-authenticated REST access to everything the config
  // editor UI can do, on the editor's own HTTPS listener under /api/*. Off by
  // default. Needs configEditor.enabled (the API has no listener of its own).
  // API_TRUSTEDHOSTS_PATH is an OPTIONAL source-IP allowlist: empty or missing
  // means any IP may call the API (the key still applies), unlike the editor's
  // fail-closed trustedhosts.txt.
  api: {
    enabled: process.env.API_ENABLED === 'true',
    key: process.env.API_KEY || '',
    trustedHostsPath: process.env.API_TRUSTEDHOSTS_PATH || './api-trustedhosts.txt',
  },

  // Unauthenticated GET /status for uptime monitors (e.g. Uptime Kuma), on the
  // editor's own HTTPS listener under /status. No API key, no session — gated
  // ONLY by STATUS_TRUSTEDHOSTS_PATH, which is fail-CLOSED like trustedhosts.txt
  // (empty/missing = nobody), unlike api-trustedhosts.txt's fail-open default —
  // there is no key here to fall back on. Needs configEditor.enabled (no
  // listener of its own).
  status: {
    trustedHostsPath: process.env.STATUS_TRUSTEDHOSTS_PATH || './status-trustedhosts.txt',
  },

  // Console logging level: debug, info, warn, error
  logLevel: process.env.LOG_LEVEL || 'info',

  // Per-proxy file logging — daily-rotated file per proxy service in its own
  // subfolder under LOG_DIR. LOG_FILE_ENABLED is the master switch (on by
  // default — set LOG_FILE_ENABLED=false to turn it off); each proxy inherits
  // LOG_FILE_LEVEL unless it sets its own <PROXY>_LOG_LEVEL, and can be turned
  // off individually with <PROXY>_LOG_ENABLED=false.
  // Levels (each includes those below): off, blocked, connections, info, debug.
  // Retention (LOG_RETENTION_DAYS, 1-3650) is safe to leave on by default
  // because file-logger.js prunes files older than it once a day.
  fileLog: {
    enabled: process.env.LOG_FILE_ENABLED !== 'false',
    dir: process.env.LOG_DIR || './logs',
    defaultLevel: (process.env.LOG_FILE_LEVEL || 'connections').toLowerCase(),
    retentionDays: parseInt(process.env.LOG_RETENTION_DAYS, 10) || 30,
    proxies: {
      telnet:            resolveProxyLog('TELNET'),
      ssh:               resolveProxyLog('SSH'),
      'ssh-passthrough': resolveProxyLog('SSH_PASSTHROUGH'),
      ftelnet:           resolveProxyLog('FTELNET'),
      web:               resolveProxyLog('WEB'),
      'config-editor':   resolveProxyLog('CONFIG_EDITOR'),
    },
  },

  // fTelnet web terminal proxy (ftelnet.js) - a WebSocket listener speaking
  // fTelnetProxy's protocol, so the fTelnet HTML5 client can reach the BBS
  // from a web page. ws:// and wss:// share the one port. Off by default.
  ftelnet: {
    enabled: process.env.FTELNET_ENABLED === 'true',
    listenPort: parseInt(process.env.FTELNET_LISTEN_PORT || '723', 10),
    // wss:// certificate candidates, first one present wins (see
    // ftelnetCertPairs below). Re-checked about once a minute, so issuing or
    // renewing a certificate needs no restart.
    certPairs: ftelnetCertPairs((k) => process.env[k]),
    // Domain + contact email the Certificates page's "Issue cert for fTelnet"
    // button uses (setup-certs.sh --ftelnet).
    certDomain: process.env.FTELNET_CERT_DOMAIN || '',
    certEmail: process.env.FTELNET_CERT_EMAIL || '',
    // Web pages allowed to open the proxy (exact Origin, e.g.
    // https://www.mybbs.com). Empty = any page. Browsers always send Origin;
    // other programs can fake it, so this stops other sites embedding your
    // proxy, not determined callers - the IP checks still apply to everyone.
    allowedOrigins: (process.env.FTELNET_ALLOWED_ORIGINS || '')
      .split(',').map((o) => o.trim().toLowerCase().replace(/\/+$/, '')).filter(Boolean),
    // BBS RLogin port on BACKEND_HOST, for fTelnet's rlogin connection type.
    // Empty/0 = RLogin refused. Also the port the fTelnet embed must name.
    // Digits only: parseInt would quietly read "513x" as 513 and "abc" as off.
    rloginPort: /^\s*$/.test(process.env.FTELNET_RLOGIN_PORT || '') ? 0
      : (/^\s*\d+\s*$/.test(process.env.FTELNET_RLOGIN_PORT) ? Number(process.env.FTELNET_RLOGIN_PORT) : NaN),
    rloginProxyProtocol: process.env.FTELNET_RLOGIN_PROXY_PROTOCOL === 'true',
  },

  // SSH mode selects what sits on the SSH port:
  //   off         — no SSH listener
  //   terminate   — firewall IS the SSH server; accepts any credentials and
  //                 forwards a plaintext session to the telnet backend
  //   passthrough — firewall filters at the IP layer only and forwards the
  //                 encrypted SSH stream to a backend that has its own SSH
  //                 server (preserves pubkey/passwordless login, SFTP, Zmodem)
  // Falls back to the legacy SSH_ENABLED flag (true => terminate) when SSH_MODE
  // is not set, so existing .env files keep working.
  sshMode: (process.env.SSH_MODE
    || (process.env.SSH_ENABLED === 'true' ? 'terminate' : 'off')).toLowerCase(),
  sshListenPort: parseInt(process.env.SSH_LISTEN_PORT || '2222', 10),

  // Passthrough backend — the SSH server on your BBS that the firewall forwards
  // the encrypted stream to. Defaults the host to the telnet BACKEND_HOST.
  sshBackendHost: process.env.SSH_BACKEND_HOST || process.env.BACKEND_HOST || '127.0.0.1',
  sshBackendPort: parseInt(process.env.SSH_BACKEND_PORT || '22', 10),
  // Send a PROXY Protocol v1 header to the SSH backend. Off by default — a plain
  // SSH server treats the header as protocol garbage and drops the handshake.
  // Only enable if the SSH backend understands PROXY Protocol.
  sshProxyProtocol: process.env.SSH_PROXY_PROTOCOL === 'true',

  // SSH host key (terminate mode only)
  sshHostKey: process.env.SSH_HOST_KEY || './ssh_host_key',

  // SSH cipher list — includes modern and legacy ciphers for old BBS terminal clients
  sshCiphers: process.env.SSH_CIPHERS
    ? process.env.SSH_CIPHERS.split(',').map(c => c.trim()).filter(c => c)
    : [
        'aes128-gcm@openssh.com',
        'aes256-gcm@openssh.com',
        'aes128-ctr',
        'aes192-ctr',
        'aes256-ctr',
        'aes128-cbc',
        'aes192-cbc',
        'aes256-cbc',
        '3des-cbc',
      ],

  // Optional host-firewall (UFW) integration — reconciles a tagged subset of
  // the box's own `ufw` rules against this config (see ufw.js). Off by
  // default. Deliberately does NOT enable/disable ufw itself — that stays a
  // one-time, sysop-driven step outside BBSFirewall. Changes are made from
  // the Tools tab (Preview + Apply); autoApply is a SEPARATE flag so a sysop
  // can stay on manual Apply if they prefer.
  ufw: {
    enabled: process.env.UFW_ENABLED === 'true',
    // The box's real admin SSH port (NOT necessarily SSH_LISTEN_PORT, which
    // is the BBS's own SSH front door — this is the port you manage the
    // HOST with). Required to enable UFW management at all; no inference.
    adminSshPort: process.env.HOST_ADMIN_SSH_PORT ? parseInt(process.env.HOST_ADMIN_SSH_PORT, 10) : null,
    // UFW_LIMIT_ADMIN_SSH (ufw limit on the admin port) was removed: the port
    // is already limited to Trusted Hosts, and ufw's fixed 6-in-30s limit
    // locked admins out during ordinary reconnects. A leftover true is ignored
    // with a warning at startup (server.js).
    limitAdminSshIgnored: process.env.UFW_LIMIT_ADMIN_SSH === 'true',
    // Apply automatically at startup and after each Save (config-editor.js
    // runUfwAutoApply), with stricter rails than a manual Apply.
    autoApply: process.env.UFW_AUTO_APPLY === 'true',
    // Firewall check: include the kernel network settings (read-only).
    checkKernel: process.env.FIREWALL_CHECK_KERNEL !== 'false',
    // Push blocklist.txt entries and trigger auto-blocks down as kernel-level
    // `ufw deny` rules (ufw-blocks.js), so blocked callers are dropped even
    // while BBSFirewall itself is restarting. Separate flag, off by default.
    pushBlocks: process.env.UFW_PUSH_BLOCKS === 'true',
    // Cap on pushed block rules - each rule is one more line every packet is
    // checked against, and each ufw add/delete reloads the whole rule set.
    maxBlockRules: parseInt(process.env.UFW_BLOCK_MAX_RULES, 10) || 1000,
    // Kernel connection-rate limit on the public BBS ports (ufw-ratelimit.js).
    rateLimit: {
      enabled: process.env.UFW_RATE_LIMIT_ENABLED === 'true',
      perMinute: parseInt(process.env.UFW_RATE_LIMIT_PER_MINUTE || '12', 10),
      burst: parseInt(process.env.UFW_RATE_LIMIT_BURST || '6', 10),
      // Empty = the BBS's public ports (telnet, SSH, fTelnet, additional listeners).
      ports: (process.env.UFW_RATE_LIMIT_PORTS || '').split(',').map((s) => s.trim()).filter(Boolean).map((s) => (/^\d+$/.test(s) ? parseInt(s, 10) : NaN)),
      ipv6Prefix: parseInt(process.env.UFW_RATE_LIMIT_IPV6_PREFIX || '64', 10),
    },
  },
};

// Additional listeners (listeners.json, see listeners.js). Kept on the shared
// config object so ufw.js, ftelnet.js and the editor see the same list;
// reloadListeners() swaps in a fresh copy after the editor saves the file.
const listenersFile = require('./listeners');
function reloadListeners() {
  const r = listenersFile.loadListeners();
  config.listeners = r.listeners;
  config.listenersError = r.error;
  return r;
}
reloadListeners();

function validateConfig() {
  const errors = [];

  if (config.listenPort < 1 || config.listenPort > 65535) {
    errors.push('LISTEN_PORT must be between 1 and 65535');
  }

  if (config.backendPort < 1 || config.backendPort > 65535) {
    errors.push('BACKEND_PORT must be between 1 and 65535');
  }

  if (!config.backendHost) {
    errors.push('BACKEND_HOST is required');
  }

  // Backend guard: list entries must parse, and no literal backend may be in
  // a blocked range (a hostname is checked when it is resolved, per connection).
  for (const raw of config.backendGuard.extra) {
    if (!require('./trustedhosts').parseEntry(raw)) errors.push(`BACKEND_BLOCKED_ADDRESSES entry "${raw}" is not an IP address or CIDR range`);
  }
  const guarded = [['BACKEND_HOST', config.backendHost]];
  if (config.sshMode === 'passthrough') guarded.push(['SSH_BACKEND_HOST', config.sshBackendHost]);
  for (const l of (config.listeners || []).filter((x) => x.enabled)) guarded.push([`Listener "${l.name}" backend host`, l.backendHost]);
  for (const [name, host] of guarded) {
    const why = backendGuard.blockedReason(host, config);
    if (why) errors.push(`${name}: ${why}. Change it, or adjust BACKEND_BLOCK_METADATA / BACKEND_BLOCKED_ADDRESSES (Global Admin).`);
  }

  if (!(config.rateLimitIpv6Prefix >= 32 && config.rateLimitIpv6Prefix <= 128)) {
    errors.push('RATE_LIMIT_IPV6_PREFIX must be between 32 and 128 (128 = count each IPv6 address on its own)');
  }
  if (config.maxConnectionsPerWindow < 1) {
    errors.push('MAX_CONNECTIONS_PER_WINDOW must be at least 1');
  }

  if (config.rateLimitWindowMs < 1000) {
    errors.push('RATE_LIMIT_WINDOW_MS must be at least 1000ms');
  }

  if (config.maxConnectionsPerIP < 0) {
    errors.push('MAX_CONNECTIONS_PER_IP must be 0 (unlimited) or a positive integer');
  }

  if (config.triggerBlock.enabled) {
    if (!['blocklist', 'temp'].includes(config.triggerBlock.mode)) {
      errors.push("TRIGGER_BLOCK_MODE must be 'blocklist' or 'temp'");
    }
    if (config.triggerBlock.scanBytes < 16 || config.triggerBlock.scanBytes > 65536) {
      errors.push('TRIGGER_SCAN_BYTES must be between 16 and 65536');
    }
    if (config.triggerBlock.mode === 'temp' && config.triggerBlock.durationMs < 1000) {
      errors.push('TRIGGER_BLOCK_DURATION_MS must be at least 1000');
    }
  }

  if (config.webRedirectEnabled && !config.webRedirectUrl) {
    errors.push('WEB_REDIRECT_URL is required when WEB_REDIRECT_ENABLED is true');
  }

  if (config.httpsRedirectEnabled) {
    if (!config.webRedirectUrl) {
      errors.push('WEB_REDIRECT_URL is required when HTTPS_REDIRECT_ENABLED is true');
    }
    if (config.httpsRedirectPort < 1 || config.httpsRedirectPort > 65535) {
      errors.push('HTTPS_REDIRECT_PORT must be between 1 and 65535');
    }
    if (!config.httpsCertPath) {
      errors.push('HTTPS_CERT_PATH is required when HTTPS_REDIRECT_ENABLED is true');
    }
    if (!config.httpsKeyPath) {
      errors.push('HTTPS_KEY_PATH is required when HTTPS_REDIRECT_ENABLED is true');
    }
  }

  if (config.configEditor.enabled) {
    const ce = config.configEditor;
    if (ce.port < 1 || ce.port > 65535) {
      errors.push('CONFIG_EDITOR_PORT must be between 1 and 65535');
    }
    if (!security.secretsExist()) {
      errors.push('No admin account configured for the config editor — run "node setup-admin.js" first');
    }
    if (!ce.certPath) {
      errors.push('CONFIG_EDITOR_CERT_PATH is required when CONFIG_EDITOR_ENABLED is true');
    }
    if (!ce.keyPath) {
      errors.push('CONFIG_EDITOR_KEY_PATH is required when CONFIG_EDITOR_ENABLED is true');
    }
    if (ce.sessionTimeoutMs < 60000) {
      errors.push('CONFIG_EDITOR_SESSION_TIMEOUT_MS must be at least 60000');
    }
  }

  // No two enabled listeners may share a port: the second one would fail to
  // start after the restart, long after Save reported success.
  const listeners = [['LISTEN_PORT', config.listenPort]];
  if (config.sshMode !== 'off') listeners.push(['SSH_LISTEN_PORT', config.sshListenPort]);
  if (config.webRedirectEnabled) listeners.push(['the HTTP redirect (port 80)', 80]);
  if (config.httpsRedirectEnabled) listeners.push(['HTTPS_REDIRECT_PORT', config.httpsRedirectPort]);
  if (config.configEditor.enabled) listeners.push(['CONFIG_EDITOR_PORT', config.configEditor.port]);
  if (config.ftelnet.enabled) listeners.push(['FTELNET_LISTEN_PORT', config.ftelnet.listenPort]);
  listeners.forEach(([name, port], i) => {
    for (const [other, otherPort] of listeners.slice(0, i)) {
      if (port === otherPort) errors.push(`${name} must differ from ${other} (both use port ${port})`);
    }
  });

  // Additional listeners: their own checks, then against the ports above.
  if (config.listenersError) {
    errors.push(config.listenersError);
  } else {
    errors.push(...listenersFile.validateListeners(config.listeners));
    const on = config.listeners.filter((l) => l.enabled);
    const ownPorts = new Set([...listeners.map(([, port]) => port), ...on.map((l) => l.port)]);
    for (const l of on) {
      const clash = listeners.find(([, port]) => port === l.port);
      if (clash) errors.push(`Listener "${l.name}": port ${l.port} is already used by ${clash[0]}`);
      if (config.ufw.enabled && l.port === config.ufw.adminSshPort) {
        errors.push(`Listener "${l.name}": port ${l.port} is HOST_ADMIN_SSH_PORT`);
      }
      if (listenersFile.loopsBack(l, ownPorts)) {
        errors.push(`Listener "${l.name}": backend ${l.backendHost}:${l.backendPort} is this firewall itself`);
      }
      if (l.type === 'ssh-terminate' && !config.sshHostKey) {
        errors.push(`Listener "${l.name}": SSH terminate needs SSH_HOST_KEY`);
      }
    }
  }

  if (!Number.isInteger(config.backendConnectTimeout) || config.backendConnectTimeout < 0) {
    errors.push('BACKEND_CONNECT_TIMEOUT_MS must be 0 (disabled) or a positive integer');
  }

  if (config.api.enabled) {
    if (!config.configEditor.enabled) {
      errors.push('API_ENABLED requires CONFIG_EDITOR_ENABLED=true (the API shares the editor’s HTTPS listener)');
    }
    if (!config.api.key) {
      errors.push('API_KEY is required when API_ENABLED is true');
    } else if (config.api.key.length < 24) {
      errors.push('API_KEY must be at least 24 characters');
    }
  }

  if (!['off', 'terminate', 'passthrough'].includes(config.sshMode)) {
    errors.push("SSH_MODE must be one of: off, terminate, passthrough");
  }

  if (config.sshMode !== 'off') {
    if (config.sshListenPort < 1 || config.sshListenPort > 65535) {
      errors.push('SSH_LISTEN_PORT must be between 1 and 65535');
    }
  }

  if (config.sshMode === 'terminate' && !config.sshHostKey) {
    errors.push('SSH_HOST_KEY is required when SSH_MODE is terminate');
  }

  if (config.sshMode === 'passthrough') {
    if (!config.sshBackendHost) {
      errors.push('SSH_BACKEND_HOST is required when SSH_MODE is passthrough');
    }
    if (config.sshBackendPort < 1 || config.sshBackendPort > 65535) {
      errors.push('SSH_BACKEND_PORT must be between 1 and 65535');
    }
  }

  if (config.ftelnet.enabled) {
    const f = config.ftelnet;
    if (!Number.isInteger(f.listenPort) || f.listenPort < 1 || f.listenPort > 65535) {
      errors.push('FTELNET_LISTEN_PORT must be between 1 and 65535');
    }
    if (!Number.isInteger(f.rloginPort) || f.rloginPort < 0 || f.rloginPort > 65535) {
      errors.push('FTELNET_RLOGIN_PORT must be empty/0 (RLogin off) or between 1 and 65535');
    } else if (f.rloginPort && (f.rloginPort === config.backendPort || f.rloginPort === config.listenPort)) {
      errors.push('FTELNET_RLOGIN_PORT must differ from BACKEND_PORT and LISTEN_PORT (those ports mean telnet)');
    }
    for (const o of f.allowedOrigins) {
      if (!/^https?:\/\/[^/\s]+$/.test(o)) {
        errors.push(`FTELNET_ALLOWED_ORIGINS entry "${o}" must look like https://www.example.com (scheme + host[:port], no path)`);
      }
    }
  }

  // Validate file-logging verbosity levels
  if (config.fileLog.enabled) {
    if (!FILE_LOG_LEVELS.includes(config.fileLog.defaultLevel)) {
      errors.push(`LOG_FILE_LEVEL must be one of: ${FILE_LOG_LEVELS.join(', ')}`);
    }
    for (const [name, p] of Object.entries(config.fileLog.proxies)) {
      if (p.level !== undefined && !FILE_LOG_LEVELS.includes(p.level)) {
        errors.push(`${name} log level must be one of: ${FILE_LOG_LEVELS.join(', ')}`);
      }
    }
  }
  if (config.fileLog.retentionDays < 1 || config.fileLog.retentionDays > 3650) {
    errors.push('LOG_RETENTION_DAYS must be between 1 and 3650');
  }

  // UFW management: HOST_ADMIN_SSH_PORT is required, not inferred — see
  // ufw.js's file header for why a diff can never be trusted to guess which
  // port is the box's real management SSH.
  if (config.ufw.enabled) {
    if (!config.ufw.adminSshPort) {
      errors.push('HOST_ADMIN_SSH_PORT is required when UFW_ENABLED is true');
    } else if (config.ufw.adminSshPort < 1 || config.ufw.adminSshPort > 65535) {
      errors.push('HOST_ADMIN_SSH_PORT must be between 1 and 65535');
    } else {
      // Every public listener gets "allow from Anywhere" in ufw. One sharing
      // the admin SSH port would open it to the whole internet - and a
      // Firewall Admin can change these ports, while the admin port's scope is
      // Global Admin only.
      const admin = config.ufw.adminSshPort;
      const publicPorts = [['LISTEN_PORT', config.listenPort]];
      if (config.sshMode && config.sshMode !== 'off') publicPorts.push(['SSH_LISTEN_PORT', config.sshListenPort]);
      if (config.webRedirectEnabled) publicPorts.push(['the HTTP redirect (port 80)', 80]);
      if (config.httpsRedirectEnabled) publicPorts.push(['HTTPS_REDIRECT_PORT', config.httpsRedirectPort || 443]);
      if (config.ftelnet.enabled) publicPorts.push(['FTELNET_LISTEN_PORT', config.ftelnet.listenPort]);
      for (const [name, port] of publicPorts) {
        if (port === admin) errors.push(`${name} must differ from HOST_ADMIN_SSH_PORT (${admin})`);
      }
    }
  }
  if (config.ufw.pushBlocks && !config.ufw.enabled) {
    errors.push('UFW_PUSH_BLOCKS requires UFW_ENABLED=true');
  }
  // Auto-apply runs inside the config editor, which loads the Trusted Hosts
  // lists the rules are built from.
  if (config.ufw.autoApply && !config.ufw.enabled) {
    errors.push('UFW_AUTO_APPLY requires UFW_ENABLED=true');
  }
  if (config.ufw.autoApply && !config.configEditor.enabled) {
    errors.push('UFW_AUTO_APPLY requires CONFIG_EDITOR_ENABLED=true');
  }
  if (config.ufw.maxBlockRules < 1 || config.ufw.maxBlockRules > 10000) {
    errors.push('UFW_BLOCK_MAX_RULES must be between 1 and 10000');
  }
  const rl = config.ufw.rateLimit;
  if (rl.enabled && !config.ufw.enabled) errors.push('UFW_RATE_LIMIT_ENABLED requires UFW_ENABLED=true');
  if (!(rl.perMinute >= 1 && rl.perMinute <= 10000)) errors.push('UFW_RATE_LIMIT_PER_MINUTE must be between 1 and 10000');
  if (!(rl.burst >= 1 && rl.burst <= 10000)) errors.push('UFW_RATE_LIMIT_BURST must be between 1 and 10000');
  if (!(rl.ipv6Prefix >= 32 && rl.ipv6Prefix <= 128)) errors.push('UFW_RATE_LIMIT_IPV6_PREFIX must be between 32 and 128');
  for (const p of rl.ports) {
    if (!(Number.isInteger(p) && p >= 1 && p <= 65535)) { errors.push('UFW_RATE_LIMIT_PORTS must be port numbers, comma-separated'); break; }
    if (p === config.ufw.adminSshPort) errors.push(`UFW_RATE_LIMIT_PORTS must not include the admin SSH port (${p})`);
    if (config.configEditor.enabled && p === config.configEditor.port) errors.push(`UFW_RATE_LIMIT_PORTS must not include the config editor port (${p})`);
  }

  if (errors.length > 0) {
    throw new Error('Configuration validation failed:\n' + errors.join('\n'));
  }

  return true;
}

module.exports = { config, validateConfig, ftelnetCertPairs, reloadListeners };
