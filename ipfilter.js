/**
 * BBSFirewall - IP filtering, rate limiting, and connection tracking
 * https://github.com/SysopNetwork/BBSFirewall
 */

const fs = require('fs');
const path = require('path');
const logger = require('./logger');
const trustedhosts = require('./trustedhosts');
const { canonicalSource } = require('./ufw');

// One spelling per address for the exact-IP Sets. They are matched by string,
// and IPv6 has many spellings of one address ("2001:DB8:0::1" = "2001:db8::1"),
// so a list entry written any way but Node's own never matched a caller - while
// ufw-blocks.js, which canonicalizes, still pushed it to the kernel. Anything
// that isn't a single parseable address is returned unchanged.
function canonicalIp(ip) {
  const entry = trustedhosts.parseEntry(ip);
  if (!entry || entry.prefix !== entry.bits) return ip;
  return canonicalSource(entry);
}

// IPv4 and IPv6, via trustedhosts.js's address parsing (BigInt-based, already
// handles both families correctly). This used to be a hand-rolled IPv4-only
// implementation: an IPv6 CIDR in blocklist.txt/whitelist.txt would load
// "successfully" (no error, no warning) but could never actually match any
// address, silently leaving the whole range unblocked/un-whitelisted despite
// both list files' own documentation advertising IPv6 CIDR support. Returns
// false (not a string-equality fallback) for anything that does not parse,
// so a malformed line can't accidentally match everything.
function ipMatchesCIDR(ip, cidr) {
  const slash = cidr.indexOf('/');
  if (slash === -1) return ip === cidr;

  const entry = trustedhosts.parseEntry(cidr);
  if (!entry) return false;
  const info = trustedhosts.classifyAddress(ip);
  if (!info) return false;
  return trustedhosts.entryMatches(info, entry);
}

// Expand \xNN, \r, \n, \t, \0, \\ escapes so plain trigger patterns can match
// binary probes (TLS ClientHello, null padding, ...).
function unescapePattern(s) {
  return s
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\r/g, '\r')
    .replace(/\\n/g, '\n')
    .replace(/\\t/g, '\t')
    .replace(/\\0/g, '\0')
    .replace(/\\\\/g, '\\');
}

// Compile one trigger line. "/pat/flags" -> regex; anything else -> a
// case-insensitive substring (after unescaping). Returns null if unusable.
function compileTrigger(raw) {
  const t = String(raw || '').trim();
  if (!t) return null;

  // Treat as /regex/flags only when the trailing part is a valid JS flag set —
  // otherwise "/bin/sh" or "/etc/passwd" would be misread as a regex and lost.
  const m = t.match(/^\/(.+)\/([a-z]*)$/i);
  if (m && m[1].length <= 400 && /^[dgimsuy]*$/.test(m[2])) {
    try {
      return { raw: t, kind: 'regex', re: new RegExp(m[1], m[2]) };
    } catch (_) {
      /* not a valid regex body — fall through and treat it as a literal */
    }
  }

  const lit = unescapePattern(t);
  if (!lit) return null;
  return { raw: t, kind: 'substr', lit: lit.toLowerCase() };
}

// The classic exponential-backtracking shape: an unbounded quantifier applied
// to a group or character class that ITSELF contains an unbounded quantifier —
// (a+)+  (a*)*  (.+)+  ([a-z]+)*  (\w*){2,} ... We check this STATICALLY; never
// run an untrusted regex against a probe string (doing so IS the ReDoS).
const NESTED_QUANT_RE =
  /(\([^()]*[*+][^()]*\)|\[[^\]]*[*+][^\]]*\]|\([^()]*\)[*+])[*+{]/;

// Two more exponential shapes NESTED_QUANT_RE alone let through:
//   - a quantifier nested through extra parentheses:  ((a+))+   (?:(\d+))*
//   - a repeated group with alternation, whose branches can overlap:
//     (a|aa)+  (\w|\d)*  - overlap can't be judged statically, so any
//     repeated alternation is refused; (GET|POST) with no repeat is fine.
const NESTED_THROUGH_PARENS_RE = /[*+}]\)+[*+{]/;
const REPEATED_ALTERNATION_RE = /\([^()]*\|[^()]*\)[*+{]/;

// Static check only - never run an untrusted regex to find out.
function looksCatastrophic(source) {
  return source.length > 400 ||
    NESTED_QUANT_RE.test(source) ||
    NESTED_THROUGH_PARENS_RE.test(source) ||
    REPEATED_ALTERNATION_RE.test(source);
}

// Compile-check trigger text and flag patterns that will not parse or that
// look like a ReDoS. Used by the config editor before it writes triggers.txt.
function validateTriggerText(text) {
  const invalid = [];
  const slow = [];
  let count = 0;
  for (const line of String(text || '').split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    const c = compileTrigger(t);
    if (!c) { invalid.push(t); continue; }
    count++;
    if (c.kind === 'regex') {
      const body = c.re.source;
      if (looksCatastrophic(body)) slow.push(t);
    }
  }
  return { count, invalid, slow };
}

// How far back a regex trigger can look (see createTriggerScanner).
const REGEX_CONTEXT = 1024;
// The trigger's regex with the g flag, so exec() honours lastIndex. Cached.
function scanRegex(t) {
  if (!t.reScan) t.reScan = t.re.global ? t.re : new RegExp(t.re.source, t.re.flags + 'g');
  return t.reScan;
}

class IPFilter {
  constructor(config) {
    this.config = config;
    // Exact IPs go in the Set (O(1) lookup); CIDR entries go in the *Cidr array
    // and are the only ones the per-connection match loop has to walk. Without
    // this split, a blocklist that grows (trigger auto-block in 'blocklist'
    // mode appends forever) makes every allowed connection an O(N) scan.
    this.blocklist = new Set();
    this.blocklistCidr = [];
    this.whitelist = new Set();
    this.whitelistCidr = [];
    this.triggers = [];                    // compiled auto-block trigger patterns
    this.autoBlockCount = 0;               // IPs auto-blocked by a trigger this run
    this.connectionAttempts = new Map();   // IP -> [timestamps] — rate limit tracking
    this.blockedIPs = new Map();           // IP -> {blockedUntil, reason} — temporary blocks
    this.activeConnectionsByIP = new Map(); // IP -> active connection count
    this.cleanupInterval = null;
    this.changeListeners = [];             // notified when the blocked/whitelisted set changes
  }

  // ufw-blocks.js subscribes here so a new block reaches the kernel within
  // seconds instead of waiting for its periodic resync. Listeners must be
  // cheap and non-throwing (they only schedule work); a throw is swallowed
  // so it can never break a connection-handling path like autoBlockIP.
  onChange(fn) {
    this.changeListeners.push(fn);
  }

  notifyChange() {
    for (const fn of this.changeListeners) {
      try { fn(); } catch (_) { /* never let a listener break the caller */ }
    }
  }

  initialize() {
    if (this.config.whitelistPath) {
      this.loadWhitelist(this.config.whitelistPath);
    }

    if (this.config.blocklistPath) {
      this.loadBlocklist(this.config.blocklistPath);
    }

    const tb = this.config.triggerBlock;
    if (tb && tb.enabled && tb.listPath) {
      this.loadTriggers(tb.listPath);
    }

    this.cleanupInterval = setInterval(() => {
      this.cleanupOldAttempts();
    }, 60000);

    logger.info('IP filter initialized', {
      whitelistSize: this.whitelist.size + this.whitelistCidr.length,
      blocklistSize: this.blocklist.size + this.blocklistCidr.length,
      rateLimitEnabled: this.config.rateLimitEnabled,
      maxConnectionsPerWindow: this.config.maxConnectionsPerWindow,
      rateLimitWindowMs: this.config.rateLimitWindowMs,
      maxConnectionsPerIP: this.config.maxConnectionsPerIP === 0
        ? 'unlimited'
        : this.config.maxConnectionsPerIP,
    });
  }

  loadWhitelist(whitelistPath) {
    try {
      const fullPath = path.resolve(whitelistPath);

      if (!fs.existsSync(fullPath)) {
        logger.warn(`Whitelist file not found: ${fullPath}`);
        return;
      }

      const content = fs.readFileSync(fullPath, 'utf-8');
      let count = 0;

      for (const line of content.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const token = trimmed.split('#')[0].trim();
        if (!token) continue;
        if (token.includes('/')) {
          if (!trustedhosts.parseEntry(token)) {
            logger.warn(`Whitelist: skipping unparseable CIDR entry "${token}" — it can never match`);
            continue;
          }
          this.whitelistCidr.push(token);
        } else {
          this.whitelist.add(canonicalIp(token));
        }
        count++;
      }

      logger.info(`Loaded ${count} entries from whitelist: ${fullPath}`);
    } catch (err) {
      logger.error(`Failed to load whitelist: ${err.message}`);
    }
  }

  loadBlocklist(blocklistPath) {
    try {
      const fullPath = path.resolve(blocklistPath);

      if (!fs.existsSync(fullPath)) {
        logger.warn(`Blocklist file not found: ${fullPath}`);
        return;
      }

      const content = fs.readFileSync(fullPath, 'utf-8');
      let count = 0;

      for (const line of content.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        // A trailing "# reason timestamp" comment is written by autoBlockIP.
        const token = trimmed.split('#')[0].trim();
        if (!token) continue;
        if (token.includes('/')) {
          if (!trustedhosts.parseEntry(token)) {
            logger.warn(`Blocklist: skipping unparseable CIDR entry "${token}" — it can never match`);
            continue;
          }
          this.blocklistCidr.push(token);
        } else {
          this.blocklist.add(canonicalIp(token));
        }
        count++;
      }

      logger.info(`Loaded ${count} IPs from blocklist: ${fullPath}`);
    } catch (err) {
      logger.error(`Failed to load blocklist: ${err.message}`);
    }
  }

  reloadWhitelist() {
    if (!this.config.whitelistPath) return;
    this.whitelist.clear();
    this.whitelistCidr = [];
    this.loadWhitelist(this.config.whitelistPath);
    this.notifyChange();
  }

  reloadBlocklist() {
    if (!this.config.blocklistPath) return;
    this.blocklist.clear();
    this.blocklistCidr = [];
    this.loadBlocklist(this.config.blocklistPath);
    this.notifyChange();
  }

  loadTriggers(triggerPath) {
    try {
      const fullPath = path.resolve(triggerPath);

      if (!fs.existsSync(fullPath)) {
        logger.warn(`Trigger list file not found: ${fullPath}`);
        return;
      }

      const content = fs.readFileSync(fullPath, 'utf-8');
      let count = 0;
      let bad = 0;

      let slow = 0;
      for (const line of content.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const compiled = compileTrigger(trimmed);
        if (!compiled) { bad++; continue; }
        // Same ReDoS guard the config editor applies on save — a hand-edited
        // triggers.txt bypasses that path, and matchTrigger() runs every
        // pattern against every caller's first bytes.
        if (compiled.kind === 'regex' && looksCatastrophic(compiled.re.source)) {
          slow++;
          continue;
        }
        this.triggers.push(compiled);
        count++;
      }

      logger.info(`Loaded ${count} auto-block trigger(s) from: ${fullPath}` +
        (bad ? ` (${bad} unparseable line(s) skipped)` : '') +
        (slow ? ` (${slow} pattern(s) skipped — catastrophic-backtracking regex)` : ''));
    } catch (err) {
      logger.error(`Failed to load trigger list: ${err.message}`);
    }
  }

  reloadTriggers() {
    this.triggers = [];
    const tb = this.config.triggerBlock;
    if (tb && tb.enabled && tb.listPath) {
      this.loadTriggers(tb.listPath);
    }
  }

  // Return the raw text of the first trigger `text` matches, or null.
  matchTrigger(text) {
    if (!this.triggers.length || !text) return null;
    const lower = text.toLowerCase();
    for (const t of this.triggers) {
      if (t.kind === 'substr') {
        if (lower.includes(t.lit)) return t.raw;
      } else {
        t.re.lastIndex = 0;
        if (t.re.test(text)) return t.raw;
      }
    }
    return null;
  }

  // Per-connection scanner over the caller's first `cap` bytes. feed() each
  // chunk as it arrives; returns the matching trigger's raw text or null.
  // Rebuilding and rescanning the whole buffer on every chunk was quadratic:
  // measured ~2s of main-thread CPU for one caller trickling 64KB a byte at a
  // time. Plain triggers now search only a window of the new bytes plus the
  // (longest trigger - 1) chars before them - enough to catch a match split
  // across chunks, and earlier text already failed. (Searching the whole
  // growing string instead is still quadratic: V8 re-flattens a string built
  // with += on every search.)
  // Regex triggers search the new bytes plus the REGEX_CONTEXT chars before
  // them (testing everything seen so far cost ~1.2s of CPU for one caller
  // trickling 64KB a byte at a time). So a regex match must fit in those
  // REGEX_CONTEXT chars plus the new piece. The window keeps one more char
  // and the search starts after it: then ^ (without the m flag) can only match
  // at the real start of the connection, tested by the first window, while ^
  // with m, \b and a one-char lookbehind still see the true preceding char.
  createTriggerScanner(cap) {
    let seen = 0;
    let tail = '';       // last (longest plain trigger - 1) lowercased chars
    let rtail = '';      // last REGEX_CONTEXT + 1 chars, kept only for regex triggers
    const scanner = {
      full: false,
      feed: (data) => {
        if (scanner.full) return null;
        const piece = data.subarray(0, cap - seen).toString('latin1');
        seen += piece.length;
        if (seen >= cap) scanner.full = true;

        let maxLit = 1;
        let hasRegex = false;
        for (const t of this.triggers) {
          if (t.kind === 'substr') maxLit = Math.max(maxLit, t.lit.length);
          else hasRegex = true;
        }
        // latin1 lowercases char-for-char, so lowercasing per piece is exact
        const window = tail + piece.toLowerCase();
        tail = maxLit > 1 ? window.slice(-(maxLit - 1)) : '';
        let rwin = '';
        let atStart = false; // rwin begins at the first byte of the connection
        if (hasRegex) {
          atStart = rtail.length === seen - piece.length;
          rwin = rtail + piece;
          rtail = rwin.slice(-(REGEX_CONTEXT + 1));
        }

        for (const t of this.triggers) {
          if (t.kind === 'substr') {
            if (window.includes(t.lit)) return t.raw;
          } else if (t.re.sticky) {
            // y = "at the start": only the first window holds the start.
            if (atStart) { t.re.lastIndex = 0; if (t.re.test(rwin)) return t.raw; }
          } else {
            const re = scanRegex(t);
            re.lastIndex = atStart ? 0 : 1;
            if (re.exec(rwin)) return t.raw;
          }
        }
        return null;
      },
    };
    return scanner;
  }

  // Blacklist an IP that tripped a trigger. Mode 'blocklist' adds it to
  // blocklist.txt (and memory) permanently; mode 'temp' is an in-memory block
  // for TRIGGER_BLOCK_DURATION_MS. Whitelisted IPs are never blocked.
  autoBlockIP(ipAddress, triggerRaw) {
    const cleanIp = canonicalIp((ipAddress || '').replace(/^::ffff:/i, ''));
    if (!cleanIp) return { blocked: false };
    if (this.isIPWhitelisted(ipAddress)) return { blocked: false, whitelisted: true };

    const tb = this.config.triggerBlock || {};
    const reason = `auto-block: trigger ${JSON.stringify(triggerRaw)}`;
    this.autoBlockCount++;

    if (tb.mode === 'temp') {
      this.blockIP(cleanIp, tb.durationMs || 86400000, reason, { kernel: true });
      this.notifyChange();
      return { blocked: true, mode: 'temp' };
    }

    // Default: 'blocklist' — effective immediately in memory, persisted to file.
    const already = this.blocklist.has(cleanIp);
    this.blocklist.add(cleanIp);

    let persisted = false;
    if (!already && this.config.blocklistPath) {
      try {
        fs.appendFileSync(
          path.resolve(this.config.blocklistPath),
          `${cleanIp}  # ${reason} ${new Date().toISOString()}\n`
        );
        persisted = true;
      } catch (err) {
        logger.error(`Failed to persist auto-block for ${cleanIp}: ${err.message}`);
      }
    }

    logger.warn(`Auto-blocked ${cleanIp} (${reason})${persisted ? ' — added to blocklist.txt' : ''}`);
    if (!already) this.notifyChange();
    return { blocked: true, mode: 'blocklist', persisted };
  }

  isIPWhitelisted(ipAddress) {
    if (!ipAddress || typeof ipAddress !== 'string') return false;

    const cleanIp = ipAddress.replace(/^::ffff:/i, '');

    if (this.whitelist.has(canonicalIp(cleanIp)) || this.whitelist.has(ipAddress)) return true;

    for (const entry of this.whitelistCidr) {
      if (ipMatchesCIDR(cleanIp, entry)) return true;
    }

    return false;
  }

  isIPInBlocklist(ipAddress) {
    if (!ipAddress || typeof ipAddress !== 'string') return false;

    const cleanIp = ipAddress.replace(/^::ffff:/i, '');

    if (this.blocklist.has(canonicalIp(cleanIp)) || this.blocklist.has(ipAddress)) return true;

    for (const entry of this.blocklistCidr) {
      if (ipMatchesCIDR(cleanIp, entry)) return true;
    }

    return false;
  }

  // The key the rate limit, its temporary blocks and the per-IP cap count
  // under: an IPv4 address as is, an IPv6 address as its RATE_LIMIT_IPV6_PREFIX
  // network ("2001:db8:1:2::/64"). One IPv6 host normally holds a whole /64 and
  // can use any address in it, so counting each address alone let it dodge
  // both limits by rotating. Unset or 128 = per address.
  limitKey(ipAddress) {
    // Only the dotted mapped form is stripped here; ::ffff:cb00:7105 is
    // handled after parsing, below.
    const clean = String(ipAddress || '').replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, '');
    const prefix = this.config.rateLimitIpv6Prefix;
    if (!clean.includes(':') || !(prefix >= 1 && prefix < 128)) return clean;
    const entry = trustedhosts.parseEntry(clean);
    if (!entry || entry.version !== 6 || entry.prefix !== 128) return clean;
    // IPv4-mapped in any spelling (::ffff:cb00:7105) is that IPv4 caller.
    if ((entry.value >> 32n) === 0xffffn) {
      return canonicalSource({ version: 4, value: entry.value & 0xffffffffn, prefix: 32, bits: 32 });
    }
    return canonicalSource(Object.assign({}, entry, { prefix }));
  }

  recordConnectionAttempt(ipAddress) {
    if (!this.config.rateLimitEnabled) return false;
    if (!ipAddress || typeof ipAddress !== 'string') return false;

    const now = Date.now();
    const cleanIp = this.limitKey(ipAddress);

    if (!this.connectionAttempts.has(cleanIp)) {
      this.connectionAttempts.set(cleanIp, []);
    }

    const attempts = this.connectionAttempts.get(cleanIp);
    attempts.push(now);

    const windowStart = now - this.config.rateLimitWindowMs;
    const recentAttempts = attempts.filter(time => time > windowStart);
    this.connectionAttempts.set(cleanIp, recentAttempts);

    if (recentAttempts.length > this.config.maxConnectionsPerWindow) {
      this.blockIP(
        cleanIp,
        this.config.rateLimitBlockDurationMs,
        `Rate limit exceeded: ${recentAttempts.length} connections in ${this.config.rateLimitWindowMs}ms`
      );
      return true;
    }

    return false;
  }

  // opts.kernel marks a block eligible for the UFW kernel push (ufw-blocks.js).
  // Only trigger auto-blocks set it — rate-limit blocks are short and hit
  // ordinary callers who reconnect too fast, so they stay app-level only.
  blockIP(ipAddress, durationMs, reason, opts) {
    const cleanIp = ipAddress.replace(/^::ffff:/i, '');
    const blockedUntil = Date.now() + durationMs;

    this.blockedIPs.set(cleanIp, {
      blockedUntil,
      reason,
      blockedAt: Date.now(),
      kernel: !!(opts && opts.kernel),
    });

    const durationMin = Math.round(durationMs / 60000);
    logger.warn(`Blocked IP ${cleanIp} for ${durationMin} minutes: ${reason}`);
  }

  isIPBlocked(ipAddress) {
    if (!ipAddress || typeof ipAddress !== 'string') return { blocked: false };

    const cleanIp = ipAddress.replace(/^::ffff:/i, '');

    // The address itself (trigger blocks) and its rate-limit key (a whole
    // IPv6 network, see limitKey).
    for (const key of new Set([cleanIp, this.limitKey(ipAddress)])) {
      const blockInfo = this.blockedIPs.get(key);
      if (!blockInfo) continue;
      if (Date.now() < blockInfo.blockedUntil) {
        return { blocked: true, reason: blockInfo.reason, temporary: true };
      }
      this.blockedIPs.delete(key);
    }

    if (this.isIPInBlocklist(ipAddress)) {
      return { blocked: true, reason: 'IP in blocklist', temporary: false };
    }

    return { blocked: false };
  }

  shouldAllowConnection(ipAddress) {
    if (!ipAddress || typeof ipAddress !== 'string') {
      logger.warn('Connection attempt with invalid/undefined IP address');
      return { allowed: false, reason: 'Invalid IP address' };
    }

    // Whitelisted IPs bypass all other checks
    if (this.isIPWhitelisted(ipAddress)) {
      logger.debug(`Connection from whitelisted IP: ${ipAddress}`);
      return { allowed: true, whitelisted: true };
    }

    const blockCheck = this.isIPBlocked(ipAddress);
    if (blockCheck.blocked) {
      logger.info(`Blocked connection from ${ipAddress}: ${blockCheck.reason}`);
      return { allowed: false, reason: blockCheck.reason };
    }

    const rateLimitExceeded = this.recordConnectionAttempt(ipAddress);
    if (rateLimitExceeded) {
      return { allowed: false, reason: 'Rate limit exceeded' };
    }

    return { allowed: true };
  }

  // --- Per-IP concurrent connection tracking ---

  trackConnectionOpen(ipAddress) {
    const cleanIp = this.limitKey(ipAddress);
    if (!cleanIp) return;
    const current = this.activeConnectionsByIP.get(cleanIp) || 0;
    this.activeConnectionsByIP.set(cleanIp, current + 1);
    logger.debug(`Active connections for ${cleanIp}: ${current + 1}`);
  }

  trackConnectionClose(ipAddress) {
    const cleanIp = this.limitKey(ipAddress);
    if (!cleanIp) return;
    const current = this.activeConnectionsByIP.get(cleanIp) || 0;
    if (current <= 1) {
      this.activeConnectionsByIP.delete(cleanIp);
    } else {
      this.activeConnectionsByIP.set(cleanIp, current - 1);
    }
    logger.debug(`Active connections for ${cleanIp}: ${Math.max(0, current - 1)}`);
  }

  // Returns true if this IP has reached or exceeded the per-IP connection limit.
  // A limit of 0 means unlimited (always returns false).
  isConnectionLimitExceeded(ipAddress) {
    if (!this.config.maxConnectionsPerIP || this.config.maxConnectionsPerIP === 0) {
      return false;
    }
    const cleanIp = this.limitKey(ipAddress);
    const current = this.activeConnectionsByIP.get(cleanIp) || 0;
    return current >= this.config.maxConnectionsPerIP;
  }

  // ---

  cleanupOldAttempts() {
    const now = Date.now();
    const windowStart = now - this.config.rateLimitWindowMs;

    for (const [ip, attempts] of this.connectionAttempts.entries()) {
      const recentAttempts = attempts.filter(time => time > windowStart);
      if (recentAttempts.length === 0) {
        this.connectionAttempts.delete(ip);
      } else {
        this.connectionAttempts.set(ip, recentAttempts);
      }
    }

    for (const [ip, blockInfo] of this.blockedIPs.entries()) {
      if (now >= blockInfo.blockedUntil) {
        this.blockedIPs.delete(ip);
        logger.debug(`Unblocked IP ${ip} (temporary block expired)`);
      }
    }
  }

  // Everything ufw-blocks.js needs to compute the kernel block set, in one
  // snapshot. `permanent` is blocklist order (Set insertion order = file
  // order, with auto-blocks appended at the end), so its tail is the newest.
  getKernelBlockSnapshot() {
    const now = Date.now();
    const temp = [];
    for (const [ip, info] of this.blockedIPs) {
      if (info.kernel && info.blockedUntil > now) temp.push({ ip, until: info.blockedUntil });
    }
    return {
      permanentIps: [...this.blocklist],
      permanentCidrs: [...this.blocklistCidr],
      temp,
      whitelist: [...this.whitelist, ...this.whitelistCidr],
    };
  }

  getStats() {
    return {
      whitelistSize: this.whitelist.size + this.whitelistCidr.length,
      blocklistSize: this.blocklist.size + this.blocklistCidr.length,
      temporarilyBlockedIPs: this.blockedIPs.size,
      trackedIPs: this.connectionAttempts.size,
      activeIPConnections: this.activeConnectionsByIP.size,
      triggerCount: this.triggers.length,
      autoBlocked: this.autoBlockCount,
    };
  }

  shutdown() {
    if (this.cleanupInterval) {
      clearInterval(this.cleanupInterval);
    }
  }
}

let ipFilterInstance = null;

function initializeIPFilter(config) {
  if (!ipFilterInstance) {
    ipFilterInstance = new IPFilter(config);
    ipFilterInstance.initialize();
  }
  return ipFilterInstance;
}

function getIPFilter() {
  return ipFilterInstance;
}

module.exports = { initializeIPFilter, getIPFilter, validateTriggerText };
