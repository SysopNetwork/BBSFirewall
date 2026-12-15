/**
 * BBSFirewall - kernel connection-rate limit (UFW_RATE_LIMIT_ENABLED)
 *
 * Optional, off by default, needs UFW_ENABLED. Drops NEW connections (TCP
 * SYN) from a source that opens them faster than UFW_RATE_LIMIT_PER_MINUTE
 * (after a burst of UFW_RATE_LIMIT_BURST) on the BBS's public ports, in the
 * kernel, before they reach BBSFirewall. Connections already open are never
 * touched. Port scanners and connection floods are stopped at the cheapest
 * point, while BBSFirewall's own rate limit still applies to whatever gets
 * through.
 *
 * How: a block of rules this module owns, between BEGIN/END markers, in ufw's
 * own place for custom rules - /etc/ufw/before.rules and before6.rules - then
 * `ufw reload`. ufw loads that file on every start, so the limit survives
 * reboots, and it sits after ufw's "already connected" accept and before every
 * allow rule. iptables hashlimit does the counting, per source IP (IPv6: per
 * /64 by default, UFW_RATE_LIMIT_IPV6_PREFIX).
 *
 * Rails:
 *   - never applies to the admin SSH port or the config editor port
 *     (validateConfig refuses them in UFW_RATE_LIMIT_PORTS; they are dropped
 *     from the list here as well)
 *   - Whitelist, Trusted Hosts and the Status/API allowlists are exempt
 *   - each changed file is backed up first; if `ufw reload` fails, the old
 *     files are put back and reloaded, and the error is reported
 *   - only the marked block is ever touched; turning the setting off removes it
 *
 * https://github.com/SysopNetwork/BBSFirewall
 */

const fs = require('fs');
const path = require('path');
const logger = require('./logger');
const ufw = require('./ufw');
const trustedhosts = require('./trustedhosts');

const log = logger.getLogger('ufw');
const CHAIN = 'bbsfw-ratelimit';
const BEGIN = '# BEGIN BBSFirewall rate limit (managed by BBSFirewall; edit the settings, not this block)';
const END = '# END BBSFirewall rate limit';
const MULTIPORT_MAX = 15;
const DEBOUNCE_MS = 3000;

// Overridable by tests (a scratch folder instead of /etc/ufw).
const paths = { v4: '/etc/ufw/before.rules', v6: '/etc/ufw/before6.rules' };

const status = { running: false, pending: false, last: null };
const active = (config) => !!(config.ufw.enabled && config.ufw.rateLimit.enabled);
let timer = null;
let cfgRef = null;

// The ports the limit covers: UFW_RATE_LIMIT_PORTS, or the BBS's public
// ports (telnet, SSH, fTelnet, additional listeners). Never the admin ports.
function limitedPorts(config) {
  const rl = config.ufw.rateLimit;
  let ports = rl.ports && rl.ports.length ? rl.ports.slice() : [config.listenPort];
  if (!(rl.ports && rl.ports.length)) {
    if (config.sshMode && config.sshMode !== 'off') ports.push(config.sshListenPort);
    if (config.ftelnet && config.ftelnet.enabled) ports.push(config.ftelnet.listenPort);
    for (const l of config.listeners || []) if (l.enabled) ports.push(l.port);
  }
  const never = new Set([config.ufw.adminSshPort, config.configEditor.enabled ? config.configEditor.port : null].filter(Boolean));
  return [...new Set(ports)].filter((p) => Number.isInteger(p) && p > 0 && !never.has(p)).sort((a, b) => a - b);
}

// Sources that are never limited, per family, in ufw's spelling.
function exemptSources(config) {
  const out = { 4: new Set(), 6: new Set() };
  const files = [config.whitelistPath, config.configEditor.trustedHostsPath, config.status && config.status.trustedHostsPath,
    config.api && config.api.enabled ? config.api.trustedHostsPath : null].filter(Boolean);
  for (const f of files) {
    let loaded;
    try { loaded = trustedhosts.loadTrustedHosts(f); } catch (_) { continue; }
    for (const e of loaded.entries || []) out[e.version].add(ufw.canonicalSource(e));
  }
  return out;
}

function ruleBlock(config, family, ports, exempts) {
  const rl = config.ufw.rateLimit;
  const input = family === 6 ? 'ufw6-before-input' : 'ufw-before-input';
  const lines = [BEGIN];
  for (let i = 0; i < ports.length; i += MULTIPORT_MAX) {
    lines.push(`-A ${input} -p tcp --syn -m multiport --dports ${ports.slice(i, i + MULTIPORT_MAX).join(',')} -j ${CHAIN}`);
  }
  for (const src of [...exempts[family]].sort()) {
    const s = src === 'Anywhere' ? (family === 6 ? '::/0' : '0.0.0.0/0') : src;
    lines.push(`-A ${CHAIN} -s ${s} -j RETURN`);
  }
  lines.push(`-A ${CHAIN} -m hashlimit --hashlimit-name bbsfw${family} --hashlimit-mode srcip ` +
    `--hashlimit-srcmask ${family === 6 ? rl.ipv6Prefix : 32} --hashlimit-above ${rl.perMinute}/minute ` +
    `--hashlimit-burst ${rl.burst} --hashlimit-htable-expire 120000 -j DROP`);
  lines.push(END);
  return lines;
}

// Remove every managed block (declaration and rules) from a rules file.
function stripManaged(text) {
  const out = [];
  let skipping = false;
  for (const line of text.split('\n')) {
    if (line === BEGIN) { skipping = true; continue; }
    if (skipping) { if (line === END) skipping = false; continue; }
    out.push(line);
  }
  return out.join('\n');
}

// The chain is declared right after "*filter"; the rules go just before the
// COMMIT that ends the *filter table (a file can also hold *nat etc.).
function insertManaged(text, rules) {
  const lines = text.split('\n');
  const f = lines.indexOf('*filter');
  if (f === -1) throw new Error('no *filter table in the file');
  let c = -1;
  for (let i = f + 1; i < lines.length; i++) {
    if (lines[i].startsWith('*')) break;
    if (lines[i].trim() === 'COMMIT') { c = i; break; }
  }
  if (c === -1) throw new Error('no COMMIT closing the *filter table');
  const decl = [BEGIN, `:${CHAIN} - [0:0]`, END];
  return [...lines.slice(0, f + 1), ...decl, ...lines.slice(f + 1, c), ...rules, ...lines.slice(c)].join('\n');
}

function desiredText(config, family, current, exempts) {
  const base = stripManaged(current);
  if (!active(config)) return base;
  const ports = limitedPorts(config);
  if (!ports.length) return base;
  return insertManaged(base, ruleBlock(config, family, ports, exempts));
}

async function syncNow(config, reason) {
  return ufw.withUfwLock(async () => {
    const exempts = exemptSources(config);
    const families = [[4, paths.v4]];
    if (ufw.hasIpv6Support() && fs.existsSync(paths.v6)) families.push([6, paths.v6]);
    const changed = [];
    for (const [family, file] of families) {
      let current;
      try { current = fs.readFileSync(file, 'utf8'); } catch (err) {
        if (!active(config)) continue;
        throw new Error(`cannot read ${file}: ${err.message}`);
      }
      const next = desiredText(config, family, current, exempts);
      if (next !== current) changed.push({ file, current, next });
    }
    if (!changed.length) return { changed: false };
    for (const c of changed) {
      fs.copyFileSync(c.file, `${c.file}.bbsfw-backup`);
      fs.writeFileSync(c.file, c.next, { mode: 0o640 });
    }
    try {
      await ufw.reload();
    } catch (err) {
      for (const c of changed) { try { fs.writeFileSync(c.file, c.current, { mode: 0o640 }); } catch (_) {} }
      try { await ufw.reload(); } catch (_) {}
      throw new Error(`ufw reload failed, the previous rules were put back: ${(err.stderr || err.message).toString().trim().slice(0, 400)}`);
    }
    log.warn(`Kernel rate limit ${active(config) ? 'applied' : 'removed'} (${reason}): ` +
      changed.map((c) => path.basename(c.file)).join(', '));
    return { changed: true, files: changed.map((c) => c.file) };
  });
}

async function run(reason) {
  if (status.running) { status.pending = true; return; }
  status.running = true;
  const at = new Date().toISOString();
  try {
    const r = await syncNow(cfgRef, reason);
    status.last = { at, reason, ok: true, changed: r.changed };
  } catch (err) {
    status.last = { at, reason, ok: false, error: err.message };
    log.error(`Kernel rate limit not applied (${reason}): ${err.message}`);
  } finally {
    status.running = false;
    if (status.pending) { status.pending = false; requestSync('queued'); }
  }
}

// Debounced: list edits and saves can come in bursts.
function requestSync(reason = 'change') {
  if (!cfgRef || !cfgRef.ufw.enabled) return;
  if (timer) clearTimeout(timer);
  timer = setTimeout(() => { timer = null; run(reason); }, DEBOUNCE_MS);
  if (timer.unref) timer.unref();
}

function hasManagedBlock() {
  return [paths.v4, paths.v6].some((f) => {
    try { return fs.readFileSync(f, 'utf8').split('\n').includes(BEGIN); } catch (_) { return false; }
  });
}

// Called once from server.js. Runs at startup (so a setting changed in .env
// takes effect after the restart) and whenever the exempt lists change.
// With UFW integration off, nothing else will ever manage the block, so one
// left from an earlier run (the setting was on, then UFW_ENABLED was turned
// off) is removed instead of dropping connections unseen.
function start(config, ipFilter) {
  cfgRef = config;
  if (!config.ufw.enabled) {
    if (hasManagedBlock()) setTimeout(() => run('UFW integration off'), 12000).unref();
    return;
  }
  setTimeout(() => run('startup'), 12000).unref();
  if (ipFilter && ipFilter.onChange) ipFilter.onChange(() => requestSync('whitelist changed'));
}

async function getStatus(config) {
  const rl = config.ufw.rateLimit;
  const out = {
    enabled: !!(config.ufw.enabled && rl.enabled),
    perMinute: rl.perMinute, burst: rl.burst, ipv6Prefix: rl.ipv6Prefix,
    ports: limitedPorts(config), running: status.running, last: status.last,
  };
  if (out.enabled) {
    const drops = async (v6) => {
      const c = await ufw.chainCounters(CHAIN, v6);
      return c ? c.filter((x) => x.target === 'DROP').reduce((a, x) => a + x.pkts, 0) : null;
    };
    out.dropped = { v4: await drops(false), v6: ufw.hasIpv6Support() ? await drops(true) : null };
  }
  return out;
}

module.exports = { start, hasManagedBlock, requestSync, syncNow, getStatus, limitedPorts, stripManaged, insertManaged, ruleBlock, paths, BEGIN, END, CHAIN };
