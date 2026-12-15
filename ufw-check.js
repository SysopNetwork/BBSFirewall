/**
 * BBSFirewall - Firewall check (host ufw baseline)
 *
 * A read-only report on the box's own ufw setup, for new installs: is ufw on,
 * is incoming traffic denied by default, is logging on, is IPv6 filtered, and
 * are there rules BBSFirewall did not make that open its ports (or others)
 * wider than intended. A Global Admin can apply three fixes: default deny
 * incoming, logging on, and removing selected untagged rules.
 *
 * It never enables or disables ufw, never touches rules tagged bbsfw or
 * bbsfw-auto, and every fix is refused if it could lock anyone out:
 *   - every port sshd listens on, the admin SSH port and the editor port must
 *     still be allowed by some rule afterwards (and already be, for default
 *     deny);
 *   - the admin clicking the button must still be admitted to this editor;
 *   - if the sshd ports cannot be read, nothing is changed.
 *
 * All ufw calls go through the ufw module object (ufw.getCurrentRules() etc.)
 * so tests can stand in a fake ufw.
 *
 * https://github.com/SysopNetwork/BBSFirewall
 */

const ufw = require('./ufw');
const trustedhosts = require('./trustedhosts');

// What ports a rule's "To" column covers. Shapes seen in `ufw status`:
// "23/tcp", "22", "80,443/tcp", "6000:6007/tcp", "Anywhere", "1.2.3.4 22/tcp",
// "22/tcp on eth0", and application profiles such as "OpenSSH".
function portsOf(to) {
  const s = String(to || '').replace(/\s+on\s+\S+$/, '').trim();
  const toks = s.split(/\s+/);
  const last = toks[toks.length - 1] || '';
  const m = /^([\d,:]+)(?:\/(tcp|udp))?$/.exec(last);
  if (m) {
    const set = new Set();
    const ranges = [];
    for (const p of m[1].split(',')) {
      if (!p) continue;
      if (p.includes(':')) {
        const [a, b] = p.split(':').map(Number);
        ranges.push([a, b]);
      } else {
        set.add(Number(p));
      }
    }
    return { any: false, set, ranges, proto: m[2] || 'any' };
  }
  // The one application profile that matters for lockout: Ubuntu's installer
  // and many guides allow SSH as "OpenSSH" (port 22/tcp). Other profiles stay
  // unknown, so they never count as covering a port.
  if (s === 'OpenSSH') return { any: false, set: new Set([22]), ranges: [], proto: 'tcp', profile: true };
  // Only a destination (Anywhere or an address): every port.
  if (toks.length === 1 && (last === 'Anywhere' || trustedhosts.parseEntry(last))) {
    return { any: true, set: new Set(), ranges: [], proto: 'any' };
  }
  return { unknown: true };
}

function hasPort(p, port) {
  if (!p || p.unknown) return false;
  if (p.proto === 'udp') return false;
  return p.any || p.set.has(port) || p.ranges.some(([a, b]) => port >= a && port <= b);
}

const isAllow = (r) => (r.action === 'ALLOW' || r.action === 'LIMIT') && r.direction === 'IN';
const isOurs = (r) => r.comment === ufw.TAG || r.comment === ufw.TAG_AUTO;

function ruleKey(r) {
  return [r.to, r.action, r.direction, r.from, r.ipv6 ? 6 : 4, r.comment || ''].join('|');
}

// Does some allow rule let traffic in on `port`?
function covered(rules, port) {
  return rules.some((r) => isAllow(r) && hasPort(portsOf(r.to), port));
}

// Does some allow rule admit this client address on `port`?
function admits(rules, port, clientInfo) {
  if (!clientInfo) return false;
  return rules.some((r) => {
    if (!isAllow(r) || !hasPort(portsOf(r.to), port)) return false;
    if (r.from === 'Anywhere') return (clientInfo.version === 6) === !!r.ipv6;
    const e = trustedhosts.parseEntry(r.from);
    return !!e && trustedhosts.entryMatches(clientInfo, e);
  });
}

function protectedPorts(config, sshdPorts) {
  const out = new Set(sshdPorts || []);
  if (config.ufw.adminSshPort) out.add(config.ufw.adminSshPort);
  if (config.configEditor.enabled) out.add(config.configEditor.port);
  return out;
}

// Reasons a change would cut someone off. `after` = the rule set once the
// change is made, `denyAfter` = whether default incoming is deny/reject then.
function lockoutProblems({ config, before, after, sshdPorts, clientIp, denyAfter, requireCovered }) {
  const problems = [];
  if (!Array.isArray(sshdPorts)) {
    problems.push('Could not tell which ports sshd listens on, so a change could cut off SSH. Nothing was changed.');
    return problems;
  }
  for (const port of protectedPorts(config, sshdPorts)) {
    const what = port === config.configEditor.port && config.configEditor.enabled ? 'this config editor'
      : sshdPorts.includes(port) ? 'SSH (sshd is listening there)' : 'the admin SSH port';
    if (requireCovered ? !covered(after, port) : (covered(before, port) && !covered(after, port))) {
      problems.push(`Port ${port} (${what}) would have no rule allowing traffic in.`);
    }
  }
  if (denyAfter && config.configEditor.enabled && clientIp) {
    const info = trustedhosts.classifyAddress(clientIp);
    if (!admits(after, config.configEditor.port, info)) {
      problems.push(`Your own address (${clientIp}) would no longer reach this editor on port ${config.configEditor.port}.`);
    }
  }
  return problems;
}

// Untagged allow rules, sorted into the two lists the report shows.
function classifyRules(rules, managedPorts, scopedPorts) {
  const managed = [];
  const open = [];
  // Identical rules (the same rule added twice) are listed once; removing it
  // removes every copy.
  const seen = new Map();
  for (const r of rules) {
    if (isOurs(r) || !isAllow(r)) continue;
    const k = ruleKey(r);
    if (seen.has(k)) { seen.get(k).copies++; continue; }
    const p = portsOf(r.to);
    const anywhere = r.from === 'Anywhere';
    const item = { key: k, copies: 1, number: r.number, to: r.to, action: r.action, from: r.from, ipv6: r.ipv6, comment: r.comment, removable: !p.unknown && !p.profile };
    if (p.unknown) {
      if (anywhere) open.push(Object.assign(item, { level: 'warn', why: 'An application profile open to everyone. Remove it with ufw yourself if it is not needed.' }));
      continue;
    }
    if (p.any) {
      if (anywhere) open.push(Object.assign(item, { level: 'bad', why: 'Allows every port from everyone - this cancels the default deny.' }));
      continue;
    }
    const hits = [...managedPorts].filter((port) => hasPort(p, port));
    if (hits.length) {
      const scoped = hits.filter((port) => scopedPorts.has(port));
      if (anywhere && scoped.length) {
        managed.push(Object.assign(item, { level: 'bad', why: `Opens port ${scoped.join(', ')} to everyone, although BBSFirewall limits it to your trusted networks.` }));
      } else {
        managed.push(Object.assign(item, { level: 'warn', why: `A rule BBSFirewall did not make, on port ${hits.join(', ')} that BBSFirewall manages. BBSFirewall's own rules already cover it.` }));
      }
    } else if (anywhere) {
      open.push(Object.assign(item, { level: 'warn', why: 'Open to everyone. Fine if you run something there on purpose (a web server, say).' }));
    }
    seen.set(k, item);
  }
  for (const item of [...managed, ...open]) if (item.copies > 1) item.why += ` (This rule is in ufw ${item.copies} times.)`;
  return { managed, open };
}

/**
 * Build the report. `desiredOpts` is what config-editor.js passes to
 * ufw.desiredRules() for the UFW preview (trusted host lists etc.).
 */
// Kernel network settings worth having on a public BBS host (read-only;
// FIREWALL_CHECK_KERNEL=false leaves this out). Each entry: [key, ok values,
// what it does, the value to set].
const KERNEL_SETTINGS = [
  ['net.ipv4.tcp_syncookies', ['1', '2'], 'SYN cookies (keeps the box answering during a SYN flood)', '1'],
  ['net.ipv4.conf.all.rp_filter', ['1', '2'], 'reverse-path filtering (drops spoofed source addresses)', '1'],
  ['net.ipv4.icmp_echo_ignore_broadcasts', ['1'], 'ignoring broadcast pings (no smurf amplification)', '1'],
  ['net.ipv4.ip_forward', ['0'], 'IP forwarding off (the box does not route for others; Docker and VPNs need it on)', '0'],
];

function kernelCheck() {
  const off = [];
  let read = 0;
  for (const [key, okValues, what, want] of KERNEL_SETTINGS) {
    const v = ufw.readSysctl(key);
    if (v === null) continue;
    read++;
    if (!okValues.includes(v)) off.push({ key, value: v, what, want });
  }
  if (!read) return null; // not Linux / nothing readable
  if (!off.length) return { id: 'kernel', level: 'ok', title: 'Kernel network hardening is in place', detail: '' };
  return {
    id: 'kernel',
    level: 'warn',
    title: `Kernel network hardening: ${off.length} setting(s) to review`,
    detail: off.map((o) => `${o.key} = ${o.value} (${o.what})`).join('; ') + '. To change: ' +
      off.map((o) => `echo "${o.key} = ${o.want}" | sudo tee -a /etc/sysctl.d/90-bbsfirewall.conf`).join(' && ') +
      ' && sudo sysctl --system',
    settings: off,
  };
}

async function runCheck(config, desiredOpts) {
  const report = await runUfwCheck(config, desiredOpts);
  if (!config.ufw || config.ufw.checkKernel !== false) {
    const k = kernelCheck();
    if (k) report.checks.push(k);
  }
  return report;
}

async function runUfwCheck(config, desiredOpts) {
  const report = { available: false, active: false, managementEnabled: !!config.ufw.enabled, checks: [], rules: { managed: [], open: [] } };
  if (!(await ufw.hasUfw())) {
    report.checks.push({ id: 'installed', level: 'bad', title: 'ufw is not installed',
      detail: 'Install it (sudo apt install ufw), allow your SSH port, then enable it. BBSFirewall never turns ufw on itself.' });
    return report;
  }
  report.available = true;
  const [verbose, numbered, sshdPorts] = await Promise.all([ufw.getStatusVerbose(), ufw.getCurrentRules(), ufw.listeningSshdPorts()]);
  const ipv6 = ufw.hasIpv6Support();
  report.active = verbose.active && numbered.active;
  report.logging = verbose.logging;
  report.defaults = verbose.defaults;
  report.ipv6 = ipv6;
  report.sshdPorts = sshdPorts;
  const add = (c) => report.checks.push(c);

  if (!report.active) {
    add({ id: 'active', level: 'bad', title: 'ufw is installed but not enabled',
      detail: 'Nothing is filtered at the host. First allow your admin SSH port from your own network (for example: sudo ufw allow from 203.0.113.0/24 to any port 22 proto tcp), then run: sudo ufw enable. BBSFirewall never enables ufw for you.' });
    return report;
  }
  add({ id: 'active', level: 'ok', title: 'ufw is enabled', detail: '' });

  const inc = verbose.defaults.incoming || 'unknown';
  add(inc === 'deny' || inc === 'reject'
    ? { id: 'default-incoming', level: 'ok', title: `Incoming traffic is denied by default (${inc})`, detail: '' }
    : { id: 'default-incoming', level: 'bad', title: `Incoming traffic is allowed by default (${inc})`,
      detail: 'Every port without a rule is open to the internet. Set the default to deny so only the ports with rules are reachable.', fix: 'default-deny' });

  const routed = verbose.defaults.routed;
  if (routed === 'allow') {
    add({ id: 'default-routed', level: 'warn', title: 'Forwarded (routed) traffic is allowed by default',
      detail: 'Only needed if this box routes traffic for others (Docker, a VPN). Otherwise: sudo ufw default deny routed.' });
  }

  add(verbose.logging && verbose.logging !== 'off'
    ? { id: 'logging', level: 'ok', title: `ufw logging is on (${verbose.logging})`, detail: '' }
    : { id: 'logging', level: 'warn', title: 'ufw logging is off',
      detail: 'Blocked packets are not recorded, so the UFW log view on this page stays empty. Turning it on (low) logs blocked packets, rate-limited.', fix: 'logging' });

  add(ipv6
    ? { id: 'ipv6', level: 'ok', title: 'IPv6 is filtered (IPV6=yes)', detail: '' }
    : { id: 'ipv6', level: 'warn', title: 'ufw does not filter IPv6 (IPV6=no)',
      detail: 'If this box has an IPv6 address, IPv6 traffic bypasses every ufw rule. Set IPV6=yes in /etc/default/ufw, then run: sudo ufw reload.' });

  const desired = ufw.desiredRules(config, Object.assign({}, desiredOpts, { ipv6Supported: ipv6 }));
  const managedPorts = new Set(desired.map((r) => parseInt(r.to, 10)).filter(Boolean));
  const scopedPorts = new Set([config.ufw.adminSshPort, config.configEditor.enabled ? config.configEditor.port : null].filter(Boolean));
  // The editor port is open to Anywhere by design when the API has no allowlist.
  for (const r of desired) if (r.from === 'Anywhere') scopedPorts.delete(parseInt(r.to, 10));
  // The admin SSH and editor ports are BBSFirewall's to manage even while it
  // wants no rule there yet (e.g. Trusted Hosts lists only loopback).
  if (config.ufw.adminSshPort) managedPorts.add(config.ufw.adminSshPort);
  if (config.configEditor.enabled) managedPorts.add(config.configEditor.port);

  if (config.ufw.enabled) {
    const diff = ufw.diffRules(numbered.rules, desired);
    const n = diff.toAdd.length + diff.toRemove.length;
    add(n === 0
      ? { id: 'managed', level: 'ok', title: "BBSFirewall's own rules are in place", detail: '' }
      : { id: 'managed', level: 'warn', title: `BBSFirewall's own rules are out of date (${n} change${n === 1 ? '' : 's'})`,
        detail: 'See the preview below and apply it, or turn on UFW_AUTO_APPLY.' });
  } else {
    add({ id: 'managed', level: 'info', title: 'UFW management is off',
      detail: "BBSFirewall is not keeping ufw rules for its ports. Turn on UFW_ENABLED above to have it open the BBS ports and limit the admin ports to Trusted Hosts. The fixes on this page need it on." });
  }

  report.rules = classifyRules(numbered.rules, managedPorts, scopedPorts);
  const worst = (list) => (list.some((x) => x.level === 'bad') ? 'bad' : 'warn');
  add(report.rules.managed.length
    ? { id: 'untagged-managed', level: worst(report.rules.managed), title: `${report.rules.managed.length} other rule(s) on ports BBSFirewall manages`,
      detail: 'Rules made by hand or by an installer, on the same ports. They can open a port wider than BBSFirewall intends.', fix: 'remove-rules' }
    : { id: 'untagged-managed', level: 'ok', title: 'No other rules on the ports BBSFirewall manages', detail: '' });
  add(report.rules.open.length
    ? { id: 'open-anywhere', level: worst(report.rules.open), title: `${report.rules.open.length} other port rule(s) open to everyone`,
      detail: 'Check each one is something you run on purpose.', fix: 'remove-rules' }
    : { id: 'open-anywhere', level: 'ok', title: 'No other ports are open to everyone', detail: '' });

  return report;
}

/**
 * Apply one fix. Throws an Error whose message is shown to the admin when the
 * fix is refused. Runs inside ufw.withUfwLock, re-reading ufw first: never acts
 * on what an earlier report showed.
 */
async function applyFix(config, { action, keys, clientIp }) {
  if (!config.ufw.enabled) throw new Error('Turn on UFW management (UFW_ENABLED) first.');
  if (!['default-deny', 'logging', 'remove-rules'].includes(action)) throw new Error('Unknown fix.');
  return ufw.withUfwLock(async () => {
    const [verbose, numbered, sshdPorts] = await Promise.all([ufw.getStatusVerbose(), ufw.getCurrentRules(), ufw.listeningSshdPorts()]);
    if (!verbose.active || !numbered.active) throw new Error('ufw is not enabled. BBSFirewall never enables it for you.');
    const rules = numbered.rules;
    const denyNow = ['deny', 'reject'].includes(verbose.defaults.incoming);

    if (action === 'logging') {
      if (verbose.logging && verbose.logging !== 'off') return { changes: [] };
      await ufw.setLogging('low');
      return { changes: ['ufw logging low'] };
    }

    if (action === 'default-deny') {
      if (denyNow) return { changes: [] };
      const problems = lockoutProblems({ config, before: rules, after: rules, sshdPorts, clientIp, denyAfter: true, requireCovered: true });
      if (problems.length) throw new Error('Refusing to set default deny: ' + problems.join(' '));
      await ufw.setDefaultIncoming('deny');
      return { changes: ['ufw default deny incoming'] };
    }

    // remove-rules
    const want = new Set(Array.isArray(keys) ? keys.map(String) : []);
    if (!want.size) throw new Error('Select at least one rule to remove.');
    const chosen = rules.filter((r) => want.has(ruleKey(r)));
    if (new Set(chosen.map(ruleKey)).size !== want.size) throw new Error('Some selected rules are no longer there. Run the check again.');
    if (chosen.some(isOurs)) throw new Error("BBSFirewall's own rules are not removed here.");
    if (chosen.some((r) => { const p = portsOf(r.to); return p.unknown || p.profile; })) {
      throw new Error('Application-profile rules must be removed with ufw directly.');
    }
    const after = rules.filter((r) => !want.has(ruleKey(r)));
    const problems = lockoutProblems({ config, before: rules, after, sshdPorts, clientIp, denyAfter: denyNow, requireCovered: false });
    if (problems.length) throw new Error('Refusing to remove those rules: ' + problems.join(' '));

    const changes = [];
    // Re-read before each delete: ufw renumbers after every one. Every copy
    // of an identical rule goes (the lockout check above assumed that).
    for (const key of want) {
      for (let guard = 0; guard < 64; guard++) {
        const cur = await ufw.getCurrentRules();
        const r = cur.rules.find((x) => ruleKey(x) === key);
        if (!r) break; // gone
        await ufw.deleteRuleNumber(r.number);
        changes.push(`removed: ${r.to} ${r.action} ${r.direction} from ${r.from}${r.ipv6 ? ' (v6)' : ''}`);
      }
    }
    return { changes };
  });
}

module.exports = { runCheck, applyFix, kernelCheck, KERNEL_SETTINGS, portsOf, ruleKey, lockoutProblems, classifyRules };
