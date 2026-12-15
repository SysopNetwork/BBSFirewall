/**
 * BBSFirewall - Additional listeners (listeners.json)
 *
 * Extra incoming ports beyond the main telnet/SSH ones, each forwarding to its
 * own backend. This module only reads, normalizes and checks the file; the
 * servers themselves are run by listener-manager.js and the port-collision
 * checks against .env live in config.js validateConfig(), so a Save that
 * changes either file is checked against the other.
 *
 * File format: { "listeners": [ { id, name, enabled, type, port, backendHost,
 * backendPort, proxyProtocol, maxConnections } ] }
 *
 * https://github.com/SysopNetwork/BBSFirewall
 */

const fs = require('fs');
const path = require('path');

const LISTENERS_FILE = path.join(__dirname, 'listeners.json');
const MAX_LISTENERS = 32;

const TYPES = {
  telnet: 'Telnet',
  rlogin: 'RLogin',
  'ssh-passthrough': 'SSH passthrough',
  'ssh-terminate': 'SSH terminate',
};

const ID_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
// A hostname (letters, digits, dot, dash) or an IPv4/IPv6 literal. No
// brackets, no port, no scheme - the backend port is its own field.
const HOST_RE = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*|[0-9A-Fa-f:.]+)$/;
const LOOPBACK = new Set(['localhost', '127.0.0.1', '::1', '0.0.0.0', '::']);

const isPort = (n) => Number.isInteger(n) && n >= 1 && n <= 65535;

// Coerce one entry to its canonical shape (types fixed, unknown keys dropped)
// without judging it; validateListeners() reports what is wrong.
function normalizeListener(raw) {
  const r = raw && typeof raw === 'object' ? raw : {};
  const int = (v) => (typeof v === 'number' ? v : (/^\d+$/.test(String(v == null ? '' : v).trim()) ? parseInt(String(v).trim(), 10) : NaN));
  return {
    id: String(r.id == null ? '' : r.id).trim().toLowerCase(),
    name: String(r.name == null ? '' : r.name).trim(),
    enabled: r.enabled !== false,
    type: String(r.type == null ? '' : r.type).trim(),
    port: int(r.port),
    backendHost: String(r.backendHost == null ? '' : r.backendHost).trim(),
    backendPort: int(r.backendPort),
    proxyProtocol: r.proxyProtocol === true,
    maxConnections: r.maxConnections == null || r.maxConnections === '' ? 0 : int(r.maxConnections),
  };
}

// Problems inside the list itself. Collisions with the ports .env opens are
// checked in config.js, which knows them.
function validateListeners(list) {
  const errors = [];
  if (!Array.isArray(list)) return ['listeners must be a list'];
  if (list.length > MAX_LISTENERS) errors.push(`At most ${MAX_LISTENERS} additional listeners are supported`);
  const ids = new Set();
  const ports = new Map();
  list.forEach((l, i) => {
    const who = l.name ? `Listener "${l.name}"` : `Listener ${i + 1}`;
    if (!ID_RE.test(l.id)) errors.push(`${who}: id must be 1-32 lowercase letters, digits or dashes`);
    else if (ids.has(l.id)) errors.push(`${who}: id "${l.id}" is used twice`);
    ids.add(l.id);
    if (!l.name) errors.push(`Listener ${i + 1}: a name is required`);
    else if (l.name.length > 40 || /[\x00-\x1f\x7f]/.test(l.name)) errors.push(`${who}: name must be at most 40 printable characters`);
    if (!Object.prototype.hasOwnProperty.call(TYPES, l.type)) errors.push(`${who}: type must be one of ${Object.keys(TYPES).join(', ')}`);
    if (!isPort(l.port)) errors.push(`${who}: port must be between 1 and 65535`);
    if (!l.backendHost) errors.push(`${who}: backend host is required`);
    else if (l.backendHost.length > 253 || !HOST_RE.test(l.backendHost)) errors.push(`${who}: backend host must be a hostname or IP address (no port or scheme)`);
    if (!isPort(l.backendPort)) errors.push(`${who}: backend port must be between 1 and 65535`);
    if (!Number.isInteger(l.maxConnections) || l.maxConnections < 0 || l.maxConnections > 100000) {
      errors.push(`${who}: max connections must be 0 (only the global cap) or a positive number`);
    }
    if (l.enabled && isPort(l.port)) {
      if (ports.has(l.port)) errors.push(`${who}: port ${l.port} is also used by "${ports.get(l.port)}"`);
      else ports.set(l.port, l.name || String(i + 1));
    }
  });
  return errors;
}

// A listener whose backend is this same box on a port the firewall itself
// listens on would connect to itself, over and over.
function loopsBack(l, ownPorts) {
  return LOOPBACK.has(l.backendHost.toLowerCase()) && ownPorts.has(l.backendPort);
}

// Never throws. A missing file is an empty list; an unreadable or malformed
// one is reported in `error` (validateConfig turns that into a startup error,
// the same as a bad .env value).
function loadListeners(file = LISTENERS_FILE) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (err) {
    if (err.code === 'ENOENT') return { listeners: [], error: null, text: '' };
    return { listeners: [], error: `Cannot read ${path.basename(file)}: ${err.message}`, text: '' };
  }
  if (!text.trim()) return { listeners: [], error: null, text };
  let doc;
  try {
    doc = JSON.parse(text);
  } catch (err) {
    return { listeners: [], error: `${path.basename(file)} is not valid JSON: ${err.message}`, text };
  }
  const raw = Array.isArray(doc) ? doc : (doc && Array.isArray(doc.listeners) ? doc.listeners : null);
  if (!raw) return { listeners: [], error: `${path.basename(file)} must hold {"listeners": [...]}`, text };
  return { listeners: raw.map(normalizeListener), error: null, text };
}

function serializeListeners(list) {
  return JSON.stringify({ listeners: list.map(normalizeListener) }, null, 2) + '\n';
}

module.exports = {
  LISTENERS_FILE,
  MAX_LISTENERS,
  TYPES,
  normalizeListener,
  validateListeners,
  loopsBack,
  loadListeners,
  serializeListeners,
};
