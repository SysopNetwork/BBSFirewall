/**
 * BBSFirewall - backend address guard
 *
 * Every backend connection (telnet, SSH passthrough and terminate, fTelnet,
 * additional listeners) goes through here. With BACKEND_BLOCK_METADATA on (the
 * default) it refuses link-local addresses and the cloud providers' instance
 * metadata endpoints. Those hand out the VM's credentials to anything on the
 * box that asks, and an admin who can set a backend host (Firewall Admins
 * can) must not be able to point a port at them. BACKEND_BLOCKED_ADDRESSES
 * adds more addresses or ranges.
 *
 * The check runs on the address actually connected to: a hostname is
 * resolved through guardedLookup(), so a name that resolves to a blocked
 * address is refused too, at connect time. An IP literal never goes through a
 * lookup, so it is checked directly. config.js also refuses a literal blocked
 * address when settings are saved.
 *
 * https://github.com/SysopNetwork/BBSFirewall
 */

const dns = require('dns');
const net = require('net');
const trustedhosts = require('./trustedhosts');

// Link-local (169.254.0.0/16 holds AWS/GCP/Azure/Oracle/DigitalOcean
// metadata at 169.254.169.254) and the metadata addresses outside it.
const METADATA_RANGES = [
  ['169.254.0.0/16', 'link-local / cloud metadata'],
  ['fe80::/10', 'IPv6 link-local'],
  ['fd00:ec2::254/128', 'AWS IPv6 metadata'],
  ['100.100.100.200/32', 'Alibaba Cloud metadata'],
  ['168.63.129.16/32', 'Azure host endpoint'],
];

let cacheKey = null;
let cacheList = [];

// [{ entry, label }] for the current settings, parsed once per change.
function blockedList(cfg) {
  const g = (cfg && cfg.backendGuard) || {};
  const key = `${g.blockMetadata !== false}|${(g.extra || []).join(',')}`;
  if (key === cacheKey) return cacheList;
  const list = [];
  if (g.blockMetadata !== false) {
    for (const [cidr, label] of METADATA_RANGES) list.push({ entry: trustedhosts.parseEntry(cidr), label });
  }
  for (const raw of g.extra || []) {
    const e = trustedhosts.parseEntry(raw);
    if (e) list.push({ entry: e, label: 'BACKEND_BLOCKED_ADDRESSES' });
  }
  cacheKey = key;
  cacheList = list;
  return list;
}

// Why `address` (an IP) may not be a backend, or null.
function blockedReason(address, cfg) {
  let info = trustedhosts.classifyAddress(String(address || '').replace(/^\[|\]$/g, ''));
  if (!info) return null;
  // An IPv4-mapped IPv6 address (::ffff:0:0/96) reaches the IPv4 address it
  // carries on a dual-stack socket, however it is spelled: ::ffff:169.254.169.254
  // and ::ffff:a9fe:a9fe are both 169.254.169.254. Judge it as that address.
  if (info.version === 6 && (info.value >> 32n) === 0xffffn) info = { version: 4, value: info.value & 0xffffffffn };
  for (const { entry, label } of blockedList(cfg)) {
    if (trustedhosts.entryMatches(info, entry)) return `${address} is in ${entry.raw} (${label})`;
  }
  return null;
}

function blockedError(host, reason) {
  const err = new Error(`backend ${host} refused: ${reason}`);
  err.code = 'EBACKENDBLOCKED';
  return err;
}

// dns.lookup with the guard applied to every address it returns.
function guardedLookupFor(cfg) {
  return function guardedLookup(hostname, options, callback) {
    if (typeof options === 'function') { callback = options; options = {}; }
    dns.lookup(hostname, options, (err, address, family) => {
      if (err) return callback(err);
      if (Array.isArray(address)) {
        for (const a of address) {
          const r = blockedReason(a.address, cfg);
          if (r) return callback(blockedError(hostname, r));
        }
        return callback(null, address);
      }
      const r = blockedReason(address, cfg);
      if (r) return callback(blockedError(hostname, r));
      return callback(null, address, family);
    });
  };
}

/**
 * Connect `socket` (a new net.Socket) to host:port through the guard. A
 * refused backend surfaces as the socket's normal 'error' (code
 * EBACKENDBLOCKED) on the next tick, so callers need no extra path.
 */
function connectSocket(socket, cfg, host, port, onConnect) {
  if (net.isIP(String(host).replace(/^\[|\]$/g, ''))) {
    const r = blockedReason(host, cfg);
    if (r) {
      process.nextTick(() => socket.destroy(blockedError(host, r)));
      return socket;
    }
  }
  return socket.connect({ host, port, lookup: guardedLookupFor(cfg) }, onConnect);
}

function createConnection(cfg, host, port, onConnect) {
  return connectSocket(new net.Socket(), cfg, host, port, onConnect);
}

module.exports = { METADATA_RANGES, blockedReason, createConnection, connectSocket, guardedLookupFor };
