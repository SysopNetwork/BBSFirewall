/**
 * BBSFirewall - release verification
 *
 * A signed release (v2.0.0 on) publishes, next to its tarball:
 *   SHA256SUMS      "<sha256>  <file>" for the tarball and FILES.sha256
 *   SHA256SUMS.sig  "<key id> <base64 Ed25519 signature of SHA256SUMS>"
 *   FILES.sha256    "<sha256>  <path>" for every file in the release
 *
 * The signature covers SHA256SUMS, which covers the tarball and the file
 * list, so one check proves both the download and every installed file. No
 * dependency: Node's crypto verifies Ed25519 itself.
 *
 * https://github.com/SysopNetwork/BBSFirewall
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { RELEASE_KEYS } = require('./release-keys');

function keyIdOf(pem) {
  const der = crypto.createPublicKey(pem).export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(der).digest('hex').slice(0, 16);
}

// "<64 hex>  <name>" (GNU sha256sum; "*name" = binary mode, same thing).
function parseSums(text) {
  const out = new Map();
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /^([0-9a-f]{64}) [ *](.+)$/i.exec(line);
    if (!m) throw new Error(`Malformed checksum line: ${line.slice(0, 80)}`);
    const name = m[2];
    if (name.startsWith('/') || name.split('/').includes('..') || name.includes('\\')) {
      throw new Error(`Unsafe path in checksum list: ${name.slice(0, 80)}`);
    }
    if (out.has(name)) throw new Error(`Duplicate entry in checksum list: ${name.slice(0, 80)}`);
    out.set(name, m[1].toLowerCase());
  }
  return out;
}

/**
 * Check SHA256SUMS (exact bytes) against SHA256SUMS.sig. Returns
 * { ok: true, keyId, keyName } or { ok: false, error }.
 */
function verifySignature(sumsBuf, sigText, keys = RELEASE_KEYS) {
  if (!keys.length) return { ok: false, error: 'This build has no release signing keys, so it cannot verify a signed release.' };
  const trusted = new Map();
  for (const k of keys) {
    const id = keyIdOf(k.pem);
    if (k.id && k.id !== id) return { ok: false, error: `Built-in release key "${k.name}" has a wrong id - refusing to trust it.` };
    trusted.set(id, k);
  }
  let sawKnown = false;
  for (const raw of String(sigText || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /^([0-9a-f]{16})\s+([A-Za-z0-9+/=]+)$/.exec(line);
    if (!m) continue;
    const k = trusted.get(m[1]);
    if (!k) continue;
    sawKnown = true;
    let ok = false;
    try { ok = crypto.verify(null, sumsBuf, crypto.createPublicKey(k.pem), Buffer.from(m[2], 'base64')); } catch (_) { ok = false; }
    if (ok) return { ok: true, keyId: m[1], keyName: k.name };
  }
  return { ok: false, error: sawKnown ? 'The release signature does not match - the files may have been altered.'
    : 'The release is not signed by a BBSFirewall release key.' };
}

function sha256File(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}

/**
 * Compare files under `dir` with a FILES.sha256 list. Extra files in `dir`
 * (.env, node_modules, logs ...) are not this check's business unless
 * `exact` is set, which also reports files the list does not name.
 */
function verifyTree(dir, manifest, { exact = false } = {}) {
  const missing = [];
  const changed = [];
  for (const [rel, hash] of manifest) {
    const p = path.join(dir, ...rel.split('/'));
    let st;
    try { st = fs.lstatSync(p); } catch (_) { missing.push(rel); continue; }
    if (!st.isFile()) { changed.push(rel); continue; }
    if (sha256File(p) !== hash) changed.push(rel);
  }
  const extra = [];
  if (exact) {
    const walk = (d, prefix) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const rel = prefix ? `${prefix}/${e.name}` : e.name;
        if (e.isDirectory()) walk(path.join(d, e.name), rel);
        else if (!manifest.has(rel)) extra.push(rel);
      }
    };
    walk(dir, '');
  }
  return { ok: !missing.length && !changed.length && !extra.length, checked: manifest.size, missing, changed, extra };
}

// "path=..." records of a pax extended header: "<len> <key>=<value>\n".
function parsePax(buf) {
  const out = {};
  let off = 0;
  while (off < buf.length) {
    const sp = buf.indexOf(0x20, off);
    if (sp === -1) break;
    const len = parseInt(buf.subarray(off, sp).toString('ascii'), 10);
    if (!(len > 0)) break;
    const rec = buf.subarray(sp + 1, off + len - 1).toString('utf8');
    const eq = rec.indexOf('=');
    if (eq !== -1) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    off += len;
  }
  return out;
}

/**
 * sha256 of every file inside a .tar.gz, by path with the top folder
 * (BBSFirewall-<tag>/) removed. Read in-process so the result never depends
 * on which tar program a machine has. Handles what `git archive` writes:
 * ustar headers, pax global (ignored) and per-file (path) headers. Anything
 * other than plain files and folders (links, devices) is refused.
 */
function manifestFromTarGz(buf, { stripComponents = 1, maxBytes = 512 * 1024 * 1024 } = {}) {
  const tar = zlib.gunzipSync(buf, { maxOutputLength: maxBytes });
  const out = new Map();
  let off = 0;
  let paxPath = null;
  while (off + 512 <= tar.length) {
    const h = tar.subarray(off, off + 512);
    if (h.every((b) => b === 0)) break;
    const field = (s, e) => { const f = h.subarray(s, e); const z = f.indexOf(0); return (z === -1 ? f : f.subarray(0, z)).toString('utf8'); };
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += (i >= 148 && i < 156) ? 32 : h[i];
    if (sum !== parseInt(field(148, 156).trim(), 8)) throw new Error('Corrupt tar header (checksum mismatch).');
    const size = parseInt(field(124, 136).trim() || '0', 8);
    const type = h[156] === 0 ? '0' : String.fromCharCode(h[156]);
    const body = tar.subarray(off + 512, off + 512 + size);
    if (body.length !== size) throw new Error('Truncated tar archive.');
    off += 512 + Math.ceil(size / 512) * 512;
    if (type === 'g') continue;
    if (type === 'x') { paxPath = parsePax(body).path || null; continue; }
    const prefix = field(345, 500);
    const full = paxPath || (prefix ? `${prefix}/${field(0, 100)}` : field(0, 100));
    paxPath = null;
    if (type === '5') continue;
    if (type !== '0') throw new Error(`Unsupported entry in the archive (type ${type}): ${full.slice(0, 80)}`);
    const parts = full.split('/').filter(Boolean);
    if (parts.length <= stripComponents) continue;
    const rel = parts.slice(stripComponents).join('/');
    if (rel.split('/').includes('..') || rel.includes('\\')) throw new Error(`Unsafe path in the archive: ${rel.slice(0, 80)}`);
    if (out.has(rel)) throw new Error(`Duplicate path in the archive: ${rel.slice(0, 80)}`);
    out.set(rel, crypto.createHash('sha256').update(body).digest('hex'));
  }
  return out;
}

// The FILES.sha256 text for a manifest: sorted by path, byte order.
function manifestText(map) {
  return [...map.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).map((k) => `${map.get(k)}  ${k}`).join('\n') + '\n';
}

// Same paths, same hashes, nothing extra either side.
function sameManifest(a, b) {
  if (a.size !== b.size) return false;
  for (const [k, v] of a) if (b.get(k) !== v) return false;
  return true;
}

module.exports = { keyIdOf, parseSums, verifySignature, sha256File, verifyTree, manifestFromTarGz, manifestText, sameManifest };
