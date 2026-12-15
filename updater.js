/**
 * BBSFirewall - self-update engine
 *
 * Shared by update.js (CLI) and config-editor.js's /api/update/* handlers.
 * Downloads a tagged GitHub Release tarball, overlays it onto the running
 * install, and gates the result behind the same config.validateConfig()
 * check config-editor.js's /api/save uses — restoring an automatic backup on
 * any failure so a bad update never leaves the firewall broken or down.
 *
 * Linux-only by design: process.platform is checked before anything mutates
 * disk (see checkPlatform() below). tar.exe exists on modern Windows too, so
 * its presence alone is not treated as "safe to proceed" — file mode bits,
 * pm2's process model and other assumptions here are POSIX-specific.
 */

const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');
const { https } = require('follow-redirects');
const crypto = require('crypto');
const releaseVerify = require('./release-verify');

const REPO = 'SysopNetwork/BBSFirewall';
const NPM_INSTALL_TIMEOUT_MS = 5 * 60 * 1000;
const EXTRACT_TIMEOUT_MS = 60 * 1000;
const VALIDATE_TIMEOUT_MS = 8000;
const GITHUB_TIMEOUT_MS = 10000;
const BACKUPS_KEPT = 5;
const CHILD_MAX_BUFFER = 16 * 1024 * 1024; // npm install can print more than the 1MB default

// Releases published before releases were signed (v2.0.0). Only these may be
// installed without a verified signature, and only on explicit request
// (allowUnverified). Any other release must be signed: a fixed list means a
// new unsigned release cannot pass itself off as an old one.
const LEGACY_TAGS = new Set(['v1.1.0', 'v1.1.1', 'v1.2.0', 'v1.3.5', 'v1.3.7', 'v1.4.0', 'v1.5.0', 'v1.5.1', 'v1.5.2']);
const SUMS_MAX_BYTES = 64 * 1024;
const FILES_LIST_MAX_BYTES = 2 * 1024 * 1024;

// Never restored from backup and never overlaid from a release — these are
// either secrets, machine-local runtime state, or the backup store itself.
// A GitHub release tarball is a `git archive` of the tag, so none of these
// (all gitignored) are ever present in it. Applied both when taking a backup
// and when restoring one: a backup taken by an older version may still hold
// some of these, and a restore must never roll them back.
const APP_BACKUP_EXCLUDE = new Set([
  'node_modules', '.git', 'data', 'certs', 'logs', 'ENVBACKUPS', 'ADMINBACKUPS', 'update-backups',
  '.env', '.admin-security.json', '.config-editor-sessions.json',
  'ssh_host_key', 'ssh_host_key.pub',
  'whitelist.txt', 'blocklist.txt', 'trustedhosts.txt', 'triggers.txt', 'api-trustedhosts.txt',
  'status-trustedhosts.txt', 'listeners.json',
]);

function execFileAsync(file, args, opts) {
  return new Promise((resolve, reject) => {
    execFile(file, args, opts || {}, (err, stdout, stderr) => {
      if (err) return reject(Object.assign(err, { stdout, stderr }));
      resolve({ stdout, stderr });
    });
  });
}

// ---------------------------------------------------------------------------
// platform / tool detection
// ---------------------------------------------------------------------------

function checkPlatform() {
  if (process.platform !== 'linux') {
    return `Self-update is only supported on Linux hosts (this host reports "${process.platform}"). ` +
      'Update this install manually, or from a Linux management box, instead.';
  }
  return null;
}

// Cache a SUCCESSFUL detection forever (never a failure) — mirrors
// config-editor.js's hasPm2()/hasCertbot(), whose comment explains why: a
// slow/busy box can make a transient check fail right after a restart, and
// caching that "not found" permanently wedges the feature for the process's
// whole life (this bit BBSFirewall for real in v1.3.6, fixed in v1.3.7).
let tarAvailable = false;
async function hasTar() {
  if (tarAvailable) return true;
  try {
    await execFileAsync('tar', ['--version'], { timeout: 4000 });
    tarAvailable = true;
    return true;
  } catch (_) {
    return false;
  }
}

let pm2Available = false;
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

// ---------------------------------------------------------------------------
// version
// ---------------------------------------------------------------------------

// Deliberately NOT require('./package.json') — Node caches a module by its
// resolved path, and this is called again after applyUpdate()/rollback have
// just overwritten package.json on disk (to report the version now running).
// A require() would keep returning whatever was cached from before the
// overlay. Read + parse fresh every time instead.
function getCurrentVersion(appDir) {
  try {
    const raw = fs.readFileSync(path.join(appDir || __dirname, 'package.json'), 'utf-8');
    return String(JSON.parse(raw).version || '');
  } catch (_) {
    return '';
  }
}

// "v1.5.0-beta.2" -> { core: [1,5,0], pre: ["beta", 2] }. The pre-release
// tag must be split off BEFORE splitting on dots — splitting the whole string
// on dots read "1.5.0-beta.1" as 1.5.0.1, i.e. NEWER than 1.5.0, so a box on
// a beta would never have been offered the final release.
function normalizeVersion(v) {
  const s = String(v || '').trim().replace(/^v/i, '');
  const dash = s.indexOf('-');
  const coreStr = dash === -1 ? s : s.slice(0, dash);
  const preStr = dash === -1 ? '' : s.slice(dash + 1);
  return {
    core: coreStr.split('.').map((n) => parseInt(n, 10) || 0),
    pre: preStr ? preStr.split('.').map((p) => (/^\d+$/.test(p) ? parseInt(p, 10) : p)) : [],
  };
}

// Semver-style ordering: core numbers first; on a tie a pre-release sorts
// BEFORE its release (1.5.0-beta.1 < 1.5.0); pre-release identifiers compare
// numerically when both are numbers, otherwise as text.
function compareVersions(a, b) {
  const pa = normalizeVersion(a);
  const pb = normalizeVersion(b);
  const len = Math.max(pa.core.length, pb.core.length);
  for (let i = 0; i < len; i++) {
    const na = pa.core[i] || 0;
    const nb = pb.core[i] || 0;
    if (na !== nb) return na < nb ? -1 : 1;
  }
  if (!pa.pre.length || !pb.pre.length) {
    if (pa.pre.length === pb.pre.length) return 0;
    return pa.pre.length ? -1 : 1;
  }
  const plen = Math.max(pa.pre.length, pb.pre.length);
  for (let i = 0; i < plen; i++) {
    const x = pa.pre[i];
    const y = pb.pre[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x === y) continue;
    if (typeof x === 'number' && typeof y === 'number') return x < y ? -1 : 1;
    if (typeof x === 'number') return -1;
    if (typeof y === 'number') return 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

// ---------------------------------------------------------------------------
// GitHub API
// ---------------------------------------------------------------------------

function githubApiGet(pathName) {
  return new Promise((resolve, reject) => {
    const req = https.get({
      hostname: 'api.github.com',
      path: pathName,
      headers: {
        'User-Agent': 'BBSFirewall-Updater',
        Accept: 'application/vnd.github+json',
      },
      timeout: GITHUB_TIMEOUT_MS,
    }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => {
        if (res.statusCode === 404) return resolve(null);
        if (res.statusCode !== 200) {
          return reject(new Error(`GitHub API returned HTTP ${res.statusCode} for ${pathName}`));
        }
        try {
          resolve(JSON.parse(data));
        } catch (err) {
          reject(new Error('Could not parse GitHub API response: ' + err.message));
        }
      });
    });
    req.on('timeout', () => req.destroy(new Error('GitHub API request timed out')));
    req.on('error', reject);
  });
}

function releaseFromApi(json) {
  if (!json) return null;
  return {
    tagName: json.tag_name,
    name: json.name || json.tag_name,
    body: json.body || '',
    tarballUrl: json.tarball_url,
    publishedAt: json.published_at,
    // Uploaded release files by name (the signed tarball, SHA256SUMS, ...).
    assets: Object.fromEntries((Array.isArray(json.assets) ? json.assets : [])
      .filter((x) => x && typeof x.name === 'string' && typeof x.browser_download_url === 'string')
      .map((x) => [x.name, x.browser_download_url])),
  };
}

async function fetchLatestRelease() {
  return releaseFromApi(await net.githubApiGet(`/repos/${REPO}/releases/latest`));
}

// Used to verify a caller-supplied tag is an actual published release BEFORE
// it is used in any path or exec argument — never trust a tag string from a
// request body (or CLI arg) without confirming it against GitHub first.
async function fetchReleaseByTag(tag) {
  return releaseFromApi(await net.githubApiGet(`/repos/${REPO}/releases/tags/${encodeURIComponent(tag)}`));
}

async function checkForUpdate(appDir) {
  const currentVersion = getCurrentVersion(appDir);
  let release = null;
  let error = null;
  try {
    release = await fetchLatestRelease();
  } catch (err) {
    error = err.message;
  }
  const latestVersion = release ? String(release.tagName || '').replace(/^v/i, '') : currentVersion;
  return {
    currentVersion,
    latestVersion,
    updateAvailable: !!release && compareVersions(currentVersion, latestVersion) < 0,
    tagName: release ? release.tagName : null,
    releaseNotes: release ? release.body : '',
    publishedAt: release ? release.publishedAt : null,
    error,
  };
}

function downloadFile(url, destPath) {
  return new Promise((resolve, reject) => {
    const file = fs.createWriteStream(destPath, { mode: 0o600 });
    https.get(url, { headers: { 'User-Agent': 'BBSFirewall-Updater' }, timeout: GITHUB_TIMEOUT_MS }, (response) => {
      if (response.statusCode !== 200) {
        file.close();
        fs.unlink(destPath, () => {});
        return reject(new Error(`Download failed: HTTP ${response.statusCode}`));
      }
      response.pipe(file);
      file.on('finish', () => file.close(() => resolve()));
      file.on('error', (err) => { fs.unlink(destPath, () => {}); reject(err); });
    }).on('error', (err) => {
      fs.unlink(destPath, () => {});
      reject(err);
    }).on('timeout', function onTimeout() { this.destroy(new Error('Download timed out')); });
  });
}

// A small file (checksum list, signature) straight into memory, capped.
function downloadBuffer(url, maxBytes) {
  return new Promise((resolve, reject) => {
    https.get(url, { headers: { 'User-Agent': 'BBSFirewall-Updater' }, timeout: GITHUB_TIMEOUT_MS }, (response) => {
      if (response.statusCode !== 200) {
        response.resume();
        return reject(new Error(`Download failed: HTTP ${response.statusCode}`));
      }
      const chunks = [];
      let size = 0;
      response.on('data', (c) => {
        size += c.length;
        if (size > maxBytes) { response.destroy(new Error('file is larger than expected')); return; }
        chunks.push(c);
      });
      response.on('end', () => resolve(Buffer.concat(chunks)));
      response.on('error', reject);
    }).on('error', reject).on('timeout', function onTimeout() { this.destroy(new Error('Download timed out')); });
  });
}

// Every network call goes through here, so a test can stand in a fake GitHub.
const net = { githubApiGet, downloadFile, downloadBuffer };

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

// The signed part of a release: SHA256SUMS checked against a built-in key,
// then FILES.sha256 against it. Returns { list, manifest, keyId, keyName } or
// { error }. Shared by installing a release and checking an installed one.
async function fetchSignedList(release, why) {
  const tarName = `BBSFirewall-${release.tagName}.tar.gz`;
  const need = [tarName, 'SHA256SUMS', 'SHA256SUMS.sig', 'FILES.sha256'];
  const missing = need.filter((n) => !release.assets[n]);
  if (missing.length) {
    return { error: `${release.tagName} is not a signed release (missing ${missing.join(', ')}), so it ${why}.` };
  }
  const sums = await net.downloadBuffer(release.assets.SHA256SUMS, SUMS_MAX_BYTES);
  const sig = await net.downloadBuffer(release.assets['SHA256SUMS.sig'], SUMS_MAX_BYTES);
  const v = releaseVerify.verifySignature(sums, sig.toString('utf8'));
  if (!v.ok) return { error: v.error };
  const list = releaseVerify.parseSums(sums.toString('utf8'));
  for (const n of [tarName, 'FILES.sha256']) {
    if (!list.has(n)) return { error: `The signed checksum list does not cover ${n}.` };
  }
  const filesBuf = await net.downloadBuffer(release.assets['FILES.sha256'], FILES_LIST_MAX_BYTES);
  if (sha256(filesBuf) !== list.get('FILES.sha256')) return { error: 'FILES.sha256 does not match its signed checksum.' };
  return { list, manifest: releaseVerify.parseSums(filesBuf.toString('utf8')), keyId: v.keyId, keyName: v.keyName };
}

async function fetchVerifiedRelease(release, tarPath) {
  const tarName = `BBSFirewall-${release.tagName}.tar.gz`;
  const signed = await fetchSignedList(release, 'was not installed');
  if (signed.error) return signed;
  const { list, manifest } = signed;
  await net.downloadFile(release.assets[tarName], tarPath);
  if (releaseVerify.sha256File(tarPath) !== list.get(tarName)) return { error: `${tarName} does not match its signed checksum.` };
  // Read the archive itself before tar unpacks anything: exactly the listed
  // files, and nothing tar could turn into a link or a path outside staging.
  let inTar;
  try {
    inTar = releaseVerify.manifestFromTarGz(fs.readFileSync(tarPath));
  } catch (err) {
    return { error: `The release archive was refused: ${err.message}` };
  }
  if (!releaseVerify.sameManifest(inTar, manifest)) {
    const extra = [...inTar.keys()].filter((k) => !manifest.has(k));
    const missing = [...manifest.keys()].filter((k) => !inTar.has(k));
    const changed = [...manifest.keys()].filter((k) => inTar.has(k) && inTar.get(k) !== manifest.get(k));
    return { error: `The release archive does not match its signed file list (${describeTree({ missing, changed, extra })}).` };
  }
  return { manifest, keyId: signed.keyId, keyName: signed.keyName };
}

/**
 * Check the files of THIS install against the signed file list of the
 * release it says it is (package.json version). Read-only. Local files that
 * are not part of a release (.env, lists, node_modules, logs ...) are not
 * looked at. Never rejects: { ok, verifiable, version, ... }.
 */
async function verifyInstalled(appDir) {
  appDir = appDir || process.cwd();
  const version = getCurrentVersion(appDir);
  const tag = `v${version}`;
  try {
    if (LEGACY_TAGS.has(tag)) {
      return { ok: false, verifiable: false, version, error: `${tag} is from before releases were signed, so its files cannot be checked.` };
    }
    const release = await fetchReleaseByTag(tag);
    if (!release) {
      return { ok: false, verifiable: false, version, error: `No published release ${tag} was found, so there is no signed file list to check against (a development build?).` };
    }
    const signed = await fetchSignedList(release, 'cannot be checked');
    if (signed.error) return { ok: false, verifiable: false, version, error: signed.error };
    const t = releaseVerify.verifyTree(appDir, signed.manifest);
    return {
      ok: t.ok, verifiable: true, version, keyId: signed.keyId, keyName: signed.keyName,
      checked: t.checked, missing: t.missing, changed: t.changed,
      error: t.ok ? null : `Installed files differ from the signed ${tag} release (${describeTree(t)}).`,
    };
  } catch (err) {
    return { ok: false, verifiable: false, version, error: `Could not check the installed files: ${err.message}` };
  }
}

function describeTree(t) {
  const part = (label, list) => (list.length ? `${label}: ${list.slice(0, 5).join(', ')}${list.length > 5 ? ` and ${list.length - 5} more` : ''}` : null);
  return [part('missing', t.missing), part('altered', t.changed), part('not in the list', t.extra || [])].filter(Boolean).join('; ');
}

// A release file path the updater must never delete or create outside the
// overlay itself: anything under a folder or name the backup also leaves out
// (.env, lists, certs, node_modules ...).
const isProtectedPath = (rel) => APP_BACKUP_EXCLUDE.has(rel.split('/')[0]);

// Files the installed release shipped that the new one no longer does. Read
// against the installed release's OWN signed file list, and only files still
// exactly as shipped (hash match): one a sysop edited is theirs and stays.
// No signed list for the installed version (pre-v2, a development build, or
// GitHub unreachable) = nothing is removed; the update itself goes on.
async function filesDroppedBy(appDir, currentVersion, newManifest) {
  const tag = `v${currentVersion}`;
  if (!currentVersion || LEGACY_TAGS.has(tag)) return { files: [], note: null };
  try {
    const release = await fetchReleaseByTag(tag);
    if (!release) return { files: [], note: `no published ${tag} release to compare with` };
    const signed = await fetchSignedList(release, 'cannot be compared');
    if (signed.error) return { files: [], note: signed.error };
    const files = [];
    for (const [rel, hash] of signed.manifest) {
      if (newManifest.has(rel) || isProtectedPath(rel)) continue;
      const file = path.join(appDir, ...rel.split('/'));
      let st;
      try { st = fs.lstatSync(file); } catch (_) { continue; }
      if (st.isFile() && releaseVerify.sha256File(file) === hash) files.push(rel);
    }
    return { files, note: null };
  } catch (err) {
    return { files: [], note: err.message };
  }
}

// ---------------------------------------------------------------------------
// file tree copy (no shell-out — this part alone is not Linux-specific)
// ---------------------------------------------------------------------------

function copyTree(src, dest, excludeTopLevel) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (excludeTopLevel && excludeTopLevel.has(entry.name)) continue;
    const s = path.join(src, entry.name);
    const d = path.join(dest, entry.name);
    if (entry.isSymbolicLink()) continue; // skip defensively; nothing in this repo relies on symlinks
    if (entry.isDirectory()) {
      copyTree(s, d, null); // exclusions only apply at the top level
    } else if (entry.isFile()) {
      fs.copyFileSync(s, d);
    }
  }
}

// The updater runs inside the live firewall process, where every telnet/SSH
// session shares one event loop - so its child processes are always awaited,
// never run with a *Sync call. A synchronous "npm install" (up to 5 minutes)
// froze every connected caller for as long as it ran.
// `npm ci` installs exactly the versions in package-lock.json (and fails if
// the lockfile and package.json disagree) instead of resolving ranges afresh,
// so every box runs the dependency set the release was tested with. A
// release without a lockfile (none so far) falls back to npm install.
function npmInstall(appDir) {
  const ci = fs.existsSync(path.join(appDir, 'package-lock.json'));
  return execFileAsync('npm', ci ? ['ci', '--omit=dev'] : ['install', '--omit=dev'],
    { cwd: appDir, timeout: NPM_INSTALL_TIMEOUT_MS, maxBuffer: CHILD_MAX_BUFFER });
}

// `npm ci` deletes node_modules before it installs, so a failure part way
// (registry unreachable) would leave no dependencies at all - and a rollback
// that reinstalled them would need the same network. So the current
// node_modules is moved aside first (a rename, same filesystem, instant) and
// moved back if the install fails. Returns the folder it was moved to (null if
// there was none); the caller deletes it once the new version is accepted, or
// puts it back with restoreNodeModules().
async function installDepsKeepingOld(appDir, savedDir) {
  const nm = path.join(appDir, 'node_modules');
  let saved = null;
  if (fs.existsSync(nm)) {
    fs.rmSync(savedDir, { recursive: true, force: true });
    fs.renameSync(nm, savedDir);
    saved = savedDir;
  }
  try {
    await npmInstall(appDir);
  } catch (err) {
    restoreNodeModules(appDir, saved);
    throw err;
  }
  return saved;
}

function restoreNodeModules(appDir, saved) {
  if (!saved || !fs.existsSync(saved)) return false;
  const nm = path.join(appDir, 'node_modules');
  fs.rmSync(nm, { recursive: true, force: true });
  fs.renameSync(saved, nm);
  return true;
}

function validateIn(appDir) {
  return execFileAsync(process.execPath, ['-e', 'require("./config").validateConfig()'], {
    cwd: appDir, timeout: VALIDATE_TIMEOUT_MS, maxBuffer: CHILD_MAX_BUFFER,
    env: { ...process.env, DOTENV_CONFIG_QUIET: 'true' },
  });
}

function extractValidateError(err) {
  const stderr = (err && err.stderr && err.stderr.toString()) || err.message || '';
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
  return stderr.split(/\r?\n/).slice(0, 5).join('\n') || err.message;
}

function pruneUpdateBackups(backupsRoot) {
  try {
    const entries = fs.readdirSync(backupsRoot, { withFileTypes: true })
      .filter((e) => e.isDirectory() && e.name.startsWith('pre-update-'))
      .map((e) => e.name)
      .sort();
    while (entries.length > BACKUPS_KEPT) {
      fs.rmSync(path.join(backupsRoot, entries.shift()), { recursive: true, force: true });
    }
  } catch (_) { /* best effort */ }
}

function listBackups(appDir) {
  const backupsRoot = path.join(appDir, 'update-backups');
  try {
    return fs.readdirSync(backupsRoot, { withFileTypes: true })
      .filter((e) => e.isDirectory() && e.name.startsWith('pre-update-'))
      .map((e) => e.name)
      .sort()
      .reverse();
  } catch (_) {
    return [];
  }
}

// ---------------------------------------------------------------------------
// apply / rollback
// ---------------------------------------------------------------------------

// Thin wrapper: doApplyUpdate() below returns {ok:false, error} for every
// failure it anticipates, but a GitHub/network call can still reject outside
// those guards (e.g. a DNS failure before the backup step even runs). Callers
// (config-editor.js's /api/update/apply, update.js) rely on this NEVER
// rejecting — an uncaught rejection there would skip the busy-lock release
// and wedge the update feature until the process restarts.
async function applyUpdate(opts) {
  try {
    return await doApplyUpdate(opts);
  } catch (err) {
    return { ok: false, error: `Unexpected error during update: ${err.message}` };
  }
}

async function doApplyUpdate({ tag, appDir, allowUnverified = false } = {}) {
  appDir = appDir || process.cwd();

  const platformError = checkPlatform();
  if (platformError) return { ok: false, error: platformError };

  if (!(await hasTar())) {
    return { ok: false, error: 'The "tar" command is not available on this host — self-update requires it.' };
  }

  let release;
  if (tag) {
    // Pre-release tags (v1.5.0-beta.9) are allowed; the tag is still confirmed
    // against GitHub's published releases below before it is used anywhere.
    if (!/^v\d+\.\d+\.\d+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$/.test(tag)) {
      return { ok: false, error: `Invalid version tag "${tag}".` };
    }
    release = await fetchReleaseByTag(tag);
    if (!release) return { ok: false, error: `No published release found for tag "${tag}".` };
  } else {
    release = await fetchLatestRelease();
    if (!release) return { ok: false, error: 'Could not reach GitHub to find the latest release.' };
  }

  const currentVersion = getCurrentVersion(appDir);
  const newVersion = String(release.tagName || '').replace(/^v/i, '');
  if (currentVersion && newVersion && compareVersions(currentVersion, newVersion) >= 0 && !tag) {
    return { ok: false, error: `Already on v${currentVersion}, which is at or ahead of the latest release (v${newVersion}).` };
  }

  // Only the fixed list of pre-v2 releases may be installed unverified, and
  // only when the caller says so: a NEW unsigned release is always refused,
  // whatever version it claims to be.
  const legacy = LEGACY_TAGS.has(release.tagName);
  if (legacy && !allowUnverified) {
    return {
      ok: false,
      unverified: true,
      error: `${release.tagName} is from before BBSFirewall releases were signed, so it cannot be verified. ` +
        'Nothing was changed. To install it anyway, repeat the request with allowUnverified.',
    };
  }

  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const backupsRoot = path.join(appDir, 'update-backups');
  const backupDir = path.join(backupsRoot, `pre-update-${currentVersion || 'unknown'}-${stamp}`);
  const tmpDir = path.join(backupsRoot, '.tmp');
  const stagingDir = path.join(tmpDir, `staging-${stamp}`);
  const tarPath = path.join(tmpDir, `release-${stamp}.tar.gz`);

  const cleanupTmp = () => {
    try { fs.rmSync(tarPath, { force: true }); } catch (_) {}
    try { fs.rmSync(stagingDir, { recursive: true, force: true }); } catch (_) {}
  };
  // Before the backup nothing live has changed, so a failure only cleans up.
  const refuse = (error) => { cleanupTmp(); return { ok: false, error: `${error}\n\nNothing was changed.` }; };

  try {
    fs.mkdirSync(backupsRoot, { recursive: true, mode: 0o700 });
    fs.mkdirSync(tmpDir, { recursive: true, mode: 0o700 });
  } catch (err) {
    return { ok: false, error: `Could not create the backup directory: ${err.message}` };
  }

  // Download and verify first, extract into staging, check every file.
  let verified = null;
  if (legacy) {
    try {
      await net.downloadFile(release.tarballUrl, tarPath);
    } catch (err) {
      return refuse(`Download failed: ${err.message}`);
    }
  } else {
    let v;
    try {
      v = await fetchVerifiedRelease(release, tarPath);
    } catch (err) {
      return refuse(`Could not verify the release: ${err.message}`);
    }
    if (v.error) return refuse(v.error);
    verified = v;
  }

  try {
    fs.mkdirSync(stagingDir, { recursive: true });
    await execFileAsync('tar', ['-xzf', tarPath, '-C', stagingDir, '--strip-components=1'], { timeout: EXTRACT_TIMEOUT_MS, maxBuffer: CHILD_MAX_BUFFER });
  } catch (err) {
    return refuse(`Extracting the release failed: ${err.message}`);
  }

  if (!fs.existsSync(path.join(stagingDir, 'package.json')) || !fs.existsSync(path.join(stagingDir, 'server.js'))) {
    return refuse('The downloaded release looks incomplete (missing package.json or server.js).');
  }

  if (verified) {
    const t = releaseVerify.verifyTree(stagingDir, verified.manifest, { exact: true });
    if (!t.ok) return refuse(`The release tarball does not match its signed file list (${describeTree(t)}).`);
  }

  // Files this release dropped (signed releases only; see filesDroppedBy).
  const dropped = verified ? await filesDroppedBy(appDir, currentVersion, verified.manifest) : { files: [], note: null };

  // Back up BEFORE touching any live file — if this fails, nothing has changed yet.
  try {
    copyTree(appDir, backupDir, APP_BACKUP_EXCLUDE);
  } catch (err) {
    try { fs.rmSync(backupDir, { recursive: true, force: true }); } catch (_) {}
    return refuse(`Backup failed: ${err.message}`);
  }

  // The previous node_modules, moved aside while the new one installs.
  const savedModules = path.join(backupsRoot, `.node_modules-${stamp}`);
  let modulesSaved = null;

  const rollback = async (reason) => {
    try {
      copyTree(backupDir, appDir, APP_BACKUP_EXCLUDE);
      // Files only the new release has would otherwise stay behind next to
      // the old code. The backup is the old version's tree, so "not in the
      // backup" is exactly "added by the new release".
      if (verified) {
        for (const rel of verified.manifest.keys()) {
          if (isProtectedPath(rel)) continue;
          if (!fs.existsSync(path.join(backupDir, ...rel.split('/')))) {
            fs.rmSync(path.join(appDir, ...rel.split('/')), { force: true });
          }
        }
      }
      // The old dependencies come back without the network when they were
      // set aside; otherwise they were never touched.
      restoreNodeModules(appDir, modulesSaved);
    } catch (restoreErr) {
      cleanupTmp();
      return {
        ok: false,
        error: `${reason}\n\nThe automatic rollback ALSO failed (${restoreErr.message}). ` +
          `The app directory may be inconsistent — restore manually from update-backups/${path.basename(backupDir)}.`,
        backup: path.basename(backupDir),
      };
    }
    cleanupTmp();
    return {
      ok: false,
      error: `${reason}\n\nRestored the previous version (v${currentVersion || 'unknown'}) automatically.`,
      backup: path.basename(backupDir),
      restored: true,
    };
  };

  try {
    copyTree(stagingDir, appDir, null);
  } catch (err) {
    return rollback(`Applying the new files failed: ${err.message}`);
  }

  if (verified) {
    const t = releaseVerify.verifyTree(appDir, verified.manifest);
    if (!t.ok) return rollback(`The installed files do not match the signed file list (${describeTree(t)}).`);
  }

  // The backup holds them, so a rollback (automatic or later) brings them back.
  try {
    for (const rel of dropped.files) fs.rmSync(path.join(appDir, ...rel.split('/')), { force: true });
  } catch (err) {
    return rollback(`Removing files the new release no longer ships failed: ${err.message}`);
  }

  try {
    modulesSaved = await installDepsKeepingOld(appDir, savedModules);
  } catch (err) {
    // installDepsKeepingOld already put the old node_modules back.
    modulesSaved = null;
    return rollback(`Installing the pinned dependencies failed on the new version: ${(err.stderr || err.message).toString().slice(0, 2000)}`);
  }

  try {
    await validateIn(appDir);
  } catch (err) {
    return rollback(`The updated code rejected the current configuration:\n${extractValidateError(err)}`);
  }

  cleanupTmp();
  if (modulesSaved) { try { fs.rmSync(modulesSaved, { recursive: true, force: true }); } catch (_) {} }
  pruneUpdateBackups(backupsRoot);

  return {
    ok: true,
    previousVersion: currentVersion,
    newVersion,
    tagName: release.tagName,
    backup: path.basename(backupDir),
    // How this release was checked, for the admin's confirmation message.
    verified: verified ? { keyId: verified.keyId, keyName: verified.keyName, files: verified.manifest.size } : null,
    unverified: !verified,
    // Files the previous release shipped and this one does not, removed.
    removedFiles: dropped.files,
    removedFilesNote: dropped.note,
  };
}

// Same never-reject contract as applyUpdate() above, for the same reason.
async function rollbackToBackup(backupName, appDir) {
  try {
    return await doRollbackToBackup(backupName, appDir);
  } catch (err) {
    return { ok: false, error: `Unexpected error during rollback: ${err.message}` };
  }
}

async function doRollbackToBackup(backupName, appDir) {
  appDir = appDir || process.cwd();

  const platformError = checkPlatform();
  if (platformError) return { ok: false, error: platformError };

  if (!backupName || /[\\/]|\.\./.test(backupName) || !backupName.startsWith('pre-update-')) {
    return { ok: false, error: 'Invalid backup name.' };
  }
  const backupsRoot = path.join(appDir, 'update-backups');
  const backupDir = path.join(backupsRoot, backupName);
  if (!fs.existsSync(path.join(backupDir, 'package.json'))) {
    return { ok: false, error: `Backup "${backupName}" was not found.` };
  }

  const savedModules = path.join(backupsRoot, `.node_modules-rollback-${Date.now()}`);
  let saved = null;
  try {
    copyTree(backupDir, appDir, APP_BACKUP_EXCLUDE);
    saved = await installDepsKeepingOld(appDir, savedModules);
    await validateIn(appDir);
  } catch (err) {
    return { ok: false, error: `Rollback to "${backupName}" failed: ${(err.stderr || err.message).toString().slice(0, 2000)}` };
  } finally {
    if (saved) { try { fs.rmSync(saved, { recursive: true, force: true }); } catch (_) {} }
  }

  return { ok: true, restoredFrom: backupName, newVersion: getCurrentVersion(appDir) };
}

module.exports = {
  REPO,
  checkPlatform,
  hasTar,
  hasPm2,
  getCurrentVersion,
  compareVersions,
  checkForUpdate,
  fetchLatestRelease,
  fetchReleaseByTag,
  applyUpdate,
  rollbackToBackup,
  listBackups,
  LEGACY_TAGS,
  fetchVerifiedRelease,
  verifyInstalled,
  _net: net,
};
