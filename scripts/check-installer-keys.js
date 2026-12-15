#!/usr/bin/env node
/**
 * install.sh carries its own copy of the release signing keys (it runs
 * before any BBSFirewall code is on the box). This fails CI and the release
 * build if that copy ever differs from release-keys.js, so a key rotation can
 * never ship an installer that trusts the wrong keys.
 *
 * https://github.com/SysopNetwork/BBSFirewall
 */
const fs = require('fs');
const path = require('path');
const { RELEASE_KEYS } = require('../release-keys');

const text = fs.readFileSync(path.join(__dirname, '..', 'install.sh'), 'utf8');
const open = "<<'KEYS' || true\n";
const a = text.indexOf(open);
const b = text.indexOf('\nKEYS\n', a);
if (a === -1 || b === -1) { console.error('install.sh: release key block not found'); process.exit(1); }
const embedded = JSON.parse(text.slice(a + open.length, b));
const norm = (list) => JSON.stringify(list.map((k) => ({ id: k.id, pem: k.pem.trim() })));
if (norm(embedded) !== norm(RELEASE_KEYS)) {
  console.error('install.sh release keys differ from release-keys.js - update the KEYS block in install.sh.');
  process.exit(1);
}
console.log(`install.sh trusts the same ${RELEASE_KEYS.length} release keys as release-keys.js`);
