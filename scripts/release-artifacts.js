#!/usr/bin/env node
/**
 * BBSFirewall - build a release's files from a git tag
 *
 *   node scripts/release-artifacts.js <tag> <out-dir>
 *
 * Writes into <out-dir>:
 *   BBSFirewall-<tag>.tar.gz   git archive of the tag (top folder BBSFirewall-<tag>/)
 *   FILES.sha256               sha256 of every file in that archive
 *   install.sh                 the tag's own installer, so the one-line install
 *                              downloads a signed copy, never the main branch's
 *   SHA256SUMS                 sha256 of the three files above
 *
 * The release workflow runs this on GitHub, and the maintainer's signing step
 * rebuilds the file list from their own copy of the tag and refuses to sign
 * unless both agree, so the signature vouches for exactly the tagged code.
 * SHA256SUMS.sig is added by that signing step, never here.
 *
 * https://github.com/SysopNetwork/BBSFirewall
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { manifestFromTarGz, manifestText } = require('../release-verify');

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

function build(tag, outDir, repoDir = process.cwd()) {
  if (!/^v\d+\.\d+\.\d+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$/.test(tag)) throw new Error(`Not a version tag: ${tag}`);
  fs.mkdirSync(outDir, { recursive: true });
  const tarName = `BBSFirewall-${tag}.tar.gz`;
  const tarPath = path.join(outDir, tarName);
  // core.autocrlf off: .gitattributes (eol=lf) alone decides line endings, so
  // the archive is the same on every machine.
  execFileSync('git', ['-c', 'core.autocrlf=false', 'archive', '--format=tar.gz', `--prefix=BBSFirewall-${tag}/`, '-o', tarPath, `refs/tags/${tag}`],
    { cwd: repoDir, stdio: 'pipe' });
  // The file list is read straight from the archive (release-verify.js), not
  // from an extracted copy, so no tar program is involved and the list is the
  // same on Windows and Linux.
  const tarBuf = fs.readFileSync(tarPath);
  const files = manifestText(manifestFromTarGz(tarBuf));
  fs.writeFileSync(path.join(outDir, 'FILES.sha256'), files);
  // install.sh straight from the tag (same bytes as the copy in the archive).
  const installer = execFileSync('git', ['-c', 'core.autocrlf=false', 'show', `refs/tags/${tag}:install.sh`],
    { cwd: repoDir, stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 16 * 1024 * 1024 });
  fs.writeFileSync(path.join(outDir, 'install.sh'), installer);
  const sums = `${sha256(tarBuf)}  ${tarName}\n${sha256(Buffer.from(files))}  FILES.sha256\n${sha256(installer)}  install.sh\n`;
  fs.writeFileSync(path.join(outDir, 'SHA256SUMS'), sums);
  return { tarName, files, sums };
}

if (require.main === module) {
  const [tag, outDir] = process.argv.slice(2);
  if (!tag || !outDir) {
    console.error('usage: node scripts/release-artifacts.js <tag> <out-dir>');
    process.exit(2);
  }
  const r = build(tag, outDir);
  console.log(`Built ${r.tarName}, FILES.sha256 (${r.files.trim().split('\n').length} files), install.sh, SHA256SUMS in ${outDir}`);
}

module.exports = { build };
