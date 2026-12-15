/**
 * BBSFirewall - release signing keys (public halves only)
 *
 * Every release from v2.0.0 on carries SHA256SUMS signed with one of these
 * Ed25519 keys. The self-updater (updater.js) refuses a release whose
 * signature does not verify against one of them. There are two on purpose:
 * a primary used to sign, and a backup kept offline, so losing or replacing
 * one never strands the installed base.
 *
 * The private halves never live in this repository.
 *
 * https://github.com/SysopNetwork/BBSFirewall
 */

// { id, name, pem } - id is the first 16 hex characters of the SHA-256 of
// the key's DER (SPKI) bytes, which release-verify.js recomputes.
const RELEASE_KEYS = [
  {
    id: '9eb4878adeb12b6b',
    name: 'primary',
    pem: `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAtU8Bdw63VhhnosH0a3gILJMyr0VYOo7ci616x5G9Un8=
-----END PUBLIC KEY-----`,
  },
  {
    id: '04fe96e389266ebc',
    name: 'backup',
    pem: `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA4b68siJIcx5bXWP+6KFUuvpekE3j1ImxsuWzpwdZP2U=
-----END PUBLIC KEY-----`,
  },
];

module.exports = { RELEASE_KEYS };
