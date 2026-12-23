// The packaged manifest (scripts/package.sh); the functions are tested in test/manifest.test.mjs.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { PASSKEY_HOST, SENDS } from '../src/platform.js';

// Chrome's extension ID: the first 128 bits of SHA-256 over the DER public key, hex digits 0-f written as a-p.
export function extensionId(key) {
  const der = Buffer.from(key, 'base64');
  if (der.length < 32 || der.toString('base64') !== key) throw new Error('the key is not a base64 DER public key');
  return [...createHash('sha256').update(der).digest('hex').slice(0, 32)]
    .map((c) => String.fromCharCode(97 + parseInt(c, 16)))
    .join('');
}

// webstore: { id, key } of the Chrome Web Store listing. The key must give the listing's ID.
export function checkWebstore(webstore) {
  if (!/^[a-p]{32}$/.test(webstore.id)) throw new Error('webstore.json: id is not an extension ID');
  if (extensionId(webstore.key) !== webstore.id) throw new Error('webstore.json: the key does not give the id');
  return webstore;
}

function withoutDevHosts(m) {
  const csp = m.content_security_policy.extension_pages;
  const dev = / http:\/\/127\.0\.0\.1:\* http:\/\/localhost:\*/;
  if (!dev.test(csp)) throw new Error('the dev CSP allowance was not found: update scripts/manifest.mjs');
  m.content_security_policy.extension_pages = csp.replace(dev, '');
  if (/http:/.test(m.content_security_policy.extension_pages)) throw new Error('the packaged CSP still allows http');
  return m;
}

export function packagedManifest(source, webstore, store) {
  if ('key' in source) throw new Error('the source manifest must not carry a key');
  const m = withoutDevHosts(structuredClone(source));
  // The store refuses a `key` in an upload; Load unpacked needs it for the store's ID.
  if (!store) m.key = checkWebstore(webstore).key;
  return m;
}

// The Firefox extension's ID and what differs from the Chrome manifest ([CLI-12], [CLI-16]).
export const FIREFOX_ID = 'rootpass@56k.guru';

export function firefoxManifest(source, dev = false) {
  const m = structuredClone(source);
  delete m.minimum_chrome_version;
  delete m.version_name; // Chrome only: the name of a pre-release (docs/RELEASING.md)
  // Firefox has event pages instead of a service worker, and no offscreen documents: the keeper runs in that page.
  m.background = { scripts: ['src/firefox.js'], type: 'module' };
  m.permissions = m.permissions.filter((p) => p !== 'offscreen');
  m.host_permissions = [`https://${PASSKEY_HOST}/*`]; // the passkey's relying party ([DEV-7]); no site is there
  m.browser_specific_settings = {
    gecko: {
      id: FIREFOX_ID,
      strict_min_version: '153.0', // the oldest supported and tested: the ESR
      // Nothing is sent until the user turns on sync, signs in with rootcard or starts a breach check; each asks then.
      data_collection_permissions: { required: ['none'], optional: [...new Set(Object.values(SENDS).flat())].sort() },
    },
  };
  return dev ? m : withoutDevHosts(m);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  // kind: unpacked, store (Chrome Web Store), firefox, or firefox-dev (tests: keeps the dev hosts)
  const [kind, from, webstore, to] = process.argv.slice(2);
  const read = (f) => JSON.parse(readFileSync(f, 'utf8'));
  const m = kind.startsWith('firefox') ? firefoxManifest(read(from), kind === 'firefox-dev')
    : packagedManifest(read(from), read(webstore), kind === 'store');
  writeFileSync(to, `${JSON.stringify(m, null, 2)}\n`);
}
