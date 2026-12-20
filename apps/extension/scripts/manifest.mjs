// The packaged manifest (scripts/package.sh); the functions are tested in test/manifest.test.mjs.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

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

export function packagedManifest(source, webstore, store) {
  const m = structuredClone(source);
  if ('key' in m) throw new Error('the source manifest must not carry a key');
  const csp = m.content_security_policy.extension_pages;
  const dev = / http:\/\/127\.0\.0\.1:\* http:\/\/localhost:\*/;
  if (!dev.test(csp)) throw new Error('the dev CSP allowance was not found: update scripts/manifest.mjs');
  m.content_security_policy.extension_pages = csp.replace(dev, '');
  if (/http:/.test(m.content_security_policy.extension_pages)) throw new Error('the packaged CSP still allows http');
  // The store refuses a `key` in an upload; Load unpacked needs it for the store's ID.
  if (!store) m.key = checkWebstore(webstore).key;
  return m;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [store, from, webstore, to] = process.argv.slice(2);
  const read = (f) => JSON.parse(readFileSync(f, 'utf8'));
  writeFileSync(to, JSON.stringify(packagedManifest(read(from), read(webstore), store === '1'), null, 2) + '\n');
}
