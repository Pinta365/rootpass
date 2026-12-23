// [CLI-2], [CLI-6]: no remote code, the fewest permissions, a strict CSP; checked on the source and the package.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const manifest = JSON.parse(readFileSync(join(root, 'manifest.json'), 'utf8'));

test('[CLI-6] permissions are exactly what autofill needs, with no host access or standing content script', () => {
  // `offscreen` for the keeper and `idle` to lock with the screen ([CLI-3]); neither grants access to pages.
  assert.deepEqual([...manifest.permissions].sort(), ['activeTab', 'clipboardWrite', 'idle', 'offscreen', 'scripting', 'storage']);
  assert.equal(manifest.host_permissions, undefined);
  assert.equal(manifest.optional_permissions, undefined);
  assert.equal(manifest.content_scripts, undefined);
  assert.equal(manifest.web_accessible_resources, undefined);
  assert.equal(manifest.externally_connectable, undefined);
});

test('[CLI-2] [CLI-6] the CSP allows only own scripts and WebAssembly', () => {
  const csp = Object.fromEntries(manifest.content_security_policy.extension_pages.split(';')
    .map((d) => d.trim().split(/\s+/)).map(([k, ...v]) => [k, v]));
  assert.deepEqual(csp['script-src'], ["'self'", "'wasm-unsafe-eval'"]);
  assert.deepEqual(csp['default-src'], ["'self'"]);
  assert.deepEqual(csp['object-src'], ["'none'"]);
  assert.deepEqual(csp['frame-ancestors'], ["'none'"]);
  // Only https, plus the local dev hosts that scripts/package.sh removes.
  assert.deepEqual(csp['connect-src'], ["'self'", 'https:', 'http://127.0.0.1:*', 'http://localhost:*']);
});

test('[CLI-2] the sources load no remote code and evaluate no strings', () => {
  const walk = (d) => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : [join(d, e.name)]));
  for (const f of walk(join(root, 'src')).filter((p) => /\.(js|html)$/.test(p) && !p.includes('/wasm/'))) {
    const s = readFileSync(f, 'utf8');
    assert.doesNotMatch(s, /import\s*\(?\s*['"]https?:/, f);
    assert.doesNotMatch(s, /<script[^>]+src=["']https?:/i, f);
    assert.doesNotMatch(s, /\beval\s*\(|new Function\s*\(/, f);
    assert.doesNotMatch(s, /\.innerHTML\s*=|insertAdjacentHTML|document\.write\s*\(/, f); // [ITM-5]: text only
  }
});

// A stable extension ID across releases ([CLI-12]): Load unpacked gets the Web Store listing's key, the store upload none.
const { extensionId, checkWebstore, packagedManifest, firefoxManifest, FIREFOX_ID } = await import('../scripts/manifest.mjs');
const webstore = JSON.parse(readFileSync(join(root, 'webstore.json'), 'utf8'));
// Vector checked against Chromium 2026-12-20: this key loaded unpacked runs as chrome-extension://cplheajjjampepgfecjkggbkbipndhck.
const VECTOR_KEY = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAoW3qpDJcjf9IstNZ7UBtZFnuwHE349omuqQNfVJXXVQOeFkKu5GgHZ4iZv7tCVGEwrlge0AmMCq7Oc5KNxC0ULdDEzBtVLprJMCZ8UjK1SsxDsJn0JX9PBwZDiVvrgnddgLzY/6/aO+Tp7I3O7xwjkaZS1EnKN9V6tdymzgihW5oUhwFi19reTw9Bj+ktg6A8owlHtbWV3zOxXOFNk6/fB+cRIhMMkQQOytH1VOLLVW3QFjjrBv+yKfZ3MBnh0w8rioyaA0RX41pqmMUKrGrbGb4PjMiXKrN2/NkU833B2K3B3L1+fvMqiFRDx42+FETsTY4WHJYZWwD+tttjMcjvQIDAQAB';

test('[CLI-6] [CLI-12] [CLI-16] [DEV-7] the Firefox manifest differs only where Firefox does', () => {
  const m = firefoxManifest(manifest);
  // The ID is the add-on's identity at addons.mozilla.org and must never change.
  assert.equal(FIREFOX_ID, 'rootpass@56k.guru');
  assert.deepEqual(m.browser_specific_settings, { gecko: {
    id: FIREFOX_ID, strict_min_version: '153.0',
    data_collection_permissions: { required: ['none'], optional: ['authenticationInfo', 'financialAndPaymentInfo', 'personallyIdentifyingInfo'] },
  } });
  assert.deepEqual([...m.permissions].sort(), ['activeTab', 'clipboardWrite', 'idle', 'scripting', 'storage']);
  // The passkey's relying party: the passkeys are bound to it, so it must never change either.
  assert.deepEqual(m.host_permissions, ['https://passkey.rootpass.56k.guru/*']);
  assert.deepEqual(m.background, { scripts: ['src/firefox.js'], type: 'module' });
  assert.equal(m.minimum_chrome_version, undefined);
  assert.doesNotMatch(m.content_security_policy.extension_pages, /http:/);
  assert.match(firefoxManifest(manifest, true).content_security_policy.extension_pages, /http:\/\/127/);
  const same = ({ name, version, description, icons, action, commands }) => ({ name, version, description, icons, action, commands });
  assert.deepEqual(same(m), same(manifest));
  assert.equal(manifest.browser_specific_settings, undefined);
});

test('[CLI-16] every request that leaves the device checks the consent first', () => {
  const src = join(root, 'src');
  for (const f of readdirSync(src).filter((n) => n.endsWith('.js'))) {
    const s = readFileSync(join(src, f), 'utf8');
    for (const m of s.matchAll(/await fetch\(/g)) {
      if (s.slice(m.index).startsWith('await fetch()')) continue; // a function of that name
      assert.match(s.slice(Math.max(0, m.index - 1600), m.index), /await checkConsent\('/, f);
    }
  }
});

test('[CLI-12] the extension ID is derived from the key as Chrome does', () => {
  assert.equal(extensionId(VECTOR_KEY), 'cplheajjjampepgfecjkggbkbipndhck');
  assert.throws(() => extensionId('not base64!'));
});

test('[CLI-12] webstore.json holds the listing key, and the key gives the listing ID', () => {
  assert.deepEqual(Object.keys(webstore).sort(), ['id', 'key']);
  checkWebstore(webstore);
  assert.throws(() => checkWebstore({ ...webstore, id: 'cplheajjjampepgfecjkggbkbipndhck' }), /does not give the id/);
  assert.throws(() => checkWebstore({ ...webstore, id: 'Z'.repeat(32) }), /not an extension ID/);
});

test('[CLI-12] Load unpacked carries the key, the Web Store upload none, and both drop the dev hosts', () => {
  assert.equal(manifest.key, undefined);
  const unpacked = packagedManifest(manifest, webstore, false);
  const store = packagedManifest(manifest, webstore, true);
  assert.equal(unpacked.key, webstore.key);
  assert.equal(extensionId(unpacked.key), webstore.id);
  assert.equal('key' in store, false);
  for (const m of [unpacked, store]) assert.doesNotMatch(m.content_security_policy.extension_pages, /http:/);
  assert.throws(() => packagedManifest({ ...manifest, key: VECTOR_KEY }, webstore, true), /must not carry a key/);
});
