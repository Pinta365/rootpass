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
