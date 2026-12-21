// Breach check ([BRE-1]–[BRE-3]): what leaves the device, and how a range response is read. No network: the range is
// a stand-in. Run scripts/build-wasm.sh first.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import init, * as rp from '../src/wasm/rootpass_wasm.js';
import { checkBreaches } from '../src/breach.js';
import { health, healthLabels, inHealthFilter } from '../src/health.js';

await init({ module_or_path: readFileSync(new URL('../src/wasm/rootpass_wasm_bg.wasm', import.meta.url)) });

const sha1 = (s) => createHash('sha1').update(s, 'utf8').digest('hex').toUpperCase();
const login = (password) => ({ type: 'login', fields: { password } });

test('[BRE-2] only the five-character prefix of each distinct password leaves the device, once per prefix', async () => {
  const items = new Map([
    ['a', login('password')], ['b', login('password')], ['c', login('correct horse battery staple')],
    ['n', { type: 'note', fields: { note: 'password' } }], ['e', login('')],
  ]);
  const asked = [];
  const hit = sha1('password');
  const out = await checkBreaches(rp, items, async (prefix) => {
    asked.push(prefix);
    // A padded range: the listed suffix, other suffixes and padding lines with the count 0.
    return prefix === hit.slice(0, 5)
      ? `0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n${hit.slice(5).toLowerCase()}:10434004\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n`
      : '0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n';
  });
  assert.deepEqual(asked.sort(), [hit.slice(0, 5), sha1('correct horse battery staple').slice(0, 5)].sort());
  assert.ok(asked.every((p) => /^[0-9A-F]{5}$/.test(p)));
  assert.deepEqual([...out].sort(), [['a', 10434004], ['b', 10434004], ['c', 0]]);
  const h = health(items, 0, out);
  assert.equal(h.get('a').breached, 10434004);
  assert.ok(inHealthFilter(h.get('a'), 'health:breached'));
  assert.equal(healthLabels(h.get('a'))[0], 'Found 10,434,004 times in data breaches');
  assert.equal(healthLabels({ breached: 1 })[0], 'Found in a data breach');
  assert.ok(!inHealthFilter(h.get('c'), 'health:breached'));
});

test('[BRE-3] a malformed or failed range fails the check instead of reporting no breach', async () => {
  const items = new Map([['a', login('password')]]);
  await assert.rejects(checkBreaches(rp, items, async () => '<html>blocked</html>'), /bad_breach_range/);
  await assert.rejects(checkBreaches(rp, items, async () => { throw Object.assign(new Error('fetch_failed'), { code: 'fetch_failed' }); }), /fetch_failed/);
});

test('[BRE-2] the core splits a SHA-1 into prefix and suffix', () => {
  const d = createHash('sha1').update('password').digest();
  assert.deepEqual(rp.breachSplit(new Uint8Array(d)), ['5BAA6', '1E4C9B93F3F0682250B6CF8331B7EE68FD8']);
  assert.throws(() => rp.breachSplit(new Uint8Array(19)), /bad_field/);
});
