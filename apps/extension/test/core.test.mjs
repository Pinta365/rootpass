// The WASM build of the core, driven the way the extension drives it (node --test, no dependencies).
// Run scripts/build-wasm.sh first.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import init, * as rp from '../src/wasm/rootpass_wasm.js';

const bytes = readFileSync(new URL('../src/wasm/rootpass_wasm_bg.wasm', import.meta.url));
await init({ module_or_path: bytes });

const random = (buf) => webcrypto.getRandomValues(buf);
const rand = (n) => webcrypto.getRandomValues(new Uint8Array(n));
const b32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const account = Array.from({ length: 52 }, (_, i) => (i === 51 ? '0' : b32[rand(1)[0] % 32])).join('');
const now = 1_800_000_000;

const item = (title) => JSON.stringify({
  v: 1, type: 'login', created: now, modified: now, fields: { title, password: 'correct horse battery staple' },
});
const code = (fn) => { try { fn(); } catch (e) { return e.message; } return null; };

test('store lifecycle through the binding', () => {
  const r = rp.seedGenerate(random);
  const pin = rp.seedPin(r);
  assert.equal(code(() => rp.seedCheckPin(rand(32), pin)), 'seed_changed');
  assert.deepEqual(rp.seedFromValue(rp.seedToValue(r)), r);

  const a = rp.Device.create(r, rand(32), account, random);
  const kit = rp.kitGenerate(random);
  const store = rp.Store.create(account, 'Personal', a, 'Laptop', false, rp.kitBox(kit, r, account), now, random);
  const h1 = store.head();
  const rec = store.putItem(new Uint8Array(), item('example.com'), random);
  const h2 = store.commit(random);
  assert.equal(store.commit(random), undefined);
  assert.equal(rp.enrollmentMailbox(rand(16)).length, 32);
  const id = Uint8Array.from(atob(JSON.parse(h1).store.replace(/-/g, '+').replace(/_/g, '/') + '=='), (c) => c.charCodeAt(0));
  rp.verifyHead(h2, h1, '[]', account, id);
  assert.equal(code(() => rp.verifyHead(h1, h2, '[]', account, id)), 'stale');

  const reopened = rp.Store.open(h2, a);
  assert.deepEqual(JSON.parse(reopened.read(rec)), JSON.parse(item('example.com')));

  const viaKit = rp.Store.openWithKit(h2, kit, r, account);
  assert.equal(JSON.parse(viaKit.body()).name, 'Personal');
  assert.equal(code(() => rp.Store.openWithKit(h2, kit, rand(32), account)), 'unlock_failed');

  // Enrollment of a second device.
  const b = rp.Device.create(r, rand(32), account, random);
  assert.equal(code(() => rp.Store.open(h2, b)), 'not_enrolled');
  const t = rp.enrollmentCode(random);
  assert.deepEqual(rp.enrollmentCodeParse(rp.enrollmentCodeText(t)), t);
  const req = b.enrollmentRequest(t, account, 'Phone', false, random);
  assert.equal(reopened.addDevice(t, req, a.id, now, random), 'Phone');
  const h3 = reopened.commit(random);
  assert.ok(rp.Store.open(h3, b));

  // Randomness that is not random is refused.
  assert.equal(code(() => rp.seedGenerate(() => {})), 'bad_random');
});

test('[EXP-4] import through the binding: parse, then add as new items', () => {
  const csv = new TextEncoder().encode('name,url,username,password,note\nShop,https://shop.example,me,pw,\n');
  const parsed = JSON.parse(rp.importParse(csv, now));
  assert.equal(parsed.format, 'chrome-csv');
  assert.equal(parsed.skipped, 0);
  assert.equal(parsed.items.length, 1);
  const r = rp.seedGenerate(random);
  const a = rp.Device.create(r, rand(32), account, random);
  const store = rp.Store.create(account, 'Personal', a, 'Laptop', false, new Uint8Array(), now, random);
  const rec = store.putItem(new Uint8Array(), JSON.stringify(parsed.items[0]), random);
  assert.equal(JSON.parse(store.read(rec)).fields.urls[0].url, 'https://shop.example/');
  assert.equal(code(() => rp.importParse(new TextEncoder().encode('{"encrypted":true,"items":[]}'), now)), 'bad_import');
  assert.equal(code(() => rp.importParse(new TextEncoder().encode('a,b\n1,2\n'), now)), 'bad_import');
  store.free();
  a.free();
});

test('[TOT-1] [TOT-2] TOTP through the binding and WebCrypto: RFC 6238 Appendix B', async () => {
  globalThis.crypto ??= webcrypto;
  const { totpCode } = await import('../src/totp.js');
  const b32 = (s) => {
    const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = '';
    for (const c of new TextEncoder().encode(s)) bits += c.toString(2).padStart(8, '0');
    return bits.match(/.{1,5}/g).map((b) => A[parseInt(b.padEnd(5, '0'), 2)]).join('');
  };
  const seeds = { SHA1: '12345678901234567890', SHA256: '12345678901234567890123456789012',
    SHA512: '1234567890123456789012345678901234567890123456789012345678901234' };
  const want = {
    59: { SHA1: '94287082', SHA256: '46119246', SHA512: '90693936' },
    1111111109: { SHA1: '07081804', SHA256: '68084774', SHA512: '25091201' },
    20000000000: { SHA1: '65353130', SHA256: '77737706', SHA512: '47863826' },
  };
  for (const [t, codes] of Object.entries(want)) {
    for (const [alg, code] of Object.entries(codes)) {
      const uri = JSON.parse(rp.totpParse(`otpauth://totp/RFC:test?secret=${b32(seeds[alg])}&algorithm=${alg}&digits=8`)).uri;
      assert.equal((await totpCode(rp, uri, Number(t))).code, code, `${alg} at ${t}`);
    }
  }
  const info = JSON.parse(rp.totpParse('jbsw y3dp ehpk 3pxp'));
  assert.equal(info.uri, 'otpauth://totp/?secret=JBSWY3DPEHPK3PXP');
  assert.equal((await totpCode(rp, info.uri, 61)).remaining, 29);
  assert.equal(code(() => rp.totpParse('otpauth://hotp/x?secret=JBSWY3DP')), 'bad_totp');
  const gen = JSON.parse(rp.totpParse(rp.totpGenerate('Shop', 'me', random)));
  assert.equal(gen.issuer, 'Shop');
  assert.equal(rp.totpSecret(gen.uri).length, 20);
});
