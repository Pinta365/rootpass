// The rootcard side against a real rootcard host, skipped unless ROOTPASS_TEST_HOST, ROOTPASS_TEST_HANDLE and
// ROOTPASS_TEST_PASSWORD are set (for example the development host of rootcard's GETTING_STARTED.md §6).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import init, * as rp from '../src/wasm/rootpass_wasm.js';
import { signIn } from '../src/rootcard-client.js';

const { ROOTPASS_TEST_HOST: base, ROOTPASS_TEST_HANDLE: handle, ROOTPASS_TEST_PASSWORD: password } = process.env;
const random = (b) => webcrypto.getRandomValues(b);

test('R through the rootcard vault ([RC-1]–[RC-4])', { skip: !base && 'no ROOTPASS_TEST_HOST' }, async () => {
  await init({ module_or_path: readFileSync(new URL('../src/wasm/rootpass_wasm_bg.wasm', import.meta.url)) });
  let s = await signIn({ base, handle, password });
  let value = s.seedValue();
  if (value === undefined) {
    const r = rp.seedGenerate(random);
    await s.writeSeed(JSON.parse(rp.seedToValue(r)));
    await assert.rejects(s.writeSeed(JSON.parse(rp.seedToValue(r))), { code: 'bad_seed' });
    value = s.seedValue();
  }
  const proof = await s.prove(webcrypto.getRandomValues(new Uint8Array(32)), 'https://pass.example');
  assert.equal(proof.by, 'account');
  await s.close();

  // A new sign-in reads the same R, and its pin holds.
  s = await signIn({ base, handle, password });
  const r1 = rp.seedFromValue(JSON.stringify(value));
  const r2 = rp.seedFromValue(JSON.stringify(s.seedValue()));
  rp.seedCheckPin(r2, rp.seedPin(r1));
  await s.close();
});
