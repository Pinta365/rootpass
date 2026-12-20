// Review B1: the random source is checked at every draw, not only once per call. A source that fails in the middle of
// an operation ends it with an exception instead of handing out zero keys. A failed draw stops the WASM instance, so
// this file loads its own.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import init, * as rp from '../src/wasm/rootpass_wasm.js';

const bytes = readFileSync(new URL('../src/wasm/rootpass_wasm_bg.wasm', import.meta.url));
await init({ module_or_path: bytes });

test('a random source that fails after its first draw ends the call with an exception', () => {
  let calls = 0;
  const flaky = (buf) => {
    calls += 1;
    if (calls === 1) webcrypto.getRandomValues(buf); // the probe passes; every later draw stays zero
  };
  let out;
  assert.throws(() => { out = rp.seedGenerate(flaky); });
  assert.equal(out, undefined);
  assert.ok(calls >= 2);
});
