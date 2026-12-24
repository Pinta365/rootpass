// A page's module waits at a top-level `await` while the page already shows: a form or button whose handler comes after
// it does nothing when the user is faster, and says nothing (#183).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

for (const page of ['setup', 'vault']) {
  test(`${page}.js adds its handlers before it waits for anything`, () => {
    const lines = readFileSync(new URL(`../src/${page}.js`, import.meta.url), 'utf8').split('\n');
    // Top-level statements start in the first column; a function's own `await` runs later.
    const waits = lines.findIndex((l) => /^[^\s/*].*\bawait\b/.test(l) && !/\bfunction\b|=>/.test(l.split('await')[0]));
    const handlers = lines.findLastIndex((l) => /^\S.*\.addEventListener\(/.test(l));
    assert.ok(handlers > 0);
    assert.ok(waits === -1 || waits > handlers, `line ${waits + 1} waits before the handler of line ${handlers + 1}`);
  });
}
