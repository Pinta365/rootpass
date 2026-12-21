import test from 'node:test';
import assert from 'node:assert/strict';
import { equal, nextStep } from '../src/change.js';

const p = (n) => new Uint8Array(32).fill(n);

test('[PW-10]–[PW-13]: the next step of a password change', () => {
  // No change: the store is at this device's password, or a change was made elsewhere.
  assert.equal(nextStep({ seed: p(1), mine: p(1) }), 'none');
  assert.equal(nextStep({ seed: p(2), mine: p(1) }), 'ask');
  assert.equal(nextStep({ seed: undefined, mine: p(1) }), 'none');
  // The device that made the change: before its head, after it, and when another change won.
  const made = { old: p(1), new: p(2), kit: true };
  assert.equal(nextStep({ seed: p(1), mine: p(1), rec: made }), 'change');
  assert.equal(nextStep({ seed: p(2), mine: p(2), rec: made }), 'finish');
  assert.equal(nextStep({ seed: p(2), mine: p(1), rec: made }), 'rekey');
  assert.equal(nextStep({ seed: p(3), mine: p(1), rec: made }), 'lost');
  // A device rekeying after a change elsewhere.
  const rekey = { old: p(1), new: p(2) };
  assert.equal(nextStep({ seed: p(2), mine: p(1), rec: rekey }), 'rekey');
  assert.equal(nextStep({ seed: p(2), mine: p(2), rec: rekey }), 'finish');
  assert.equal(nextStep({ seed: p(1), mine: p(1), rec: rekey }), 'drop');
  assert.equal(nextStep({ seed: p(3), mine: p(1), rec: rekey }), 'lost');
  // A completed change keeps only the old half; a later change elsewhere is asked for again.
  const done = { ...made, done: true };
  assert.equal(nextStep({ seed: p(2), mine: p(2), rec: done }), 'none');
  assert.equal(nextStep({ seed: p(4), mine: p(2), rec: done }), 'ask');
});

test('[CLI-7]: equal compares bytes', () => {
  assert.ok(equal(p(1), p(1)));
  assert.ok(!equal(p(1), p(2)));
  assert.ok(!equal(p(1), new Uint8Array(31)));
  assert.ok(!equal(undefined, p(1)));
});
