import { test } from 'node:test';
import assert from 'node:assert/strict';
import { passwordReason } from '../src/instance.js';

const now = 1_800_000_000;
const confirmed = { instance: 'A', at: now - 86400 };

test('[RC-6] a new instance, a fork or no confirmation needs the password', () => {
  assert.equal(passwordReason({ confirmed: undefined, now }), 'unconfirmed');
  assert.equal(passwordReason({ confirmed, relation: 'newer', instance: 'B', now }), 'instance');
  assert.equal(passwordReason({ confirmed, relation: 'same', instance: 'B', now }), 'instance');
  assert.equal(passwordReason({ confirmed, relation: 'fork', instance: 'A', now }), 'fork');
});

test('[RC-6] the same instance, an older log or offline does not', () => {
  assert.equal(passwordReason({ confirmed, relation: 'newer', instance: 'A', now }), undefined);
  assert.equal(passwordReason({ confirmed, relation: 'older', instance: 'B', now }), undefined);
  assert.equal(passwordReason({ confirmed, relation: undefined, instance: undefined, now }), undefined);
});

test('[UNL-3] the password is asked again after the interval', () => {
  assert.equal(passwordReason({ confirmed: { instance: 'A', at: now - 30 * 86400 }, relation: 'same', instance: 'A', now }), undefined);
  assert.equal(passwordReason({ confirmed: { instance: 'A', at: now - 30 * 86400 - 1 }, relation: 'same', instance: 'A', now }), 'interval');
  assert.equal(passwordReason({ confirmed: { instance: 'A', at: now - 2 * 86400 }, now, days: 1 }), 'interval');
});
