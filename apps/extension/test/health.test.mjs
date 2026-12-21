import { test } from 'node:test';
import assert from 'node:assert/strict';
import { OLD_DAYS, WEAK_BITS, health, healthLabels, inHealthFilter, passwordChanged, strengthBits } from '../src/health.js';
import { buildItem } from '../src/items.js';

const DAY = 86400;
const login = (password, created = 0, changed) => ({
  v: 1, type: 'login', created, modified: created,
  fields: { title: 't', password, ...(changed === undefined ? {} : { password_changed: changed }) },
});

test('[FLD-9] strength: common, short, repeated and sequential passwords are weak; generated ones are not', () => {
  for (const pw of ['', 'password', 'Password123!', 'Summer2024!', 'qwerty2024', 'Lösenord1', 'aaaaaaaaaaaaaaaaaaaa', 'abcdefghijklmnop',
    '1234567890123', 'Tr0ub4dor']) {
    assert.ok(strengthBits(pw) < WEAK_BITS, pw);
  }
  for (const pw of ['xK9#mQ2$vL7!pR4w', 'correct-horse-battery-staple', 'Gx7vQm2LpR4wZt9K']) {
    assert.ok(strengthBits(pw) >= WEAK_BITS, pw);
  }
});

test('[FLD-9] health: weak, reused and old logins; others and non-logins are left out', () => {
  const now = 1000 * DAY;
  const strong = 'xK9#mQ2$vL7!pR4w';
  const items = new Map([
    ['a', login('password', now - DAY)],
    ['b', login(strong, now - DAY)],
    ['c', login(strong, now - DAY)],
    ['d', login('Gx7vQm2LpR4wZt9K', 0, now - (OLD_DAYS + 1) * DAY)],
    ['e', login('Hy8wRn3MqS5xAu0L', 0, now - DAY)],
    ['f', { v: 1, type: 'note', created: 0, modified: 0, fields: { title: 'n', password: 'password' } }],
    ['g', login('', 0)],
  ]);
  const h = health(items, now);
  assert.deepEqual([...h.keys()].sort(), ['a', 'b', 'c', 'd']);
  assert.deepEqual(h.get('a'), { weak: true, reused: 0, old: false, breached: 0 });
  assert.deepEqual(h.get('b'), { weak: false, reused: 1, old: false, breached: 0 });
  assert.deepEqual(h.get('d'), { weak: false, reused: 0, old: true, breached: 0 });
  assert.deepEqual(healthLabels(h.get('b')), ['Reused in 1 other login']);
  assert.deepEqual(healthLabels(h.get('d')), ['Not changed for over a year']);
  assert.ok(inHealthFilter(h.get('a'), 'health:weak'));
  assert.ok(!inHealthFilter(h.get('a'), 'health:reused'));
  assert.ok(inHealthFilter(h.get('c'), 'health:reused'));
  assert.ok(inHealthFilter(h.get('d'), 'health:old'));
  assert.ok(!inHealthFilter(undefined, 'health:old'));
});

test('[FLD-9] password_changed is set when the password changes, kept otherwise, and falls back to created', () => {
  const first = buildItem('login', { title: 't', password: 'one' }, 10);
  assert.equal(first.fields.password_changed, 10);
  const same = buildItem('login', { title: 'u', password: 'one' }, 20, first);
  assert.equal(same.fields.password_changed, 10);
  const changed = buildItem('login', { title: 'u', password: 'two' }, 30, same);
  assert.equal(changed.fields.password_changed, 30);
  const cleared = buildItem('login', { title: 'u' }, 40, changed);
  assert.equal(cleared.fields.password_changed, undefined);
  // An item from before [FLD-9] keeps no date until its password changes.
  const legacy = login('one', 5);
  assert.equal(buildItem('login', { title: 't', password: 'one' }, 50, legacy).fields.password_changed, undefined);
  assert.equal(passwordChanged(legacy), 5);
  assert.equal(passwordChanged(login('x', 5, 7)), 7);
  assert.equal(passwordChanged({ fields: { password_changed: 'x' }, created: 3 }), 3);
});
