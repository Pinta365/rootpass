import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fieldValues, itemMatches, originOf, savePlan } from '../src/autofill.js';

const login = (url, match = 'origin') => ({ type: 'login', fields: { title: 't', urls: [{ url, match }] } });

test('[ITM-4] origin match is exact on scheme, host and port', () => {
  assert.ok(itemMatches(login('https://example.com/login'), 'https://example.com/other?x=1'));
  assert.ok(!itemMatches(login('https://example.com'), 'https://www.example.com/'));
  assert.ok(!itemMatches(login('https://www.example.com'), 'https://example.com/'));
  assert.ok(!itemMatches(login('https://www.example.com', 'site'), 'https://example.com/'));
  assert.ok(!itemMatches(login('https://example.com'), 'https://example.com:8443/'));
  assert.ok(!itemMatches(login('https://example.com'), 'https://example.com.evil.test/'));
});

test('[ITM-4] a login with several addresses fills on each of them', () => {
  const both = { type: 'login', fields: { title: 't', urls: [{ url: 'https://example.com', match: 'origin' }, { url: 'https://www.example.com', match: 'origin' }] } };
  assert.ok(itemMatches(both, 'https://example.com/a'));
  assert.ok(itemMatches(both, 'https://www.example.com/b'));
  assert.ok(!itemMatches(both, 'https://login.example.com/'));
});

test('[CLI-5] an http page matches only an http address', () => {
  assert.ok(!itemMatches(login('https://example.com'), 'http://example.com/'));
  assert.ok(itemMatches(login('http://192.168.1.1'), 'http://192.168.1.1/'));
});

test('[ITM-4] site match falls back to origin until the Public Suffix List ships', () => {
  assert.ok(!itemMatches(login('https://example.com', 'site'), 'https://login.example.com/'));
  assert.ok(itemMatches(login('https://example.com', 'site'), 'https://example.com/'));
});

test('only logins with addresses, only http(s) pages', () => {
  assert.ok(!itemMatches({ type: 'note', fields: { urls: [{ url: 'https://example.com' }] } }, 'https://example.com/'));
  assert.ok(!itemMatches({ type: 'login', fields: {} }, 'https://example.com/'));
  assert.ok(!itemMatches(login('https://example.com'), 'chrome://settings'));
  assert.equal(originOf('javascript:alert(1)'), undefined);
  assert.equal(originOf('file:///etc/passwd'), undefined);
});

test('[CLI-10] card and identity values by autofill token', () => {
  assert.deepEqual(fieldValues({ type: 'card', fields: { holder: 'Ada L', number: '4111111111111111', expiry: '03/29', cvc: '123' } }), {
    'cc-name': 'Ada L', 'cc-number': '4111111111111111', 'cc-csc': '123', 'cc-exp': '03/29', 'cc-exp-month': '03', 'cc-exp-year': '2029',
  });
  assert.deepEqual(fieldValues({ type: 'card', fields: { expiry: '3/29' } }), {});
  assert.deepEqual(fieldValues({ type: 'identity', fields: { name: 'Ada King Lovelace', email: 'a@example.com', address: '1 Road\nTown' } }), {
    name: 'Ada King Lovelace', 'given-name': 'Ada', 'family-name': 'King Lovelace', email: 'a@example.com',
    'street-address': '1 Road\nTown', 'address-line1': '1 Road',
  });
  assert.deepEqual(fieldValues({ type: 'login', fields: { password: 'x' } }), {});
});

test('[CLI-11] a captured login updates the login for its origin and username, or makes a new one', () => {
  const items = new Map([
    ['a', { type: 'login', fields: { title: 'A', username: 'me', urls: [{ url: 'https://example.com', match: 'origin' }] } }],
    ['b', { type: 'login', fields: { title: 'B', username: 'me', urls: [{ url: 'https://www.example.com', match: 'origin' }] } }],
    ['n', { type: 'note', fields: { title: 'N' } }],
  ]);
  assert.deepEqual(savePlan(items, { origin: 'https://example.com', username: 'me' }), { update: 'a' });
  assert.deepEqual(savePlan(items, { origin: 'https://www.example.com', username: 'me' }), { update: 'b' });
  assert.deepEqual(savePlan(items, { origin: 'https://example.com', username: 'other' }), { create: true });
  assert.deepEqual(savePlan(items, { origin: 'https://evil.example', username: 'me' }), { create: true });
});
