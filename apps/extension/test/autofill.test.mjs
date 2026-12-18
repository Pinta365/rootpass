import { test } from 'node:test';
import assert from 'node:assert/strict';
import { itemMatches, originOf } from '../src/autofill.js';

const login = (url, match = 'origin') => ({ type: 'login', fields: { title: 't', urls: [{ url, match }] } });

test('[ITM-4] origin match is exact on scheme, host and port', () => {
  assert.ok(itemMatches(login('https://example.com/login'), 'https://example.com/other?x=1'));
  assert.ok(!itemMatches(login('https://example.com'), 'https://www.example.com/'));
  assert.ok(!itemMatches(login('https://example.com'), 'https://example.com:8443/'));
  assert.ok(!itemMatches(login('https://example.com'), 'https://example.com.evil.test/'));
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
