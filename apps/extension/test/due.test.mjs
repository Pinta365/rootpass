// When the toolbar popup may unlock by itself and when the vault page has to ([CLI-5], due.js).
import assert from 'node:assert/strict';
import test from 'node:test';
import { SYNC_FRESH_S, vaultNeeded } from '../src/due.js';

const NOW = 1_800_000_000;
const marks = (more = {}) => new Map(Object.entries({ device: { strict: false, cache: { iv: 'x', ct: 'y' } }, ...more }));
const synced = { sync: { registered: true, url: 'https://sync.example' }, synced: NOW - 60 };

test('[CLI-5] an everyday unlock may happen in the popup', () => {
  assert.equal(vaultNeeded(marks(), NOW), false);
  assert.equal(vaultNeeded(marks(synced), NOW), false);
  assert.equal(vaultNeeded(marks({ ...synced, 'dirty:s': {}, 'carry:s': {}, 'kit:s': false }), NOW), false);
  assert.equal(vaultNeeded(marks({ 'dirty:s': { a: true } }), NOW), false); // without sync nothing waits to be sent
});

test('[CLI-5] the vault page unlocks in strict mode, without a cache and during a password change', () => {
  assert.equal(vaultNeeded(new Map(), NOW), true);
  assert.equal(vaultNeeded(marks({ device: { strict: true } }), NOW), true);
  assert.equal(vaultNeeded(marks({ device: { strict: false } }), NOW), true);
  assert.equal(vaultNeeded(marks({ change: { iv: 'x', ct: 'y' } }), NOW), true);
});

test('[CLI-5] the vault page unlocks when a device change waits to be finished', () => {
  assert.equal(vaultNeeded(marks({ 'carry:s': { dev: 'head' } }), NOW), true);
  assert.equal(vaultNeeded(marks({ 'revoke:s': ['dev'] }), NOW), true);
  assert.equal(vaultNeeded(marks({ 'kit:s': true }), NOW), true);
  assert.equal(vaultNeeded(marks({ 'kitfrom:s': 'other' }), NOW), true);
});

test('[CLI-5] the vault page unlocks when there is something to sync', () => {
  assert.equal(vaultNeeded(marks({ ...synced, 'dirty:s': { a: true } }), NOW), true);
  assert.equal(vaultNeeded(marks({ ...synced, synced: NOW - SYNC_FRESH_S - 1 }), NOW), true);
  assert.equal(vaultNeeded(marks({ sync: synced.sync }), NOW), true); // never synced yet
  assert.equal(vaultNeeded(marks({ ...synced, sync: { ...synced.sync, mode: 'direct' } }), NOW), true);
  assert.equal(vaultNeeded(marks({ sync: { registered: false, url: 'https://sync.example' } }), NOW), false);
});
