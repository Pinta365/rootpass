// Who may talk to the vault page and the keeper ([CLI-3], [CLI-5]).
import assert from 'node:assert/strict';
import test from 'node:test';

const ID = 'acopaaadbgidpgfkfaneiiplmgnmlbnb';
globalThis.chrome = { runtime: { id: ID } };
globalThis.location = { origin: `chrome-extension://${ID}` };
const { ASKS, answer, ownPage } = await import('../src/answer.js');

// The service worker's sender has no origin and is accepted by its URL; Node gives chrome-extension: URLs no origin,
// so that case is checked in Chrome (test/browser.mjs, the screen lock).
test('ownPage accepts the extension pages', () => {
  assert.equal(ownPage({ id: ID, origin: `chrome-extension://${ID}`, url: `chrome-extension://${ID}/src/popup.html` }), true);
});

test('ownPage refuses content scripts, other extensions and senders without an address', () => {
  assert.equal(ownPage({ id: ID, origin: 'https://example.com', url: 'https://example.com/', tab: { id: 1 } }), false);
  assert.equal(ownPage({ id: ID, url: 'https://example.com/' }), false);
  assert.equal(ownPage({ id: 'another', origin: `chrome-extension://${ID}` }), false);
  assert.equal(ownPage({ id: 'another', url: 'chrome-extension://another/x.html' }), false);
  assert.equal(ownPage({ id: ID }), false);
});

// The popup asks `open` to tell a locked Rootpass from an unlocked one on a page that has nothing to fill. Whoever
// holds no unlocked store never reaches `answer` (keeper.js, vault.js), so an answer at all means unlocked; it tells
// nothing about the items.
test('the popup learns that Rootpass is unlocked, and nothing else, from `open`', async () => {
  const items = new Map([['s/1', { type: 'login', fields: { title: 'Site', username: 'astra', password: 's3cret', url: 'https://example.com' } }]]);
  assert.ok(ASKS.includes('open'));
  assert.equal(await answer({ items, msg: { kind: 'open' } }), true);
  assert.equal(await answer({ items, msg: { kind: 'matches' } }), undefined); // no page, no list
  assert.equal(await answer({ items, msg: { kind: 'unknown' } }), undefined);
});
