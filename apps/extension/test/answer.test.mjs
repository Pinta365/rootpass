// Who may talk to the vault page and the keeper ([CLI-3], [CLI-5]).
import assert from 'node:assert/strict';
import test from 'node:test';

const ID = 'acopaaadbgidpgfkfaneiiplmgnmlbnb';
globalThis.chrome = { runtime: { id: ID } };
globalThis.location = { origin: `chrome-extension://${ID}` };
const { ownPage } = await import('../src/answer.js');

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
