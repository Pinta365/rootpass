// The device half that setup hands to the first unlock ([UNL-1], handoff.js): who gets it, once, and when it is erased.
import assert from 'node:assert/strict';
import test, { mock } from 'node:test';

const ID = 'acopaaadbgidpgfkfaneiiplmgnmlbnb';
const ORIGIN = `chrome-extension://${ID}`;
const VAULT = { id: ID, origin: ORIGIN, url: `${ORIGIN}/src/vault.html#setup` };
let listeners = [];
globalThis.location = { origin: ORIGIN };
globalThis.chrome = {
  runtime: { id: ID, getURL: (p) => `${ORIGIN}/${p}`, onMessage: { addListener: (f) => listeners.push(f) } },
};
const { halfHolder } = await import('../src/handoff.js');
const { IDLE_MS } = await import('../src/answer.js');

const ASK = { to: 'setup', kind: 'half' };
function send(msg, sender) {
  let got;
  for (const f of listeners) f(msg, sender, (x) => { got = x; });
  return got;
}
function setup() {
  listeners = [];
  const holder = halfHolder();
  const d = new Uint8Array(32).fill(7);
  holder.hold(d);
  return { holder, d };
}
const erased = (d) => d.every((x) => x === 0);

test('[UNL-1] the vault page that setup opens gets the half once, and setup erases it', async () => {
  const { holder, d } = setup();
  let first;
  await holder.offer(async () => { first = send(ASK, VAULT); });
  assert.equal(first, Buffer.alloc(32, 7).toString('base64url'));
  assert.ok(erased(d));
  assert.equal(send(ASK, VAULT), undefined);
});

test('[UNL-1] nobody gets the half before the user opens the vault, and no other page after', async () => {
  const { holder, d } = setup();
  assert.equal(send(ASK, VAULT), undefined);
  assert.ok(!erased(d));
  await holder.offer(async () => {
    assert.equal(send(ASK, { ...VAULT, url: `${ORIGIN}/src/popup.html` }), undefined);
    assert.equal(send(ASK, { id: ID, origin: 'https://example.com', url: 'https://example.com/src/vault.html' }), undefined);
    assert.equal(send(ASK, { ...VAULT, id: 'another' }), undefined);
    assert.ok(!erased(d));
    send(ASK, VAULT);
  });
  assert.ok(erased(d));
});

test('[CLI-3] a lock erases the half', async () => {
  const { holder, d } = setup();
  send({ to: 'all', kind: 'lock' }, VAULT);
  assert.ok(erased(d));
  let got;
  await holder.offer(async () => { got = send(ASK, VAULT); });
  assert.equal(got, undefined);
});

test('[CLI-3] the half is erased after the idle time without use, and when the vault never asks', async () => {
  mock.timers.enable({ apis: ['setTimeout'] });
  try {
    const { holder, d } = setup();
    mock.timers.tick(IDLE_MS - 1);
    holder.touch();
    mock.timers.tick(IDLE_MS - 1);
    assert.ok(!erased(d));
    mock.timers.tick(1);
    assert.ok(erased(d));

    const other = setup();
    const offered = other.holder.offer(async () => {});
    for (let i = 0; i < 5; i++) await Promise.resolve();
    mock.timers.tick(15_000);
    await offered;
    assert.ok(erased(other.d));
  } finally {
    mock.timers.reset();
  }
});

test('a window that does not open erases the half', async () => {
  const { holder, d } = setup();
  await assert.rejects(holder.offer(async () => { throw new Error('no window'); }));
  assert.ok(erased(d));
});
