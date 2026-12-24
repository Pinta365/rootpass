// [PER-2]: the request/reply link over a data channel, with chunking, errors and the size limit.
import test from 'node:test';
import assert from 'node:assert/strict';
import { asServer, link, peers } from '../src/peer.js';

/** Two connected fake data channels. */
function pair() {
  const make = () => {
    const ch = new EventTarget();
    ch.readyState = 'open';
    ch.sent = 0;
    return ch;
  };
  const a = make();
  const b = make();
  const wire = (from, to) => {
    from.send = (frame) => {
      from.sent++;
      const copy = new Uint8Array(frame).buffer;
      queueMicrotask(() => to.dispatchEvent(Object.assign(new Event('message'), { data: copy })));
    };
    from.close = () => {
      for (const c of [from, to]) {
        if (c.readyState === 'closed') continue;
        c.readyState = 'closed';
        c.dispatchEvent(new Event('close'));
      }
    };
  };
  wire(a, b);
  wire(b, a);
  return [a, b];
}

test('requests and replies, both ways, chunked at 16 KiB', async () => {
  const [a, b] = pair();
  const big = 'x'.repeat(100_000);
  const la = link(a, async (req) => ({ echo: req.n }));
  const lb = link(b, async (req) => (req.t === 'big' ? { big } : { n: req.n + 1 }));
  assert.deepEqual(await la.ask({ n: 1 }), { n: 2 });
  assert.deepEqual(await lb.ask({ n: 5 }), { echo: 5 });
  const before = b.sent;
  assert.equal((await la.ask({ t: 'big' })).big.length, 100_000);
  assert.ok(b.sent - before >= 7, 'a 100 kB reply takes several frames');
  const [x, y] = await Promise.all([la.ask({ n: 10 }), la.ask({ n: 20 })]);
  assert.deepEqual([x.n, y.n], [11, 21]);
});

test('errors come back as their codes', async () => {
  const [a, b] = pair();
  const la = link(a, async () => ({}));
  link(b, async (req) => {
    if (req.t === 'stale') return { code: 'stale' };
    throw Object.assign(new Error('x'), { code: 'not_enrolled' });
  });
  await assert.rejects(la.ask({ t: 'stale' }), (e) => e.code === 'stale');
  await assert.rejects(la.ask({ t: 'other' }), (e) => e.code === 'not_enrolled');
});

test('a closed channel fails what is waiting, and the server shape maps to get and put', async () => {
  const [a, b] = pair();
  const la = link(a, async () => ({}));
  const seen = [];
  link(b, async (req) => {
    seen.push(req);
    if (req.t === 'get') return { head: 1 };
    return new Promise(() => {}); // never answers
  });
  const api = asServer(la);
  assert.deepEqual(await api.call('GET', '/stores/abc'), { head: 1 });
  const put = api.call('PUT', '/stores/abc', { head: 2, present: [], records: [] });
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(seen[1], { t: 'put', store: 'abc', head: 2, present: [], records: [] });
  la.close();
  await assert.rejects(put, (e) => e.code === 'closed');
  await assert.rejects(la.ask({}), (e) => e.code === 'closed');
  await assert.rejects(api.call('GET', '/devices'), (e) => e.code === 'not_found');
});

test('a reply on a channel that cannot send closes it, so the asker does not wait for its timeout (#160)', async () => {
  const [a, b] = pair();
  b.send = () => { throw new DOMException('not open', 'InvalidStateError'); };
  const la = link(a, async () => ({}));
  const lb = link(b, async () => ({}));
  await assert.rejects(la.ask({ t: 'stores' }), (e) => e.code === 'closed');
  assert.equal(lb.closed, true);
});

test('a reply over 64 MiB comes back as too_large', async () => {
  const [a, b] = pair();
  const la = link(a, async () => ({}));
  const lb = link(b, async () => ({ s: 'x'.repeat(64 * 1024 * 1024) }));
  await assert.rejects(la.ask({ t: 'get' }), (e) => e.code === 'too_large');
  assert.equal(lb.closed, false);
});

test('a message over 64 MiB is refused', async () => {
  const [a] = pair();
  const la = link(a, async () => ({}));
  assert.throws(() => la.ask({ s: 'x'.repeat(64 * 1024 * 1024) }), (e) => e.code === 'too_large');
});

/**
 * Like `pair`, but a sent frame waits in `bufferedAmount` until the channel drains, a few frames each tick, and one that
 * would take it over 16 MiB is refused, as in Chromium. `hold.on` stops the draining.
 */
function slowPair(perTick = 64) {
  const [a, b] = pair();
  const hold = { on: false };
  for (const ch of [a, b]) {
    const deliver = ch.send;
    const queue = [];
    ch.bufferedAmount = 0;
    ch.most = 0;
    ch.send = (frame) => {
      if (ch.bufferedAmount + frame.length > 16 * 1024 * 1024) throw new DOMException('full', 'OperationError');
      queue.push(frame);
      ch.bufferedAmount += frame.length;
      ch.most = Math.max(ch.most, ch.bufferedAmount);
      if (queue.length === 1) setImmediate(drain);
    };
    const drain = () => {
      if (hold.on) return;
      const before = ch.bufferedAmount;
      for (const frame of queue.splice(0, perTick)) {
        ch.bufferedAmount -= frame.length;
        deliver(frame);
      }
      if (before > ch.bufferedAmountLowThreshold && ch.bufferedAmount <= ch.bufferedAmountLowThreshold) {
        ch.dispatchEvent(new Event('bufferedamountlow'));
      }
      if (queue.length > 0) setImmediate(drain);
    };
  }
  return [a, b, hold];
}

test('a store of more than 16 MiB goes both ways while the channel drains, and small messages wait their turn (#158)', async () => {
  const [a, b] = slowPair();
  const la = link(a, async () => ({}));
  link(b, async (req) => ({ s: req.s ?? 'small' }));
  const s = 'x'.repeat(40 * 1024 * 1024);
  const large = la.ask({ t: 'put', s });
  const small = la.ask({ t: 'stores' });
  assert.equal((await large).s.length, s.length);
  assert.equal((await small).s, 'small');
  assert.ok(a.most < 2 * 1024 * 1024 && b.most < 2 * 1024 * 1024, `${a.most} ${b.most}`);
});

test('a call lasts as long as chunks move, and ends when nothing does', async () => {
  const [a, b, hold] = slowPair(1);
  const la = link(a, async () => ({}), 100);
  link(b, async (req) => ({ n: req.s.length }));
  const drip = a.send;
  // A chunk every 5 ms or so: the whole message takes several times the 100 ms of silence a call allows.
  let gate = Promise.resolve();
  a.send = (frame) => {
    a.bufferedAmount = 2 ** 21;
    gate = gate.then(() => new Promise((r) => setTimeout(r, 5))).then(() => {
      a.bufferedAmount = 0;
      drip(frame);
      a.dispatchEvent(new Event('bufferedamountlow'));
    });
  };
  const started = Date.now();
  assert.equal((await la.ask({ s: 'x'.repeat(1024 * 1024) })).n, 1024 * 1024);
  assert.ok(Date.now() - started > 200);
  a.send = drip;
  hold.on = true;
  await assert.rejects(la.ask({ s: 'x' }), (e) => e.code === 'timeout');
});

test('a message in too many chunks is refused, so empty frames cannot grow the buffer (review E7)', async () => {
  const [a, b] = pair();
  const la = link(a, async () => ({}));
  link(b, async () => new Promise(() => {}));
  const waiting = la.ask({ t: 'stores' });
  let closed = false;
  a.addEventListener('close', () => { closed = true; });
  // The other side sends continuation frames without payload, then would never finish the message.
  for (let i = 0; i < 16 * 1024 + 1; i++) a.dispatchEvent(Object.assign(new Event('message'), { data: new Uint8Array([1]).buffer }));
  assert.equal(closed, true);
  await assert.rejects(waiting, (e) => e.code === 'too_large' || e.code === 'closed');
});

/** Runs `peers()` for `seconds` against a server that answers each poll with `answer(n)`; the times of the polls in s. */
async function polls(t, seconds, answer, onRefused) {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const at = [];
  let now = 0;
  const net = peers({
    device: { id: new Uint8Array(16) }, account: 'a', trusted: () => ({}), serve: async () => ({}), onRefused,
    api: { call: async () => { at.push(now); return answer(at.length); } },
  });
  net.start();
  while (now < seconds) {
    for (let i = 0; i < 10; i++) await Promise.resolve();
    now++;
    t.mock.timers.tick(1000);
  }
  net.stop();
  return at;
}
const failing = (code, refused = false) => () => { throw Object.assign(new Error(code), { code, refused }); };

test('[CLI-13], #177: a refused sign-in ends the collecting of signals, once', async (t) => {
  let refused = 0;
  const at = await polls(t, 120, failing('unauthorized', true), () => { refused++; });
  assert.deepEqual([at.length, refused], [1, 1]);
});

test('[SRV-10], #177: failed polls get rarer, and a good one brings back the pace', async (t) => {
  let refused = 0;
  const at = await polls(t, 125, (n) => (n <= 6 ? failing(n % 2 ? 'rate_limited' : 'unauthorized')() : { signals: [] }), () => { refused++; });
  assert.deepEqual(at, [0, 4, 12, 28, 58, 88, 118, 120, 122, 124]);
  assert.equal(refused, 0);
});
