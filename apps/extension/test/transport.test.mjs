// Review E7: the sync server must be https (or this machine), redirects are refused, a rootcard home's answer is capped.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { server, serverUrlAllowed, uploadTime } from '../src/sync.js';
import { readCapped } from '../src/rootcard-client.js';

test('[SRV-11] a sync server is https, or http on this machine only', () => {
  for (const u of ['https://pass.example', 'https://pass.example:8443', 'http://127.0.0.1:8799', 'http://localhost:8799', 'http://[::1]:8799']) {
    assert.equal(serverUrlAllowed(u), true, u);
  }
  for (const u of ['http://pass.example', 'http://192.168.1.2:8799', 'ftp://pass.example', 'javascript:alert(1)', 'not a url']) {
    assert.equal(serverUrlAllowed(u), false, u);
    assert.throws(() => server(u), (e) => e.code === 'bad_url', u);
  }
});

test('a redirect from the sync server is refused, not followed', async () => {
  let followed = false;
  const s = createServer((req, res) => {
    if (req.url.startsWith('/elsewhere')) followed = true;
    res.writeHead(307, { Location: '/elsewhere' }).end();
  });
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  try {
    await assert.rejects(server(`http://127.0.0.1:${s.address().port}`).call('GET', '/settings'));
    assert.equal(followed, false);
  } finally {
    s.close();
  }
});

test('a rootcard home answer is read up to the cap and refused past it', async () => {
  assert.equal(await readCapped(new Response('{"a":1}'), 100), '{"a":1}');
  await assert.rejects(readCapped(new Response('x'.repeat(101)), 100), (e) => e.message === 'too_large' || e.code === 'too_large');
  const stream = new ReadableStream({ pull(c) { c.enqueue(new Uint8Array(64)); } }); // endless, no length
  await assert.rejects(readCapped(new Response(stream), 1000), (e) => e.message === 'too_large' || e.code === 'too_large');
});

test('[SRV-26] an upload over 8 MiB gets more time, in proportion (#137)', () => {
  const MiB = 1024 * 1024;
  assert.equal(uploadTime(10), 120_000);
  assert.equal(uploadTime(8 * MiB), 120_000);
  assert.equal(uploadTime(16 * MiB), 240_000);
});

test('[LIM-1] a sync server\'s answer is read up to the cap, and a server that goes quiet ends the call (#125)', async () => {
  const limits = { response: 1000, quiet: 150, upload: 150 };
  const s = createServer((req, res) => {
    if (req.url.endsWith('/ok')) res.end('{"a":1}');
    else if (req.url.endsWith('/large')) { for (let i = 0; i < 50; i++) res.write('x'.repeat(100)); res.end(); }
    else if (req.url.endsWith('/slow')) { // slow, but never quiet
      let n = 0;
      const t = setInterval(() => { if (++n < 6) return res.write(' '); clearInterval(t); return res.end('{"b":2}'); }, 50);
    } else if (req.url.endsWith('/half')) res.write('{'); // and nothing more
  });
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  try {
    const api = server(`http://127.0.0.1:${s.address().port}`, limits);
    assert.deepEqual(await api.call('GET', '/ok'), { a: 1 });
    assert.deepEqual(await api.call('GET', '/slow'), { b: 2 });
    await assert.rejects(api.call('GET', '/large'), (e) => e.code === 'too_large');
    await assert.rejects(api.call('GET', '/never'), (e) => e.code === 'timeout');
    await assert.rejects(api.call('GET', '/half'), (e) => e.code === 'timeout');
    await assert.rejects(api.call('PUT', '/never', { a: 1 }), (e) => e.code === 'timeout');
  } finally {
    s.closeAllConnections();
    s.close();
  }
});
