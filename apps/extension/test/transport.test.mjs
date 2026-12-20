// Review E7: the sync server must be https (or this machine), redirects are refused, a rootcard home's answer is capped.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { server, serverUrlAllowed } from '../src/sync.js';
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
