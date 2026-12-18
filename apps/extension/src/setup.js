import { loadCore, random } from './core.js';
import { signIn } from './rootcard-client.js';
import { setUpDevice } from './device.js';
import * as db from './db.js';
import { b64, unb64 } from './device.js';
import { server } from './sync.js';
import { canonicalString } from './vendor/rootcard/src/index.js';

const $ = (id) => document.getElementById(id);
const status = (t) => { $('status').textContent = t; };
const now = () => Math.floor(Date.now() / 1000);

for (const r of document.querySelectorAll('input[name=mode]')) {
  r.addEventListener('change', () => {
    const join = document.querySelector('input[name=mode]:checked').value === 'join';
    $('server-row').hidden = !join;
    $('signin').elements.server.required = join;
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * Join an existing rootpass ([ENR-1]–[ENR-3]): register at the server, post an enrollment request to the mailbox of a
 * fresh code, show the code, and wait until a store lists this device.
 */
async function join(core, api, device, account, label) {
  const t = core.enrollmentCode(random);
  const request = device.enrollmentRequest(t, account, label, false, random);
  await api.call('PUT', `/mailbox/${b64(core.enrollmentMailbox(t))}`, { msg: b64(request) });
  $('join-code').textContent = core.enrollmentCodeText(t);
  t.fill(0);
  $('signin').hidden = true;
  $('join').hidden = false;
  status('Waiting for approval…');
  const deadline = Date.now() + 10 * 60 * 1000;
  while (Date.now() < deadline) {
    await sleep(2000);
    const { stores } = await api.call('GET', '/stores');
    let joined = 0;
    for (const { store: sid } of stores) {
      const remote = await api.call('GET', `/stores/${sid}`);
      const head = canonicalString(remote.head);
      const epochs = canonicalString(remote.epochs);
      let store;
      try {
        core.verifyHead(head, '', epochs, account, unb64(sid)); // first contact ([HED-2])
        store = core.Store.open(head, device);
      } catch {
        continue; // not enrolled in this store (yet)
      }
      const listed = JSON.parse(store.body()).items;
      for (const r of remote.records) {
        if (!listed[r.id]) continue;
        const rec = canonicalString(r);
        store.read(rec); // [HED-11]: only records the head lists, with its hash
        await db.put('records', `${sid}/${r.id}`, rec);
      }
      store.free();
      await db.put('heads', sid, head);
      await db.put('meta', `base:${sid}`, head);
      await db.put('meta', `dirty:${sid}`, {});
      joined++;
    }
    if (joined > 0) {
      $('join-code').textContent = '';
      $('join').hidden = true;
      return joined;
    }
  }
  throw new Error('The code expired. Start again.');
}

$('signin').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const core = await loadCore();
  let session;
  let r;
  try {
    status('Signing in to rootcard (this takes a few seconds)…');
    session = await signIn({ base: f.get('base').replace(/\/+$/, ''), handle: f.get('handle'), password: f.get('password') });
    ev.target.password.value = '';
    const value = session.seedValue();
    if (value === undefined) {
      r = core.seedGenerate(random);
      await session.writeSeed(JSON.parse(core.seedToValue(r))); // [RC-3]
    } else {
      r = core.seedFromValue(JSON.stringify(value)); // [RC-1]
    }
    status('Creating this device\'s passkey…');
    const { device, meta } = await setUpDevice({ account: session.account, r, label: f.get('label'), strict: f.get('strict') });
    await db.put('meta', 'identity', { account: session.account, handle: f.get('handle'), home: session.home });

    if (f.get('mode') === 'join') {
      const api = server(f.get('server').trim());
      await api.register(session, device); // [SRV-3]
      await db.put('meta', 'sync', { url: api.origin, registered: true });
      await session.close(); // [RC-7]: the account key is not needed while waiting
      session = undefined;
      r.fill(0);
      const n = await join(core, api, device, meta.account, meta.label);
      await api.logout();
      device.free();
      status(`rootpass is set up with ${n} store${n === 1 ? '' : 's'}. Open it from the toolbar.`);
      return;
    }

    // [KIT-2]: show the kit once and have two groups retyped before the store exists.
    const kit = core.kitGenerate(random);
    const kitBox = core.kitBox(kit, r, session.account);
    const groups = kit.split('-').slice(1);
    const [i, j] = [1 + (crypto.getRandomValues(new Uint8Array(1))[0] % 7), 8 + (crypto.getRandomValues(new Uint8Array(1))[0] % 6)];
    $('kit-code').textContent = kit;
    $('g1').textContent = i;
    $('g2').textContent = j;
    $('signin').hidden = true;
    $('kit').hidden = false;
    status('');
    $('kit-confirm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const g = new FormData(e.target);
      if (g.get('a').trim().toUpperCase() !== groups[i - 1] || g.get('b').trim().toUpperCase() !== groups[j - 1]) {
        status('Those groups do not match. Check what you wrote down.');
        return;
      }
      const store = core.Store.create(session.account, 'Personal', device, meta.label, false, kitBox, now(), random);
      const head = store.head();
      await db.put('heads', JSON.parse(head).store, head);
      store.free();
      device.free();
      $('kit-code').textContent = '';
      $('kit').hidden = true;
      status('rootpass is set up. Open it from the toolbar.');
    }, { once: false });
  } catch (e) {
    status(`Setup failed: ${e.message || e.code}`);
  } finally {
    r?.fill(0);
    await session?.close().catch(() => {});
  }
});
