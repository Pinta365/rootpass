import { loadCore, random } from './core.js';
import { signIn } from './rootcard-client.js';
import { setUpDevice } from './device.js';
import * as db from './db.js';

const $ = (id) => document.getElementById(id);
const status = (t) => { $('status').textContent = t; };
const now = () => Math.floor(Date.now() / 1000);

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
