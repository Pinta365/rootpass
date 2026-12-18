// The unlocked store view. Stores live only in this page's memory and lock on idle, on closing and on demand
// ([CLI-3]). Item values are shown as text only ([ITM-5]).
import { loadCore, random } from './core.js';
import { unlockDevice } from './device.js';
import { signIn } from './rootcard-client.js';
import { generatePassword } from './generator.js';
import * as db from './db.js';

const $ = (id) => document.getElementById(id);
const status = (t) => { $('status').textContent = t; };
const now = () => Math.floor(Date.now() / 1000);
const IDLE_MS = 5 * 60 * 1000;

let core;
let device;
let store;
let records = new Map();
let idle;

function lock() {
  store?.free();
  device?.free();
  store = device = undefined;
  records = new Map();
  $('items').replaceChildren();
  $('open').hidden = true;
  $('locked').hidden = false;
  clearTimeout(idle);
}

function touch() {
  clearTimeout(idle);
  idle = setTimeout(() => { lock(); status('Locked after inactivity.'); }, IDLE_MS);
}

function render() {
  const body = JSON.parse(store.body());
  $('store-name').textContent = body.name;
  const list = $('items');
  list.replaceChildren();
  for (const id of Object.keys(body.items)) {
    const rec = records.get(id);
    if (!rec) continue;
    const item = JSON.parse(store.read(rec));
    const li = document.createElement('li');
    const title = document.createElement('strong');
    title.textContent = item.fields.title ?? '(untitled)';
    const user = document.createElement('span');
    user.textContent = item.fields.username ? ` ${item.fields.username}` : '';
    const copy = document.createElement('button');
    copy.textContent = 'Copy password';
    copy.addEventListener('click', async () => {
      await navigator.clipboard.writeText(item.fields.password ?? '');
      status('Copied. The clipboard is cleared in 30 seconds.');
      setTimeout(() => navigator.clipboard.writeText('').catch(() => {}), 30_000); // [CLI-4]
    });
    li.append(title, user, ' ', copy);
    list.append(li);
  }
}

async function readR(meta) {
  // Strict mode ([UNL-2]): R from the rootcard vault with the rootcard password.
  const identity = await db.get('meta', 'identity');
  const s = await signIn({ base: identity.home, handle: identity.handle, password: $('unlock').password.value });
  $('unlock').password.value = '';
  try {
    return core.seedFromValue(JSON.stringify(s.seedValue()));
  } finally {
    await s.close();
  }
}

$('unlock').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  core = await loadCore();
  try {
    status('Unlocking…');
    ({ device } = await unlockDevice(readR));
    const heads = await db.all('heads');
    if (heads.length === 0) throw new Error('no store');
    store = core.Store.open(heads[0], device); // [UNL-1] step 4
    const storeId = JSON.parse(heads[0]).store;
    for (const r of await db.all('records')) {
      const rec = JSON.parse(r);
      if (rec.store === storeId) records.set(rec.id, r);
    }
    $('locked').hidden = true;
    $('open').hidden = false;
    status('');
    render();
    touch();
  } catch (e) {
    lock();
    status(`Unlock failed: ${e.message}`);
  }
});

$('generate').addEventListener('click', () => { $('add').password.value = generatePassword(); touch(); });

$('add').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const fields = { title: f.get('title'), username: f.get('username'), password: f.get('password') };
  if (f.get('url')) fields.urls = [{ url: f.get('url'), match: 'origin' }];
  const item = { v: 1, type: 'login', created: now(), modified: now(), fields };
  const rec = store.putItem(new Uint8Array(), JSON.stringify(item), random);
  const head = store.commit(random);
  const id = JSON.parse(rec).id;
  await db.put('records', `${JSON.parse(rec).store}/${id}`, rec);
  await db.put('heads', JSON.parse(head).store, head);
  records.set(id, rec);
  ev.target.reset();
  render();
  touch();
});

$('lock').addEventListener('click', () => { lock(); status('Locked.'); });
window.addEventListener('pagehide', lock);
for (const e of ['click', 'keydown']) document.addEventListener(e, () => store && touch());

const meta = await db.get('meta', 'device');
if (!meta) status('Not set up yet.');
$('strict-pw').hidden = !meta?.strict;
