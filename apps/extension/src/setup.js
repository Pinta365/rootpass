import { loadCore, random } from './core.js';
import { ERROR, ROOTCARD_KIT_NOTE, dropKitSheet, openVault, printKit } from './ui.js';
import { signIn } from './rootcard-client.js';
import { setUpDevice } from './device.js';
import { HOST_HELP, PRF_HELP } from './prf.js';
import { askFirefox, browserLabel, checkConsent } from './platform.js';
import * as db from './db.js';
import { b64, unb64 } from './device.js';
import { SyncError, claimServer, server } from './sync.js';
import { peers } from './peer.js';
import { S1_ERRORS, kitSheet } from './s1.js';
import { canonicalString } from './vendor/rootcard/src/index.js';
import { recover, recoveredText } from './recover.js';
import { qrMatrix, qrSvg } from './qr.js';
import { halfHolder } from './handoff.js';

const $ = (id) => document.getElementById(id);
const status = (t) => {
  $('status').textContent = t;
  $('status').classList.toggle('error', ERROR.test(t));
};
const now = () => Math.floor(Date.now() / 1000);

// The form follows the choices: what to do, where the first half comes from ([S1-1]) and whether to sync ([CLI-13]).
// It shows only what the chosen way needs; the device's name and strict mode wait under More options.
function arrange() {
  const el = $('signin').elements;
  const mode = el.mode.value;
  const password = el.s1.value === 'password';
  // [CLI-13]: a new rootpass stays on this device unless the user chooses a server.
  const sync = mode === 'new' && el.where.checked;
  $('where').hidden = mode !== 'new';
  // Joining goes through the server; recovery through it or an export file, which takes its place once chosen.
  const file = mode === 'recover' && el.file.files.length > 0;
  $('server-row').hidden = (mode === 'new' && !sync) || file;
  $('server-hint').hidden = sync;
  $('server-note').hidden = !sync;
  el.server.required = sync || mode === 'join' || (mode === 'recover' && !file);
  $('kit-row').hidden = mode !== 'recover';
  $('file-row').hidden = mode !== 'recover';
  el.kit.required = mode === 'recover';
  $('s1-rootcard').hidden = password;
  $('s1-password').hidden = !password;
  for (const n of ['base', 'handle', 'password']) el[n].required = !password;
  el.master.required = password;
  // [PW-3]: a new master password is typed twice; an existing identity's is checked by what it opens.
  $('confirm-row').hidden = mode !== 'new';
  $('master-hint').hidden = mode !== 'new';
  $('master-warn').hidden = mode !== 'new';
  el.confirm.required = password && mode === 'new';
  $('account-row').hidden = mode === 'new';
  el.account.required = password && mode !== 'new';
  $('strict-name').textContent = password ? 'master password' : 'rootcard password';
  $('s1-legend').textContent = mode === 'new' ? 'What opens it, together with this browser?' : 'What opens that Rootpass?';
  $('s1-fixed').hidden = mode !== 'new';
  $('go').textContent = { new: 'Create Rootpass', join: 'Continue', recover: 'Recover' }[mode];
}
for (const r of document.querySelectorAll('input[name=mode], input[name=s1], input[name=where]')) r.addEventListener('change', arrange);
$('signin').elements.file.addEventListener('change', arrange); // a chosen export file replaces the server
arrange();

function showMore(on) {
  $('more').hidden = !on;
  $('more-toggle').textContent = on ? 'Fewer options' : 'More options';
  $('more-toggle').setAttribute('aria-expanded', String(on));
}
$('more-toggle').addEventListener('click', () => showMore($('more').hidden));
// A device name that was emptied cannot be reported while its field is hidden.
$('signin').elements.label.addEventListener('invalid', () => showMore(true));

// A browser that holds a store is set up: this page never replaces it. One without a store may hold what an earlier,
// unfinished setup left (a device without a store, a sync server, a kit auth key): a new attempt forgets that first.
async function startOver() {
  if ((await db.all('heads')).length > 0) throw new Error('Rootpass is already set up in this browser.');
  await db.batch((await Promise.all(['meta', 'records', 'epochs'].map(async (t) => (await db.keys(t)).map((k) => ['del', t, k])))).flat());
}

/** The last step of every way through: the message, and the vault one click away. */
function finished(message, { local = false, sync = false } = {}) {
  $('signin').hidden = true;
  $('done-local').hidden = !local;
  $('done-sync').hidden = !sync;
  $('done').hidden = false;
  status(message);
}
// The device half from this setup, for the vault that opens next ([UNL-1]): the passkey was used moments ago.
const half = halfHolder();
for (const e of ['click', 'input']) document.addEventListener(e, half.touch);
const keepHalf = half.hold;
// The click opens the vault and starts its unlock. Without a half (strict mode, a lock or a long pause) it asks for the passkey.
$('open-vault').addEventListener('click', () => half.offer(() => openVault({ unlock: true, setup: true })).then(() => window.close()));

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * Join an existing rootpass ([ENR-1]–[ENR-3]): register at the server, post an enrollment request to the mailbox of a
 * fresh code, show the code, and wait until a store lists this device.
 */
async function join(core, api, device, account, label, password = false) {
  const t = core.enrollmentCode(random);
  const request = device.enrollmentRequest(t, account, label, false, random);
  // [SRV-22]: a password identity's new device has no session until it is approved, so it posts by the account id.
  const box = password ? `/accounts/${account}/mailbox/` : '/mailbox/';
  await api.call('PUT', `${box}${b64(core.enrollmentMailbox(t))}`, { msg: b64(request) });
  const text = core.enrollmentCodeText(t);
  $('join-code').textContent = text;
  // [ENR-2]: the same code as a QR code, its 26 characters without separators.
  $('join-qr').replaceChildren(qrSvg(document, qrMatrix(text.replace(/[^0-9A-Z]/gi, '').toUpperCase())));
  t.fill(0);
  $('signin').hidden = true;
  $('join').hidden = false;
  status('Waiting for approval…');
  const deadline = Date.now() + 10 * 60 * 1000;
  let net;
  try {
    for (let round = 0; Date.now() < deadline; round++) {
      await sleep(2000);
      if (!api.signedIn) {
        // The approver registers this device ([SRV-22]); until then the sign-in is refused. Sign-ins count against
        // this address's rate limit ([SRV-10]): try only every fourth round.
        if (round % 4 !== 0) continue;
        try {
          await api.login(account, device);
        } catch (e) {
          if (e.code === 'unauthorized' || e.code === 'rate_limited') continue;
          throw e;
        }
      }
      const { mode } = await api.call('GET', '/settings');
      if (mode === 'direct') net ??= directPeers(core, api, device, account);
      const copies = mode === 'direct' ? await fromPeers(net, api, device) : await fromServer(api);
      const joined = await adopt(core, device, account, copies);
      if (joined > 0) {
        $('join-code').textContent = '';
        $('join-qr').replaceChildren();
        $('join').hidden = true;
        return joined;
      }
    }
  } finally {
    net?.stop();
  }
  throw new Error('The code expired. Start again.');
}

async function fromServer(api) {
  const { stores } = await api.call('GET', '/stores');
  const out = [];
  for (const { store: sid } of stores) out.push(await api.call('GET', `/stores/${sid}`));
  return out;
}

/**
 * [PER-3]: before it holds a store, a joining device trusts the devices registered at the server; what it receives is
 * still checked as a head that opens with its own box key. It asks and serves nothing itself.
 */
function directPeers(core, api, device, account) {
  let known = {};
  const net = peers({
    core, device, account, api,
    trusted: () => known,
    serve: async () => { throw new SyncError('not_enrolled'); },
  });
  net.refresh = async () => {
    const me = b64(device.id);
    const { devices } = await api.call('GET', '/devices');
    known = Object.fromEntries(devices.filter((d) => d.id !== me).map((d) => [d.id, d.auth]));
  };
  net.start();
  return net;
}

async function fromPeers(net, api, device) {
  await net.refresh();
  const out = [];
  const me = b64(device.id);
  const { devices } = await api.call('GET', '/devices');
  for (const { id } of devices) {
    if (id === me) continue;
    let l;
    try {
      l = await net.connect(id);
      const { stores } = await l.ask({ t: 'stores' });
      for (const { store: sid } of stores) out.push(await l.ask({ t: 'get', store: sid }));
    } catch {
      // Not approved yet, or not unlocked: the next round tries again.
    } finally {
      l?.close();
    }
  }
  return out;
}

/** Keep every store that lists this device ([ENR-4]); returns how many. */
async function adopt(core, device, account, copies) {
  let joined = 0;
  for (const remote of copies) {
    const sid = remote.head.store;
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
    const recs = new Map();
    try {
      for (const r of remote.records) {
        if (!listed[r.id]) continue;
        const rec = canonicalString(r);
        store.read(rec); // [HED-11]: only records the head lists, with its hash
        recs.set(r.id, rec);
      }
    } catch {
      continue;
    } finally {
      store.free();
    }
    if (recs.size !== Object.keys(listed).length) continue; // incomplete ([HED-11])
    for (const [id, rec] of recs) await db.put('records', `${sid}/${id}`, rec);
    await db.put('heads', sid, head);
    await db.put('epochs', sid, JSON.parse(core.chainEpochs(head, JSON.stringify(remote.epochs)))); // [ROT-5]
    await db.put('meta', `base:${sid}`, head);
    await db.put('meta', `dirty:${sid}`, {});
    joined++;
  }
  return joined;
}

/**
 * [CLI-13]: a new rootpass that syncs from the start registers this device before the kit is shown, so that a wrong
 * address or a refusal ends the setup while nothing exists yet. The first unlock sends the store. `register` signs the
 * device in at the server for the first time ([SRV-3], [SRV-21]).
 */
async function startSync(f, device, account, register) {
  if (f.get('where') !== 'sync') return false;
  status('Connecting to the sync server…');
  const api = server(f.get('server').trim());
  await register(api);
  await claimServer(api, { account, device });
  await db.put('meta', 'sync', { url: api.origin, registered: true });
  await api.logout();
  return true;
}

/** Show a new kit and create the first store once the user confirms it ([KIT-2]). */
function showKit(core, { account, kit, kitBox, device, label, text, check, sync }) {
  // Groups are numbered as the kit is written, `RP1` being group 1, so the two asked are never the prefix.
  const groups = kit.split('-');
  const pick = () => crypto.getRandomValues(new Uint8Array(1))[0];
  const [i, j] = [2 + (pick() % 7), 9 + (pick() % 6)];
  $('kit-code').textContent = text ?? kit;
  $('g1').textContent = i;
  $('g2').textContent = j;
  for (const el of document.querySelectorAll('.kit-group')) {
    el.hidden = !check;
    el.querySelector('input').required = check;
  }
  $('kit-text-rootcard').hidden = !check;
  $('kit-text-password').hidden = check;
  $('kit-warn-password').hidden = check;
  $('signin').hidden = true;
  $('kit').hidden = false;
  status('');
  $('kit-confirm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const g = new FormData(e.target);
    if (check && (g.get('a').trim().toUpperCase() !== groups[i - 1] || g.get('b').trim().toUpperCase() !== groups[j - 1])) {
      status('Those groups do not match. Check what you wrote down.');
      return;
    }
    const store = core.Store.create(account, 'Personal', device, label, false, kitBox, now(), random);
    const head = store.head();
    await db.put('heads', JSON.parse(head).store, head);
    // Every later head of the store extends this one: the base a first rebase starts from ([CLI-8]).
    await db.put('meta', `base:${JSON.parse(head).store}`, head);
    store.free();
    device.free();
    $('kit-code').textContent = '';
    dropKitSheet();
    $('kit').hidden = true;
    finished('Rootpass is set up.', { local: !sync, sync });
  }, { once: false });
}

// [KIT-2]: the kit on paper. A password identity's text says what to keep it apart from; a rootcard identity's gets a note.
$('kit-print').addEventListener('click', () => printKit($('kit-code').textContent, $('kit-text-rootcard').hidden ? '' : ROOTCARD_KIT_NOTE));

const confirmPasskey = () => status('Passkey created. Confirm with it once more, so that Rootpass can read this device\'s key from it…');

/**
 * Set up with a master password instead of rootcard (SPEC §3.1). A new identity confirms the password first
 * ([PW-3]); joining and recovering need the identity's account id ([PW-1]). Nothing that depends on the password
 * alone is stored or sent ([PW-4]).
 */
async function setUpWithPassword(core, form, f) {
  let r;
  const mode = f.get('mode');
  const label = f.get('label');
  try {
    const password = f.get('master');
    if (mode === 'new' && password !== f.get('confirm')) throw new Error('The two master passwords are not the same.');
    core.passwordCheck(password); // [PW-3]
    const account = mode === 'new' ? core.accountGenerate(random) : core.accountParse(f.get('account'));
    status('Deriving your key from the master password…');
    await sleep(30); // let the status show: the derivation takes about a second
    r = core.seedFromPassword(password, account); // [PW-2]
    form.master.value = '';
    form.confirm.value = '';
    status('Creating this device\'s passkey…');
    const { device, meta } = await setUpDevice({ account, r, label, strict: f.get('strict'), onConfirm: confirmPasskey, keepHalf });
    await db.put('meta', 'identity', { account });
    await db.put('meta', 'rootcard', { at: now() }); // when the master password was last typed ([UNL-3])

    if (mode === 'recover') {
      const kit = f.get('kit').trim();
      core.kitBox(kit, r, account); // [KIT-1]: a mistyped kit fails here, before any write
      const file = f.get('file');
      let api;
      let copies;
      if (file && file.size > 0) {
        const parsed = JSON.parse(core.exportParse(new Uint8Array(await file.arrayBuffer()), account));
        copies = parsed.stores.map((x) => ({ head: x.head, epochs: x.epochs, records: x.items }));
      } else {
        if (!f.get('server').trim()) throw new Error('Choose the sync server or an export file.');
        api = server(f.get('server').trim());
        try {
          await api.registerWithKit(core, account, device, kit, r); // [SRV-21]
        } catch (e) {
          if (e.code === 'unauthorized') throw new Error('The server does not know this account id with this kit and master password.');
          throw e;
        }
        await db.put('meta', 'sync', { url: api.origin, registered: true });
        await db.put('meta', 'kitauth', { key: b64(core.kitAuth(kit, r, account)), sent: api.origin });
        const { stores } = await api.call('GET', '/stores');
        if (stores.length === 0 && (await api.call('GET', '/settings')).mode === 'direct') {
          throw new Error('The server keeps no copy of your stores (direct sync). Recover from an export file.');
        }
        copies = [];
        for (const { store: sid } of stores) {
          const remote = await api.call('GET', `/stores/${sid}`);
          copies.push({ head: remote.head, epochs: remote.epochs, records: remote.records });
        }
      }
      status('Recovering your stores…');
      const done = await recover(core, api, copies, { device, account, label: meta.label, kit, r }, random);
      form.kit.value = '';
      await api?.logout();
      device.free();
      finished(recoveredText(done, 'this kit and master password'));
      return;
    }

    if (mode === 'join') {
      const api = server(f.get('server').trim());
      await db.put('meta', 'sync', { url: api.origin, registered: true });
      r.fill(0);
      const n = await join(core, api, device, account, meta.label, true);
      await api.logout();
      device.free();
      finished(`Rootpass is set up with ${n} store${n === 1 ? '' : 's'}.`);
      return;
    }

    // [KIT-2], [KIT-5]: the kit with the account id; an unusable kit auth seed means another kit.
    let kit = core.kitGenerate(random);
    let auth;
    for (let n = 0; !auth; n++) {
      try {
        auth = b64(core.kitAuth(kit, r, account));
      } catch (e) {
        if (e.message !== 'bad_key' || n > 8) throw e;
        kit = core.kitGenerate(random);
      }
    }
    await db.put('meta', 'kitauth', { key: auth });
    const sync = await startSync(f, device, account, (api) => api.registerPassword('device', account, device)); // [SRV-21]
    showKit(core, {
      account, kit, kitBox: core.kitBox(kit, r, account), device, label: meta.label,
      text: kitSheet(kit, account), check: false, sync,
    });
  } catch (e) {
    half.drop();
    const code = e.code ?? e.message;
    $('prf-link').hidden = code !== 'prf_unsupported';
    status(code === 'prf_unsupported' ? PRF_HELP : code === 'passkey_host' ? HOST_HELP : `Setup failed: ${S1_ERRORS[code] ?? (code === 'not_found' ? 'The server does not know that account id.' : code)}`);
  } finally {
    r?.fill(0);
  }
}

$('signin').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  // The sync server is used unless the store stays here or comes back from an export file.
  const sends = f.get('mode') === 'new' ? f.get('where') === 'sync' : !(f.get('mode') === 'recover' && f.get('file')?.size > 0);
  const kinds = [...(f.get('s1') === 'rootcard' ? ['signin'] : []), ...(sends ? ['sync'] : [])];
  await askFirefox({ passkey: true, kinds });
  const core = await loadCore();
  let session;
  let r;
  try {
    for (const kind of kinds) await checkConsent(kind); // before a passkey is made that would be left unused
    await startOver();
  } catch (e) {
    status(`Setup failed: ${e.message}`);
    return;
  }
  if (f.get('s1') === 'password') return setUpWithPassword(core, ev.target, f);
  try {
    status('Signing in to rootcard (this takes a few seconds)…');
    session = await signIn({ base: f.get('base').replace(/\/+$/, ''), handle: f.get('handle'), password: f.get('password') });
    ev.target.password.value = '';
    const value = session.seedValue();
    if (value === undefined && f.get('mode') !== 'new') {
      // Joining or recovering needs the R the stores were made with; never write a new one here ([RC-3]).
      throw new Error('This rootcard identity has no Rootpass data yet. Choose Start a new Rootpass.');
    }
    if (value === undefined) {
      r = core.seedGenerate(random);
      await session.writeSeed(JSON.parse(core.seedToValue(r))); // [RC-3]
    } else {
      r = core.seedFromValue(JSON.stringify(value)); // [RC-1]
    }
    status('Creating this device\'s passkey…');
    const { device, meta } = await setUpDevice({ account: session.account, r, label: f.get('label'), strict: f.get('strict'), onConfirm: confirmPasskey, keepHalf });
    await db.put('meta', 'identity', { account: session.account, handle: f.get('handle'), home: session.home });
    // [RC-6]: the rootcard log and instance this device was confirmed in, with the password just entered.
    await db.put('meta', 'rootcard', { events: session.log(), instance: session.instance(), at: now() });

    if (f.get('mode') === 'recover') {
      const kit = f.get('kit').trim();
      core.kitBox(kit, r, session.account); // [KIT-1]: a mistyped kit fails here, before any write
      const file = f.get('file');
      let api;
      let copies;
      if (file && file.size > 0) {
        // [EXP-1]: an export file is opened like a server copy.
        const parsed = JSON.parse(core.exportParse(new Uint8Array(await file.arrayBuffer()), session.account));
        copies = parsed.stores.map((x) => ({ head: x.head, epochs: x.epochs, records: x.items }));
      } else {
        if (!f.get('server').trim()) throw new Error('Choose the sync server or an export file.');
        api = server(f.get('server').trim());
        await api.register(session, device); // [SRV-3]
        await db.put('meta', 'sync', { url: api.origin, registered: true });
        const { stores } = await api.call('GET', '/stores');
        if (stores.length === 0 && (await api.call('GET', '/settings')).mode === 'direct') {
          // [PER-4]: in direct mode the server keeps no copy.
          throw new Error('The server keeps no copy of your stores (direct sync). Recover from an export file.');
        }
        copies = [];
        for (const { store: sid } of stores) {
          const remote = await api.call('GET', `/stores/${sid}`);
          copies.push({ head: remote.head, epochs: remote.epochs, records: remote.records });
        }
      }
      await session.close(); // [RC-7]
      session = undefined;
      status('Recovering your stores…');
      const done = await recover(core, api, copies, { device, account: meta.account, label: meta.label, kit, r }, random);
      ev.target.kit.value = '';
      await api?.logout();
      device.free();
      finished(recoveredText(done, 'this kit'));
      return;
    }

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
      finished(`Rootpass is set up with ${n} store${n === 1 ? '' : 's'}.`);
      return;
    }

    const sync = await startSync(f, device, session.account, (api) => api.register(session, device)); // [SRV-3]
    // [KIT-2]: show the kit once and have two groups retyped before the store exists.
    const kit = core.kitGenerate(random);
    showKit(core, { account: session.account, kit, kitBox: core.kitBox(kit, r, session.account), device, label: meta.label, check: true, sync });
  } catch (e) {
    half.drop();
    $('prf-link').hidden = e.message !== 'prf_unsupported';
    status(e.message === 'prf_unsupported' ? PRF_HELP : e.message === 'passkey_host' ? HOST_HELP : `Setup failed: ${S1_ERRORS[e.code] ?? (e.message || e.code)}`);
  } finally {
    r?.fill(0);
    await session?.close().catch(() => {});
  }
});

// Last, since both wait for the browser: until a form has its handler, submitting it does nothing and says nothing
// (#183).
if ((await db.all('heads')).length > 0) {
  $('signin').hidden = true;
  $('already').hidden = false;
}
// A name the user recognizes in the device list ("Chrome on Windows"), where the browser tells it.
const label = await browserLabel();
const labelField = $('signin').elements.label;
if (label && labelField.value === labelField.defaultValue) labelField.value = label;
