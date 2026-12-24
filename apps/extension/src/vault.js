// The unlocked store view. Stores and decrypted items live in this page's memory and are dropped on idle, on closing
// and on demand; the keeper (keeper.js) keeps the device unlocked for the popup until its own idle time ([CLI-3]). Values are shown as text only ([ITM-5]); secrets are hidden until revealed
// ([FLD-4]).
import { loadCore, random } from './core.js';
import { ERROR, ROOTCARD_KIT_NOTE, dropKitSheet, growToVault, printKit } from './ui.js';
import { b64, keysFor, readChange, same, sealCache, sealChange, unlockDevice, unb64 } from './device.js';
import { KEEP_OLD_DAYS, equal, nextStep, storesStep } from './change.js';
import { compareLogs, fetchLog, signIn } from './rootcard-client.js';
import { REASONS, REENTRY_DAYS, passwordReason } from './instance.js';
import { S1_ERRORS, isPassword, kitSheet, secretName, typedR } from './s1.js';
import { HOST_HELP } from './prf.js';
import { FIREFOX, NO_CONSENT, askFirefox, checkConsent, checkPasskeyHost } from './platform.js';
import { generatePassword } from './generator.js';
import { ASKS, IDLE_MS, answer, ownPage } from './answer.js';
import { takeHalf } from './handoff.js';
import { CLIPBOARD_MS } from './clipboard.js';
import { SAVE_WAIT_MS, originOf, savePlan } from './autofill.js';
import { showFills } from './fill.js';
import {
  TYPES, buildItem, inFilter, compare, datesText, customFields, urlLines, urlLine, isConflict, matches, moveTo, noteIsSecret,
  subtitle, avatarFor, linkFor,
} from './items.js';
import { TYPE_ICONS, icon } from './icons.js';
import { totpCode } from './totp.js';
import { health, healthLabels, inHealthFilter } from './health.js';
import { BREACH_NOTE, checkBreaches } from './breach.js';
import {
  SyncError, acceptPut, align, carryOps, catchUp, eachStore, finishKit, finishRevocations, hasPending, keep, kitFromOps,
  knownEpochs, openWith, pendingMarks, rotateStore, saveChange, server, storeReply, syncStore,
} from './sync.js';
import { asServer, peers } from './peer.js';
import * as db from './db.js';
import { canonicalString } from './vendor/rootcard/src/index.js';

const $ = (id) => document.getElementById(id);
let statusAt = 0;
const status = (t) => {
  $('status').textContent = t;
  $('status').classList.toggle('error', ERROR.test(t));
  statusAt = Date.now();
};
// A note that something was done goes away at the next click or tap, or with Escape. What is still going on (it ends
// with …) and what went wrong stay until something replaces them, and so does a note while the user fills in a field,
// since it may say what to type there. A click on the note itself always takes it away.
const NOTE_STAYS = 1500; // ms: the click that caused a note, or a second one right after, does not clear it
function clearNote(ev) {
  const el = $('status');
  if (!el.textContent) return;
  if (!el.contains(ev.target)) {
    if (el.classList.contains('error') || el.textContent.endsWith('…') || Date.now() - statusAt < NOTE_STAYS) return;
    if (ev.type === 'pointerdown' && ev.target.closest?.('input, textarea, select, label')) return;
  }
  status('');
}
document.addEventListener('pointerdown', clearNote);
document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape') clearNote(ev); });
const now = () => Math.floor(Date.now() / 1000);

let core;
let device;
// [CLI-15]: every store this device holds is open while unlocked. `store`, `storeId`, `records` and `items` are the
// selected one, which the list shows and new items go to; `otherStores` holds the rest.
let store;
let storeId;
let records = new Map(); // item id → record JSON
let items = new Map(); // item id → decrypted item
let breaches = new Map(); // item id → { n, pw }: breach count from the last check and the password it was for ([BRE-3])
/** The breach counts that still hold: a password changed since the check is no longer marked. */
const breachCounts = () => new Map([...breaches].filter(([id, b]) => items.get(id)?.fields?.password === b.pw)
  .map(([id, b]) => [id, b.n]));
const otherStores = new Map(); // store id → { store, records, items } of every other open store
const offers = new Map(); // store id → a store found by sync that the user has not accepted yet ([CLI-15] 5)
// Stores this device holds that did not open at unlock ([CLI-15] 1): left as saved, not synced, not offered, and no
// password change or move to another server starts or completes while there is one.
const unopened = new Set();
let editing; // { id?, type }
let viewing; // the id of the item the detail view shows
let viewed; // the item object it was drawn from, to redraw only when it changed
let detailTimer;
let idle;
let clipboardTimer;
let syncing; // a sync or a change of a store holds it: only one of them at a time ([CLI-8])
let unlocking = false;
let api; // the sync server session, kept while unlocked and ended on lock
let seen = {}; // device id → its last sign-in at the sync server, seconds ([SRV-24]); cleared on lock
let syncTimer;
let totpTimer;
let codesTimer;
let net; // direct sync ([PER-4]), while unlocked in direct mode
const links = new Map(); // peer device id → open link
let selecting = false; // [FLD-10]: the list is in selection mode
const selected = new Set(); // selected item ids
let shownIds = []; // the ids the list shows now
// A master password change (SPEC §3.2), while unlocked: the device's keys from the change record's other half, the key
// for the cache and the record, the record itself (halves erased on lock), and this device's R.
let others = [];
let cacheKey;
let change;
let heldR;
let serverKey; // the keys this device signed in with at the sync server: during a change, perhaps the old ones ([PW-12])
let strictNew; // a typed password that did not open this device in strict mode: perhaps the new one ([PW-11])
let half; // the device half that setup handed on, until the unlock it is for ([UNL-1])
let locks = 0; // counts locks: work that awaited across one keeps nothing it opened (review A8)

// [CLI-3]: the locked page says when and why the store last locked (no secrets: the time and this message only).
function showLastLock(last) {
  $('last-lock').hidden = !last;
  if (last) $('last-lock').textContent = `Last locked ${new Date(last.at * 1000).toLocaleString()}: ${last.why}`;
}

function lock(why) {
  locks++;
  half?.fill(0);
  half = undefined;
  if (store && why) {
    const last = { at: now(), why };
    db.put('meta', 'lastLock', last).catch(() => {});
    showLastLock(last);
  }
  store?.free();
  for (const o of otherStores.values()) o.store.free();
  otherStores.clear();
  unopened.clear();
  for (const o of offers.values()) o.store.free();
  offers.clear();
  dismissed.clear();
  $('offers').replaceChildren();
  device?.free();
  for (const o of others) o.free();
  others = [];
  change?.old.fill(0);
  change?.new.fill(0);
  heldR?.fill(0);
  change = heldR = cacheKey = undefined;
  $('rekey').hidden = true;
  hidePwChange();
  hideKit(); // a new kit's code ([IMP-1])
  dropPending(); // an enrollment that waits for approval, with its code
  store = device = storeId = editing = undefined;
  unreadableHere = 0;
  records = new Map();
  items = new Map();
  breaches = new Map();
  $('breach-state').textContent = '';
  closeDetail();
  showSettings(false);
  $('items').replaceChildren();
  $('fields').replaceChildren();
  $('custom').replaceChildren();
  $('editor').reset();
  $('editor').hidden = true;
  $('open').hidden = true;
  $('fill').hidden = true; // asked for again once unlocked
  clearImport();
  $('locked').hidden = false;
  clearTimeout(idle);
  clearTimeout(syncTimer);
  clearInterval(totpTimer);
  clearInterval(codesTimer);
  $('codes').hidden = true;
  $('code-list').replaceChildren();
  $('codes-toggle').setAttribute('aria-pressed', 'false');
  setSelecting(false); // [FLD-10]: the selection goes with the lock
  stopDirect();
  api?.logout();
  api = serverKey = undefined;
  seen = {};
}

// [CLI-11]: a login the popup read from a page waits in session storage; the editor opens with it for the user to
// check and save. Nothing is written until they do.
async function takeSave() {
  if (!store) return;
  const { save } = await chrome.storage.session.get('save');
  if (!save) return;
  await chrome.storage.session.remove('save');
  if (Date.now() - save.at > SAVE_WAIT_MS) return;
  // [CLI-15] 1: the login may be in any store; an update opens it where it is, a new login goes to the selected store.
  const plan = savePlan(allItems(), save);
  if (plan.update) {
    const [sid, id] = plan.update.split('/');
    select(sid);
    edit(id);
    $('editor').elements.password.value = save.password;
    status(`Check the new password for ${save.username || save.origin} and save it.`);
  } else {
    edit(undefined, 'login');
    const f = $('editor').elements;
    f.title.value = new URL(save.origin).hostname;
    f.username.value = save.username;
    f.password.value = save.password;
    f.url.value = save.origin;
    status(`Check the new login for ${save.origin} and save it.`);
  }
}
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'session' && changes.save?.newValue) takeSave().catch(() => {});
});

// The keeper keeps this device unlocked for the popup after this page closes ([CLI-3], [CLI-5]); see keeper.js.
const keeper = (msg) => chrome.runtime.sendMessage({ ...msg, to: 'keeper' }).catch(() => undefined);
let keeperTouched = 0;

async function startKeeper(halves) {
  if (!halves) return;
  try {
    await chrome.runtime.sendMessage({ to: 'background', kind: 'keeper' });
    await keeper({ kind: 'keep', ...halves });
  } catch {
    // Without the keeper the popup works while this page is open, as before.
  }
}

function touch() {
  if (Date.now() - keeperTouched > 30_000) {
    keeperTouched = Date.now();
    keeper({ kind: 'touch' });
  }
  clearTimeout(idle);
  idle = setTimeout(() => { lock('locked after inactivity'); status('Locked after inactivity.'); }, IDLE_MS);
}

async function copy(value) {
  await navigator.clipboard.writeText(value ?? '');
  clearTimeout(clipboardTimer);
  // [CLI-4]: the keeper clears it, since this page cannot without focus or once closed. This page's own timer is only
  // the fallback for a browser where the keeper does not start.
  const kept = await keeper({ kind: 'clear-clipboard' }) === true
    || (await chrome.runtime.sendMessage({ to: 'background', kind: 'keeper' }).catch(() => false)
      && await keeper({ kind: 'clear-clipboard' }) === true);
  if (!kept) clipboardTimer = setTimeout(() => navigator.clipboard.writeText('').catch(() => {}), CLIPBOARD_MS);
  status('Copied. The clipboard is cleared in 30 seconds.');
}

const button = (text, onClick, cls) => {
  const b = document.createElement('button');
  b.type = 'button';
  b.textContent = text;
  if (cls) b.className = cls;
  b.addEventListener('click', onClick);
  return b;
};

/** A small button with an icon; its label is its accessible name and tooltip (and its text, for tests). */
const iconButton = (name, label, onClick, cls) => {
  const b = button('', onClick, `icon${cls ? ` ${cls}` : ''}`);
  const text = Object.assign(document.createElement('span'), { className: 'vh', textContent: label });
  b.append(icon(name), text);
  b.title = label;
  return b;
};

/** The tile before an item: a letter for logins, the type's icon otherwise; drawn locally ([ITM-5]). */
function avatar(item, large) {
  const el = document.createElement('span');
  el.className = large ? 'avatar large' : 'avatar';
  const { letter, hue } = avatarFor(item);
  el.style.setProperty('--h', String(hue));
  if (item.type === 'login' || !TYPE_ICONS[item.type]) el.textContent = letter;
  else el.append(icon(TYPE_ICONS[item.type]));
  el.setAttribute('aria-hidden', 'true');
  return el;
}

async function copyTotp(item) {
  try {
    await copy((await totpCode(core, item.fields.totp, now())).code);
  } catch (e) {
    status(`No code: ${e.message}`);
  }
}

/**
 * After a core error in the middle of a sync the open store may have been handed over and be unusable. Open it again
 * from what this device saved, as at unlock ([UNL-1] step 4), instead of locking: a lock here would happen again at
 * every unlock, since unlock syncs at once. Locks only if the saved copy does not open either.
 */
async function reopenStore(e, sid = storeId) {
  const held = entry(sid);
  try {
    held?.store.free();
  } catch {
    // Already consumed by the failed step.
  }
  if (sid === storeId) store = undefined;
  else otherStores.delete(sid);
  try {
    took({ store: openAs(await db.get('heads', sid)), records: await savedRecords(sid) }, sid);
    syncState(`failed: ${e.message}; your saved copy is open, try Sync now later`);
  } catch {
    lock('sync failed');
    status(`Sync failed (${e.message}); locked. Unlock to try again.`);
  }
}

/** The records this device saved for a store, by item id. */
async function savedRecords(sid) {
  const out = new Map();
  for (const r of await db.all('records')) {
    const rec = JSON.parse(r);
    if (rec.store === sid) out.set(rec.id, r);
  }
  return out;
}

/** The open store `sid`, selected or not: `{ store, records, items }`. */
function entry(sid) {
  return sid === storeId ? (store && { store, records, items }) : otherStores.get(sid);
}

/** [CLI-15] 1: the items of every open store, named by store id and item id (`<store>/<item>`), for autofill. */
function allItems() {
  const out = new Map();
  for (const sid of openIds()) for (const [id, it] of entry(sid).items) out.set(`${sid}/${id}`, it);
  return out;
}

/** The ids of the open stores, the selected one first. */
const openIds = () => (store ? [storeId, ...otherStores.keys()] : []);

/** The open stores' names by id, sorted by name for the store selector. */
function storeNames() {
  return openIds().map((sid) => [sid, JSON.parse(entry(sid).store.body()).name])
    .sort(([a, x], [b, y]) => x.localeCompare(y) || a.localeCompare(b));
}

let unreadableNote = '';
let unreadableHere = 0; // records of the selected store that did not read when it was last read
let unlockNote = ''; // what unlock has to say once the vault is open

/**
 * Decrypt the items a store's head lists. A record that does not read under the head (an interrupted write, a damaged
 * disk) does not block unlock (SY5): it is left out of `recs` and `items`, and the next sync takes it from the server
 * or a peer where they hold it ([HED-11]).
 */
function readItems(s, recs) {
  const out = new Map();
  let unreadable = 0;
  for (const id of Object.keys(JSON.parse(s.body()).items)) {
    const rec = recs.get(id);
    if (!rec) continue;
    try {
      out.set(id, JSON.parse(s.read(rec)));
    } catch {
      recs.delete(id);
      unreadable++;
    }
  }
  return { items: out, unreadable };
}

function decryptAll() {
  const body = JSON.parse(store.body());
  const read = readItems(store, records);
  items = read.items;
  unreadableHere += read.unreadable; // the records that did not read are left out, so each counts once
  const unreadable = unreadableHere + [...otherStores.values()].reduce((n, o) => n + (o.unreadable ?? 0), 0);
  unreadableNote = unreadable === 0 ? '' : `${unreadable === 1 ? '1 item' : `${unreadable} items`} could not be read ` +
    'on this device. Sync to restore them from your other copies.';
  if (read.unreadable > 0) status(unreadableNote); // said once, when they fail to read; a sync reads them again
  $('store-name').textContent = body.name;
  renderStores();
  renderFolders(body.folders ?? {});
}

/** [CLI-15] 2: the store selector in the top bar, and the stores section in Settings. */
function renderStores() {
  const names = storeNames();
  const option = (value, text) => Object.assign(document.createElement('option'), { value, textContent: text });
  $('store-select').replaceChildren(...names.map(([sid, name]) => option(sid, name)));
  $('store-select').value = storeId;
  $('store-select').hidden = names.length < 2;
  $('store-name').classList.toggle('vh', names.length >= 2);
  const rename = $('store-rename').elements.name;
  if (document.activeElement !== rename) rename.value = JSON.parse(store.body()).name;
  $('store-count').textContent = names.length === 1 ? 'one store' : `${names.length} stores`;
}

/** Show store `sid`: the selected store goes back among the others. */
function select(sid) {
  if (!store || sid === storeId || !otherStores.has(sid)) return;
  const next = otherStores.get(sid);
  otherStores.delete(sid);
  otherStores.set(storeId, { store, records, items, unreadable: unreadableHere });
  ({ store, records } = next);
  storeId = sid;
  unreadableHere = next.unreadable ?? 0; // its unreadable records were left out when it was read
  db.put('meta', 'selected', sid).catch(() => {});
  if (editing) closeEditor(false);
  closeDetail();
  setSelecting(false);
  clearImport(); // an import or restore waiting for confirmation belonged to the store that was shown
  decryptAll();
  render();
  renderDevices();
}

// [FLD-8]: folders, in the list filter, the editor and the Folders section.
function renderFolders(folders) {
  const sorted = Object.entries(folders).sort(([, a], [, b]) => a.name.localeCompare(b.name));
  const option = (value, text) => Object.assign(document.createElement('option'), { value, textContent: text });
  const keep = $('filter').value;
  // [FLD-9]: password health is a filter of the list, computed here from the decrypted logins.
  $('filter').replaceChildren(option('', 'All items'),
    ...sorted.map(([id, f]) => option(id, f.name)), option('health:weak', 'Weak passwords'),
    option('health:reused', 'Reused passwords'), option('health:old', 'Old passwords'),
    option('health:breached', 'Breached passwords'));
  $('filter').value = [...$('filter').options].some((o) => o.value === keep) ? keep : '';
  $('editor').elements.folder.replaceChildren(option('', 'No folder'), ...sorted.map(([id, f]) => option(id, f.name)));
  const target = $('move-to').value;
  $('move-to').replaceChildren(option('', 'No folder'), ...sorted.map(([id, f]) => option(id, f.name)));
  $('move-to').value = [...$('move-to').options].some((o) => o.value === target) ? target : '';
  $('folder-list').replaceChildren(...sorted.map(([id, f]) => {
    const li = document.createElement('li');
    const name = Object.assign(document.createElement('input'), { value: f.name, maxLength: 64, autocomplete: 'off' });
    name.setAttribute('aria-label', 'Folder name');
    li.append(name, ' ',
      button('Rename', () => changeFolders((s) => s.setFolder(unb64(id), name.value.trim(), random), 'Folder renamed.')),
      ' ',
      button('Remove', (e) => {
        // Two clicks instead of a modal dialog. The items stay, without a folder.
        if (e.target.textContent === 'Remove') { e.target.textContent = 'Click again to remove'; return; }
        changeFolders((s) => s.removeFolder(unb64(id)), 'Folder removed. Its items are still in the store.');
      }, 'danger'));
    return li;
  }));
}

async function changeFolders(change, done) {
  try {
    await changeStore(async (e, sid) => {
      change(e.store);
      await commit(e, sid);
    });
    decryptAll();
    render();
    status(done);
    scheduleSync();
  } catch (e) {
    status(`Could not change the folders: ${e.message}`);
  }
}

/** "within the hour", "5 hours ago", "3 days ago" for a time in seconds rounded to the hour ([SRV-24]). */
function ago(t) {
  const hours = Math.floor((Date.now() / 1000 - t) / 3600);
  if (hours < 1) return 'within the hour';
  if (hours < 48) return hours === 1 ? '1 hour ago' : `${hours} hours ago`;
  return `${Math.floor(hours / 24)} days ago`;
}

/**
 * [SRV-24]: when each device last signed in at the sync server, for the Devices list. Information from the server,
 * not proof; a failure leaves the list as it was.
 */
async function refreshSeen(s) {
  try {
    const { devices } = await s.call('GET', '/devices');
    seen = Object.fromEntries(devices.filter((d) => Number.isInteger(d.seen)).map((d) => [d.id, d.seen]));
    if (store) renderDevices();
  } catch {
    // shown again after the next sync
  }
}

/** Every device that the open stores list, each once: the devices are the identity's ([CLI-15] 4). */
function allDevices() {
  const out = new Map();
  for (const sid of openIds()) {
    for (const [id, d] of Object.entries(JSON.parse(entry(sid).store.body()).devices)) if (!out.has(id)) out.set(id, d);
  }
  return out;
}

/**
 * [CLI-15] 3: the devices that every open store lists, which a new store gets. A device that only some stores list (one
 * found in a store accepted by mistake, AR-P7) is not passed on.
 */
function sharedDevices() {
  const [first, ...rest] = openIds().map((sid) => JSON.parse(entry(sid).store.body()).devices);
  return Object.keys(first ?? {}).filter((id) => rest.every((d) => d[id]));
}

function renderDevices() {
  const list = $('device-list');
  list.replaceChildren();
  const self = b64(device.id);
  for (const [id, d] of allDevices()) {
    const li = document.createElement('li');
    const name = document.createElement('strong');
    name.textContent = d.label;
    const sub = document.createElement('span');
    sub.className = 'sub';
    const last = id === self ? ' · this device' : seen[id] ? ` · last seen ${ago(seen[id])}` : '';
    sub.textContent = ` added ${new Date(d.added * 1000).toLocaleDateString()}${last}`;
    li.append(name, sub);
    if (id !== self) {
      // Two clicks instead of a modal dialog.
      li.append(' ', button('Remove', async (e) => {
        if (e.target.textContent === 'Remove') { e.target.textContent = 'Click again to remove'; return; }
        await revoke(id, d.label);
      }, 'danger'));
    }
    list.append(li);
  }
}

// [KIT-4], [ROT-3]: a new kit. R comes from the rootcard vault with the password (checked against this device's pin,
// [RC-4]); the kit is shown once and two groups retyped ([KIT-2]); then the store key rotates and the new kit is
// wrapped for the new epoch, so the old kit opens nothing written from now on. Until the server has it, `kit:<store>`
// marks it as pending and it is carried from this device's head onto a newer head ([CLI-8]); its box is never kept in
// the clear ([HED-12]).
let newKit; // { kit box, groups, the two asked group numbers } while the kit is shown
$('kit-new').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const gen = locks;
  let s;
  let r;
  try {
    // [CLI-15] 4: the old kit would still open a store that did not open here, so a new kit waits for it.
    if (unopened.size > 0) throw new Error('a store did not open on this device; a new kit waits until every store opens');
    status(`Checking your ${secretName(pw)}…`);
    const identity = await db.get('meta', 'identity');
    const meta = await db.get('meta', 'device');
    if (pw) {
      r = typedR(core, f.password.value, meta.account, store); // [PW-2], [PW-4]
    } else {
      s = await signIn({ base: identity.home, handle: identity.handle, password: f.password.value });
      const value = s.seedValue();
      if (value === undefined) throw new Error('your rootcard identity holds no Rootpass key; unlock again to restore it');
      r = core.seedFromValue(JSON.stringify(value));
      core.seedCheckPin(r, unb64(meta.pin));
    }
    if (locks !== gen) throw new Error('Rootpass was locked meanwhile'); // the code would show on the locked page
    let kit = core.kitGenerate(random);
    let auth;
    // [KIT-5]: a password identity's kit also has an auth key for the server; an unusable one means another kit.
    for (let n = 0; pw && !auth; n++) {
      try {
        auth = b64(core.kitAuth(kit, r, meta.account));
      } catch (e) {
        if (e.message !== 'bad_key' || n > 8) throw e;
        kit = core.kitGenerate(random);
      }
    }
    const pick = () => crypto.getRandomValues(new Uint8Array(1))[0];
    newKit = { box: core.kitBox(kit, r, meta.account), auth, groups: kit.split('-'), i: 2 + (pick() % 7), j: 9 + (pick() % 6) };
    $('kit-code').textContent = pw ? kitSheet(kit, meta.account) : kit;
    $('g1').textContent = newKit.i;
    $('g2').textContent = newKit.j;
    f.hidden = true;
    $('kit-show').hidden = false;
    status('');
  } catch (e) {
    status(`Could not make a new kit: ${S1_ERRORS[e.message] ?? e.message}`);
  } finally {
    f.password.value = '';
    r?.fill(0);
    await s?.close().catch(() => {});
  }
});

function hideKit() {
  newKit = undefined;
  dropKitSheet(); // a sheet that waits in the print dialog ([CLI-3])
  $('kit-code').textContent = '';
  $('kit-confirm').reset();
  $('kit-show').hidden = true;
  $('kit-new').hidden = false;
}
$('kit-cancel').addEventListener('click', hideKit);
// [KIT-2]: the kit on paper, from the two places that show a new one.
$('kit-print').addEventListener('click', () => printKit($('kit-code').textContent, pw ? '' : ROOTCARD_KIT_NOTE));
$('pw-kit-print').addEventListener('click', () => printKit($('pw-kit-code').textContent));
$('add-custom').addEventListener('click', () => $('custom').append(customRow()));
$('filter').addEventListener('change', render);

// [BRE-1]–[BRE-3]: the breach check, started here only. A failure says so and keeps no result.
$('breach-note').textContent = BREACH_NOTE;
$('breach-check').addEventListener('click', async () => {
  const button = $('breach-check');
  const allowed = askFirefox({ kinds: ['breach'] });
  button.disabled = true;
  $('breach-state').textContent = 'Checking…';
  try {
    await allowed;
    const found = await checkBreaches(core, items);
    if (!store) return; // locked meanwhile
    breaches = new Map([...found].map(([id, n]) => [id, { n, pw: items.get(id)?.fields?.password }]));
    const hit = [...found.values()].filter((n) => n > 0).length;
    $('breach-state').textContent = `Checked ${found.size} login${found.size === 1 ? '' : 's'} at ` +
      `${new Date().toLocaleTimeString()}: ${hit === 0 ? 'none found in known breaches' : `${hit} found in breaches, change ${hit === 1 ? 'it' : 'them'}`}.`;
    render();
  } catch (e) {
    $('breach-state').textContent = `The check failed (${S1_ERRORS[e.code] ?? e.code ?? e.message}); nothing was marked. Try again later.`;
  } finally {
    button.disabled = false;
  }
});
$('folder-add').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const name = ev.target.elements.name.value.trim();
  await changeFolders((s) => s.setFolder(new Uint8Array(), name, random), `Folder ${name} added.`);
  ev.target.reset();
});

$('kit-confirm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const g = new FormData(ev.target);
  const { box, auth, groups, i, j } = newKit ?? {};
  if (!box) return;
  // [KIT-2]: two groups retyped; in a password identity the password was just typed instead ([PW-3]).
  if (!pw && (g.get('a').trim().toUpperCase() !== groups[i - 1] || g.get('b').trim().toUpperCase() !== groups[j - 1])) {
    status('Those groups do not match. Check what you wrote down.');
    return;
  }
  try {
    if (auth) await db.put('meta', 'kitauth', { key: auth }); // sent to the server at the next sign-in ([SRV-22])
    await rotateHere(openIds(), [], box);
    hideKit();
    status(`The new kit is in place and ${otherStores.size ? 'every store has' : 'the store has'} a new key. Destroy the old kit.`);
    await runSync();
  } catch (e) {
    status(`Could not replace the kit: ${e.message}`);
  }
});

$('rotate').addEventListener('click', async (e) => {
  // Two clicks instead of a modal dialog.
  if (e.target.textContent === 'New store key') { e.target.textContent = 'Click again for a new key'; return; }
  e.target.textContent = 'New store key';
  try {
    await rotateHere([storeId], []);
    status('The store key was changed.');
    await runSync();
  } catch (err) {
    status(`Could not change the key: ${err.message}`);
  }
});

// Rotate the key of each store in `sids` here ([ROT-1]), optionally with a new kit ([KIT-4]), and keep the result.
// A sync that runs meanwhile would replace a store under the rotation, so wait for it and hold the next one off.
async function rotateHere(sids, revokeIds, kitBox) {
  await exclusive(async () => {
    // [CLI-15] 4: every store gets the kit. The first gets the new box; each other store carries it from the first, and
    // is marked for that with the first one's head, so a kit that ends half-way is carried into the rest at the next
    // unlock or sync.
    const [first, ...rest] = sids;
    for (const sid of sids) {
      const e = entry(sid);
      const listed = JSON.parse(e.store.body()).devices;
      const rotated = rotateStore(e.store, revokeIds.filter((id) => listed[id]), e.records);
      if (kitBox && sid === first) e.store.setKit(kitBox, now(), random);
      else if (kitBox) e.store.carryKit(entry(first).store, random);
      const head = e.store.commit(random);
      // The new head with every re-encrypted record, and the pending kit mark, at once (SY5).
      await keep(sid, rotated, head, {
        kit: Boolean(kitBox),
        ops: kitBox ? (sid === first ? kitFromOps([...rest, ...unopened], first) : [['del', 'meta', `kitfrom:${sid}`]]) : [],
      });
      took({ store: e.store, records: rotated }, sid);
    }
  });
}

// ---------------------------------------------------------------------------------------------------------------------
// Changing the master password (SPEC §3.2). The device where it is changed writes one head that rotates the store key,
// moves its own keys and the kit to the new password and sets the new `seed` ([PW-10]); every other device rekeys
// itself when it is next unlocked ([PW-11]). The change record ([PW-9]) makes each step repeatable after an
// interruption; `settle` runs after every unlock and sync and takes the next step ([PW-12], [PW-13]).

const turnError = (code, message) => Object.assign(new SyncError(code), { message });

/** Wait until `busy()` is false, then hold syncs off (`syncing`) while `fn` runs. */
async function inTurn(busy, fn) {
  const gen = locks;
  for (let i = 0; busy() && i < 350; i++) await new Promise((r) => setTimeout(r, 100));
  if (busy()) throw turnError('busy', 'a sync is still running; try again in a moment');
  if (locks !== gen || !store) throw turnError('locked', 'Rootpass was locked meanwhile');
  syncing = true;
  try {
    return await fn();
  } finally {
    syncing = false;
  }
}

/** Wait until no sync runs, then hold syncs off while `fn` changes the store. */
const exclusive = (fn) => inTurn(() => syncing || directRun, fn);

/**
 * An edit of the selected store takes the same turn as a sync ([CLI-8]): a sync reads the store before it waits for the
 * server and keeps what it read afterwards, so an edit made in between would be undone (#124). It waits only while a
 * store is being synced, not for a whole direct sync. `fn` gets the store as it is then, `{ store, records, items }`,
 * and its id; another store may be selected meanwhile.
 */
async function changeStore(fn) {
  const sid = storeId;
  if (syncing) status('Waiting for the running sync…');
  return inTurn(() => syncing, () => {
    const e = entry(sid);
    if (!e) throw new Error('the store is not open');
    return fn(e, sid);
  });
}

/** Keep the change record ([PW-9]) and, with it, whatever else `ops` writes, in one transaction. */
async function keepChange(rec, ops = [], key = cacheKey) {
  await db.batch([...ops, rec ? ['put', 'meta', 'change', await sealChange(key, rec)] : ['del', 'meta', 'change']]);
}

/** This device's keys from the half `r` among those held now, or undefined. */
const keysOf = (r) => [device, ...others].find((k) => equal(k.seedPin, core.seedPin(r)));

/** Whether store `s` lists this device under `keys`. */
const lists = (s, keys) => JSON.parse(s.body()).devices[b64(keys.id)]?.auth === `ed25519:${b64(keys.authPublic)}`;

/** This device's keys that store `s` lists, of those held now. */
const keysIn = (s) => [device, ...others].find((k) => lists(s, k)) ?? device;

/** A store's `seed`. */
const seedOf = (s) => unb64(JSON.parse(s.body()).seed);

/**
 * [CLI-15] 4: whether store `s`, at the change's old password with this device's old keys, can be brought to the new
 * one here ([`bringChange`]): this device holds both halves and an open store is at the new password already.
 */
function bringable(s) {
  if (!change || !keysOf(change.old) || !keysOf(change.new)) return false;
  return equal(seedOf(s), core.seedPin(change.old)) && lists(s, keysOf(change.old)) && Boolean(atNew());
}

/** An open store at the change's new password that has a kit, to take the kit from. */
function atNew() {
  const sid = openIds().find((o) => equal(seedOf(entry(o).store), core.seedPin(change.new)) && JSON.parse(entry(o).store.body()).kit);
  return sid && entry(sid).store;
}

/**
 * [PW-10], [CLI-15] 4: move store `s` from the change's old password to the new one, as the device that made the change
 * does: this device's new keys, the kit of a store already at the new password, the new `seed` and a new store key.
 * For a store the device that made the change never held (made elsewhere meanwhile, or found later). Returns the
 * re-encrypted records.
 */
function bringChange(s, recs) {
  const box = JSON.parse(atNew().body()).kit.box;
  const kitBox = unb64(box.split(':')[1]);
  try {
    const listedIds = Object.keys(JSON.parse(s.body()).items);
    const all = canonicalString(listedIds.map((id) => JSON.parse(recs.get(id))));
    const out = new Map();
    for (const r of JSON.parse(s.changePassword(keysOf(change.old), keysOf(change.new), kitBox, now(), all, random))) {
      out.set(r.id, canonicalString(r));
    }
    return out;
  } finally {
    kitBox.fill(0);
  }
}

/**
 * [CLI-15] 4: bring every open store that is [`bringable`] to the new password. With a server copy only once the server
 * agrees on the store's head, so that this does not race the device that made the change. Returns whether a head was
 * written.
 */
async function bringStores() {
  const cfg = await db.get('meta', 'sync');
  const copy = cfg?.registered && cfg.mode !== 'direct';
  let wrote = false;
  for (const sid of openIds()) {
    const e = entry(sid);
    if (!e || !bringable(e.store)) continue;
    if (copy && (await db.get('meta', `base:${sid}`)) !== e.store.head()) continue;
    await exclusive(async () => {
      const held = entry(sid);
      if (!held || !bringable(held.store)) return;
      const out = bringChange(held.store, held.records);
      await keep(sid, out, held.store.commit(random), { kit: true }); // the new head with every record, at once (SY5)
      took({ store: held.store, records: out }, sid);
      wrote = true;
    });
  }
  return wrote;
}

/** [CLI-15] 4: the next step of a password change over every open store ([`storesStep`]). */
function changeStep() {
  const pins = change && { old: core.seedPin(change.old), new: core.seedPin(change.new), kit: !!change.kit, done: !!change.done };
  return storesStep(openIds().map((sid) => {
    const s = entry(sid).store;
    return nextStep({ seed: seedOf(s), mine: keysIn(s).seedPin, rec: pins });
  }));
}

let settling = false;
async function settle() {
  if (!pw || !store || settling || syncing) return;
  settling = true;
  try {
    // [CLI-15] 4: a store still at the old password that the device which made the change did not change (one made
    // meanwhile on a device that had not learned of it) is brought to the new one here.
    if (change && (change.done || !change.kit) && (await bringStores())) scheduleSync(0);
    const seed = seedOf(store);
    const step = changeStep();
    if (step === 'change') {
      await passwordHead();
      scheduleSync(0);
    } else if (step === 'rekey') {
      await rekeyHead();
      scheduleSync(0);
    } else if (step === 'finish') {
      await finishChange();
    } else if (step === 'lost' || step === 'drop') {
      if (step === 'lost' && change.kit) {
        status('The master password was changed on another device at the same time, and that change was kept. The kit this device showed for your change does not work: destroy it.');
      }
      change.old.fill(0);
      change.new.fill(0);
      change = undefined;
      await keepChange(undefined);
      settling = false;
      return settle();
    } else if (step === 'ask') {
      if (change?.done && change.kit) {
        status('The master password was changed again on another device. Make a new emergency kit once this device uses the new password.');
      }
      // [PW-11]: a password typed at this unlock that is the store's new one needs no second asking.
      if (strictNew && equal(core.seedPin(strictNew), seed)) {
        const r = strictNew;
        strictNew = undefined;
        await startRekey(r);
      } else {
        $('rekey').hidden = false;
      }
    } else if (change?.done && now() - change.done > KEEP_OLD_DAYS * 86400) {
      // [PW-12]: the old half is kept for the re-entry interval only.
      for (const o of others) o.free();
      others = [];
      change.old.fill(0);
      change.new.fill(0);
      change = undefined;
      await keepChange(undefined);
    }
  } catch (e) {
    status(`The master password change could not continue: ${S1_ERRORS[e.message] ?? e.message}. It continues at the next unlock.`);
  } finally {
    strictNew?.fill(0);
    strictNew = undefined;
    settling = false;
  }
}

/**
 * [PW-10], [CLI-15] 4: in every store still at the old password, rotate the store key with this device's new keys,
 * the new kit and the new `seed`. Each store is kept on its own, so a change that ends half-way goes on with the rest.
 */
async function passwordHead() {
  const newKeys = keysOf(change.new);
  const oldKeys = keysOf(change.old);
  if (!newKeys || !oldKeys) throw new Error('not_enrolled');
  const pin = core.seedPin(change.old);
  await exclusive(async () => {
    for (const sid of openIds()) {
      const e = entry(sid);
      if (!equal(seedOf(e.store), pin) || !lists(e.store, oldKeys)) continue; // made meanwhile, or not for this change
      const listedIds = Object.keys(JSON.parse(e.store.body()).items);
      const all = canonicalString(listedIds.map((id) => JSON.parse(e.records.get(id))));
      const out = new Map();
      for (const r of JSON.parse(e.store.changePassword(oldKeys, newKeys, unb64(change.kit.box), now(), all, random))) {
        out.set(r.id, canonicalString(r));
      }
      await keep(sid, out, e.store.commit(random)); // the new head with every re-encrypted record, at once (SY5)
      if (sid === storeId) records = out;
      else e.records = out;
    }
    useKeys(newKeys);
  });
  decryptAll();
  render();
  renderDevices();
}

/** [PW-11], [CLI-15] 4: move this device's entry to its keys from the new password, in every store at that password. */
async function rekeyHead() {
  const newKeys = keysOf(change.new);
  if (!newKeys) throw new Error('not_enrolled');
  const pin = core.seedPin(change.new);
  await exclusive(async () => {
    for (const sid of openIds()) {
      const s = entry(sid).store;
      if (!equal(seedOf(s), pin) || lists(s, newKeys)) continue; // not there yet, or made meanwhile
      s.rekey(keysIn(s), newKeys, random);
      await saveChange(sid, s.commit(random), new Map());
    }
    useKeys(newKeys);
  });
  renderDevices();
}

/**
 * [PW-12]: the store lists this device's new keys. Once the head is agreed (with the server's copy; at once in direct
 * mode or without sync), cache the new half, give the server the new kit key at the next sign-in, and keep the old
 * half for the re-entry interval (in strict mode only until the server has the new auth key).
 */
async function finishChange() {
  if (unopened.size > 0) return; // [PW-12], [CLI-15] 1: complete only once every store lists the new keys
  const cfg = await db.get('meta', 'sync');
  if (cfg?.registered && cfg.mode !== 'direct') {
    // [CLI-15] 4: once the server agrees on every store's head.
    for (const sid of openIds()) if ((await db.get('meta', `base:${sid}`)) !== entry(sid).store.head()) return;
  }
  const meta = await db.get('meta', 'device');
  const ops = [];
  let key = cacheKey;
  if (change.newId && change.newId !== meta.id) {
    // A new id after an unusable auth seed ([DEV-5]): its own cache key, from its own device half.
    key = change.newCacheKey ?? (await keysFor(core, meta, change.new)).cacheKey;
    meta.id = change.newId;
  }
  if (!meta.strict) meta.cache = await sealCache(key, change.new);
  ops.push(['put', 'meta', 'device', meta]);
  if (change.kit) ops.push(['put', 'meta', 'kitauth', { key: change.kit.auth }]); // sent at the next sign-in
  ops.push(['put', 'meta', 'rootcard', { at: now() }]); // the new password was just typed ([UNL-3])
  change.done = now();
  const drop = meta.strict && !cfg?.registered;
  await keepChange(drop ? undefined : change, ops, key);
  cacheKey = key;
  if (drop) {
    change.old.fill(0);
    change.new.fill(0);
    change = undefined;
  }
  $('rekey').hidden = true;
  status(change?.kit || !change
    ? 'The master password was changed. Unlock your other devices once: each asks for the new password.'
    : 'This device now uses the new master password.');
  if (api) api.drop(); // the next sign-in replaces the auth key at the server
  scheduleSync(0);
}

/**
 * [PW-12], [SRV-22]: the server still knows this device by `old`, its keys from the old half: register the current
 * keys in their place, signed by `old`, and sign in again with them. A new id is registered and the old one removed.
 */
async function replaceAuth(s, account, old) {
  await s.registerPassword('approver', account, old, device.id, device.authPublic);
  if (b64(old.id) !== b64(device.id)) {
    const { challenge } = await s.call('POST', '/challenge', { account });
    const sig = b64(old.signRemove(account, old.id, unb64(challenge), s.origin));
    await s.call('POST', `/devices/${b64(old.id)}/remove`, { nonce: challenge, sig }).catch(() => {});
  }
  s.drop();
  await s.login(account, device);
  serverKey = device;
  change.auth = true;
  const meta = await db.get('meta', 'device');
  if (meta.strict) {
    // Strict mode keeps no R once the server has the new key ([PW-9], [PW-12]).
    change.old.fill(0);
    change.new.fill(0);
    change = undefined;
    for (const o of others) o.free();
    others = [];
  }
  await keepChange(change);
}

/** [PW-11]: the user gave the new password of a change made elsewhere: keep the record, then rekey. */
async function startRekey(r) {
  settling = true; // no other step runs while this one does
  const meta = await db.get('meta', 'device');
  let halves;
  const { device: newKeys, id, cacheKey: newKey } = await keysFor(core, meta, r, (x, d) => { halves = { r: b64(x), d: b64(d) }; });
  const old = heldR ?? change.new; // the half this device's keys come from now
  change = { v: 1, old: old.slice(), new: r, oldId: b64(device.id), newId: id, newCacheKey: id !== meta.id ? newKey : undefined };
  await keepChange(change);
  others.push(newKeys);
  await rekeyHead();
  await startKeeper(halves); // autofill opens the store with the new keys
  $('rekey').hidden = true;
  await runSync(); // [PW-12]: the change completes once the server holds the head
  settling = false;
  await settle();
}

$('rekey-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  try {
    const r = typedR(core, f.password.value, JSON.parse(store.head()).account, store); // checked against `seed`
    f.password.value = '';
    await startRekey(r);
  } catch (e) {
    settling = false;
    status(`${S1_ERRORS[e.message] ?? e.message}`);
  } finally {
    f.password.value = '';
  }
});
$('rekey-later').addEventListener('click', () => {
  $('rekey').hidden = true;
  status('This device keeps working with its old keys and asks again at the next unlock.');
});

let pwChange; // { r, r2, box, auth } while the new kit is shown ([PW-8])
function hidePwChange() {
  pwChange?.r.fill(0);
  pwChange?.r2.fill(0);
  pwChange = undefined;
  dropKitSheet();
  $('pw-kit-code').textContent = '';
  $('pw-change-show').hidden = true;
  $('pw-change').hidden = false;
  $('pw-change').reset();
}

$('pw-change').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  let r;
  let r2;
  try {
    const account = JSON.parse(store.head()).account;
    // [PW-8]: only on a device that uses the current password, with the newest head (synced first).
    if (change && !change.done) throw new Error('an earlier change is still being finished; sync and try again');
    if (unopened.size > 0) throw new Error('a store did not open on this device; the change waits until every store opens');
    if (openIds().some((sid) => !equal(device.seedPin, seedOf(entry(sid).store)))) { // [CLI-15] 4: in every store
      throw new Error('this device does not use the current master password yet; enter the new one first');
    }
    if (f.next.value !== f.again.value) throw new Error('The new passwords are not the same.');
    status('Checking your master password…');
    await runSync();
    r = typedR(core, f.current.value, account, store); // [PW-4]: checked against `seed`
    core.passwordCheck(f.next.value); // [PW-3]
    r2 = core.seedFromPassword(f.next.value, account);
    if (same(core, r, r2)) throw new Error('The new password is the same as the current one.');
    let kit = core.kitGenerate(random);
    let auth;
    for (let n = 0; !auth; n++) {
      try {
        auth = b64(core.kitAuth(kit, r2, account)); // [KIT-5]: an unusable auth seed means another kit
      } catch (e) {
        if (e.message !== 'bad_key' || n > 8) throw e;
        kit = core.kitGenerate(random);
      }
    }
    pwChange = { r, r2, box: b64(core.kitBox(kit, r2, account)), auth };
    r = r2 = undefined;
    $('pw-kit-code').textContent = kitSheet(kit, account);
    f.hidden = true;
    $('pw-change-show').hidden = false;
    status('');
  } catch (e) {
    r?.fill(0);
    r2?.fill(0);
    status(`Could not change the master password: ${S1_ERRORS[e.message] ?? e.message}`);
  } finally {
    f.current.value = '';
    f.next.value = '';
    f.again.value = '';
  }
});
$('pw-change-cancel').addEventListener('click', () => { hidePwChange(); status('Nothing was changed.'); });
$('pw-change-confirm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  if (!pwChange) return;
  try {
    const meta = await db.get('meta', 'device');
    status('Confirm with your passkey…');
    let halves;
    const { device: newKeys, id, cacheKey: newKey } = await keysFor(core, meta, pwChange.r2, (x, d) => { halves = { r: b64(x), d: b64(d) }; });
    change = {
      v: 1, old: pwChange.r.slice(), new: pwChange.r2.slice(), oldId: b64(device.id), newId: id,
      kit: { box: pwChange.box, auth: pwChange.auth }, newCacheKey: id !== meta.id ? newKey : undefined,
    };
    hidePwChange();
    settling = true; // no other step runs while this one does
    await keepChange(change); // [PW-9]: from here on every step can be repeated
    others.push(newKeys);
    await passwordHead();
    await startKeeper(halves);
    status('Changing the master password…');
    await runSync();
    settling = false;
    await settle();
  } catch (e) {
    settling = false;
    status(`The master password change could not finish now (${S1_ERRORS[e.message] ?? e.message}). It continues at the next unlock.`);
  }
});

// Revoke a device ([ROT-1]) in every store ([CLI-15] 4): rotate the keys here, then sync, which uploads the new epochs
// and removes the device at the server ([SRV-4]). Offline, a rotation waits in `revoke:<store>` and is made again if
// the server moved on.
async function revoke(id, label) {
  try {
    const sids = openIds().filter((sid) => JSON.parse(entry(sid).store.body()).devices[id]);
    // Every store this device holds is marked, also one that does not list the device yet (an approval still waiting to
    // be carried there is then not carried) or did not open here (it loses the device when it opens) ([CLI-15] 1, 4).
    for (const sid of [...openIds(), ...unopened]) {
      const pending = (await db.get('meta', `revoke:${sid}`)) ?? [];
      await db.put('meta', `revoke:${sid}`, [...new Set([...pending, id])]);
    }
    await rotateHere(sids, [id]);
    status(`${label} was removed and ${sids.length > 1 ? 'every store has' : 'the store has'} a new key.`
      + (unopened.size > 0 ? ' A store that did not open here is changed once it opens.' : ''));
    await runSync();
  } catch (e) {
    status(`Could not remove the device: ${e.message}`);
  }
}

function render() {
  const q = $('search').value;
  const list = $('items');
  list.replaceChildren();
  const filter = $('filter').value;
  const checked = health(items, now(), breachCounts());
  $('breach-bar').hidden = !filter.startsWith('health:');
  const fits = (id, it) => filter.startsWith('health:') ? inHealthFilter(checked.get(id), filter) : inFilter(it, filter);
  const type = $('type-filter').value;
  const shown = [...items].filter(([id, it]) => TYPES[it.type] && (!type || it.type === type) && matches(it, q) && fits(id, it))
    .sort(([, a], [, b]) => compare(a, b));
  shownIds = shown.map(([id]) => id);
  for (const id of selected) if (!items.has(id)) selected.delete(id);
  for (const [id, item] of shown) {
    const li = document.createElement('li');
    li.className = 'row';
    li.dataset.id = id;
    li.classList.toggle('active', id === viewing && !selecting);
    const title = item.fields.title ?? '(untitled)';
    const open = button(title, () => (selecting ? toggle(id) : show(id)), 'link');
    if (selecting) {
      // [FLD-10]: a checkbox per row; the title toggles it too.
      const box = Object.assign(document.createElement('input'), { type: 'checkbox', checked: selected.has(id) });
      box.setAttribute('aria-label', `Select ${title}`);
      box.addEventListener('change', () => toggle(id, box.checked));
      li.append(box);
      li.classList.toggle('selected', selected.has(id));
    }
    const text = document.createElement('span');
    text.className = 'text';
    const sub = document.createElement('span');
    sub.className = 'sub';
    sub.textContent = subtitle(item) || TYPES[item.type].label;
    text.append(open, sub);
    li.append(avatar(item), text);
    if (isConflict(item)) {
      // [FLD-6]: a conflict copy carries a visible mark until it is deleted or edited.
      const mark = document.createElement('span');
      mark.className = 'conflict';
      mark.textContent = 'Conflict copy';
      mark.title = `Another device changed this item at the same time. This is the version that was replaced (${new Date(item.fields.conflict.at * 1000).toLocaleString()}).`;
      li.append(mark);
    }
    // [FLD-9]: only a reused password marks the row; weak and old ones show in the item and the filters, so a list of
    // imported logins is not a wall of warnings.
    const problems = healthLabels(checked.get(id));
    if (checked.get(id)?.reused) {
      const mark = Object.assign(document.createElement('span'), { className: 'health', title: problems.join('. ') });
      mark.append(icon('warn'));
      mark.setAttribute('role', 'img');
      mark.setAttribute('aria-label', problems.join('. '));
      li.append(mark);
    }
    if (!selecting && item.type === 'login') {
      const actions = document.createElement('span');
      actions.className = 'actions';
      if (item.fields.username) actions.append(iconButton('user', 'Copy username', () => copy(item.fields.username)));
      if (item.fields.password) actions.append(iconButton('key', 'Copy password', () => copy(item.fields.password)));
      if (item.fields.totp) actions.append(iconButton('timer', 'Copy code', () => copyTotp(item)));
      if (actions.childElementCount) li.append(actions);
    }
    list.append(li);
  }
  $('count').textContent = shown.length === items.size
    ? (items.size === 1 ? '1 item' : `${items.size} items`)
    : `${shown.length} of ${items.size}`;
  if (shown.length === 0) {
    const li = document.createElement('li');
    li.className = 'sub';
    li.textContent = items.size === 0 ? 'No items yet. Choose New to add your first login.' : 'Nothing matches.';
    // A new user's passwords are somewhere else: the way in is one click away, not three levels down in Settings.
    if (items.size === 0) {
      li.classList.add('first-run');
      li.append(button('Import from another password manager', () => {
        $('import').open = true;
        showSettings(true);
        $('import').scrollIntoView();
      }));
    }
    list.append(li);
  }
  if (!$('codes').hidden) renderCodes();
  renderSelection();
  if (viewing) {
    // A sync or another change may have replaced or removed the item shown.
    const cur = items.get(viewing);
    if (!cur) closeDetail();
    else if (cur !== viewed) show(viewing, false);
  }
}

// [FLD-10]: select several items and move or delete them at once.
function setSelecting(on) {
  selecting = on;
  selected.clear();
  $('select-toggle').setAttribute('aria-pressed', String(on));
  $('select-toggle').textContent = on ? 'Done' : 'Select';
  $('select-bar').hidden = !on;
  if (on) {
    closeEditor();
    closeDetail();
    if (!$('codes').hidden) $('codes-toggle').click();
  }
  if (store) render();
}

function toggle(id, on = !selected.has(id)) {
  if (on) selected.add(id);
  else selected.delete(id);
  render();
}

function renderSelection() {
  if (!selecting) return;
  const n = selected.size;
  $('select-count').textContent = n === 1 ? '1 selected' : `${n} selected`;
  const all = shownIds.length > 0 && shownIds.every((id) => selected.has(id));
  $('select-all').textContent = all ? 'Clear shown' : 'Select all shown';
  $('select-all').disabled = shownIds.length === 0;
  $('move').disabled = n === 0;
  $('delete-selected').disabled = n === 0;
  delete $('delete-selected').dataset.armed; // a changed selection asks again
  $('delete-selected').textContent = n ? `Delete ${n}` : 'Delete';
}

$('select-toggle').addEventListener('click', () => setSelecting(!selecting));
$('select-all').addEventListener('click', () => {
  const all = shownIds.every((id) => selected.has(id));
  for (const id of shownIds) {
    if (all) selected.delete(id);
    else selected.add(id);
  }
  render();
});

$('move').addEventListener('click', async () => {
  const folder = $('move-to').value;
  const ids = [...selected];
  let moved = 0;
  let failed = false;
  let name;
  try {
    await changeStore(async (e, sid) => {
      const folders = JSON.parse(e.store.body()).folders ?? {};
      name = folder ? folders[folder]?.name : undefined;
      const changed = new Map();
      try {
        for (const id of ids) {
          const item = e.items.get(id);
          if (!item) continue;
          const next = moveTo(item, folder, folders, now());
          if (!next) continue;
          const rec = e.store.putItem(unb64(id), JSON.stringify(next), random);
          changed.set(id, rec);
          e.records.set(id, rec);
          e.items.set(id, JSON.parse(e.store.read(rec)));
          moved++;
        }
      } catch (err) {
        failed = true;
        status(`Move stopped after ${moved} items: ${err.message}`);
      }
      await commit(e, sid, changed); // one commit for the batch
    });
  } catch (e) {
    status(`The move could not be saved: ${e.message}`);
    return;
  }
  if (!failed) {
    status(`${moved === 1 ? '1 item' : `${moved} items`} moved ${name ? `to ${name}` : 'out of their folders'}.`);
  }
  selected.clear();
  render();
  if (moved) scheduleSync();
});

$('delete-selected').addEventListener('click', async (ev) => {
  const n = selected.size;
  // Two clicks instead of a modal dialog; the second names how many go.
  if (!ev.target.dataset.armed) {
    ev.target.dataset.armed = '1';
    ev.target.textContent = `Click again to delete ${n === 1 ? '1 item' : `${n} items`}`;
    return;
  }
  delete ev.target.dataset.armed;
  const ids = [...selected];
  const gone = [];
  let failed = false;
  try {
    await changeStore(async (e, sid) => {
      try {
        for (const id of ids) {
          if (!e.items.has(id)) continue;
          e.store.removeItem(unb64(id));
          gone.push(id);
        }
      } catch (err) {
        failed = true;
        status(`Delete stopped after ${gone.length} items: ${err.message}`);
      }
      await commit(e, sid, new Map(gone.map((id) => [id, null]))); // one commit for the batch, with the records it drops
      for (const id of gone) {
        e.records.delete(id);
        e.items.delete(id);
      }
    });
  } catch (e) {
    status(`The delete could not be saved: ${e.message}`);
    return;
  }
  if (!failed) status(gone.length === 1 ? '1 item deleted.' : `${gone.length} items deleted.`);
  selected.clear();
  render();
  if (gone.length) scheduleSync();
});

// The one-time code view ([TOT-2], [CLI-4]): every login with a TOTP that matches the search, its live code and the
// seconds left; a click copies it. Codes are computed each second while the view is open and dropped when it closes.
function renderCodes() {
  const q = $('search').value;
  const list = $('code-list');
  const rows = [...items].filter(([, it]) => it.type === 'login' && it.fields.totp && matches(it, q))
    .sort(([, a], [, b]) => compare(a, b))
    .map(([id, item]) => {
      const li = document.createElement('li');
      li.className = 'code-row';
      const name = document.createElement('span');
      name.textContent = item.fields.title ?? '(untitled)';
      const sub = document.createElement('span');
      sub.className = 'sub';
      sub.textContent = item.fields.username ?? '';
      const code = button('······', () => copyCode(item), 'code');
      code.dataset.id = id;
      const left = document.createElement('span');
      left.className = 'sub left';
      const text = document.createElement('span');
      text.className = 'text';
      text.append(name, sub);
      li.append(avatar(item), text, left, code);
      return li;
    });
  if (rows.length === 0) {
    const li = document.createElement('li');
    li.className = 'sub';
    li.textContent = q ? 'No login with a one-time code matches.' : 'No login has a one-time code yet.';
    rows.push(li);
  }
  list.replaceChildren(...rows);
  tickCodes();
}

const copyCode = copyTotp;

async function tickCodes() {
  const t = now();
  for (const li of $('code-list').querySelectorAll('.code-row')) {
    const b = li.querySelector('button.code');
    const item = items.get(b.dataset.id);
    if (!item) continue;
    try {
      const { code, remaining } = await totpCode(core, item.fields.totp, t);
      b.textContent = `${code.slice(0, Math.ceil(code.length / 2))} ${code.slice(Math.ceil(code.length / 2))}`;
      li.querySelector('.left').textContent = `${remaining} s`;
    } catch {
      // [TOT-1]: a setup the core does not accept gets a way to its editor instead of a code.
      if (!li.querySelector('.fix')) {
        b.hidden = true;
        li.querySelector('.left').replaceChildren(button('Fix setup', () => edit(b.dataset.id), 'fix danger'));
      }
    }
  }
}

$('codes-toggle').addEventListener('click', () => {
  const show = $('codes').hidden;
  if (show && selecting) setSelecting(false);
  $('codes').hidden = !show;
  $('items').hidden = show;
  $('codes-toggle').setAttribute('aria-pressed', String(show));
  clearInterval(codesTimer);
  if (show) {
    renderCodes();
    codesTimer = setInterval(tickCodes, 1000);
  } else {
    $('code-list').replaceChildren();
  }
});

function fieldRow(f, value) {
  const label = document.createElement('label');
  label.textContent = `${f.label} `;
  const input = document.createElement(f.multiline ? 'textarea' : 'input');
  input.name = f.name;
  input.autocomplete = 'off';
  input.value = value ?? '';
  if (f.multiline) input.rows = 3;
  if (f.kind === 'url') {
    // [ITM-4]: one address per line, e.g. both example.com and www.example.com; *.example.com for the whole site.
    input.rows = 2;
    input.spellcheck = false;
    input.placeholder = 'example.com\nwww.example.com';
    input.title = 'One address per line. Start a line with *. (as in *.example.com) to fill on every page of that site, '
      + 'its subdomains included, over https.';
  }
  if (f.secret && f.multiline) {
    // [FLD-4]: a hidden key block is masked until shown.
    input.className = 'secret masked';
    input.rows = 6;
    input.spellcheck = false;
  } else if (f.secret) {
    input.type = 'password';
    input.className = 'secret';
  } else if (!f.multiline) {
    input.type = f.kind === 'url' ? 'url' : 'text';
  }
  label.append(input);
  const tools = document.createElement('span');
  tools.className = 'tools';
  if (f.secret && f.multiline) tools.append(button('Show', (e) => {
    const hidden = input.classList.toggle('masked');
    e.target.textContent = hidden ? 'Show' : 'Hide';
  }));
  else if (f.secret) tools.append(button('Show', (e) => {
    input.type = input.type === 'password' ? 'text' : 'password';
    e.target.textContent = input.type === 'password' ? 'Show' : 'Hide';
  }));
  if (f.generate) tools.append(button('Generate', () => { input.value = generatePassword(); }));
  if (f.kind === 'totp') {
    // [TOT-3]: a new key, for a service that lets the user set one up; the form's title and username label it.
    // Offered only while the field is empty, so an existing key is not replaced by accident.
    const newKey = button('New key', () => {
      const form = $('editor');
      input.value = core.totpGenerate(form.elements.title.value, form.elements.username?.value ?? '', random);
      input.dispatchEvent(new Event('input'));
    });
    newKey.classList.add('new-key');
    newKey.hidden = !!input.value.trim();
    input.addEventListener('input', () => { newKey.hidden = !!input.value.trim(); });
    tools.append(newKey);
    const shown = document.createElement('span');
    shown.id = 'totp-now';
    shown.className = 'secret';
    tools.append(' ', shown);
    input.addEventListener('input', () => showCode(input.value));
  }
  // Copy shows only where there is something to copy (style.css, by :placeholder-shown).
  if (!input.placeholder) input.placeholder = ' ';
  tools.append(button('Copy', () => copy(input.value), 'copy-value'));
  label.append(tools);
  if (f.kind === 'url') {
    const hint = Object.assign(document.createElement('small'), { className: 'hint' });
    hint.textContent = 'One per line. *.example.com fills on every page of example.com and its subdomains, over https.';
    label.append(hint);
  }
  return label;
}

// An editable custom field ([FLD-3]): name, value, and whether it is secret ([FLD-4]).
function customRow({ name = '', value = '', secret = false } = {}) {
  const row = document.createElement('div');
  row.className = 'custom';
  const n = document.createElement('input');
  n.className = 'c-name';
  n.placeholder = 'Name';
  n.autocomplete = 'off';
  n.value = name;
  const v = document.createElement('input');
  v.className = 'c-value';
  v.placeholder = 'Value';
  v.autocomplete = 'off';
  v.value = value;
  v.type = secret ? 'password' : 'text';
  const lab = document.createElement('label');
  lab.className = 'sub';
  const sec = document.createElement('input');
  sec.type = 'checkbox';
  sec.className = 'c-secret';
  sec.checked = secret;
  sec.addEventListener('change', () => { v.type = sec.checked ? 'password' : 'text'; });
  lab.append(sec, ' Secret');
  row.append(n, v, lab,
    button('Show', (e) => {
      if (!sec.checked) return;
      v.type = v.type === 'password' ? 'text' : 'password';
      e.target.textContent = v.type === 'password' ? 'Show' : 'Hide';
    }),
    button('Copy', () => copy(v.value), 'copy-value'),
    button('Remove', () => row.remove()));
  return row;
}

const customValues = () => [...$('custom').querySelectorAll('.custom')].map((r) => ({
  name: r.querySelector('.c-name').value,
  value: r.querySelector('.c-value').value,
  secret: r.querySelector('.c-secret').checked,
}));

// The live code under the TOTP field while the editor is open ([TOT-2]).
function showCode(value) {
  clearInterval(totpTimer);
  const tick = async () => {
    const el = $('totp-now');
    if (!el) return clearInterval(totpTimer);
    if (!value.trim()) { el.textContent = ''; return; }
    try {
      const uri = JSON.parse(core.totpParse(value)).uri;
      const { code, remaining } = await totpCode(core, uri, now());
      el.textContent = `${code} (${remaining} s)`;
    } catch {
      el.textContent = 'not a valid key';
    }
  };
  tick();
  totpTimer = setInterval(tick, 1000);
}

// The detail view: an item read-only, as Proton Pass and others show it. Secret values ([FLD-4]) are not put into
// the page until the user reveals them, and are copied from memory. Addresses are links only for http and https
// and open only on a click ([ITM-5]).
function show(id, focus = true) {
  const item = items.get(id);
  if (!item) return closeDetail();
  if (focus) showSettings(false); // a refresh after a sync leaves Settings open
  if (editing) closeEditor(false);
  viewing = id;
  viewed = item;
  const def = TYPES[item.type];
  const folders = JSON.parse(store.body()).folders ?? {};
  $('detail-avatar').replaceChildren(avatar(item, true));
  $('detail-title').textContent = item.fields.title ?? '(untitled)';
  const folder = item.folder && folders[item.folder] ? ` · ${folders[item.folder].name}` : '';
  $('detail-sub').textContent = `${def?.label ?? item.type}${folder}`;
  $('detail-conflict').hidden = !isConflict(item);
  if (isConflict(item)) {
    $('detail-conflict').textContent = `Conflict copy: another device changed this item at the same time. This is the version that was replaced (${new Date(item.fields.conflict.at * 1000).toLocaleString()}). Keep what you need and delete the copy.`;
  }
  const problems = healthLabels(health(items, now(), breachCounts()).get(id)); // [FLD-9]
  $('detail-health').hidden = problems.length === 0;
  $('detail-health').replaceChildren(icon('warn'), ` ${problems.join(' · ')}`);
  const rows = [];
  for (const f of def?.fields ?? []) {
    if (f.kind === 'url') {
      const urls = (Array.isArray(item.fields.urls) ? item.fields.urls : []).filter((u) => typeof u?.url === 'string');
      if (urls.length) rows.push(detailUrls(f.label, urls));
    } else if (f.kind === 'totp') {
      if (item.fields.totp) rows.push(detailTotp(item));
    } else if (typeof item.fields[f.name] === 'string' && item.fields[f.name] !== '') {
      rows.push(detailRow(f.label, item.fields[f.name], { secret: f.secret, multiline: f.multiline }));
    }
  }
  for (const c of customFields(item)) rows.push(detailRow(c.name, c.value, { secret: c.secret }));
  if (item.fields.note) rows.push(detailRow('Note', item.fields.note, { secret: noteIsSecret(item.type), multiline: true }));
  if (rows.length === 0) {
    const empty = Object.assign(document.createElement('p'), { className: 'sub', textContent: 'This item has nothing more than its title.' });
    rows.push(empty);
  }
  $('detail-fields').replaceChildren(...rows);
  $('detail-dates').textContent = datesText(item); // [FLD-7]
  $('empty').hidden = true;
  $('editor').hidden = true;
  $('detail').hidden = false;
  $('open').classList.add('pane-open');
  for (const li of $('items').children) li.classList.toggle('active', li.dataset.id === id);
  if (focus) $('detail-edit').focus({ preventScroll: true });
}

function closeDetail() {
  viewing = viewed = undefined;
  clearInterval(detailTimer);
  $('detail').hidden = true;
  $('detail-fields').replaceChildren();
  $('detail-avatar').replaceChildren();
  if ($('editor').hidden) {
    $('empty').hidden = false;
    $('open').classList.remove('pane-open');
  }
  for (const li of $('items').children) li.classList.remove('active');
}

/** One field of the detail view: its label, its value (masked while secret) and Show and Copy. */
function detailRow(label, value, { secret = false, multiline = false } = {}) {
  const wrap = document.createElement('div');
  wrap.className = 'field';
  const dt = Object.assign(document.createElement('dt'), { textContent: label });
  const dd = document.createElement('dd');
  const v = document.createElement('span');
  v.className = `value${multiline ? ' multi' : ''}${secret ? ' secret' : ''}`;
  const mask = () => { v.textContent = '••••••••••••'; v.classList.add('masked'); };
  if (secret) mask();
  else v.textContent = value;
  const tools = document.createElement('span');
  tools.className = 'row-tools';
  if (secret) {
    const toggle = iconButton('eye', `Show ${label.toLowerCase()}`, () => {
      const hidden = v.classList.contains('masked');
      if (hidden) {
        v.textContent = value;
        v.classList.remove('masked');
      } else {
        mask();
      }
      toggle.replaceChildren(icon(hidden ? 'eyeOff' : 'eye'),
        Object.assign(document.createElement('span'), { className: 'vh', textContent: `${hidden ? 'Hide' : 'Show'} ${label.toLowerCase()}` }));
      toggle.title = `${hidden ? 'Hide' : 'Show'} ${label.toLowerCase()}`;
    });
    tools.append(toggle);
  }
  tools.append(iconButton('copy', `Copy ${label.toLowerCase()}`, () => copy(value)));
  dd.append(v, tools);
  wrap.append(dt, dd);
  return wrap;
}

function detailUrls(label, urls) {
  const wrap = document.createElement('div');
  wrap.className = 'field';
  const dt = Object.assign(document.createElement('dt'), { textContent: label });
  const dd = document.createElement('dd');
  const list = document.createElement('span');
  list.className = 'value links';
  for (const addr of urls) {
    // A whole-site address shows as `*.example.com/` ([ITM-4]) and links to its URL.
    const u = urlLine(addr);
    const href = linkFor(addr.url);
    const line = document.createElement('span');
    if (addr.match === 'site' && addr.url.startsWith('https://')) line.title = `Fills on every page of this site (${new URL(addr.url).hostname} and its subdomains, over https)`;
    if (href) {
      const a = Object.assign(document.createElement('a'), { href, textContent: u, target: '_blank', rel: 'noopener noreferrer' });
      a.referrerPolicy = 'no-referrer';
      line.append(a);
    } else {
      line.textContent = u;
    }
    list.append(line);
  }
  const tools = document.createElement('span');
  tools.className = 'row-tools';
  tools.append(iconButton('copy', urls.length === 1 ? 'Copy address' : 'Copy addresses', () => copy(urls.map((a) => a.url).join('\n'))));
  dd.append(list, tools);
  wrap.append(dt, dd);
  return wrap;
}

/** The live one-time code of a login ([TOT-2]); the key itself stays out of the page. */
function detailTotp(item) {
  const wrap = document.createElement('div');
  wrap.className = 'field';
  const dt = Object.assign(document.createElement('dt'), { textContent: 'One-time code' });
  const dd = document.createElement('dd');
  const v = document.createElement('span');
  v.className = 'value code';
  const left = document.createElement('span');
  left.className = 'left';
  const tools = document.createElement('span');
  tools.className = 'row-tools';
  tools.append(iconButton('copy', 'Copy code', () => copyTotp(item)));
  dd.append(v, left, tools);
  wrap.append(dt, dd);
  clearInterval(detailTimer);
  let first = true;
  const timer = setInterval(() => tick(), 1000);
  detailTimer = timer;
  async function tick() {
    if (!first && !wrap.isConnected) return clearInterval(timer);
    first = false;
    try {
      const { code, remaining } = await totpCode(core, item.fields.totp, now());
      const half = Math.ceil(code.length / 2);
      v.textContent = `${code.slice(0, half)} ${code.slice(half)}`;
      left.textContent = `${remaining} s`;
      left.classList.toggle('soon', remaining <= 5);
    } catch {
      v.textContent = 'not a valid key';
      left.textContent = '';
    }
    return undefined;
  }
  tick();
  return wrap;
}

function edit(id, type) {
  showSettings(false);
  const item = id ? items.get(id) : undefined;
  if (viewing) {
    clearInterval(detailTimer);
    viewing = viewed = undefined;
    $('detail').hidden = true;
    $('detail-fields').replaceChildren();
  }
  $('empty').hidden = true;
  $('open').classList.add('pane-open');
  editing = { id, type: item?.type ?? type };
  const def = TYPES[editing.type];
  const form = $('editor');
  form.reset();
  $('editor-title').textContent = item ? `Edit ${def.label.toLowerCase()}` : `New ${def.label.toLowerCase()}`;
  $('dates').textContent = datesText(item); // [FLD-7]
  $('health').textContent = id ? healthLabels(health(items, now(), breachCounts()).get(id)).join(' · ') : ''; // [FLD-9]
  form.elements.title.value = item?.fields.title ?? '';
  form.elements.note.value = item?.fields.note ?? '';
  const folders = JSON.parse(store.body()).folders ?? {};
  // A new item starts in the folder the list shows; a folder that no longer exists reads as none ([FLD-8]).
  const folder = item ? item.folder : $('filter').value;
  form.elements.folder.value = folder && folders[folder] ? folder : '';
  form.elements.note.className = noteIsSecret(editing.type) ? 'secret' : '';
  $('fields').replaceChildren(...def.fields.map((f) => fieldRow(f, f.kind === 'url' ? urlLines(item?.fields ?? {}) : item?.fields[f.name])));
  $('custom').replaceChildren(...customFields(item).map(customRow));
  if (editing.type === 'login') showCode(item?.fields.totp ?? '');
  $('delete').hidden = !item;
  $('delete').textContent = 'Delete';
  form.hidden = false;
  form.elements.title.focus();
}

/** Close the editor; back to the item it edited, if any and `back`, or to the empty pane. */
function closeEditor(back = true) {
  const was = editing?.id;
  editing = undefined;
  clearInterval(totpTimer);
  $('editor').reset();
  $('fields').replaceChildren();
  $('custom').replaceChildren();
  $('editor').hidden = true;
  if (back && was && items.has(was)) show(was);
  else if (back) closeDetail();
}

/**
 * Commit the store `e` (an [`entry`]) and keep the new head together with the item records it changed (`id → record`, or `null`
 * for a removed item) and their changed-item marks, in one transaction (SY5, [CLI-8]).
 */
async function commit(e, sid, changed = new Map()) {
  const head = e.store.commit(random);
  if (head || changed.size > 0) await saveChange(sid, head, changed);
}

let pw = false; // whether this is a password identity ([S1-2]); set at unlock

// What the secret behind R is called on this page, and what only one kind of identity shows.
function applySource(account) {
  $('account-id').textContent = pw ? account : '';
  for (const el of document.querySelectorAll('.secret-name')) el.textContent = secretName(pw);
  for (const el of document.querySelectorAll('.rootcard-only')) el.hidden = pw;
  for (const el of document.querySelectorAll('.password-only')) el.hidden = !pw;
  for (const el of document.querySelectorAll('.kit-group')) {
    el.hidden = pw;
    el.querySelector('input').required = !pw;
  }
}

// [SRV-22], [KIT-5]: the kit auth key of a password identity, sent once per server after a sign-in.
async function pushKitAuth() {
  const ka = await db.get('meta', 'kitauth');
  if (!pw || !ka || ka.sent === api.origin) return;
  const k = serverKey ?? device;
  await api.registerPassword('kit-key', JSON.parse(store.head()).account, k, k.id, unb64(ka.key));
  await db.put('meta', 'kitauth', { key: ka.key, sent: api.origin });
}

let rcSession; // the rootcard session of an unlock that asked for the password, until the device is confirmed

async function readR(meta) {
  if (isPassword(core, meta.account)) {
    // [PW-2]: a password identity derives R from the master password; nothing is fetched.
    const password = $('unlock').password.value;
    $('unlock').password.value = '';
    return core.seedFromPassword(password, meta.account);
  }
  // [UNL-2] strict mode, or the password is due ([RC-6], [UNL-3]): R from the rootcard vault with the password.
  const identity = await db.get('meta', 'identity');
  const s = await signIn({ base: identity.home, handle: identity.handle, password: $('unlock').password.value });
  $('unlock').password.value = '';
  rcSession = s;
  const value = s.seedValue();
  if (value === undefined) throw new Error('seed_missing'); // [RC-5]
  return core.seedFromValue(JSON.stringify(value));
}

// [RC-5]: the rootcard identity's current instance holds no seed. Ask before writing this device's R back: only the
// owner of the identity should receive it, so the user must know that they made the new instance themselves.
function askRestore() {
  $('seed-missing').hidden = false;
  return new Promise((resolve) => {
    const done = (yes) => {
      $('seed-missing').hidden = true;
      $('seed-write').onclick = null;
      $('seed-skip').onclick = null;
      resolve(yes);
    };
    $('seed-write').onclick = () => done(true);
    $('seed-skip').onclick = () => done(false);
  });
}

// [RC-6], [UNL-3]: whether this unlock needs the rootcard password. Online, the identity's log is fetched from its
// home and compared with the one this device confirmed; offline, only the interval applies.
async function passwordDue() {
  const meta = await db.get('meta', 'device');
  if (meta?.strict) return undefined; // strict mode asks every time anyway
  const identity = await db.get('meta', 'identity');
  const confirmed = await db.get('meta', 'rootcard');
  if (isPassword(core, meta.account)) {
    // [PW-6], [PW-7]: no instance and no log; only the interval, which keeps the password in the user's memory.
    return confirmed?.at !== undefined && now() - confirmed.at <= REENTRY_DAYS * 86400 ? undefined : 'interval';
  }
  let relation;
  let instance;
  try {
    const fresh = await fetchLog({ base: identity.home, account: identity.account });
    instance = fresh.state.instance?.hash;
    relation = confirmed?.events ? await compareLogs(confirmed.events, fresh.events) : undefined;
  } catch {
    // Offline or the home is unreachable: [UNL-1] step 3 applies only when online.
  }
  return passwordReason({ confirmed, relation, instance, now: now() });
}

// After the password: record the confirmation and, after a new instance, register the device at the sync server
// again with a rootcard proof ([SRV-4]).
async function confirmDevice(reason) {
  if (pw) {
    // The typed master password was checked against the cached R ([PW-4]).
    if (reason) await db.put('meta', 'rootcard', { at: now() });
    return;
  }
  const s = rcSession;
  rcSession = undefined;
  if (!s) return;
  try {
    await db.put('meta', 'rootcard', { events: s.log(), instance: s.instance(), at: now() });
    const identity = await db.get('meta', 'identity');
    if (s.home !== identity.home) await db.put('meta', 'identity', { ...identity, home: s.home });
    const cfg = await db.get('meta', 'sync');
    if (cfg?.registered && (reason === 'instance' || reason === 'fork')) {
      // A server that refuses now (busy, offline) does not keep the vault shut: it holds only ciphertext, and the
      // next sync that the server refuses asks for the rootcard password to register again.
      const reg = server(cfg.url);
      try {
        await reg.register(s, device);
        api = reg;
      } catch (e) {
        if (!(e instanceof SyncError) && e.name !== 'TypeError') throw e;
        unlockNote = `The sync server did not take this device back yet (${e.code ?? e.message}). Sync again later.`;
      }
    }
  } finally {
    await s.close().catch(() => {});
  }
}

$('unlock').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  if (unlocking || store) return; // one unlock at a time, and none over an open vault
  unlocking = true;
  const gen = locks;
  const allowed = askFirefox({ passkey: true });
  // [CLI-3]: a lock meanwhile (the screen locked) stops the unlock instead of being lost.
  const stillHere = () => { if (locks !== gen) throw new Error('locked_meanwhile'); };
  let opened;
  let shown = false;
  const given = half; // for this unlock only
  half = undefined;
  try {
    await allowed;
    core = await loadCore();
    status('Unlocking…');
    const { account } = (await db.get('meta', 'device')) ?? {};
    // Set up means a device and a store: a setup left before its kit was confirmed is started again ([KIT-2]).
    if (!account || (await db.all('heads')).length === 0) throw new Error('not_set_up');
    pw = isPassword(core, account);
    applySource(account);
    const reason = await passwordDue();
    if (reason && !$('unlock').password.value) {
      $('strict-pw').hidden = false;
      $('unlock').password.focus();
      status(pw ? `Enter your master password (asked every ${REENTRY_DAYS} days).` : REASONS[reason]);
      return;
    }
    let restore;
    let halves;
    let typed;
    ({ device, restore, others, cacheKey, change, r: heldR, typed } = await unlockDevice(readR, {
      half: given, forceR: !!reason, keep: (r, d) => { halves = { r: b64(r), d: b64(d) }; },
    }));
    if (restore) {
      status('');
      if (await askRestore()) {
        status('Writing the key back to your rootcard identity…');
        await rcSession.writeSeed(restore); // [RC-3] with this device's R
        await confirmDevice(reason);
      } else {
        // Not confirmed: the next unlock asks again.
        await rcSession?.close().catch(() => {});
        rcSession = undefined;
      }
    } else if (!pw) {
      await confirmDevice(reason);
    }
    if (!(await db.get('meta', 'device')).strict) $('strict-pw').hidden = true;
    const heads = await db.all('heads');
    if (heads.length === 0) throw new Error('no store');
    // [UNL-1] step 4, [CLI-15] 1: every store this device holds, with the keys of either half during a change ([PW-9]);
    // the one selected last is shown.
    // A store that does not open (damaged, or at a password this device does not hold) does not lock out the
    // others: it is left as saved and reported. Unlock fails only when none opens.
    opened = new Map();
    let failure;
    for (const head of heads) {
      try {
        opened.set(JSON.parse(head).store, openAs(head));
      } catch (e) {
        failure ??= e;
        unopened.add(JSON.parse(head).store);
      }
    }
    if (opened.size === 0) {
      const e = failure;
      // [PW-11]: in strict mode a typed password that opens nothing here may be the new one of a change made on
      // another device. Keep it, and ask for the previous one once.
      if (pw && (await db.get('meta', 'device')).strict && e.message === 'unlock_failed' && !strictNew) {
        strictNew = heldR;
        heldR = undefined;
        throw new Error('strict_new');
      }
      throw e;
    }
    const last = await db.get('meta', 'selected');
    storeId = opened.has(last) ? last : [...opened.keys()][0];
    // [PW-11]: at a re-entry, a typed password that is not this device's is accepted only as the stores' new one.
    if (typed) {
      if (!equal(core.seedPin(typed), unb64(JSON.parse(opened.get(storeId).body()).seed))) {
        typed.fill(0);
        for (const s of opened.values()) s.free();
        throw new Error('wrong_password');
      }
      strictNew = typed;
    }
    // [UNL-3]: a typed master password counts as entered only once it is known to be the right one.
    if (pw) await confirmDevice(reason);
    const saved = new Map(); // store id → its records, after catch-up
    for (let [sid, s] of opened) {
      // Earlier versions kept a pending kit's box here in the clear; the mark is enough ([HED-12], #82).
      if (typeof (await db.get('meta', `kit:${sid}`)) === 'string') await db.put('meta', `kit:${sid}`, true);
      let recs = await savedRecords(sid);
      // [CLI-15] 4: a device change that ended half-way is finished here, also without sync.
      try {
        recs = (await catchUp({ store: s, storeId: sid, records: recs }, { store: (x) => opened.get(x) }, now())) ?? recs;
      } catch {
        // Tried again at the next sync, from what this device saved.
        s.free();
        try {
          s = openAs(await db.get('heads', sid));
        } catch {
          opened.delete(sid);
          unopened.add(sid);
          continue;
        }
        opened.set(sid, s);
        recs = await savedRecords(sid);
      }
      saved.set(sid, recs);
    }
    if (opened.size === 0) throw failure ?? new Error('unlock_failed');
    if (!opened.has(storeId)) storeId = [...opened.keys()][0];
    stillHere(); // from here on `lock` closes the stores
    for (const [sid, s] of opened) {
      if (sid === storeId) {
        store = s;
        records = saved.get(sid);
      } else {
        const read = readItems(s, saved.get(sid));
        otherStores.set(sid, { store: s, records: saved.get(sid), items: read.items, unreadable: read.unreadable });
      }
    }
    if (unopened.size > 0) {
      const one = unopened.size === 1;
      unlockNote = `${one ? 'One store' : `${unopened.size} stores`} did not open on this device and ${one ? 'is' : 'are'} `
        + `left as saved. A master password change or a move to another server waits until ${one ? 'it opens' : 'they open'}.`;
    }
    opened = undefined;
    decryptAll();
    await startKeeper(halves);
    halves = undefined;
    stillHere();
    unlocking = false; // unlocked: what follows may wait for a sync, and a lock now is an ordinary one
    shown = true;
    $('locked').hidden = true;
    $('open').hidden = false;
    status([unreadableNote, unlockNote].filter(Boolean).join(' '));
    unlockNote = '';
    render();
    renderDevices();
    touch();
    showFill().catch(() => {}); // what the popup asked to unlock for, without waiting for the sync
    await showSync();
    await showBackup();
    await refreshMode();
    await settle();
    scheduleSync(0);
    await takeSave();
  } catch (e) {
    if (shown && locks !== gen) return; // locked since, and maybe unlocked again: that one is not this one's to end
    await rcSession?.close().catch(() => {});
    rcSession = undefined;
    if (e.message === 'locked_meanwhile') {
      for (const s of opened?.values() ?? []) s.free();
      keeper({ kind: 'lock' }); // it may have got the halves after the lock
    }
    lock();
    const wrong = pw && ['wrong_password', 'unlock_failed'].includes(e.message);
    if (e.message !== 'strict_new' && e.message !== 'wrong_password') {
      strictNew?.fill(0);
      strictNew = undefined;
    }
    status(e.message === 'not_set_up'
      ? 'Rootpass is not set up in this browser yet, or its setup was not finished. Choose Set up in the toolbar button.'
      : e.message === 'locked_meanwhile'
      ? 'Rootpass was locked during the unlock (the screen locked, or the computer was not used). Unlock again.'
      : e.message === 'passkey_host'
      ? HOST_HELP
      : e.message === 'seed_missing_here'
      ? 'Your rootcard identity no longer holds the Rootpass key (a new rootcard instance). Unlock on a device that is not in strict mode to write it back.'
      : e.message === 'strict_new'
        ? 'That password does not open this device. If you changed the master password on another device, unlock once with the previous one; this device then moves to the new one.'
        : `Unlock failed: ${wrong ? S1_ERRORS.wrong_password : S1_ERRORS[e.message] ?? e.message}`);
  } finally {
    given?.fill(0);
    if (!shown) unlocking = false; // a later unlock may be running by now
  }
});

$('editor').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const was = editing;
  if (!was || was.saving) return; // a second click while the first waits for its turn
  const values = Object.fromEntries(new FormData(ev.target));
  let build;
  try {
    if (values.totp?.trim()) {
      try {
        values.totp = JSON.parse(core.totpParse(values.totp)).uri; // [TOT-1]: stored normalized
      } catch {
        throw new Error('One-time code: paste an otpauth:// link or the setup key the site shows.');
      }
    }
    const custom = customValues();
    build = (its) => buildItem(was.type, values, now(), was.id ? its.get(was.id) : undefined, custom,
      { folder: values.folder }, (o) => core.siteOf(o));
    build(items); // a mistake in the form shows at once
  } catch (e) {
    status(e.message);
    return;
  }
  try {
    was.saving = true;
    await changeStore(async (e, sid) => {
      const rec = e.store.putItem(was.id ? unb64(was.id) : new Uint8Array(), JSON.stringify(build(e.items)), random);
      const id = JSON.parse(rec).id;
      const read = JSON.parse(e.store.read(rec));
      await commit(e, sid, new Map([[id, rec]]));
      e.records.set(id, rec);
      e.items.set(id, read);
      // Another store or item may be open by now.
      if (storeId !== sid) return;
      const open = editing === was;
      if (open) closeEditor(false);
      render();
      if (open) show(id);
    });
    status('Saved.');
    scheduleSync();
  } catch (e) {
    status(`Save failed: ${e.message}`);
  } finally {
    was.saving = false;
  }
});

$('delete').addEventListener('click', async (ev) => {
  // Two clicks instead of a modal dialog.
  if (ev.target.textContent === 'Delete') {
    ev.target.textContent = 'Click again to delete';
    return;
  }
  const was = editing;
  if (!was || was.saving) return;
  const { id } = was;
  try {
    was.saving = true;
    await changeStore(async (e, sid) => {
      e.store.removeItem(unb64(id));
      await commit(e, sid, new Map([[id, null]]));
      e.records.delete(id);
      e.items.delete(id);
      if (storeId !== sid) return;
      if (editing === was) closeEditor(false);
      if (!editing) closeDetail();
      render();
    });
    status('Deleted.');
    scheduleSync();
  } catch (e) {
    status(`Delete failed: ${e.message}`);
  } finally {
    was.saving = false;
  }
});

for (const [type, def] of Object.entries(TYPES)) {
  const o = document.createElement('option');
  o.value = type;
  o.textContent = def.label;
  $('new-type').append(o);
  $('type-filter').append(Object.assign(document.createElement('option'), { value: type, textContent: def.label }));
}
$('type-filter').addEventListener('change', render);
$('new').addEventListener('click', () => edit(undefined, $('new-type').value));
$('cancel').addEventListener('click', () => closeEditor());
$('search').addEventListener('input', render);
$('detail-edit').addEventListener('click', () => viewing && edit(viewing));
$('detail-back').append(icon('back'));
$('detail-back').addEventListener('click', () => closeDetail());

// Settings: a view of their own that replaces the list and the item until Done or the Settings button again.
function showSettings(on) {
  $('settings').hidden = !on;
  $('workspace').hidden = on;
  $('settings-toggle').setAttribute('aria-pressed', String(on));
  if (on) window.scrollTo({ top: 0 });
}
$('settings-toggle').addEventListener('click', () => showSettings($('settings').hidden));
$('settings-close').addEventListener('click', () => showSettings(false));
$('sync-pill').addEventListener('click', () => {
  $('sync').open = true;
  showSettings(true);
});
// The gear menu holds Settings and Lock; it closes once one is chosen.
$('menu-toggle').append(icon('settings'));
$('menu').addEventListener('click', (ev) => {
  if (ev.target instanceof HTMLElement && ev.target.closest('.menu-list button')) $('menu').open = false;
});
document.addEventListener('click', (ev) => {
  if ($('menu').open && !(ev.target instanceof Node && $('menu').contains(ev.target))) $('menu').open = false;
});

// [CLI-15] 2: the store selector, renaming the selected store, and a new store.
$('store-select').addEventListener('change', () => select($('store-select').value));
$('store-rename').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  try {
    const name = ev.target.elements.name.value.trim();
    await changeStore(async (e, sid) => {
      e.store.rename(name);
      await commit(e, sid);
    });
    decryptAll();
    status('Store renamed.');
    scheduleSync();
  } catch (e) {
    status(`Could not rename the store: ${e.message}`);
  }
});

// [CLI-15] 3: a new store gets every device that every open store lists, with its body entry carried over unchanged,
// and the kit, each wrapped under its own new key.
$('store-new').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  if (!store) return;
  const name = ev.target.elements.name.value.trim();
  const gen = locks;
  let made;
  try {
    if (openIds().length >= 64) throw new Error('an identity holds at most 64 stores');
    // [CLI-15] 3: a new store starts from the identity's current devices and kit. It waits for a password change and
    // for a store that did not open; a sync comes first, then the device changes this device still owes its stores.
    if (change && !change.done) throw new Error('a master password change is still being finished; sync and try again');
    if (unopened.size > 0) throw new Error('a store did not open on this device; unlock again once it opens');
    status('Syncing first…');
    await runSync();
    if (locks !== gen || !store) throw new Error('locked');
    await exclusive(async () => { for (const sid of openIds()) await catchUpHere(sid); });
    if (await pendingMarks(openIds())) throw new Error('a device change has not reached every store yet; try again after Sync now');
    const cfg = await db.get('meta', 'sync');
    if (cfg?.registered && cfg.mode !== 'direct') {
      for (const sid of openIds()) {
        if ((await db.get('meta', `base:${sid}`)) !== entry(sid).store.head()) {
          throw new Error('the server does not hold every store as this device does yet; try again after Sync now');
        }
      }
    }
    const account = JSON.parse(store.head()).account;
    const body = JSON.parse(store.body());
    const self = body.devices[b64(device.id)];
    made = core.Store.create(account, name, device, self.label, !!self.weak, new Uint8Array(), now(), random);
    for (const id of sharedDevices()) if (id !== b64(device.id)) made.carryDevice(store, id, random);
    made.carryKit(store, random);
    const head = made.commit(random) ?? made.head();
    const sid = JSON.parse(head).store;
    // Its first head is the base of its first sync ([CLI-8]), as for the first store at setup.
    await keep(sid, new Map(), head, { base: head, dirty: {} });
    if (locks !== gen) {
      // Locked meanwhile: it is kept, and opens at the next unlock.
      made.free();
      made = undefined;
      status(`Store ${name} was added and opens at the next unlock.`);
      return;
    }
    took({ store: made, records: new Map() }, sid);
    made = undefined;
    select(sid);
    ev.target.reset();
    status(`Store ${name} added. New items go to the store chosen at the top.`);
    scheduleSync();
  } catch (e) {
    made?.free();
    status(`Could not add the store: ${e.message}`);
  }
});

// Keys: / searches, Escape closes the editor or the item.
document.addEventListener('keydown', (ev) => {
  if (!store || ev.ctrlKey || ev.metaKey || ev.altKey) return;
  const typing = ev.target instanceof HTMLElement && ev.target.matches('input, textarea, select, [contenteditable]');
  if (ev.key === '/' && !typing) {
    ev.preventDefault();
    showSettings(false);
    $('search').focus();
    $('search').select();
  } else if (ev.key === 'Escape') {
    if (ev.target === $('search') && $('search').value) return; // the search field clears itself
    if (!$('settings').hidden) showSettings(false);
    else if (editing) closeEditor();
    else if (viewing) closeDetail();
  }
});

/** The sync state in Settings, and a short form of it beside the store name. */
function syncState(text) {
  $('sync-state').textContent = text;
  const pill = $('sync-pill');
  const bad = /failed|could not|sign in again/i.test(text);
  pill.hidden = text === '(off)' || text === '';
  pill.className = `pill${bad ? ' bad' : ''}`;
  pill.setAttribute('aria-label', `Sync: ${text}`);
  pill.textContent = bad ? 'Sync problem' : /syncing|registering|looking/i.test(text) ? 'Syncing…' : 'Synced';
  pill.title = `Sync: ${text}`;
}
// Sync ([CLI-8]). The device signs in with its own key; the rootcard password is needed only to register it. In
// direct mode ([SRV-16]) the server keeps no copy and the devices sync with each other while unlocked (§11.5).
// The settings are the same in every client ([CLI-13]): Only on this device, or Sync with a server and the checkbox
// for the server's copy.
async function showSync() {
  const cfg = await db.get('meta', 'sync');
  const on = !!cfg?.registered;
  $('sync-choice').elements.sync.value = on ? 'sync' : 'local';
  $('connect').hidden = true;
  $('connect-password').hidden = true;
  $('sync-off').hidden = true;
  $('sync-on').hidden = !on;
  $('enroll').hidden = !on;
  $('devices-add').hidden = on;
  $('sync-why').hidden = on || !cfg?.why;
  $('sync-why').textContent = cfg?.why ?? '';
  if (cfg?.url) $('connect').elements.url.value = cfg.url;
  $('sync-url').textContent = cfg?.url ?? '';
  const direct = cfg?.mode === 'direct';
  $('mode').elements.copy.checked = !direct;
  $('mode-note').hidden = !direct;
  $('mode-offer').hidden = !(direct && cfg?.offered === 'copy');
  syncState(on ? `${direct ? 'directly, introduced by' : 'with'} ${cfg.url}` : '(off)');
}

function scheduleSync(ms = 1500) {
  clearTimeout(syncTimer);
  syncTimer = setTimeout(() => { runSync().catch(() => {}); }, ms);
}

/** The sync server with an open session: the device signs in with its key once per unlock ([SRV-5]). */
async function session(cfg, fresh = false) {
  if (api && api.origin !== new URL(cfg.url).origin) api = undefined;
  api ??= server(cfg.url);
  if (fresh) api.drop();
  if (!api.signedIn) {
    const account = JSON.parse(store.head()).account;
    // [PW-12]: during a master password change the server knows one of this device's two auth keys. The current
    // keys first, then the others; a sign-in is refused only when every one is.
    let signer;
    for (const k of [device, ...others]) {
      try {
        await api.login(account, k);
        signer = k;
        break;
      } catch (e) {
        if (e.code === 'unauthorized' && k !== [device, ...others].at(-1)) continue;
        // The sign-in itself is refused, not a session that ended: signing in again would not help.
        e.refused = e.code === 'unauthorized';
        throw e;
      }
    }
    serverKey = signer;
    if (signer !== device && change?.done) await replaceAuth(api, account, signer);
    await pushKitAuth().catch(() => {}); // tried again at the next sign-in
  }
  return api;
}

/** A server call that signs in again once if the session ended; an error has `refused` when the sign-in was refused. */
async function call(cfg, ...args) {
  try {
    return await (await session(cfg)).call(...args);
  } catch (e) {
    if (e.code !== 'unauthorized' || e.refused) throw e;
    return (await session(cfg, true)).call(...args);
  }
}

/**
 * Learn the mode from the server, since another device may have changed it ([SRV-16]). A switch to direct is taken at
 * once: the server keeps less. A switch from direct back to copy would upload the store to the server, so it is only
 * offered: this device stays direct until the user chooses copy here (review E5).
 */
async function refreshMode() {
  const cfg = await db.get('meta', 'sync');
  if (!cfg?.registered || !store) return;
  try {
    const { mode } = await call(cfg, 'GET', '/settings');
    const { offered, ...rest } = cfg;
    if (mode === 'copy' && cfg.mode === 'direct') {
      if (offered !== 'copy') await db.put('meta', 'sync', { ...rest, offered: 'copy' });
    } else if (mode !== (cfg.mode ?? 'copy') || offered) {
      await db.put('meta', 'sync', { ...rest, mode });
    }
  } catch {
    // Offline: keep the last known mode.
  }
  await showSync();
  await showBackup();
  const latest = await db.get('meta', 'sync');
  if (latest.mode === 'direct') startDirect(latest);
  else stopDirect();
}

const syncCtx = async (sid = storeId) => ({
  core, device, devices: [device, ...others], ownIds: ownIds(), account: (await db.get('meta', 'device')).account,
  ...entry(sid), storeId: sid,
});

/** This device's ids under its other keys, which a merge must not carry over as another device ([PW-13]). */
function ownIds() {
  return others.map((o) => b64(o.id)).filter((id) => id !== b64(device.id));
}

/** Open a head with this device's keys of either half ([PW-9]) and make the keys that opened it the current ones. */
function openAs(head) {
  const { store: opened, opener } = openWith(core, head, { devices: [device, ...others] });
  useKeys(opener);
  return opened;
}

/** Make `keys` (one of this device's) the current keys, keeping the others. */
function useKeys(keys) {
  if (!keys || keys === device) return;
  others = [device, ...others.filter((o) => o !== keys)];
  device = keys;
}

/** Take the result of a sync or a rotation of store `sid`. */
function took(r, sid = storeId) {
  useKeys(r.opener);
  if (sid === storeId) {
    store = r.store;
    records = r.records;
    unreadableHere = 0;
    decryptAll();
    render();
    renderDevices();
    return;
  }
  const read = readItems(r.store, r.records);
  otherStores.set(sid, { store: r.store, records: r.records, items: read.items, unreadable: read.unreadable });
  renderStores();
}

/** `took`, for a result awaited since lock count `gen`: after a lock it belongs to no open store and is let go. */
function tookSince(gen, r, sid) {
  if (locks === gen && store) return took(r, sid);
  try {
    r.store.free();
  } catch {
    // The lock freed it already.
  }
  throw turnError('locked', 'Rootpass was locked meanwhile');
}

/** [CLI-15] 4: make a device change for every store that did not reach store `sid` (sync.js `catchUp`). */
async function catchUpHere(sid) {
  const e = entry(sid);
  if (!e) return;
  const stores = { store: (x) => entry(x)?.store };
  const recs = await catchUp({ ...e, storeId: sid }, stores, now());
  if (recs) took({ store: e.store, records: recs }, sid);
}

/** [PER-3]: the peers this device trusts are the other devices of its stores, with their auth keys. */
function trusted() {
  if (!store) return {};
  const me = b64(device.id);
  const out = {};
  for (const sid of openIds()) {
    for (const [id, d] of Object.entries(JSON.parse(entry(sid).store.body()).devices)) if (id !== me) out[id] = d.auth;
  }
  return out;
}

/** Answer a peer's request ([PER-2], [PER-3]), for the stores that list the peer. */
async function serve(peer, req) {
  if (!store) throw new SyncError('locked');
  const shared = openIds().filter((sid) => JSON.parse(entry(sid).store.body()).devices[peer]);
  if (shared.length === 0) throw new SyncError('not_enrolled');
  if (req.t === 'stores') {
    return {
      stores: shared.map((sid) => {
        const head = JSON.parse(entry(sid).store.head());
        return { store: sid, epoch: head.epoch, rev: head.rev };
      }),
    };
  }
  const sid = req.store;
  if (!shared.includes(sid)) throw new SyncError('not_found');
  if (req.t === 'get') return storeReply(await syncCtx(sid));
  if (req.t !== 'put' && req.t !== 'pull') throw new SyncError('bad_field');
  if (syncing) throw new SyncError('busy');
  const gen = locks;
  syncing = true;
  try {
    if (req.t === 'put') {
      const r = await acceptPut(await syncCtx(sid), req);
      tookSince(gen, r, sid);
      setTimeout(() => { settle().catch(() => {}); }, 0);
      syncState(`directly: received at ${new Date().toLocaleTimeString()}`);
      return r.reply;
    }
    const l = links.get(peer);
    if (!l || l.closed) throw new SyncError('closed');
    const r = await syncStore(asServer(l), await syncCtx(sid));
    tookSince(gen, r, sid);
    setTimeout(() => { settle().catch(() => {}); }, 0);
    return { outcome: r.outcome };
  } catch (e) {
    if (!(e instanceof SyncError)) {
      // A core error after the store was handed over may leave it unusable: open the saved copy again.
      setTimeout(() => { if (locks === gen) reopenStore(e, sid); }, 0);
    }
    throw e;
  } finally {
    syncing = false;
  }
}

function startDirect(cfg) {
  if (net || !store) return;
  const account = JSON.parse(store.head()).account;
  net = peers({
    core, account, trusted, serve,
    signers: () => [device, ...(change ? others : [])],
    api: { call: (...args) => call(cfg, ...args) },
    onLink: (peer, l) => links.set(peer, l),
    onRefused: () => { if (net === mine) signInRefused(cfg).catch(() => {}); },
  });
  const mine = net;
  net.start();
}

/** [CLI-13]: a device whose sign-in is refused never registers again by itself; it says why sync is off. */
async function signInRefused(cfg) {
  api = undefined;
  stopDirect();
  await db.put('meta', 'sync', { url: cfg.url, registered: false, why: REFUSED });
  const ka = await db.get('meta', 'kitauth');
  if (ka) await db.put('meta', 'kitauth', { key: ka.key }); // the server may have forgotten it too ([KIT-5])
  await showSync();
  await showBackup();
  syncState('(off)');
  status(REFUSED);
}

function stopDirect() {
  net?.stop();
  net = undefined;
  for (const l of links.values()) l.close();
  links.clear();
}

// [CLI-16]: a request checks the consent itself, but an open link to another device would go on without it.
if (FIREFOX) {
  chrome.permissions.onRemoved.addListener(async () => {
    if (!net) return;
    await checkConsent('sync').catch(() => {
      stopDirect();
      syncState(NO_CONSENT);
    });
  });
}

/** What the sync state says of `n` stores too large to sync ([SRV-28], [PER-2]). */
const tooLargeNote = (n) => (n === 0 ? '' : `; ${n === 1 ? '1 store' : `${n} stores`} too large to sync: delete some ` +
  'items. Your changes stay on this device until then');

/**
 * Sync with one peer over an open link, store by store: as with a server, and on a fork let the peer merge onto ours
 * ([PER-2]). A store too large to send does not stop the others ([CLI-15] 1) and is added to `large`. A store the peer holds and this device does not is offered to the user ([CLI-15] 5).
 */
async function syncWithPeer(l, large) {
  const { stores } = await l.ask({ t: 'stores' });
  const theirs = stores.map((x) => x.store);
  const outcomes = [];
  for (const sid of openIds().filter((s) => theirs.includes(s))) {
    let turn = false;
    try {
      await inTurn(() => syncing, async () => {
        const gen = locks;
        const r = await syncStore(asServer(l), await syncCtx(sid));
        tookSince(gen, r, sid);
        outcomes.push(r.outcome);
      });
    } catch (e) {
      const code = e.code ?? e.message;
      if (code === 'too_large' && !l.closed) large.add(sid);
      else if (['stale', 'fork'].includes(code)) turn = true;
      else throw e;
    }
    if (turn) {
      try {
        await l.ask({ t: 'pull', store: sid });
        outcomes.push('merged there');
      } catch (e) {
        if (e.code !== 'too_large' || l.closed) throw e;
        large.add(sid);
      }
    }
  }
  setTimeout(() => { settle().catch(() => {}); }, 0);
  for (const sid of theirs) if (!entry(sid)) await offer(sid, () => l.ask({ t: 'get', store: sid })).catch(() => {});
  return outcomes.length > 0 ? [...new Set(outcomes)].join(', ') : 'not shared';
}

let directRun; // the running direct sync, so that a change during it runs it again afterwards
let directAgain = false;

async function runDirect(cfg) {
  if (directRun) {
    directAgain = true;
    return directRun;
  }
  directRun = directOnce(cfg);
  try {
    await directRun;
  } finally {
    directRun = undefined;
  }
  if (directAgain && store) {
    directAgain = false;
    scheduleSync(0);
  }
}

/** The devices store `sid` lists now, for [`finishRevocations`]. */
const listedIn = (sid) => ({ listed: Object.keys(JSON.parse(entry(sid).store.body()).devices) });

async function directOnce(cfg) {
  if (!net) startDirect(cfg);
  // [CLI-15] 4: a device change that ended half-way is finished before the peers get the stores.
  await inTurn(() => syncing, async () => { for (const sid of openIds()) await catchUpHere(sid); });
  const peersOf = Object.keys(trusted());
  if (peersOf.length === 0) {
    syncState('directly: no other device yet');
    return;
  }
  syncState('looking for your other devices…');
  const done = [];
  const away = [];
  const large = new Set();
  for (const peer of peersOf) {
    let l;
    try {
      l = await net.connect(peer);
      links.set(peer, l);
      done.push(await syncWithPeer(l, large));
    } catch (e) {
      if (!(e instanceof SyncError) && !['stale', 'fork'].includes(e.message)) throw e;
      away.push(e.code ?? e.message);
    } finally {
      l?.close();
      if (links.get(peer) === l) links.delete(peer);
    }
  }
  let dirty = false;
  for (const sid of openIds()) {
    await finishRevocations({ call: (...args) => call(cfg, ...args) }, sid, {
      account: JSON.parse(store.head()).account, device: serverKey ?? device, origin: new URL(cfg.url).origin,
    }, listedIn(sid));
    if (done.length > 0 && away.length === 0 && !large.has(sid)) await finishKit(sid);
    // [PER-4]: changes that no device took yet are offered again while unlocked.
    dirty ||= Object.keys((await db.get('meta', `dirty:${sid}`)) ?? {}).length > 0;
  }
  await refreshSeen({ call: (...args) => call(cfg, ...args) });
  if (!net) return; // the server refused this device meanwhile, or the vault locked: that is what the page says
  const t = new Date().toLocaleTimeString();
  if (away.length > 0 && dirty && store) {
    clearTimeout(syncTimer);
    syncTimer = setTimeout(() => { runSync().catch(() => {}); }, 30_000);
  }
  syncState(done.length > 0
    ? `directly with ${done.length} device${done.length === 1 ? '' : 's'}${tooLargeNote(large.size)} at ${t}`
    : `directly: no other device reachable at ${t} (they sync when both are unlocked)${away.length ? ` [${away.join(',')}]` : ''}`);
}

const dismissed = new Set(); // stores the user chose Not now for, until the next unlock ([CLI-15] 5)

/**
 * [CLI-15] 5, [HED-12]: a store this device has not held, found at the server or a peer. It is verified as a first
 * contact ([HED-2]), opened, checked record by record ([HED-11]) and shown for the user to accept; nothing is kept
 * before they do. A store this device is not enrolled in, or an incomplete copy, is not offered.
 */
async function offer(sid, fetch) {
  if (offers.has(sid) || dismissed.has(sid) || entry(sid) || unopened.has(sid)) return;
  const account = (await db.get('meta', 'device')).account;
  const remote = await fetch();
  const head = canonicalString(remote.head);
  let opened;
  try {
    core.verifyHead(head, '', canonicalString(remote.epochs ?? []), account, unb64(sid));
    ({ store: opened } = openWith(core, head, { devices: [device, ...others] })); // either half during a change ([PW-9])
  } catch {
    return;
  }
  const body = JSON.parse(opened.body());
  const recs = new Map();
  try {
    for (const r of remote.records ?? []) {
      if (!body.items[r.id]) continue;
      const rec = canonicalString(r);
      opened.read(rec);
      recs.set(r.id, rec);
    }
  } catch {
    opened.free();
    return;
  }
  // [CLI-15] 5: a password identity's store at another master password is offered only when this device can bring it
  // to the current one ([`bringable`]); otherwise it waits until the devices agree on the password.
  const atCurrent = !pw || (store && equal(seedOf(opened), seedOf(store)));
  if (recs.size !== Object.keys(body.items).length || !store || entry(sid) || !(atCurrent || bringable(opened))) {
    opened.free();
    return;
  }
  // The device that created it names itself as its approver; carried devices keep theirs ([CLI-15] 3).
  const creator = Object.entries(body.devices).filter(([id, d]) => d.by === id).sort(([, a], [, b]) => b.added - a.added)[0];
  offers.set(sid, { store: opened, head, epochs: remote.epochs ?? [], records: recs, name: body.name, creator: creator?.[1].label });
  renderOffers();
}

function renderOffers() {
  $('offers').replaceChildren(...[...offers].map(([sid, o]) => {
    const div = Object.assign(document.createElement('div'), { className: 'warn offer' });
    const p = document.createElement('p');
    p.append('A store you do not have here yet: ', Object.assign(document.createElement('strong'), { textContent: o.name }),
      o.creator ? `, created on ${o.creator}.` : '.', ' Add it only if you or your other devices made it.');
    div.append(p, button('Add store', () => acceptOffer(sid), 'primary'), ' ', button('Not now', () => {
      offers.get(sid)?.store.free();
      offers.delete(sid);
      dismissed.add(sid);
      renderOffers();
    }));
    return div;
  }));
}

async function acceptOffer(sid) {
  const o = offers.get(sid);
  if (!o || !store) return;
  offers.delete(sid);
  renderOffers();
  const gen = locks;
  try {
    // [CLI-15] 5: in line with the open stores before it is kept. A store at the old password of a change this device
    // holds is brought to the new one first ([PW-10]); then the devices and the kit follow the open stores. What
    // changes here is uploaded at the next sync.
    let recs = o.records;
    let kit = false;
    if (pw && !equal(seedOf(o.store), seedOf(store))) {
      if (!bringable(o.store)) throw new Error('it is at another master password; it is offered again once the devices agree');
      recs = bringChange(o.store, recs);
      o.store.commit(random);
      kit = true;
    }
    const aligned = align(o.store, recs, store, sharedDevices(), { rekeyed: kit });
    kit ||= aligned.kit;
    recs = aligned.records;
    const head = o.store.commit(random) ?? o.store.head();
    // As when joining at enrollment: the server's head is the base of the next sync, with only the epoch records that
    // verify as a chain back from it ([ROT-5]).
    await keep(sid, recs, head, {
      base: o.head, dirty: {}, epochs: JSON.parse(core.chainEpochs(o.head, JSON.stringify(o.epochs))), kit,
    });
    if (locks !== gen) {
      o.store.free();
      status(`${o.name} was added and opens at the next unlock.`);
      return;
    }
    took({ store: o.store, records: recs }, sid);
    if (head !== o.head) scheduleSync();
    status(`${o.name} was added. Choose it in the store list at the top.`);
  } catch (e) {
    o.store.free();
    status(`Could not add the store: ${e.message === 'newer_kit'
      ? 'it has another emergency kit than your open stores; it is offered again after the next sync' : e.message}`);
  }
}

async function runSync() {
  const cfg = await db.get('meta', 'sync');
  if (!cfg?.registered || !store || syncing) return;
  const gen = locks;
  let sid = storeId;
  let mine = false; // whether `syncing` is held by this run: an edit may hold it once this run let it go
  const done = () => {
    if (mine) syncing = false;
    mine = false;
  };
  try {
    if (cfg.mode === 'direct') {
      await runDirect(cfg);
      return;
    }
    mine = syncing = true;
    syncState('syncing…');
    const meta = await db.get('meta', 'device');
    const once = async (fresh) => {
      const s = await session(cfg, fresh);
      return { s, r: await syncStore(s, await syncCtx(sid)) };
    };
    const outcomes = [];
    let s;
    // [CLI-15] 1: a store the server refuses over its quota, or that is too large, does not stop the others.
    const refused = await eachStore(openIds(), async (one) => {
      sid = one;
      await catchUpHere(sid);
      let res;
      try {
        res = await once(false);
      } catch (e) {
        // The session may have ended at the server (restart, expiry): sign in again once.
        if (e.code !== 'unauthorized' || e.refused) throw e;
        res = await once(true);
      }
      s = res.s;
      tookSince(gen, res.r, sid);
      outcomes.push(res.r.outcome);
      await finishRevocations(s, sid, { account: meta.account, device: serverKey ?? device, origin: s.origin }, listedIn(sid));
      await finishKit(sid);
    });
    sid = storeId;
    s ??= await session(cfg, false);
    // A store refused did not upload its rotation, but a device removed from it is removed at the
    // server now; its mark stays until the rotation is uploaded ([CLI-15] 1, [SRV-4]).
    for (const one of refused.keys()) {
      await finishRevocations(s, one, { account: meta.account, device: serverKey ?? device, origin: s.origin }, { ...listedIn(one), keepMarks: true })
        .catch(() => {});
    }
    // [CLI-15] 5: the identity's other stores at the server.
    const { stores } = await s.call('GET', '/stores').catch(() => ({ stores: [] }));
    for (const { store: other } of stores) {
      // Best effort: a store that cannot be offered now is tried again at the next sync.
      if (!entry(other)) await offer(other, () => s.call('GET', `/stores/${other}`)).catch(() => {});
    }
    await refreshSeen(s);
    const codes = [...refused.values()];
    const quota = codes.filter((c) => c === 'quota').length;
    const full = quota === 0 ? '' : `; ${quota === 1 ? '1 store' : `${quota} stores`} not ` +
      'synced: the sync server is full, or keeps no more for this identity. Your changes stay on this device until it has room';
    syncState(`with ${cfg.url}: ${[...new Set(outcomes)].join(', ')}${full}${tooLargeNote(codes.length - quota)} at ${new Date().toLocaleTimeString()}`);
    done();
    await settle();
  } catch (e) {
    if (locks !== gen) {
      // Locked meanwhile: this run's failure says nothing about the stores a later unlock opened, which sync now.
      done();
      if (store) scheduleSync(0);
      return;
    }
    if (e.code === 'unauthorized') {
      await signInRefused(cfg);
    } else if (e.code === 'direct') {
      // Another device switched to direct sync ([SRV-16]). A server that refuses uploads while it reports copy mode
      // is not asked again at once, which would loop.
      done();
      await refreshMode();
      if ((await db.get('meta', 'sync'))?.mode === 'direct') scheduleSync(0);
      else syncState('failed: the server refuses uploads but says it keeps a copy');
    } else if (e.message === 'not_enrolled') {
      lock('this device was removed on another device');
      status('This device was removed from the store on another device.');
    } else if (!(e instanceof SyncError)) {
      // A core error in the middle of a sync can leave the open store unusable: open the saved copy again.
      await reopenStore(e, sid);
    } else {
      syncState(`failed: ${['not_allowed', 'no_consent'].includes(e.code) ? S1_ERRORS[e.code] : e.code ?? e.message}`);
    }
  } finally {
    done();
  }
}

const REFUSED = 'Sync is off: the server no longer knows this browser. Sync was turned off for every device, or this browser was removed. Choose Sync to turn it on again.';

$('mode').addEventListener('submit', (ev) => ev.preventDefault());

// The checkbox for the server's copy ([CLI-13], [SRV-16]). Clearing it first brings this device up to date, checks that
// the server's head is the one held here, then deletes the server's copy with the head key's signature ([SRV-9]).
async function changeMode(keep) {
  const cfg = await db.get('meta', 'sync');
  const mode = keep ? 'direct' : $('mode').elements.copy.checked ? 'copy' : 'direct';
  $('mode-note').hidden = mode !== 'direct';
  // Keeping direct while copy is offered tells the server so (it deletes the copy as on any switch to direct).
  if (!cfg?.registered || !store || (mode === (cfg.mode ?? 'copy') && !(keep && cfg.offered))) return;
  try {
    if (mode === 'direct') {
      await runSync();
      const { stores } = await call(cfg, 'GET', '/stores');
      for (const { store: sid } of stores) {
        // A store this device does not hold cannot be checked or signed for here ([CLI-15]).
        const held = entry(sid)?.store;
        if (!held) throw new SyncError('not_empty');
        const remote = await call(cfg, 'GET', `/stores/${sid}`);
        if (canonicalString(remote.head) !== held.head()) throw new SyncError('stale');
        const rev = JSON.parse(held.head()).rev;
        await call(cfg, 'POST', `/stores/${sid}/delete`, { rev, sig: b64(held.deleteRequest()) });
      }
    }
    await call(cfg, 'PUT', '/settings', { mode });
    const { offered, ...rest } = cfg;
    await db.put('meta', 'sync', { ...rest, mode });
    await refreshMode();
    await showSync();
    status(mode === 'direct'
      ? 'The server no longer keeps a copy. Your devices sync with each other while unlocked.'
      : 'The server keeps an encrypted copy again.');
    scheduleSync(0);
  } catch (e) {
    status(`Could not change where your stores are kept: ${e.code ?? e.message}`);
    await showSync();
  }
}
$('mode').addEventListener('change', () => changeMode(false));
$('mode-keep').addEventListener('click', () => changeMode(true));

// [CLI-13]: choosing a mode shows what it needs; nothing changes before the form under it is sent.
$('sync-choice').addEventListener('change', async () => {
  const want = $('sync-choice').elements.sync.value;
  // The form for turning sync off always starts from the choice that changes nothing at the server.
  const f = $('sync-off').elements;
  f.what.value = 'keep';
  f.sure.checked = false;
  f.password.value = '';
  $('forget-more').hidden = true;
  const cfg = await db.get('meta', 'sync');
  const on = !!cfg?.registered;
  $('connect').hidden = on || want !== 'sync';
  $('sync-off').hidden = !on || want !== 'local';
  $('sync-on').hidden = !on || want === 'local';
});
$('sync-off').addEventListener('change', () => {
  $('forget-more').hidden = $('sync-off').elements.what.value !== 'forget';
});
$('sync-off-cancel').addEventListener('click', () => showSync());

/**
 * Join a sync server as turning sync on does ([CLI-13]): sign in with the device key; register only when the server
 * does not know the device. → 'known' (it signed in), 'joined' (it registered), or 'password' when registering needs
 * the rootcard password and none was given ([SRV-3]). In a password identity the device creates the identity with its
 * own key and registers the store's other devices ([SRV-21], [SRV-22]).
 */
async function joinServer(reg, password) {
  const identity = await db.get('meta', 'identity');
  const account = JSON.parse(store.head()).account;
  // [PW-12]: during a master password change the server may know this device by its other key; once the change is
  // complete, the current key takes its place.
  for (const k of [device, ...others]) {
    try {
      await reg.login(account, k);
      serverKey = k;
      if (k !== device && change?.done) await replaceAuth(reg, account, k);
      return 'known';
    } catch (e) {
      if (e.code !== 'unauthorized' && e.code !== 'not_found') throw e;
    }
  }
  serverKey = device;
  if (pw) {
    await reg.registerPassword('device', account, device);
    const devices = JSON.parse(store.body()).devices;
    for (const [id, d] of Object.entries(devices)) {
      if (id === b64(device.id)) continue;
      await reg.registerPassword('approver', account, device, unb64(id), unb64(d.auth.split(':')[1])).catch(() => {});
    }
  } else {
    if (!password) return 'password';
    const rc = await signIn({ base: identity.home, handle: identity.handle, password });
    try {
      await reg.register(rc, device);
    } finally {
      await rc.close().catch(() => {});
    }
  }
  const ka = await db.get('meta', 'kitauth');
  if (ka) await db.put('meta', 'kitauth', { key: ka.key }); // the new server needs the kit auth key ([KIT-5])
  return 'joined';
}

/** Forget the identity at a server ([SRV-9]): a fresh rootcard proof, or this device's signature in a password identity. */
async function forgetAt(s, password, key = serverKey ?? device) {
  const account = JSON.parse(store.head()).account;
  if (pw) {
    await s.forgetPassword(account, key);
    return;
  }
  const identity = await db.get('meta', 'identity');
  let rc;
  try {
    rc = await signIn({ base: identity.home, handle: identity.handle, password });
  } catch (e) {
    // A wrong password fails to open the rootcard vault, or the home refuses the sign-in it signed.
    if (['unlock_failed', 'wrong_account_key', 'bad_signature'].includes(e.code ?? e.message)) throw new Error('wrong rootcard password');
    throw e;
  }
  try {
    await s.forget(rc);
  } finally {
    await rc.close().catch(() => {});
  }
}

// Turning sync on ([CLI-13]): sign in with the device key; register only when the server does not know the device.
$('connect').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  await askFirefox({ kinds: ['sync'] });
  try {
    const reg = server(f.url.value.trim());
    syncState('connecting…');
    if (await joinServer(reg, f.password.value) === 'password') {
      // [SRV-3]: registering needs a rootcard proof, so the password is asked for only now.
      $('connect-password').hidden = false;
      syncState('(off)');
      status('This server does not know this browser yet. Enter your rootcard password to register it.');
      return;
    }
    api = reg; // keep the session for the sync that follows
    await pushKitAuth().catch(() => {});
    await db.put('meta', 'sync', { url: reg.origin, registered: true });
    status('');
    await refreshMode();
    await runSync();
  } catch (e) {
    syncState(pw && e.code === 'unauthorized'
      ? 'this Rootpass already syncs with that server from another device: add this browser from that device, or set it up again with the emergency kit'
      : `could not connect: ${S1_ERRORS[e.code] ?? e.code ?? e.message}`);
  } finally {
    f.password.value = '';
  }
});

// Turning sync off ([CLI-13]): only here, or everything at the server ([SRV-9]).
$('sync-off').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  const cfg = await db.get('meta', 'sync');
  if (!cfg?.registered || !store) return;
  const forget = f.what.value === 'forget';
  try {
    if (forget) {
      if (!f.sure.checked) {
        status('Tick the box to confirm that everything on the server is deleted.');
        return;
      }
      await forgetAt(await session(cfg, true), f.password.value);
      const ka = await db.get('meta', 'kitauth');
      if (ka) await db.put('meta', 'kitauth', { key: ka.key });
    } else {
      await api?.logout();
    }
    api = undefined;
    stopDirect();
    clearTimeout(syncTimer);
    await db.put('meta', 'sync', { url: cfg.url, registered: false });
    await showSync();
    await showBackup();
    status(forget
      ? 'Sync is off and the server has deleted everything it held for this Rootpass. Your other devices keep their stores and will say that sync is off.'
      : 'Sync is off in this browser. Nothing changed on the server.');
  } catch (e) {
    const code = e.code ?? e.message;
    status(`Could not turn sync off: ${code}`);
  } finally {
    f.password.value = '';
  }
});

// Moving to another server ([CLI-14]): nothing changes on this device until the new server holds the same head.
$('move-server').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target.elements;
  const cfg = await db.get('meta', 'sync');
  if (!cfg?.registered || !store) return;
  let to;
  try {
    const reg = server(f.url.value.trim());
    if (reg.origin === new URL(cfg.url).origin) throw new SyncError('same_server');
    if (unopened.size > 0) throw new SyncError('unopened'); // [CLI-15] 1: it would not reach the new server
    if (f.last.checked && !pw && !f.password.value) {
      status('Enter your rootcard password: deleting everything on the old server needs it.');
      return;
    }
    syncState(`syncing… (moving to ${reg.origin})`);
    // 1. Bring this device up to date with the current server.
    if (cfg.mode === 'direct') {
      await runDirect(cfg).catch(() => {}); // best effort: with no copy, the other devices bring the rest
    } else {
      await runSync();
      // [CLI-15] 1: every store.
      for (const sid of openIds()) {
        const head = await call(cfg, 'GET', `/stores/${sid}`).then((r) => canonicalString(r.head)).catch(() => undefined);
        if (head !== entry(sid).store.head()) throw new SyncError('stale');
      }
      // The old server's copy is deleted only if it holds no store this device lacks.
      if (f.last.checked) {
        const { stores } = await call(cfg, 'GET', '/stores');
        if (stores.some(({ store: sid }) => !entry(sid))) throw new SyncError('not_held');
      }
    }
    // 2. Join the new server as turning sync on does.
    const oldKey = serverKey ?? device; // the key the old server knows ([PW-12])
    const joined = await joinServer(reg, f.password.value);
    if (joined === 'password') {
      status('The new server does not know this browser yet. Enter your rootcard password to register it.');
      await showSync();
      return;
    }
    if (!reg.signedIn) await reg.login(JSON.parse(store.head()).account, serverKey ?? device);
    // 3. A new identity there gets this device's mode before anything is uploaded; else the server's mode counts.
    const mode = cfg.mode ?? 'copy';
    let newMode = mode;
    if (joined === 'joined') {
      await reg.call('PUT', '/settings', { mode });
    } else {
      newMode = (await reg.call('GET', '/settings')).mode;
      if (newMode === 'copy' && mode === 'direct') newMode = 'direct'; // a copy is only offered (review E5)
    }
    // 4. Sync with the new server; with a copy, its head must be the one held here.
    to = { url: reg.origin, registered: true, mode: newMode };
    if (newMode === 'copy') {
      for (const sid of openIds()) {
        took(await syncStore(reg, await syncCtx(sid)), sid);
        const there = canonicalString((await reg.call('GET', `/stores/${sid}`)).head);
        if (there !== entry(sid).store.head()) throw new SyncError('stale');
      }
    }
    // 5. Switch. The old server keeps the identity for the other devices unless this is the last one.
    const old = api;
    stopDirect();
    clearTimeout(syncTimer);
    api = reg;
    await pushKitAuth().catch(() => {});
    await db.put('meta', 'sync', to);
    let note = `Moved to ${reg.origin}. Move each of your other devices the same way.`;
    if (f.last.checked) {
      try {
        let at = old?.origin === new URL(cfg.url).origin && old.signedIn ? old : undefined;
        if (!at) {
          at = server(cfg.url);
          await at.login(JSON.parse(store.head()).account, oldKey);
        }
        await forgetAt(at, f.password.value, oldKey);
        note = `Moved to ${reg.origin}, and the old server deleted everything it held for this Rootpass.`;
      } catch (e) {
        note = `Moved to ${reg.origin}, but the old server could not delete this Rootpass: ${e.code ?? e.message}`;
      }
    } else {
      await old?.logout().catch(() => {});
    }
    f.url.value = '';
    f.last.checked = false;
    $('move-box').open = false;
    await refreshMode();
    scheduleSync(0);
    status(note);
  } catch (e) {
    await showSync();
    status(`Could not move: ${MOVE_ERRORS[e.code] ?? S1_ERRORS[e.code] ?? e.code ?? e.message}. Sync stays with ${cfg.url}.`);
  } finally {
    f.password.value = '';
  }
});
const MOVE_ERRORS = {
  same_server: 'that is the server this browser already syncs with',
  stale: 'the servers do not hold the same stores yet; try again after Sync now',
  unopened: 'a store did not open on this device, so it cannot be moved; unlock again once it opens',
  not_held: 'the old server holds a store this browser does not have yet; add it first, or move without deleting',
  bad_url: 'the address must be https (or http on this computer)',
};
$('sync-now').addEventListener('click', async () => {
  await askFirefox({ kinds: ['sync'] });
  await runSync();
});

// Approving a new device ([ENR-3], [ENR-4]): fetch its request from the mailbox of the code the user typed, show the
// label, and on approval add the device to the open store and sync.
let pending; // { t, request } of an enrollment that waits for approval

function dropPending() {
  pending?.t.fill(0);
  pending = undefined;
  $('enroll').reset();
  $('enroll-ask').hidden = true;
}

$('enroll').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  $('enroll-ask').hidden = true;
  pending?.t.fill(0);
  pending = undefined;
  const gen = locks;
  const cfg = await db.get('meta', 'sync');
  try {
    const t = core.enrollmentCodeParse(ev.target.elements.code.value);
    const account = JSON.parse(store.head()).account;
    const s = await session(cfg);
    const { msg } = await s.call('GET', `/mailbox/${b64(core.enrollmentMailbox(t))}`);
    const request = unb64(msg);
    if (locks !== gen) return;
    $('enroll-label').textContent = core.enrollmentOpen(t, account, request);
    pending = { t, request };
    $('enroll-ask').hidden = false;
  } catch (e) {
    status(e.code === 'not_found' ? 'No request for that code. Check it, or start again on the new device.' : `Could not read the request: ${e.code ?? e.message}`);
  }
});
$('enroll-approve').addEventListener('click', async () => {
  if (!pending) return;
  const { t, request } = pending;
  pending = undefined;
  $('enroll-ask').hidden = true;
  try {
    let label;
    let id;
    let devices;
    await changeStore(async (e, sel) => {
      const before = new Set(Object.keys(JSON.parse(e.store.body()).devices));
      // [ENR-4]: the new device is approved in the selected store.
      label = e.store.addDevice(t, request, device.id, now(), random);
      devices = JSON.parse(e.store.body()).devices;
      id = Object.keys(devices).find((d) => !before.has(d));
      // [CLI-15] 4: and carried into every other store. The others are marked with the head, so an approval that ends
      // half-way is carried into the rest at the next unlock or sync.
      const rest = openIds().filter((sid) => sid !== sel);
      const head = e.store.commit(random);
      // A store that did not open here is marked too, and gets the device when it opens ([CLI-15] 1).
      await db.batch([...(head ? [['put', 'heads', sel, head]] : []), ...await carryOps([...rest, ...unopened], id, sel)]);
      for (const sid of rest) await catchUpHere(sid);
    });
    renderStores();
    if (pw) {
      // [SRV-22]: a password identity's new device has no proof of its own; this device registers it, signed.
      const cfg = await db.get('meta', 'sync');
      const s = await session(cfg);
      await s.registerPassword('approver', JSON.parse(store.head()).account, serverKey ?? device, unb64(id), unb64(devices[id].auth.split(':')[1]));
    }
    $('enroll').reset();
    renderDevices();
    status(`${label} was added.`);
    await runSync();
  } catch (e) {
    status(`Could not add the device: ${S1_ERRORS[e.message] ?? e.code ?? e.message}`);
  } finally {
    t.fill(0);
  }
});

// Export ([EXP-1], [EXP-2]): every store's head, its known epoch records and its records, already encrypted.
async function showBackup() {
  $('settings-toggle').classList.remove('attention');
  $('settings-toggle').removeAttribute('title');
  $('menu-toggle').classList.remove('attention');
  $('menu-toggle').title = 'Menu';
  const last = await db.get('meta', 'lastExport');
  const cfg = await db.get('meta', 'sync');
  const days = last ? Math.floor((Date.now() / 1000 - last) / 86400) : undefined;
  $('backup-state').textContent = last ? `last export ${days === 0 ? 'today' : `${days} days ago`}` : 'never exported';
  // [EXP-2]: without a server copy the devices and export files are the only copies.
  if ((!cfg?.registered || cfg.mode === 'direct') && (days === undefined || days > 30)) {
    $('backup').open = true;
    $('settings-toggle').classList.add('attention'); // [EXP-2]: the reminder stays visible while Settings are closed
    $('settings-toggle').title = 'Export recommended: see Backup';
    $('menu-toggle').classList.add('attention'); // and while the menu that holds Settings is closed
    $('menu-toggle').title = 'Menu: export recommended, see Settings, Backup';
    $('backup-state').textContent += ': no server copy, export now';
  }
}

$('export').addEventListener('click', async () => {
  const account = JSON.parse(store.head()).account;
  const stores = [];
  let bytes;
  try {
    for (const head of await db.all('heads')) {
      const h = JSON.parse(head);
      const items = (await db.all('records')).map((r) => JSON.parse(r)).filter((r) => r.store === h.store);
      // Only the epoch records that verify as a chain back from the head go into the file ([ROT-5]).
      stores.push({ head: h, epochs: await knownEpochs(core, h.store, head), items });
    }
    bytes = core.exportBuild(account, now(), canonicalString(stores));
  } catch (e) {
    status(`Could not export: ${e.message}`);
    return;
  }
  const url = URL.createObjectURL(new Blob([bytes], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = `rootpass-export-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
  await db.put('meta', 'lastExport', now());
  await showBackup();
  status('Export file downloaded. Keep it with your other backups; it is encrypted.');
});

// [EXP-3], [EXP-7]: the unencrypted export, only after the rootcard password (checked against this device's pin,
// [RC-4]) and the user's acknowledgement that the file is unprotected. Written in the core; the page's copy of the
// bytes is zeroed once the download has its blob.
$('plain-export').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  let s;
  let r;
  try {
    status(`Checking your ${secretName(pw)}…`);
    const identity = await db.get('meta', 'identity');
    const meta = await db.get('meta', 'device');
    if (!store) throw new Error('locked');
    if (pw) {
      r = typedR(core, f.password.value, meta.account, store); // [PW-2], [PW-4]
    } else {
      s = await signIn({ base: identity.home, handle: identity.handle, password: f.password.value });
      const value = s.seedValue();
      if (value === undefined) throw new Error('your rootcard identity holds no Rootpass key; unlock again to restore it');
      r = core.seedFromValue(JSON.stringify(value));
      core.seedCheckPin(r, unb64(meta.pin));
    }
    const format = f.format.value;
    // [CLI-15] 2: every open store's items, with every store's folders (folder ids are random, so they do not clash).
    const all = [];
    const folders = {};
    for (const sid of openIds()) {
      all.push(...entry(sid).items.values());
      Object.assign(folders, JSON.parse(entry(sid).store.body()).folders ?? {});
    }
    const out = core.exportPlain(JSON.stringify(all), JSON.stringify(folders), format);
    const url = URL.createObjectURL(new Blob([out.bytes], { type: format.endsWith('csv') ? 'text/csv' : 'application/json' }));
    out.bytes.fill(0);
    const a = document.createElement('a');
    a.href = url;
    a.download = `rootpass-unencrypted-${new Date().toISOString().slice(0, 10)}.${format.endsWith('csv') ? 'csv' : 'json'}`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
    const left = out.skipped ? ` ${out.skipped} item${out.skipped === 1 ? '' : 's'} had no place in this format and were left out.` : '';
    status(`Downloaded ${out.items} items unencrypted.${left} Delete the file as soon as it is imported.`);
    f.reset();
  } catch (e) {
    status(`Could not export: ${S1_ERRORS[e.message] ?? e.message}`);
  } finally {
    f.password.value = '';
    r?.fill(0);
    await s?.close().catch(() => {});
  }
});

// Import from another password manager ([EXP-4], [EXP-5]): parsed in the core, shown as counts, then added as new
// items in one commit. The parsed plaintext is dropped on lock and after the import.
let pendingImport;

function clearImport() {
  pendingImport = undefined;
  $('import-ask').hidden = true;
  $('import-summary').textContent = '';
  $('import-file').value = '';
}

const FORMATS = {
  'bitwarden-json': 'Bitwarden', 'bitwarden-csv': 'Bitwarden', 'proton-json': 'Proton Pass', 'proton-csv': 'Proton Pass',
  'keepassxc-csv': 'KeePassXC', 'keepass2-csv': 'KeePass', 'chrome-csv': 'Chrome or Edge', 'firefox-csv': 'Firefox',
};
const IMPORT_ERRORS = {
  bad_import: 'This is not an export Rootpass can read, or it is encrypted. Export again without a password.',
  too_large: 'The file is too large, or has more items than a store holds.',
};

// A rootpass export file ([EXP-1]) on a device that holds the store ([EXP-6]): a newer copy is adopted like a peer's
// ([HED-3]); from an older or diverged copy only the items this device no longer has are offered, as new items.
const EXPORT_ERRORS = {
  account_mismatch: 'This export belongs to another rootcard identity.',
};

async function readExport(bytes) {
  const account = (await db.get('meta', 'device')).account;
  const file = JSON.parse(core.exportParse(bytes, account));
  const sid = storeId; // the plan stays with this store if the user selects another before running it
  const copy = file.stores.find((s) => s.head.store === sid);
  if (!copy) return { text: 'This export holds no copy of the selected store.' };
  const head = canonicalString(copy.head);
  const epochs = canonicalString(copy.epochs);
  const local = store.head();
  if (head === local) return { text: 'This device already holds everything in this export.' };
  let order;
  try {
    core.verifyHead(head, local, epochs, account, unb64(storeId));
    order = 'newer';
  } catch (e) {
    order = e.message;
  }
  const when = new Date(file.created * 1000).toLocaleString();
  // A newer head is not shown to extend this device's ([HED-2]): with changes here it is read as diverged ([CLI-8]).
  if (order === 'newer' && (await hasPending(storeId, local))) order = 'fork';
  if (order === 'newer') {
    return {
      text: `The export from ${when} is newer than this device.`, go: 'Update to it',
      run: async () => took(await acceptPut(await syncCtx(sid), { head: copy.head, epochs: copy.epochs, records: copy.items }), sid),
    };
  }
  if (order !== 'stale' && order !== 'fork') throw new Error(order);
  // Older or diverged: open that copy on its own (first contact, [HED-2]) and read the items it lists ([HED-11]).
  core.verifyHead(head, '', epochs, account, unb64(storeId));
  const old = core.Store.open(head, device);
  const missing = [];
  // An item restored before is a new item with the same type and fields: not offered again.
  const same = (it) => canonicalString({ type: it.type, fields: it.fields });
  const here = new Set([...items.values()].map(same));
  try {
    const listedThere = JSON.parse(old.body()).items;
    for (const r of copy.items) {
      if (!listedThere[r.id] || items.has(r.id)) continue;
      const it = JSON.parse(old.read(canonicalString(r)));
      if (!here.has(same(it))) missing.push(it);
    }
  } finally {
    old.free();
  }
  if (missing.length === 0) return { text: `The export from ${when} has no item that this device lacks.` };
  const names = missing.slice(0, 10).map((it) => it.fields?.title ?? '(untitled)').join(', ');
  return {
    text: `The export from ${when} is older than this device. ${missing.length} item${missing.length === 1 ? '' : 's'} ` +
      `in it ${missing.length === 1 ? 'is' : 'are'} no longer here: ${names}${missing.length > 10 ? ', …' : ''}. ` +
      'Items this device has are kept as they are.',
    go: 'Restore them', items: missing,
  };
}

$('import-file').addEventListener('change', async (ev) => {
  pendingImport = undefined;
  $('import-ask').hidden = true;
  const file = ev.target.files?.[0];
  if (!file || !store) return;
  try {
    if (file.size > 64 * 1024 * 1024) throw new Error('too_large');
    const bytes = new Uint8Array(await file.arrayBuffer());
    let own;
    try {
      own = JSON.parse(new TextDecoder().decode(bytes))?.kind === 'rootpass-export';
    } catch {
      own = false;
    }
    if (own) {
      const plan = await readExport(bytes);
      $('import-summary').textContent = plan.text;
      $('import-go').textContent = plan.go ?? '';
      $('import-go').hidden = !plan.go;
      $('import-ask').hidden = false;
      if (plan.go) pendingImport = plan.run ? { run: plan.run } : { items: plan.items, restore: true };
      return;
    }
    const parsed = JSON.parse(core.importParse(bytes, now()));
    if (items.size + parsed.items.length > 10_000) throw new Error('too_large');
    pendingImport = parsed;
    $('import-go').textContent = 'Add them';
    const left = parsed.skipped ? `, ${parsed.skipped} left out (trash, aliases or empty entries)` : '';
    $('import-summary').textContent = `${FORMATS[parsed.format] ?? parsed.format}: ${parsed.items.length} items${left}.`;
    $('import-go').hidden = parsed.items.length === 0;
    $('import-ask').hidden = false;
  } catch (e) {
    clearImport();
    status(`Import failed: ${IMPORT_ERRORS[e.message] ?? EXPORT_ERRORS[e.message] ?? e.message}`);
  }
});

$('import-go').addEventListener('click', async () => {
  const parsed = pendingImport;
  if (!parsed || !store) return;
  pendingImport = undefined;
  $('import-ask').hidden = true;
  if (parsed.run) {
    try {
      await changeStore(() => parsed.run());
      status('Updated from the export.');
    } catch (e) {
      status(`Could not update from the export: ${e.message}`);
    } finally {
      clearImport();
    }
    scheduleSync();
    return;
  }
  let added = 0;
  try {
    await changeStore(async (e, sid) => {
      const changed = new Map();
      try {
        for (const item of parsed.items) {
          const rec = e.store.putItem(new Uint8Array(), canonicalString(item), random);
          const id = JSON.parse(rec).id;
          changed.set(id, rec);
          e.records.set(id, rec);
          e.items.set(id, JSON.parse(e.store.read(rec)));
          added++;
        }
      } catch (err) {
        status(`Import stopped after ${added} items: ${err.message}`);
      }
      await commit(e, sid, changed);
    });
  } catch (e) {
    status(`Import could not be saved: ${e.message}`);
    return;
  }
  render();
  clearImport();
  if (added === parsed.items.length) {
    status(parsed.restore ? `Restored ${added} items from the export.`
      : `Imported ${added} items. Delete the export file now: it holds your passwords unencrypted.`);
  }
  scheduleSync();
});

$('lock').addEventListener('click', () => { lock('locked with the Lock button'); keeper({ kind: 'lock' }); status('Locked.'); });
window.addEventListener('pagehide', () => lock());

// Autofill requests from the popup ([CLI-5]). Only this extension's own pages may ask (not content scripts or other
// extensions), and only while a store is unlocked. The keeper answers the same questions once this page is closed.
chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  // [CLI-3]: the screen lock comes from the service worker, which has no `origin`; ownPage checks its URL.
  if (!ownPage(sender) || sender.tab) return false;
  if (msg?.to === 'all' && msg.kind === 'lock' && (store || unlocking)) {
    if (store) {
      // Firefox does not report the screen lock, only that the computer was not used (firefox.js).
      const why = msg.why === 'away' ? 'while the computer was not used' : 'with the screen';
      lock(`locked ${why}`);
      status(`Locked ${why}.`);
    } else {
      locks++; // the unlock sees it and stops
    }
    return false;
  }
  if (!store || msg?.to || !ASKS.includes(msg?.kind)) return false;
  answer({ core, items: allItems(), msg }).then((res) => {
    if (res !== undefined && !['open', 'matches', 'others'].includes(msg.kind)) touch();
    reply(res);
  }, () => reply(undefined));
  return true;
});
for (const e of ['click', 'keydown']) document.addEventListener(e, () => store && touch());

// What the toolbar popup or setup opened this page for, in the address's fragment (ui.js): `#unlock` starts the unlock
// at once, `#setup` does so with the device half of the setup that just ended (handoff.js), and `#fill=<tab id>` also
// shows, once unlocked, only what fits that tab ([CLI-5]): the user came to fill a page, not to see the vault. The
// fragment is taken once, so that a reload or a restored window asks for nothing.
let fillTab; // the tab to fill, while the page shows only that
let fillOwn = false; // whether this window was opened for it, and so closes after it

/** Back to the whole vault; a window that was opened small for one tab gets the vault's size, unless it `closes`. */
function leaveFill({ closes = false } = {}) {
  const small = fillOwn && fillTab !== undefined;
  fillTab = undefined;
  fillOwn = false;
  $('fill').hidden = true;
  document.body.classList.remove('fill');
  if (small && !closes) growToVault();
}

async function showFill() {
  if (fillTab === undefined || !store) return;
  const tab = await chrome.tabs.get(fillTab).catch(() => undefined);
  const origin = originOf(tab?.url ?? '');
  if (!origin) {
    // The tab is gone, or shows a page that is not this extension's to read any more: the vault instead.
    leaveFill();
    return;
  }
  $('fill').hidden = false;
  await showFills({
    tab, origin,
    ask: async (msg) => (store ? answer({ core, items: allItems(), msg }) : undefined),
    say: (text) => { $('fill-status').textContent = text; },
    logins: $('fill-logins'), others: $('fill-others'), othersTitle: $('fill-others-title'),
    filled: () => {
      const own = fillOwn;
      leaveFill({ closes: own });
      // Back to the page that was filled. The keeper keeps this device unlocked for the popup ([CLI-3]).
      if (own) window.close();
      else chrome.windows.update(tab.windowId, { focused: true }).catch(() => {});
    },
  });
}
$('fill-open').addEventListener('click', () => leaveFill());

/** Whether this page has the focus, which a passkey request needs; a new window gets it a moment after it opens. */
const focused = (ms = 3000) => new Promise((resolve) => {
  if (document.hasFocus()) return resolve(true);
  const timer = setTimeout(() => resolve(document.hasFocus()), ms);
  window.addEventListener('focus', () => { clearTimeout(timer); resolve(true); }, { once: true });
});

async function takeAsk(first) {
  const m = /^#(?:unlock|(setup)|fill=(\d+))$/.exec(location.hash);
  if (!m) return;
  history.replaceState(null, '', location.pathname);
  if (m[2] !== undefined) {
    fillTab = Number(m[2]);
    fillOwn = first;
    document.body.classList.add('fill');
  } else {
    leaveFill();
  }
  if (store) return showFill();
  // Start the unlock as the Unlock button does. Not where it could only fail: without a device, without the focus, or
  // in Firefox without the passkey's host permission, which can be asked for only in a click ([DEV-7]).
  if (unlocking || !(await db.get('meta', 'device'))) return;
  if (m[1]) {
    // Not over a half that a lock or another unlock meanwhile has made void.
    const gen = locks;
    const got = await takeHalf();
    if (got && locks === gen && !unlocking && !store) {
      half = got;
      $('unlock').requestSubmit();
      return;
    }
    got?.fill(0);
  }
  if (!(await focused()) || await checkPasskeyHost().then(() => false, () => true)) return;
  if (!unlocking && !store) $('unlock').requestSubmit();
}
window.addEventListener('hashchange', () => takeAsk(false).catch(() => {}));

const meta = await db.get('meta', 'device');
if (!meta) status('Not set up yet.');
$('strict-pw').hidden = !meta?.strict;
if (meta) {
  // The page names the right secret before the first unlock ([S1-2]).
  core = await loadCore();
  pw = isPassword(core, meta.account);
  applySource(meta.account);
}
showLastLock(await db.get('meta', 'lastLock'));
await takeAsk(true).catch(() => {});
