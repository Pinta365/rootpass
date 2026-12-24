// The keeper: an offscreen document (in Firefox the background page, firefox.js) that keeps this device unlocked for
// autofill after the vault page closes ([CLI-3], [CLI-5]). The vault page, or in Chrome and Edge the popup, hands it the
// two halves `R` and `D` once it has unlocked; the keeper derives the device keys
// and drops the halves. It answers the popup from the store as the vault page last saved it in IndexedDB, and locks
// after IDLE_MS without use, when the vault page locks, and when the screen locks. It also clears the clipboard after the
// vault page copies a secret ([CLI-4]), locked or not. The service worker holds nothing.
import { loadCore } from './core.js';
import * as db from './db.js';
import { b64, unb64 } from './device.js';
import { ASKS, IDLE_MS, answer, ownPage } from './answer.js';
import { CLIPBOARD_MS, clearClipboard } from './clipboard.js';
import { SAVE_WAIT_MS } from './autofill.js';
import { dropSave } from './save.js';
import { FIREFOX } from './platform.js';

let core;
let device;
let idle;
let clipboard;
let saveDeadline;
let locks = 0; // lock messages: one that comes while `keep` loads the core counts too ([CLI-3])

function lock() {
  device?.free();
  device = undefined;
  clearTimeout(idle);
}

/** Lock now, also against a `keep` that is under way. */
export function stop() {
  locks++;
  lock();
}

/** Whether there is something to keep: the unlocked device, a copied secret to clear or a captured login to drop. */
export const busy = () => !!(device || clipboard || saveDeadline);

function touch() {
  clearTimeout(idle);
  idle = setTimeout(lock, IDLE_MS);
}

// Every saved store ([CLI-15] 1), opened and decrypted for one answer, then freed. Items are named `<store>/<item>`,
// as on the vault page. A store that does not open with these keys, or a record that does not read, is left out, as the
// vault page leaves it out: it does not stop the others ([CLI-15] 1).
async function withItems(f) {
  const heads = await db.all('heads');
  if (heads.length === 0) return undefined;
  const items = new Map();
  const opened = [];
  try {
    for (const head of heads) {
      let store;
      try {
        store = core.Store.open(head, device);
      } catch {
        continue;
      }
      opened.push(store);
      const storeId = JSON.parse(head).store;
      for (const id of Object.keys(JSON.parse(store.body()).items)) {
        const rec = await db.get('records', `${storeId}/${id}`);
        try {
          if (rec) items.set(`${storeId}/${id}`, JSON.parse(store.read(rec)));
        } catch {
          // damaged: left out
        }
      }
    }
    if (opened.length === 0) return undefined;
    return await f(items);
  } finally {
    for (const store of opened) store.free();
  }
}

const vaultPage = chrome.runtime.getURL('src/vault.html');
const popupPage = chrome.runtime.getURL('src/popup.html');

/** Who may hand over the halves: the vault page, and the toolbar popup where it unlocks by itself ([CLI-3], [CLI-5]). */
function unlocker(sender) {
  const page = sender.url?.split(/[?#]/)[0];
  return page === vaultPage || (!FIREFOX && page === popupPage && !sender.tab);
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (!ownPage(sender)) return false;
  if (msg?.to === 'all' && msg.kind === 'lock') {
    stop();
    return false;
  }
  if (msg?.to !== 'keeper' && !(msg?.to === undefined && ASKS.includes(msg?.kind))) return false;
  if (msg.kind === 'keep' && unlocker(sender)) {
    const gen = locks;
    (async () => {
      core ??= await loadCore();
      const meta = await db.get('meta', 'device');
      const r = unb64(msg.r);
      const d = unb64(msg.d);
      try {
        lock();
        if (locks !== gen) throw new Error('locked_meanwhile');
        device = core.Device.derive(r, d, meta.account, unb64(meta.id));
        if (b64(device.id) !== meta.id) throw new Error('bad_device');
        touch();
        reply(true);
      } catch {
        lock();
        reply(false);
      } finally {
        r.fill(0);
        d.fill(0);
      }
    })();
    return true;
  }
  // [CLI-4]: a new copy restarts the interval; locking does not stop it.
  if (msg.kind === 'clear-clipboard' && sender.url?.split(/[?#]/)[0] === vaultPage) {
    clearTimeout(clipboard);
    clipboard = setTimeout(() => {
      clipboard = undefined;
      clearClipboard();
    }, CLIPBOARD_MS);
    reply(true);
    return false;
  }
  // [CLI-11]: a captured login waits at most SAVE_WAIT_MS from its capture time `at`; then it is dropped, by the service
  // worker where this is an offscreen document, which cannot reach the extension's storage.
  if (msg.kind === 'save-deadline' && Number.isFinite(msg.at)) {
    clearTimeout(saveDeadline);
    const left = Math.min(Math.max(msg.at + SAVE_WAIT_MS - Date.now(), 0), SAVE_WAIT_MS);
    saveDeadline = setTimeout(() => {
      saveDeadline = undefined;
      (chrome.storage ? dropSave() : chrome.runtime.sendMessage({ to: 'background', kind: 'drop-save' })).catch(() => {});
    }, left);
    reply(true);
    return false;
  }
  if (msg.kind === 'lock') {
    stop();
    reply(true);
    return false;
  }
  if (msg.kind === 'touch') {
    if (device) touch();
    return false;
  }
  // Autofill questions, from the popup only (not from a tab), and only while unlocked ([CLI-5]).
  if (!device || sender.tab) return false;
  if (msg.kind === 'open') {
    reply(true); // unlocked; asking so does not count as use
    return false;
  }
  withItems((items) => answer({ core, items, msg }))
    .then((res) => {
      if (res !== undefined) touch();
      reply(res);
    }, () => reply(undefined));
  return true;
});
